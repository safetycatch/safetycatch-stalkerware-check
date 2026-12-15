import { createHash } from 'node:crypto';
import { inflateRawSync } from 'node:zlib';

// Finding the signing certificates of an Android app file (APK) from a few
// small pieces of it, without the rest of the file.
//
// An APK is a ZIP file. Its last record (the "end of central directory") says
// where the list of files starts. Since Android 7 the signature sits in an
// "APK Signing Block" placed just before that list (signature schemes v2, v3
// and v3.1). Older apps carry only the JAR signature (v1): a PKCS#7 file named
// META-INF/<something>.RSA, .DSA or .EC inside the ZIP.
//
// Everything here treats its input as untrusted bytes from a phone that may
// be compromised: every length is checked against the buffer, every loop is
// bounded, and a problem gives `undefined` or an empty list, never an
// exception. Nothing here checks that the signature is valid; Android did
// that when it installed the app. We only read which certificate it names.
//
// Formats: https://source.android.com/docs/security/features/apksigning/v2
// and .../v3, and the ZIP application note (APPNOTE 6.3.x).

const EOCD_SIGNATURE = 0x06054b50;
const CD_ENTRY_SIGNATURE = 0x02014b50;
const LOCAL_SIGNATURE = 0x04034b50;
const EOCD_MIN = 22;
const SIGNING_BLOCK_MAGIC = 'APK Sig Block 42';
/** Size of the signing block's footer: its size (8 bytes) and the magic (16 bytes). */
export const SIGNING_BLOCK_FOOTER = 24;

const SCHEMES: ReadonlyMap<number, string> = new Map([
  [0x7109871a, 'v2'],
  [0xf05368c0, 'v3'],
  [0x1b93ad61, 'v3.1'],
]);

const MAX_CERTS = 16;
const MAX_CERT_BYTES = 32 * 1024;
const MAX_PAIRS = 64;
const MAX_SIGNERS = 16;
const MAX_V1_FILE = 2 * 1024 * 1024;

function view(b: Uint8Array): DataView {
  return new DataView(b.buffer, b.byteOffset, b.byteLength);
}

/** A 64-bit little-endian number, or undefined when it does not fit a safe integer. */
function u64(dv: DataView, at: number): number | undefined {
  const high = dv.getUint32(at + 4, true);
  if (high > 0x1fffff) return undefined;
  return high * 0x1_0000_0000 + dv.getUint32(at, true);
}

export interface ZipEnd {
  /** Where the list of files (the central directory) starts in the APK. */
  cdOffset: number;
  cdSize: number;
}

/**
 * Find the end record in the last bytes of an APK. `tail` is the end of the
 * file; `fileSize` is the size of the whole file. Undefined when there is no
 * record that ends exactly at the end of the file, or the numbers in it do
 * not fit the file (ZIP64 archives are not APKs Android installs).
 */
export function findZipEnd(tail: Uint8Array, fileSize: number): ZipEnd | undefined {
  if (tail.length < EOCD_MIN || tail.length > fileSize) return undefined;
  const dv = view(tail);
  const tailStart = fileSize - tail.length;
  for (let at = tail.length - EOCD_MIN; at >= 0 && at >= tail.length - EOCD_MIN - 0xffff; at--) {
    if (dv.getUint32(at, true) !== EOCD_SIGNATURE) continue;
    const commentLength = dv.getUint16(at + 20, true);
    if (at + EOCD_MIN + commentLength !== tail.length) continue;
    const cdSize = dv.getUint32(at + 12, true);
    const cdOffset = dv.getUint32(at + 16, true);
    if (cdOffset === 0xffffffff || cdSize === 0xffffffff) return undefined;
    if (cdOffset + cdSize > tailStart + at) return undefined;
    return { cdOffset, cdSize };
  }
  return undefined;
}

/**
 * Given the 24 bytes just before the list of files, the size of the whole
 * signing block (including its first size field), or undefined when there is
 * no signing block there.
 */
export function signingBlockLength(footer: Uint8Array): number | undefined {
  if (footer.length < SIGNING_BLOCK_FOOTER) return undefined;
  const f = footer.subarray(footer.length - SIGNING_BLOCK_FOOTER);
  if (Buffer.from(f.subarray(8)).toString('latin1') !== SIGNING_BLOCK_MAGIC) return undefined;
  const size = u64(view(f), 0);
  if (size === undefined || size < SIGNING_BLOCK_FOOTER) return undefined;
  return size + 8;
}

export interface BlockCertificates {
  /** Signature schemes found, e.g. ["v2", "v3"]. */
  schemes: string[];
  /** The certificates (DER) the signers name, oldest scheme first, then (0.8) a v3 signer's earlier keys, without duplicates. */
  certificates: Uint8Array[];
}

/** One length-prefixed piece: [u32 length][bytes]. Undefined when it does not fit. */
function prefixed(b: Uint8Array, at: number): { data: Uint8Array; next: number } | undefined {
  if (at + 4 > b.length) return undefined;
  const length = view(b).getUint32(at, true);
  const end = at + 4 + length;
  if (end > b.length) return undefined;
  return { data: b.subarray(at + 4, end), next: end };
}

/** v3 "proof of rotation" attribute: the app's earlier signing certificates (its key history). */
const PROOF_OF_ROTATION_ID = 0x3ba06f8c;
const MAX_LINEAGE_NODES = 16;

/**
 * 0.8: the earlier certificates of an app whose key was rotated. Lineage = [u32 version] then nodes, each
 * [signed data = [certificate][u32 algorithm]][u32 flags][u32 algorithm][signature], every piece length-prefixed
 * (apksig V3SigningCertificateLineage). Only the certificates are read.
 */
function lineageCertificates(value: Uint8Array, out: Uint8Array[]): void {
  if (value.length < 4 || view(value).getUint32(0, true) !== 1) return;
  let at = 4;
  for (let n = 0; n < MAX_LINEAGE_NODES && at < value.length && out.length < MAX_CERTS; n++) {
    const node = prefixed(value, at);
    if (!node) return;
    at = node.next;
    const signedData = prefixed(node.data, 0);
    if (!signedData) continue;
    const cert = prefixed(signedData.data, 0);
    if (cert && cert.data.length > 0 && cert.data.length <= MAX_CERT_BYTES) out.push(cert.data);
  }
}

function signerCertificates(value: Uint8Array, out: Uint8Array[], v3: boolean): void {
  const signers = prefixed(value, 0);
  if (!signers) return;
  let at = 0;
  for (let n = 0; n < MAX_SIGNERS && at < signers.data.length; n++) {
    const signer = prefixed(signers.data, at);
    if (!signer) return;
    at = signer.next;
    // signer = [signed data][...]; signed data = [digests][certificates][...]
    const signedData = prefixed(signer.data, 0);
    if (!signedData) continue;
    const digests = prefixed(signedData.data, 0);
    if (!digests) continue;
    const certificates = prefixed(signedData.data, digests.next);
    if (!certificates) continue;
    let c = 0;
    while (c < certificates.data.length && out.length < MAX_CERTS) {
      const cert = prefixed(certificates.data, c);
      if (!cert) break;
      c = cert.next;
      if (cert.data.length > 0 && cert.data.length <= MAX_CERT_BYTES) out.push(cert.data);
    }
    // v3 and v3.1: [min SDK][max SDK][attributes]; the key history is one attribute.
    if (!v3) continue;
    const attributes = prefixed(signedData.data, certificates.next + 8);
    if (!attributes) continue;
    let a = 0;
    for (let k = 0; k < 32 && a < attributes.data.length; k++) {
      const attribute = prefixed(attributes.data, a);
      if (!attribute || attribute.data.length < 4) break;
      a = attribute.next;
      if (view(attribute.data).getUint32(0, true) === PROOF_OF_ROTATION_ID) lineageCertificates(attribute.data.subarray(4), out);
    }
  }
}

/**
 * Read the certificates out of a whole APK Signing Block (from its first size
 * field to the end of the magic). Undefined when the bytes are not a signing
 * block; an empty certificate list when it holds no v2/v3 signature (some
 * blocks hold only padding or a store's own data).
 */
export function certificatesFromSigningBlock(block: Uint8Array): BlockCertificates | undefined {
  if (block.length < 8 + SIGNING_BLOCK_FOOTER) return undefined;
  if (signingBlockLength(block) !== block.length) return undefined;
  const dv = view(block);
  if (u64(dv, 0) !== block.length - 8) return undefined;
  const end = block.length - SIGNING_BLOCK_FOOTER;
  const schemes: string[] = [];
  const found: Uint8Array[] = [];
  let at = 8;
  for (let n = 0; n < MAX_PAIRS && at + 12 <= end; n++) {
    const length = u64(dv, at);
    if (length === undefined || length < 4 || at + 8 + length > end) break;
    const scheme = SCHEMES.get(dv.getUint32(at + 8, true));
    if (scheme !== undefined) {
      if (!schemes.includes(scheme)) schemes.push(scheme);
      signerCertificates(block.subarray(at + 12, at + 8 + length), found, scheme !== 'v2');
    }
    at += 8 + length;
  }
  return { schemes, certificates: unique(found) };
}

function unique(list: Uint8Array[]): Uint8Array[] {
  const seen = new Set<string>();
  const out: Uint8Array[] = [];
  for (const item of list) {
    const key = sha1Hex(item);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item);
  }
  return out;
}

export interface V1Entry {
  /** Where the entry's local header starts in the APK. */
  localOffset: number;
  compressedSize: number;
  /** 0 = stored, 8 = deflate. */
  method: number;
  nameLength: number;
}

/**
 * Find the JAR-signature files (META-INF/*.RSA, *.DSA, *.EC) in the list of
 * files. At most three are returned; an app normally has one.
 */
export function findV1SignatureEntries(centralDirectory: Uint8Array): V1Entry[] {
  const dv = view(centralDirectory);
  const out: V1Entry[] = [];
  let at = 0;
  for (let n = 0; n < 200_000 && at + 46 <= centralDirectory.length && out.length < 3; n++) {
    if (dv.getUint32(at, true) !== CD_ENTRY_SIGNATURE) break;
    const method = dv.getUint16(at + 10, true);
    const compressedSize = dv.getUint32(at + 20, true);
    const nameLength = dv.getUint16(at + 28, true);
    const extraLength = dv.getUint16(at + 30, true);
    const commentLength = dv.getUint16(at + 32, true);
    const localOffset = dv.getUint32(at + 42, true);
    const next = at + 46 + nameLength + extraLength + commentLength;
    if (next > centralDirectory.length) break;
    if (nameLength >= 14 && nameLength <= 200) {
      const name = Buffer.from(centralDirectory.subarray(at + 46, at + 46 + nameLength)).toString('latin1');
      if (/^META-INF\/[^/]{1,180}\.(?:RSA|DSA|EC)$/i.test(name) && compressedSize > 0 && compressedSize <= MAX_V1_FILE && (method === 0 || method === 8)) {
        out.push({ localOffset, compressedSize, method, nameLength });
      }
    }
    at = next;
  }
  return out;
}

/** How many bytes to read at `entry.localOffset` to be sure to hold the whole entry. */
export function v1ReadLength(entry: V1Entry): number {
  // local header (30) + name + extra field (unknown here; up to 4096 allowed for) + data
  return 30 + entry.nameLength + 4096 + entry.compressedSize;
}

/** Unpack one ZIP entry from bytes that start at its local header. */
export function unpackEntry(chunk: Uint8Array, entry: V1Entry): Uint8Array | undefined {
  if (chunk.length < 30) return undefined;
  const dv = view(chunk);
  if (dv.getUint32(0, true) !== LOCAL_SIGNATURE) return undefined;
  const start = 30 + dv.getUint16(26, true) + dv.getUint16(28, true);
  const end = start + entry.compressedSize;
  if (end > chunk.length) return undefined;
  const data = chunk.subarray(start, end);
  if (entry.method === 0) return data;
  try {
    return inflateRawSync(data, { maxOutputLength: MAX_V1_FILE });
  } catch {
    return undefined;
  }
}

interface Tlv {
  tag: number;
  /** Start of the whole element (tag byte). */
  start: number;
  contentStart: number;
  end: number;
}

/** One DER element with a definite length, or undefined. */
function tlv(b: Uint8Array, at: number, limit: number): Tlv | undefined {
  if (at + 2 > limit) return undefined;
  const tag = b[at] as number;
  if ((tag & 0x1f) === 0x1f) return undefined; // multi-byte tags do not occur here
  const first = b[at + 1] as number;
  let length = first;
  let contentStart = at + 2;
  if (first & 0x80) {
    const count = first & 0x7f;
    if (count === 0 || count > 4 || contentStart + count > limit) return undefined;
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + (b[contentStart + i] as number);
    contentStart += count;
  }
  const end = contentStart + length;
  if (end > limit) return undefined;
  return { tag, start: at, contentStart, end };
}

/**
 * The certificates inside a PKCS#7 "signed data" file (what a v1 signature
 * file is): ContentInfo { type, [0] SignedData { version, digestAlgorithms,
 * contentInfo, [0] certificates, ... } }.
 */
export function certificatesFromPkcs7(der: Uint8Array): Uint8Array[] {
  const out: Uint8Array[] = [];
  const outer = tlv(der, 0, der.length);
  if (!outer || outer.tag !== 0x30) return out;
  const type = tlv(der, outer.contentStart, outer.end);
  if (!type || type.tag !== 0x06) return out;
  const wrapper = tlv(der, type.end, outer.end);
  if (!wrapper || wrapper.tag !== 0xa0) return out;
  const signedData = tlv(der, wrapper.contentStart, wrapper.end);
  if (!signedData || signedData.tag !== 0x30) return out;
  let at = signedData.contentStart;
  for (let n = 0; n < 8 && at < signedData.end; n++) {
    const field = tlv(der, at, signedData.end);
    if (!field) break;
    if (field.tag === 0xa0) {
      let c = field.contentStart;
      while (c < field.end && out.length < MAX_CERTS) {
        const cert = tlv(der, c, field.end);
        if (!cert) break;
        if (cert.tag === 0x30 && cert.end - cert.start <= MAX_CERT_BYTES) out.push(der.subarray(cert.start, cert.end));
        c = cert.end;
      }
      break;
    }
    at = field.end;
  }
  return unique(out);
}

/** SHA-1 fingerprint of a certificate, as Echap's indicator list writes it (upper-case hex). */
export function sha1Hex(data: Uint8Array): string {
  return createHash('sha1').update(data).digest('hex').toUpperCase();
}
