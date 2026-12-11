import {
  certificatesFromPkcs7,
  certificatesFromSigningBlock,
  findV1SignatureEntries,
  findZipEnd,
  sha1Hex,
  SIGNING_BLOCK_FOOTER,
  signingBlockLength,
  unpackEntry,
  v1ReadLength,
} from '../apk/signing.ts';
import { MAX_APK_READ } from '../adb/policy.ts';

// --deep: which certificate signed each installed app file.
//
// The phone is asked for the size of the file and then for a few small pieces
// of it, as hexadecimal text (`stat -c %s` and `xxd -p -s <offset> -l <length>`,
// both read-only): the end of the file, the signing block before the list of
// files and, for apps with only the old JAR signature, the list of files and
// the one signature file. A typical app needs three reads of a few kilobytes.
// The rest of the app file is never transferred.

const TAIL_SMALL = 1024;
const TAIL_FULL = 22 + 0xffff;
const BEFORE_CD_GUESS = 8192;

type ApkCertFailure =
  /** The phone did not say how large the file is (it may not be readable). */
  | 'no-size'
  /** A piece of the file could not be read, or came back damaged or short. */
  | 'read-failed'
  /** The file does not end like a ZIP file. */
  | 'not-a-zip'
  /** No signature of a kind we can read was found. */
  | 'no-signature'
  /** A part we would need is larger than we are willing to read. */
  | 'too-large';

export type ApkCertResult = { ok: true; scheme: string; sha1: string[] } | { ok: false; reason: ApkCertFailure };

export interface ApkReader {
  /** Size of the file in bytes, or undefined. */
  size(path: string): Promise<number | undefined>;
  /** Exactly `length` bytes at `offset`, or undefined. */
  read(path: string, offset: number, length: number): Promise<Uint8Array | undefined>;
}

const fail = (reason: ApkCertFailure): ApkCertResult => ({ ok: false, reason });

export async function readApkCertificates(path: string, io: ApkReader): Promise<ApkCertResult> {
  const size = await io.size(path);
  if (size === undefined || size < 22 || size > 0xffffffff) return fail('no-size');

  let end: ReturnType<typeof findZipEnd>;
  for (const want of [TAIL_SMALL, TAIL_FULL]) {
    const length = Math.min(want, size);
    const tail = await io.read(path, size - length, length);
    if (!tail) return fail('read-failed');
    end = findZipEnd(tail, size);
    if (end || length === size) break;
  }
  if (!end) return fail('not-a-zip');

  // The signing block, if there is one, ends where the list of files starts.
  if (end.cdOffset >= 8 + SIGNING_BLOCK_FOOTER) {
    const guess = Math.min(BEFORE_CD_GUESS, end.cdOffset);
    const before = await io.read(path, end.cdOffset - guess, guess);
    if (!before) return fail('read-failed');
    const blockLength = signingBlockLength(before);
    if (blockLength !== undefined) {
      if (blockLength > end.cdOffset) return fail('no-signature');
      if (blockLength > MAX_APK_READ) return fail('too-large');
      const block = blockLength <= before.length ? before.subarray(before.length - blockLength) : await io.read(path, end.cdOffset - blockLength, blockLength);
      if (!block) return fail('read-failed');
      const found = certificatesFromSigningBlock(block);
      if (found && found.certificates.length > 0) return { ok: true, scheme: found.schemes.join('+'), sha1: found.certificates.map(sha1Hex) };
      // A block without a v2/v3 signature: fall through to the JAR signature.
    }
  }

  if (end.cdSize === 0) return fail('no-signature');
  if (end.cdSize > MAX_APK_READ) return fail('too-large');
  const directory = await io.read(path, end.cdOffset, end.cdSize);
  if (!directory) return fail('read-failed');
  const sha1: string[] = [];
  for (const entry of findV1SignatureEntries(directory)) {
    const length = Math.min(v1ReadLength(entry), size - entry.localOffset);
    if (length <= 0) continue;
    if (length > MAX_APK_READ) return fail('too-large');
    const chunk = await io.read(path, entry.localOffset, length);
    if (!chunk) return fail('read-failed');
    const file = unpackEntry(chunk, entry);
    if (!file) continue;
    for (const cert of certificatesFromPkcs7(file)) {
      const hash = sha1Hex(cert);
      if (!sha1.includes(hash)) sha1.push(hash);
    }
  }
  return sha1.length > 0 ? { ok: true, scheme: 'v1', sha1 } : fail('no-signature');
}

/** Turn `xxd -p` output into bytes; undefined unless it is exactly `length` bytes of hex. */
export function bytesFromHexDump(text: string, length: number): Uint8Array | undefined {
  if (text.length > length * 2 + length / 8 + 64) return undefined;
  const hex = text.replace(/\s+/g, '');
  if (hex.length !== length * 2 || !/^[0-9a-fA-F]*$/.test(hex)) return undefined;
  return Uint8Array.from(Buffer.from(hex, 'hex'));
}

/** The line written to the snapshot for one app file. Tab-separated; see parseApkCerts. */
export function apkCertLine(path: string, result: ApkCertResult): string {
  return result.ok ? `${path}\tok\t${result.scheme}\t${result.sha1.join(',')}` : `${path}\tfailed\t${result.reason}`;
}
