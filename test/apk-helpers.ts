import { deflateRawSync } from 'node:zlib';
import type { ExecFn, ExecResult } from '../src/adb/exec.ts';
import type { ApkReader } from '../src/collect/apk-certs.ts';

// Synthetic app files for the certificate tests. Nothing here is a real app
// or a real certificate: the "certificates" are made-up bytes in the right
// outer shape, and the ZIP holds a few files of filler. The layout follows
// the same documents the code under test follows, written out a second time
// here, so a mistake in one of the two shows up as a failing test.

const u16 = (n: number): Buffer => {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(n);
  return b;
};
const u32 = (n: number): Buffer => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n >>> 0);
  return b;
};
const u64 = (n: number): Buffer => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n));
  return b;
};
const prefixed = (...parts: Uint8Array[]): Buffer => {
  const body = Buffer.concat(parts);
  return Buffer.concat([u32(body.length), body]);
};

/** Bytes that are the same on every run. */
export function filler(length: number, seed: number): Buffer {
  const out = Buffer.alloc(length);
  let x = (seed * 2654435761) >>> 0 || 1;
  for (let i = 0; i < length; i++) {
    x ^= x << 13;
    x >>>= 0;
    x ^= x >>> 17;
    x ^= x << 5;
    x >>>= 0;
    out[i] = x & 0xff;
  }
  return out;
}

function der(tag: number, ...parts: Uint8Array[]): Buffer {
  const body = Buffer.concat(parts);
  const length = body.length < 0x80 ? Buffer.from([body.length]) : body.length < 0x100 ? Buffer.from([0x81, body.length]) : Buffer.from([0x82, body.length >> 8, body.length & 0xff]);
  return Buffer.concat([Buffer.from([tag]), length, body]);
}

/** A made-up "certificate": a DER sequence holding filler. Different seeds give different fingerprints. */
export function fakeCertificate(seed: number, size = 700): Buffer {
  return der(0x30, der(0x04, filler(size, seed)));
}

/** A PKCS#7 signed-data file naming these certificates, as META-INF/CERT.RSA would. */
export function fakePkcs7(certificates: Uint8Array[]): Buffer {
  const oidSignedData = der(0x06, Buffer.from([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]));
  const oidData = der(0x06, Buffer.from([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]));
  const signedData = der(0x30, der(0x02, Buffer.from([1])), der(0x31), der(0x30, oidData), der(0xa0, ...certificates), der(0x31, der(0x30, filler(64, 9))));
  return der(0x30, oidSignedData, der(0xa0, signedData));
}

const ID_V2 = 0x7109871a;
const ID_V3 = 0xf05368c0;
const ID_PADDING = 0x42726577;

/** A v3 key history ("proof of rotation") naming these certificates, oldest first (apksig's layout). */
function lineageAttribute(certificates: Uint8Array[]): Buffer {
  const nodes = certificates.map((c) => prefixed(prefixed(prefixed(c), u32(0x0103)), u32(0x1f), u32(0x0103), prefixed(filler(256, 6))));
  return prefixed(u32(0x3ba06f8c), u32(1), ...nodes);
}

function signerBlock(certificates: Uint8Array[], v3: boolean, lineage?: Uint8Array[]): Buffer {
  const digests = prefixed(prefixed(u32(0x0103), prefixed(filler(32, 3))));
  const certs = prefixed(...certificates.map((c) => prefixed(c)));
  const attributes = lineage ? prefixed(prefixed(u32(0x12345678), filler(8, 7)), lineageAttribute(lineage)) : prefixed();
  const signedData = v3 ? prefixed(digests, certs, u32(24), u32(0x7fffffff), attributes) : prefixed(digests, certs, attributes);
  const signatures = prefixed(prefixed(u32(0x0103), prefixed(filler(256, 4))));
  const publicKey = prefixed(filler(294, 5));
  const signer = v3 ? prefixed(signedData, u32(24), u32(0x7fffffff), signatures, publicKey) : prefixed(signedData, signatures, publicKey);
  return prefixed(signer);
}

function pair(id: number, value: Uint8Array): Buffer {
  return Buffer.concat([u64(value.length + 4), u32(id), value]);
}

export interface ApkSpec {
  /** Certificates of the JAR signature (META-INF/CERT.RSA). */
  v1?: Uint8Array[];
  v2?: Uint8Array[];
  v3?: Uint8Array[];
  /** 0.8: the v3 signer's key history (earlier certificates, then the current one), as a proof-of-rotation attribute. */
  v3Lineage?: Uint8Array[];
  /** Store the v1 signature file without compression. */
  storeV1?: boolean;
  /** Extra bytes of padding inside the signing block (real blocks are padded to 4096). */
  blockPadding?: number;
  /** A signing block with padding only (no v2/v3 signature). */
  emptyBlock?: boolean;
  /** Length of a ZIP comment at the very end. */
  comment?: number;
  /** Number of ordinary files and the size of each. */
  files?: number;
  fileSize?: number;
}

/** Build the bytes of a small ZIP in the layout of an Android app file. */
export function buildApk(spec: ApkSpec = {}): Buffer {
  const entries: { name: string; data: Buffer; method: number; raw: Buffer }[] = [];
  const add = (name: string, raw: Buffer, compress: boolean): void => {
    entries.push({ name, raw, method: compress ? 8 : 0, data: compress ? deflateRawSync(raw) : raw });
  };
  add('AndroidManifest.xml', filler(900, 11), true);
  for (let i = 0; i < (spec.files ?? 6); i++) add(`res/raw/file${i}.bin`, filler(spec.fileSize ?? 20_000, 20 + i), false);
  if (spec.v1) {
    add('META-INF/MANIFEST.MF', Buffer.from('Manifest-Version: 1.0\r\n\r\n'), true);
    add('META-INF/CERT.SF', Buffer.from('Signature-Version: 1.0\r\n\r\n'), true);
    add('META-INF/CERT.RSA', fakePkcs7(spec.v1), spec.storeV1 !== true);
  }
  const locals: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const e of entries) {
    const name = Buffer.from(e.name, 'latin1');
    const extra = e.method === 0 ? Buffer.from([0x35, 0xd9, 2, 0, 0, 0]) : Buffer.alloc(0); // an alignment field, as zipalign adds
    const local = Buffer.concat([u32(0x04034b50), u16(20), u16(0), u16(e.method), u16(0), u16(0), u32(0), u32(e.data.length), u32(e.raw.length), u16(name.length), u16(extra.length), name, extra, e.data]);
    central.push(
      Buffer.concat([u32(0x02014b50), u16(20), u16(20), u16(0), u16(e.method), u16(0), u16(0), u32(0), u32(e.data.length), u32(e.raw.length), u16(name.length), u16(0), u16(0), u16(0), u16(0), u32(0), u32(offset), name]),
    );
    locals.push(local);
    offset += local.length;
  }
  let block: Buffer = Buffer.alloc(0);
  if (spec.v2 || spec.v3 || spec.emptyBlock) {
    const pairs: Buffer[] = [];
    if (spec.v2) pairs.push(pair(ID_V2, signerBlock(spec.v2, false)));
    if (spec.v3) pairs.push(pair(ID_V3, signerBlock(spec.v3, true, spec.v3Lineage)));
    pairs.push(pair(ID_PADDING, Buffer.alloc(spec.blockPadding ?? 1500)));
    const body = Buffer.concat(pairs);
    const size = u64(body.length + 24);
    block = Buffer.concat([size, body, size, Buffer.from('APK Sig Block 42', 'latin1')]);
  }
  const cd = Buffer.concat(central);
  const cdOffset = offset + block.length;
  const comment = filler(spec.comment ?? 0, 77);
  const end = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(entries.length), u16(entries.length), u32(cd.length), u32(cdOffset), u16(comment.length), comment]);
  return Buffer.concat([...locals, block, cd, end]);
}

export interface CountingReader extends ApkReader {
  reads: { offset: number; length: number }[];
  bytesRead(): number;
}

/** Serves pieces of in-memory files and records what was asked for. */
export function memoryReader(files: Map<string, Uint8Array>): CountingReader {
  const reads: { offset: number; length: number }[] = [];
  return {
    reads,
    bytesRead: () => reads.reduce((n, r) => n + r.length, 0),
    size: async (path) => files.get(path)?.length,
    read: async (path, offset, length) => {
      reads.push({ offset, length });
      const file = files.get(path);
      if (!file || offset < 0 || offset + length > file.length) return undefined;
      return file.subarray(offset, offset + length);
    },
  };
}

/** What toybox prints for `xxd -p`: 30 bytes (60 hex digits) per line. */
export function xxdPlain(data: Uint8Array): string {
  const hex = Buffer.from(data).toString('hex');
  let out = '';
  for (let i = 0; i < hex.length; i += 60) out += `${hex.slice(i, i + 60)}\n`;
  return out;
}

/**
 * Wrap a fake adb so that `stat -c %s` and `xxd -p -s N -l M` are answered
 * from in-memory app files. A path that is not in the map answers as a phone
 * does for a file it cannot open.
 */
export function withApkFiles(exec: ExecFn, files: Map<string, Uint8Array>): ExecFn {
  return async (file, args, options) => {
    const base: ExecResult = { stdout: '', stderr: '', exitCode: 0, timedOut: false, truncated: false };
    if (args[0] === '-s' && args[2] === 'shell' && args[3] === 'stat') {
      const data = files.get(args[6] ?? '');
      return data ? { ...base, stdout: `${data.length}\n` } : { ...base, exitCode: 1, stderr: `stat: '${args[6]}': Permission denied\n` };
    }
    if (args[0] === '-s' && args[2] === 'shell' && args[3] === 'xxd') {
      const data = files.get(args[9] ?? '');
      if (!data) return { ...base, exitCode: 1, stderr: `xxd: ${args[9]}: Permission denied\n` };
      const offset = Number(args[6]);
      const length = Number(args[8]);
      return { ...base, stdout: xxdPlain(data.subarray(offset, offset + length)) };
    }
    return exec(file, args, options);
  };
}
