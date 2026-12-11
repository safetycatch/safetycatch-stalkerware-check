import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, it } from 'node:test';
import { certificatesFromPkcs7, certificatesFromSigningBlock, findV1SignatureEntries, findZipEnd, sha1Hex, signingBlockLength } from '../../src/apk/signing.ts';
import { bytesFromHexDump, readApkCertificates } from '../../src/collect/apk-certs.ts';
import { IndicatorIndex, PUBLIC_TEST_CERTIFICATES } from '../../src/iocs/indicators.ts';
import { buildApk, fakeCertificate, fakePkcs7, filler, memoryReader, xxdPlain } from '../apk-helpers.ts';
import { syntheticIndicators } from '../helpers.ts';

// 0.5: reading who signed an app file from a few small pieces of it.
// All app files and certificates here are synthetic (see ../apk-helpers.ts).

const PATH = '/data/app/~~aaaa==/com.example.app-bbbb==/base.apk';
const sha1 = (b: Uint8Array): string => createHash('sha1').update(b).digest('hex').toUpperCase();
const OLD = fakeCertificate(1);
const NEW = fakeCertificate(2);
const OTHER = fakeCertificate(3);

async function certsOf(apk: Uint8Array): Promise<{ result: Awaited<ReturnType<typeof readApkCertificates>>; reads: number; bytes: number }> {
  const reader = memoryReader(new Map([[PATH, apk]]));
  const result = await readApkCertificates(PATH, reader);
  return { result, reads: reader.reads.length, bytes: reader.bytesRead() };
}

describe('signing certificates of an app file', () => {
  it('reads a v2 + v3 signature in two small reads', async () => {
    const apk = buildApk({ v1: [OLD], v2: [OLD], v3: [OLD] });
    const { result, reads, bytes } = await certsOf(apk);
    assert.deepEqual(result, { ok: true, scheme: 'v2+v3', sha1: [sha1(OLD)] });
    assert.equal(reads, 2, 'the end of the file, then the bytes before the list of files');
    assert.ok(bytes < 10_000 && apk.length > 100_000, `${bytes} of ${apk.length} bytes read`);
  });

  it('gives both certificates when the key was rotated (old one in v2, new one in v3)', async () => {
    const { result } = await certsOf(buildApk({ v2: [OLD], v3: [NEW] }));
    assert.deepEqual(result, { ok: true, scheme: 'v2+v3', sha1: [sha1(OLD), sha1(NEW)] });
  });

  it('reads a signing block that is larger than the first guess', async () => {
    const { result, reads } = await certsOf(buildApk({ v2: [OLD, OTHER], blockPadding: 40_000 }));
    assert.deepEqual(result, { ok: true, scheme: 'v2', sha1: [sha1(OLD), sha1(OTHER)] });
    assert.equal(reads, 3);
  });

  it('falls back to the JAR signature (v1), compressed or stored', async () => {
    for (const storeV1 of [false, true]) {
      const { result, bytes } = await certsOf(buildApk({ v1: [OLD], storeV1 }));
      assert.deepEqual(result, { ok: true, scheme: 'v1', sha1: [sha1(OLD)] });
      assert.ok(bytes < 20_000);
    }
    // A signing block that holds only padding does not hide the JAR signature.
    assert.deepEqual((await certsOf(buildApk({ v1: [NEW], emptyBlock: true }))).result, { ok: true, scheme: 'v1', sha1: [sha1(NEW)] });
  });

  it('finds the end of a file that has a ZIP comment', async () => {
    const { result, reads } = await certsOf(buildApk({ v2: [OLD], comment: 3000 }));
    assert.deepEqual(result, { ok: true, scheme: 'v2', sha1: [sha1(OLD)] });
    assert.equal(reads, 3, 'a second, longer read of the end of the file');
  });

  it('says why when there is nothing to read, and never calls that "no match"', async () => {
    assert.deepEqual((await certsOf(buildApk({}))).result, { ok: false, reason: 'no-signature' });
    assert.deepEqual((await certsOf(buildApk({ emptyBlock: true }))).result, { ok: false, reason: 'no-signature' });
    assert.deepEqual((await certsOf(filler(5000, 8))).result, { ok: false, reason: 'not-a-zip' });
    assert.deepEqual(await readApkCertificates('/data/app/x/base.apk', memoryReader(new Map())), { ok: false, reason: 'no-size' });
    const apk = buildApk({ v2: [OLD] });
    const broken = { size: async () => apk.length, read: async () => undefined };
    assert.deepEqual(await readApkCertificates(PATH, broken), { ok: false, reason: 'read-failed' });
    // A phone that claims an enormous list of files is not believed.
    const huge = Buffer.from(apk);
    huge.writeUInt32LE(0xffffffff, huge.length - 22 + 16);
    assert.equal((await certsOf(huge)).result.ok, false);
  });

  it('survives 6,000 damaged app files without an exception or a made-up certificate', async () => {
    const originals = [buildApk({ v1: [OLD], v2: [OLD], v3: [NEW], files: 2, fileSize: 500 }), buildApk({ v1: [OTHER], files: 2, fileSize: 500 }), buildApk({ v2: [OLD], comment: 300, files: 1, fileSize: 200 })];
    let x = 12345;
    const rnd = (n: number): number => {
      x = (Math.imul(x, 1103515245) + 12345) & 0x7fffffff;
      return (x >>> 8) % n;
    };
    let ok = 0;
    for (let i = 0; i < 6000; i++) {
      const source = originals[i % originals.length] as Buffer;
      let apk = Buffer.from(source);
      const kind = rnd(4);
      if (kind === 0) apk = apk.subarray(0, rnd(apk.length));
      else if (kind === 1) for (let k = 0; k < 1 + rnd(6); k++) apk[rnd(apk.length)] = rnd(256);
      else if (kind === 2) {
        // damage near the end, where the structures are
        for (let k = 0; k < 1 + rnd(8); k++) apk[apk.length - 1 - rnd(Math.min(apk.length, 6000))] = rnd(256);
      } else apk.writeUInt32LE(rnd(0x7fffffff), rnd(apk.length - 4));
      const { result } = await certsOf(apk);
      // Damage outside the signature leaves it readable; damage inside it changes the fingerprint or makes it
      // unreadable. A file cut short has lost its end and must never give a certificate.
      if (kind === 0) assert.equal(result.ok, false, 'a truncated file');
      if (result.ok) {
        ok++;
        assert.ok(result.sha1.length > 0 && result.sha1.every((h) => /^[0-9A-F]{40}$/.test(h)));
      }
    }
    assert.ok(ok > 1500 && ok < 4500, `${ok} of 6000 still readable`);
  });

  it('the parsers take random bytes without throwing', () => {
    for (let i = 0; i < 3000; i++) {
      const junk = filler(1 + (i % 700), i + 1);
      assert.ok(Array.isArray(certificatesFromPkcs7(junk)));
      assert.ok(Array.isArray(findV1SignatureEntries(junk)));
      certificatesFromSigningBlock(junk);
      signingBlockLength(junk);
      findZipEnd(junk, junk.length + (i % 3) * 1000);
    }
    // A structure that claims more than it holds.
    const pkcs = Buffer.from(fakePkcs7([OLD]));
    pkcs[1] = 0x84;
    assert.deepEqual(certificatesFromPkcs7(pkcs), []);
  });

  it('the fingerprint is the SHA-1 of the certificate, in the form the indicator list uses', () => {
    assert.equal(sha1Hex(OLD), sha1(OLD));
    assert.match(sha1Hex(OLD), /^[0-9A-F]{40}$/);
    assert.deepEqual(certificatesFromPkcs7(fakePkcs7([OLD, NEW, OLD])).map(sha1Hex), [sha1(OLD), sha1(NEW)], 'duplicates are dropped');
  });
});

describe('hex text from the phone', () => {
  it('accepts exactly the bytes asked for, with either kind of line end', () => {
    const data = filler(100, 4);
    assert.deepEqual(Buffer.from(bytesFromHexDump(xxdPlain(data), 100) ?? []), data);
    assert.deepEqual(Buffer.from(bytesFromHexDump(xxdPlain(data).replace(/\n/g, '\r\n'), 100) ?? []), data);
  });

  it('refuses short, long or non-hex answers', () => {
    const data = filler(100, 4);
    assert.equal(bytesFromHexDump(xxdPlain(data.subarray(0, 99)), 100), undefined);
    assert.equal(bytesFromHexDump(xxdPlain(Buffer.concat([data, data])), 100), undefined);
    assert.equal(bytesFromHexDump(`${'zz'.repeat(100)}\n`, 100), undefined);
    assert.equal(bytesFromHexDump('xxd: unknown option -- p\n', 12), undefined);
    assert.equal(bytesFromHexDump('', 10), undefined);
  });
});

describe('certificate indicators', () => {
  it('matches in any letter case and returns the listed app', () => {
    const index = new IndicatorIndex(syntheticIndicators());
    assert.equal(index.matchCertificate('a'.repeat(40))[0]?.name, 'ExampleStalker');
    assert.deepEqual(index.matchCertificate('B'.repeat(40)), []);
  });

  it('never matches the public Android test keys, even if a list names one', () => {
    const set = syntheticIndicators();
    const testKey = '61ED377E85D386A8DFEE6B864BD85B0BFAA5AF81';
    assert.ok(PUBLIC_TEST_CERTIFICATES.has(testKey));
    set.apps[0]?.certificates.push(testKey);
    assert.deepEqual(new IndicatorIndex(set).matchCertificate(testKey), []);
  });
});
