import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, it } from 'node:test';
import { checkReadOnlyCommand } from '../src/adb/policy.ts';
import { certificatesFromSigningBlock, signingBlockLength } from '../src/apk/signing.ts';
import { COLLECT_STEPS, STEP_IDS } from '../src/collect/steps.ts';
import { analyse } from '../src/commands/scan.ts';
import { parseDumpsysPackage } from '../src/parsers/dumpsys-package.ts';
import { parseUserList, redactUserNames } from '../src/parsers/users.ts';
import type { Report } from '../src/report/report.ts';
import type { Snapshot } from '../src/snapshot/snapshot.ts';
import { buildApk, fakeCertificate } from './apk-helpers.ts';
import { FIXED_NOW, appRules, loadFixture, pinnedIndicators } from './helpers.ts';

// Round-2 stalkerware items (0.8.0): signing-key history and the list of users.
// Built from AOSP source (PackageSignatures.toString, UserManagerServiceShellCommand.runListUsers)
// and synthetic samples. Not yet run on a real phone.

const APP = 'com.example.parcel.tracking';
const ANCHOR = '    initiatingPackageName=com.example.player.hd\n';
const sig = (past: string): string => `    signatures=PackageSignatures{4e5f6a7 version:3, signatures:[38a0f7d5], past signatures:[${past}]}\n`;

function withDump(snap: Snapshot, edit: (dump: string) => string): Snapshot {
  const out = snap.outputs.get('dumpsys_package');
  assert.ok(out);
  const changed = edit(out.stdout);
  assert.notEqual(changed, out.stdout, 'the edit changed the dump');
  out.stdout = changed;
  return snap;
}

function withUsers(snap: Snapshot, stdout: string): Snapshot {
  const base = snap.outputs.get('which_su');
  assert.ok(base);
  const copy = structuredClone(base);
  copy.id = STEP_IDS.users;
  copy.stdout = stdout;
  copy.stderr = '';
  snap.outputs.set(STEP_IDS.users, copy);
  return snap;
}

const scan = (snap: Snapshot, deep = false): Report => analyse(snap, pinnedIndicators(), { recentDays: 30, now: FIXED_NOW, deep });
const pkgOf = (dump: string) => parseDumpsysPackage(dump).packages.get(APP);
const trojanDump = (): string => loadFixture('banking-trojan').outputs.get('dumpsys_package')?.stdout ?? '';

describe('signing-key history from the package dump', () => {
  it('one past entry: keyRotated true, and a low note for an app from outside a store', () => {
    const dump = trojanDump().replace(ANCHOR, `${ANCHOR}${sig('1a2b3c4d flags: 17')}`);
    assert.equal(pkgOf(dump)?.keyRotated, true);
    assert.equal(pkgOf(dump)?.pastSignatures, 1);
    const r = scan(withDump(loadFixture('banking-trojan'), (d) => d.replace(ANCHOR, `${ANCHOR}${sig('1a2b3c4d flags: 17')}`)));
    assert.ok(appRules(r, APP).includes('app.key-rotated'));
    const finding = r.apps.find((a) => a.pkg === APP)?.findings.find((f) => f.ruleId === 'app.key-rotated');
    assert.ok(finding?.evidence.some((e) => /Earlier signing keys named by the phone: 1/.test(e)), finding?.evidence.join(' | '));
    assert.equal(finding?.severity, 'low');
  });

  it('an empty list: false', () => {
    const dump = trojanDump().replace(ANCHOR, `${ANCHOR}${sig('')}`);
    assert.equal(pkgOf(dump)?.keyRotated, false);
    assert.ok(!appRules(scan(withDump(loadFixture('banking-trojan'), (d) => d.replace(ANCHOR, `${ANCHOR}${sig('')}`))), APP).includes('app.key-rotated'));
  });

  it('a line cut inside the list: undefined, not false', () => {
    const cut = `    signatures=PackageSignatures{4e5f6a7 version:3, signatures:[38a0f7d5], past signatures:[1a2b\n`;
    assert.equal(pkgOf(trojanDump().replace(ANCHOR, `${ANCHOR}${cut}`))?.keyRotated, undefined);
  });

  it('a forged empty list before the real one cannot hide a rotation', () => {
    const dump = trojanDump().replace(ANCHOR, `${ANCHOR}${sig('')}${sig('1a2b3c4d flags: 17, 5e6f7a8b flags: 17')}`);
    assert.equal(pkgOf(dump)?.keyRotated, true);
    assert.equal(pkgOf(dump)?.pastSignatures, 2);
  });

  it('the shipped fixtures (empty lists) have no rotated apps', () => {
    for (const name of ['clean', 'stalkerware']) {
      const dp = parseDumpsysPackage(loadFixture(name).outputs.get('dumpsys_package')?.stdout ?? '');
      assert.deepEqual([...dp.packages.values()].filter((p) => p.keyRotated === true).map((p) => p.pkg), [], name);
    }
  });
});

describe('--deep reads the earlier keys from the app file (v3 proof of rotation)', () => {
  const OLD = fakeCertificate(41);
  const NEW = fakeCertificate(42);
  const sha1 = (b: Uint8Array): string => createHash('sha1').update(b).digest('hex').toUpperCase();

  function blockOf(apk: Buffer): Uint8Array {
    const magic = apk.lastIndexOf(Buffer.from('APK Sig Block 42', 'latin1'));
    const length = signingBlockLength(apk.subarray(0, magic + 16));
    assert.ok(length !== undefined);
    return apk.subarray(magic + 16 - length, magic + 16);
  }

  it('a v3-only app with a key history names both keys', () => {
    const block = certificatesFromSigningBlock(blockOf(buildApk({ v3: [NEW], v3Lineage: [OLD, NEW] })));
    assert.deepEqual(block?.certificates.map(sha1), [sha1(NEW), sha1(OLD)]);
  });

  it('a v3-only app without a history names one key', () => {
    const block = certificatesFromSigningBlock(blockOf(buildApk({ v3: [NEW] })));
    assert.deepEqual(block?.certificates.map(sha1), [sha1(NEW)]);
  });
});

describe('list of users and profiles (pm list users)', () => {
  const LIST = 'Users:\n\tUserInfo{0:Owner:c13} running\n\tUserInfo{11:Second person:1030}\n';

  it('user 0 running and user 11 not running: "locked or stopped: its settings could not be read"', () => {
    const r = scan(withUsers(loadFixture('clean'), LIST));
    const f = r.deviceFindings.find((x) => x.ruleId === 'device.extra-profile-present');
    assert.ok(f, r.deviceFindings.map((x) => x.ruleId).join(', '));
    assert.ok(f.evidence.some((e) => e === 'User or profile 11 (work profile): locked or stopped: its settings could not be read'), f.evidence.join(' | '));
    assert.ok(!f.evidence.some((e) => /Second person|Owner/.test(e)), 'no names in the report');
  });

  it('only the main user: no extra-profile finding', () => {
    const r = scan(withUsers(loadFixture('clean'), 'Users:\n\tUserInfo{0:Owner:c13} running\n'));
    assert.ok(!r.deviceFindings.some((x) => x.ruleId === 'device.extra-profile-present'));
  });

  it('a name containing "}" or ":" creates no extra user', () => {
    const tricky = 'Users:\n\tUserInfo{0:Owner:c13} running\n\tUserInfo{10:a:b}UserInfo{99:x:10} running:1030} running\n';
    const users = parseUserList(tricky).users;
    assert.deepEqual(users.map((u) => [u.id, u.flags, u.running]), [[0, 0xc13, true], [10, 0x1030, true]]);
  });

  it('kinds, quiet mode and duplicates', () => {
    const r = parseUserList('Users:\n\tUserInfo{0:Owner:c13} running\n\tUserInfo{10:Work:10b0} running\n\tUserInfo{12:Guest:414}\n\tUserInfo{12:Again:414}\n');
    assert.deepEqual(r.users.map((u) => [u.id, u.kind, u.paused]), [[0, 'user', false], [10, 'work', true], [12, 'guest', false]]);
    assert.equal(r.tampered, true);
    assert.equal(parseUserList('Error: java.lang.SecurityException: denied').status, 'denied');
  });

  it('the kept file never holds a name', () => {
    const kept = redactUserNames(`${LIST}something unexpected with Alice\n`);
    assert.equal(kept, 'Users:\n\tUserInfo{0:name-not-kept:c13} running\n\tUserInfo{11:name-not-kept:1030}\n# line not kept\n');
    assert.deepEqual(parseUserList(kept).users.map((u) => u.id), [0, 11]);
    const step = COLLECT_STEPS.find((s) => s.id === STEP_IDS.users);
    assert.equal(step?.redact, redactUserNames);
  });

  it('policy: exactly "pm list users"; -v and create-user are refused', () => {
    assert.equal(checkReadOnlyCommand(['pm', 'list', 'users']), undefined);
    for (const bad of [['pm', 'list', 'users', '-v'], ['pm', 'create-user', 'x'], ['pm', 'remove-user', '10'], ['pm', 'list', 'users', '--all']]) {
      assert.ok(checkReadOnlyCommand(bad) !== undefined, bad.join(' '));
    }
  });
});
