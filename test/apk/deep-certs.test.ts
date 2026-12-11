import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import type { ExecResult } from '../../src/adb/exec.ts';
import { checkReadOnlyCommand, MAX_APK_READ } from '../../src/adb/policy.ts';
import { sha1Hex } from '../../src/apk/signing.ts';
import { collectSnapshot } from '../../src/collect/collector.ts';
import { COLLECT_STEPS, STEP_IDS } from '../../src/collect/steps.ts';
import { analyse } from '../../src/commands/scan.ts';
import type { LoadedIndicators } from '../../src/iocs/store.ts';
import { parseDumpsysPackage } from '../../src/parsers/dumpsys-package.ts';
import { parseSettingsFile } from '../../src/parsers/settings.ts';
import { parseApkCerts } from '../../src/parsers/simple.ts';
import type { Report } from '../../src/report/report.ts';
import { stderrFileName, type Snapshot } from '../../src/snapshot/snapshot.ts';
import { buildApk, fakeCertificate, withApkFiles } from '../apk-helpers.ts';
import { appRules, deviceRules, fakeAdb, FIXED_NOW, fixtureDir, loadFixture, pinnedIndicators, scanFixture, syntheticIndicators } from '../helpers.ts';

// 0.5: --deep certificate matching end to end (policy, collection from a fake phone, model, report), other users
// and profiles, the restricted-settings and ADB-install rules. Synthetic data only.

const APK = (pkg: string, a: string, b: string): string => `/data/app/~~${a}==/${pkg}-${b}==/base.apk`;
const WHATSAPP = APK('com.whatsapp', 'kJ2bS9xQ1w3ErTyUiOp0Aw', 'Zx8cV7bN6mM5lK4jH3gF2w');
const SPOTIFY = APK('com.spotify.music', 'bN7mM6lK5jH4gF3dS2aP1w', 'Qq1Ww2Ee3Rr4Tt5Yy6Uu7A');
const DUOLINGO = APK('com.duolingo', 'tR5eW4qA3sD2fG1hJ0kL9w', 'Pp1Oo2Ii3Uu4Yy5Tt6Rr7A');
const NOTES = APK('com.samsung.android.app.notes', 'cV8bN7mQ6wE5rT4yU3iO2w', 'Ee1Rr2Tt3Yy4Uu5Ii6Oo7A');

const STALKER_CERT = fakeCertificate(101);
const WATCH_CERT = fakeCertificate(102);
const HONEST_CERT = fakeCertificate(103);

/** The synthetic list, with the two made-up certificates added to its two apps. */
function indicators(): LoadedIndicators {
  const set = syntheticIndicators();
  set.apps[0]?.certificates.push(sha1Hex(STALKER_CERT));
  set.apps[1]?.certificates.push(sha1Hex(WATCH_CERT).toLowerCase());
  return { set, origin: 'explicit', path: 'synthetic', warnings: [] };
}

function responsesFromFixture(name: string): Map<string, Partial<ExecResult>> {
  const dir = fixtureDir(name);
  const map = new Map<string, Partial<ExecResult>>();
  for (const step of COLLECT_STEPS) {
    const file = path.join(dir, step.file);
    if (!existsSync(file)) continue;
    const errFile = path.join(dir, stderrFileName(step.file));
    map.set(step.args.join(' '), { stdout: readFileSync(file, 'utf8'), stderr: existsSync(errFile) ? readFileSync(errFile, 'utf8') : '', exitCode: 0 });
  }
  for (const [key, value] of parseSettingsFile(readFileSync(path.join(dir, 'settings.txt'), 'utf8')).values) {
    const [ns, k] = key.split('/');
    map.set(`settings get ${ns} ${k}`, { stdout: `${value ?? 'null'}\n`, exitCode: 0 });
  }
  return map;
}

async function collectDeep(files: Map<string, Uint8Array>): Promise<{ snapshot: Snapshot; calls: string[][] }> {
  const fake = fakeAdb(responsesFromFixture('clean'));
  const served = withApkFiles(fake.exec, files);
  const calls: string[][] = [];
  const exec: typeof served = (file, args, options) => {
    calls.push([...args]);
    return served(file, args, options);
  };
  const snapshot = await collectSnapshot({ client: { adbPath: 'adb', exec }, serial: 'TESTSERIAL01', deep: true, now: () => FIXED_NOW });
  return { snapshot, calls };
}

const scan = (snapshot: Snapshot): Report => analyse(snapshot, indicators(), { recentDays: 30, now: FIXED_NOW, deep: true });

describe('read-only policy for app file pieces', () => {
  it('allows the size and a bounded piece of an installed app file, as plain numbers only', () => {
    assert.equal(checkReadOnlyCommand(['stat', '-c', '%s', WHATSAPP]), undefined);
    assert.equal(checkReadOnlyCommand(['xxd', '-p', '-s', '0', '-l', '1024', WHATSAPP]), undefined);
    assert.equal(checkReadOnlyCommand(['xxd', '-p', '-s', '123456789', '-l', String(MAX_APK_READ), WHATSAPP]), undefined);
  });

  it('refuses any other file, option, size or number format', () => {
    for (const args of [
      ['stat', '-c', '%s', '/data/data/com.whatsapp/databases/msgstore.db'],
      ['stat', '-c', '%s', '/sdcard/DCIM/photo.jpg'],
      ['stat', '-c', '%n', WHATSAPP],
      ['stat', WHATSAPP],
      ['stat', '-c', '%s', WHATSAPP, '/sdcard/x.apk'],
      ['xxd', '-p', '-s', '0', '-l', '1024', '/data/data/com.whatsapp/files/key'],
      ['xxd', '-p', '-s', '0', '-l', '1024', '/data/app/~~x==/../../data/com.whatsapp/base.apk'],
      ['xxd', '-p', '-s', '0', '-l', '1024', '/system/app/Thing/Thing.apk'],
      ['xxd', '-p', '-s', '0', '-l', String(MAX_APK_READ + 1), WHATSAPP],
      ['xxd', '-p', '-s', '0', '-l', '0', WHATSAPP],
      ['xxd', '-p', '-s', '-5', '-l', '10', WHATSAPP],
      ['xxd', '-p', '-s', '0x10', '-l', '10', WHATSAPP],
      ['xxd', '-p', '-s', '0', '-l', '1e3', WHATSAPP],
      ['xxd', '-r', '-s', '0', '-l', '10', WHATSAPP],
      ['xxd', '-p', WHATSAPP],
      ['xxd', WHATSAPP],
      ['cat', WHATSAPP],
      ['dd', `if=${WHATSAPP}`],
    ]) {
      assert.notEqual(checkReadOnlyCommand(args), undefined, args.join(' '));
    }
  });
});

describe('--deep: who signed each app file, from a fake phone', () => {
  const files = new Map<string, Uint8Array>([
    [WHATSAPP, buildApk({ v1: [HONEST_CERT], v2: [HONEST_CERT], v3: [HONEST_CERT] })],
    [SPOTIFY, buildApk({ v1: [WATCH_CERT] })],
    // A stalkerware maker's certificate on an app whose name is on no list.
    [DUOLINGO, buildApk({ v2: [STALKER_CERT] })],
    // NOTES is missing: the phone refuses to read it.
  ]);

  it('writes one line per app file and sends only allowed commands', async () => {
    const { snapshot, calls } = await collectDeep(files);
    const text = snapshot.outputs.get(STEP_IDS.apkCerts)?.stdout ?? '';
    assert.deepEqual(text.trim().split('\n').sort(), [
      `${DUOLINGO}\tok\tv2\t${sha1Hex(STALKER_CERT)}`,
      `${NOTES}\tfailed\tno-size`,
      `${SPOTIFY}\tok\tv1\t${sha1Hex(WATCH_CERT)}`,
      `${WHATSAPP}\tok\tv2+v3\t${sha1Hex(HONEST_CERT)}`,
    ].sort());
    assert.equal(snapshot.outputs.get(STEP_IDS.apkCerts)?.record?.exitCode, 1, 'one file failed');
    const deviceCalls = calls.map((c) => c.slice(3));
    for (const c of deviceCalls) assert.equal(checkReadOnlyCommand(c), undefined, c.join(' '));
    const pieces = deviceCalls.filter((c) => c[0] === 'xxd');
    assert.ok(pieces.length >= 6 && pieces.length <= 12, `${pieces.length} reads for three app files`);
    assert.ok(pieces.every((c) => Number(c[5]) <= 70_000), 'only small pieces');
    assert.ok(!deviceCalls.some((c) => (c[0] === 'xxd' || c[0] === 'stat') && c.some((a) => a.includes('com.google.android.gms'))), 'system apps are left alone');
  });

  it('reports the certificate match as critical, under whatever name the app has', async () => {
    const report = scan((await collectDeep(files)).snapshot);
    assert.equal(report.overall, 'critical');
    assert.deepEqual(appRules(report, 'com.duolingo'), ['ioc.stalkerware-cert']);
    const finding = report.apps.find((a) => a.pkg === 'com.duolingo')?.findings[0];
    assert.equal(finding?.severity, 'critical');
    assert.ok(finding?.evidence.some((e) => e.includes('ExampleStalker')));
    assert.ok(finding?.evidence.some((e) => e.includes(sha1Hex(STALKER_CERT))));
  });

  it('reports a listed monitoring maker as high, and an honest certificate not at all', async () => {
    const report = scan((await collectDeep(files)).snapshot);
    assert.deepEqual(appRules(report, 'com.spotify.music'), ['ioc.watchware-cert']);
    assert.equal(report.apps.find((a) => a.pkg === 'com.spotify.music')?.severity, 'high');
    assert.deepEqual(appRules(report, 'com.whatsapp'), []);
  });

  it('an app file that could not be read is "partly checked", never "no match"', async () => {
    const report = scan((await collectDeep(files)).snapshot);
    assert.deepEqual(appRules(report, 'com.samsung.android.app.notes'), []);
    const note = report.notChecked.find((n) => n.ruleId === 'ioc.stalkerware-cert');
    assert.equal(note?.reason, 'partial-data');
    // When nothing at all could be read the whole check counts as not done.
    const none = scan((await collectDeep(new Map())).snapshot);
    assert.equal(none.notChecked.find((n) => n.ruleId === 'ioc.stalkerware-cert')?.reason, 'missing-data');
    assert.ok(!none.apps.some((a) => a.findings.some((f) => f.ruleId.endsWith('-cert'))));
  });

  it('without --deep the check is listed as not requested', () => {
    const report = scanFixture('clean');
    assert.equal(report.notChecked.find((n) => n.ruleId === 'ioc.stalkerware-cert')?.reason, 'not-requested');
  });

  it('a phone whose xxd is too old gives "could not check"', async () => {
    const fake = fakeAdb(responsesFromFixture('clean'));
    const exec = withApkFiles(fake.exec, files);
    const old: typeof exec = async (file, args, options) => (args[3] === 'xxd' ? { stdout: '', stderr: 'xxd: Unknown option p\n', exitCode: 1, timedOut: false, truncated: false } : exec(file, args, options));
    const snapshot = await collectSnapshot({ client: { adbPath: 'adb', exec: old }, serial: 'TESTSERIAL01', deep: true, now: () => FIXED_NOW });
    assert.match(snapshot.outputs.get(STEP_IDS.apkCerts)?.stdout ?? '', /\tfailed\tread-failed\n/);
    assert.equal(scan(snapshot).notChecked.find((n) => n.ruleId === 'ioc.stalkerware-cert')?.reason, 'missing-data');
  });
});

describe('certificate file in a snapshot (untrusted text)', () => {
  it('keeps only installed app paths and well-formed fingerprints', () => {
    const good = `${WHATSAPP}\tok\tv2\t${'a'.repeat(40)},${'B'.repeat(40)}`;
    const r = parseApkCerts([good, `${SPOTIFY}\tfailed\tno-size`, `/sdcard/x.apk\tok\tv2\t${'a'.repeat(40)}`, `${NOTES}\tok\tv2\tnot-a-hash`, `${DUOLINGO}\tok\tv2`, 'junk'].join('\n'));
    assert.deepEqual(r.certificates.get(WHATSAPP), ['A'.repeat(40), 'B'.repeat(40)]);
    assert.deepEqual([...r.failed], [SPOTIFY]);
    assert.equal(r.certificates.size, 1);
    assert.equal(r.errors, 4);
  });
});

describe('fixture: stalkerware signed with a listed certificate', () => {
  it('fires next to the name and file matches', () => {
    const r = scanFixture('stalkerware');
    const f = r.apps[0]?.findings.find((x) => x.ruleId === 'ioc.stalkerware-cert');
    assert.equal(f?.severity, 'critical');
    assert.ok(f?.evidence.some((e) => e.includes('TheTruthSpy')));
    assert.ok(pinnedIndicators().set.source.stats.certificates > 400);
  });
});

/** A fixture with its package dump rewritten. */
function withDump(name: string, edit: (text: string) => string): Snapshot {
  const snapshot = loadFixture(name);
  const dump = snapshot.outputs.get(STEP_IDS.dumpsysPackage);
  assert.ok(dump);
  const edited = edit(dump.stdout);
  assert.notEqual(edited, dump.stdout, 'the edit changed something');
  dump.stdout = edited;
  return snapshot;
}
const scanPinned = (snapshot: Snapshot): Report => analyse(snapshot, pinnedIndicators(), { recentDays: 30, now: FIXED_NOW, deep: false });

describe('other users and profiles', () => {
  const USER0 = '    User 0: ceDataInode=3301 installed=true hidden=false suspended=false stopped=false notLaunched=false enabled=0 instant=false virtual=false';
  const hidden = (text: string): string =>
    text
      .replace(USER0, `${USER0.replace('installed=true', 'installed=false')}\n    User 11: ceDataInode=7301 installed=true hidden=false suspended=false stopped=true notLaunched=false enabled=0 instant=false virtual=false`)
      .replace(/^( {4}User 0: ceDataInode=3110 .*)$/m, '$1\n    User 11: ceDataInode=0 installed=false hidden=false suspended=false stopped=true notLaunched=true enabled=0 instant=false virtual=false');

  it('the parser records where each app is installed', () => {
    const dump = parseDumpsysPackage(hidden(loadFixture('stalkerware').outputs.get(STEP_IDS.dumpsysPackage)?.stdout ?? ''));
    assert.deepEqual([...(dump.packages.get('com.systemservice')?.otherUsers ?? [])], [[11, true]]);
    assert.deepEqual([...(dump.packages.get('com.whatsapp')?.otherUsers ?? [])], [[11, false]]);
    assert.equal(dump.packages.get('com.systemservice')?.user0?.installed, false);
    assert.equal(dump.packages.get('com.android.settings')?.otherUsers.size, 0);
  });

  it('says that the phone has another profile, in neutral words, and counts what is only there', () => {
    const r = scanPinned(withDump('stalkerware', hidden));
    assert.ok(deviceRules(r).includes('device.extra-profile-present'));
    const f = r.deviceFindings.find((x) => x.ruleId === 'device.extra-profile-present');
    assert.equal(f?.severity, 'low');
    assert.ok(f?.evidence.some((e) => /profile 11: 1 apps installed; 1 of them only there, 1 of those from outside an app store/.test(e)), f?.evidence.join(' | '));
    assert.ok(!deviceRules(scanFixture('stalkerware')).includes('device.extra-profile-present'));
    assert.ok(!deviceRules(scanFixture('clean')).includes('device.extra-profile-present'));
  });

  it('an app from outside a store that exists only in another profile is reported, and a listed name still matches there', () => {
    const r = scanPinned(withDump('stalkerware', hidden));
    const rules = appRules(r, 'com.systemservice');
    assert.ok(rules.includes('app.other-profile-nonstore'));
    assert.ok(rules.includes('ioc.stalkerware-package'));
    assert.ok(!rules.includes('app.sideloaded'), 'the main-user checks do not claim to have looked');
    const f = r.apps.find((a) => a.pkg === 'com.systemservice')?.findings.find((x) => x.ruleId === 'app.other-profile-nonstore');
    assert.ok(f?.evidence.some((e) => e.includes('11')));
    assert.deepEqual(appRules(r, 'com.whatsapp'), appRules(scanFixture('stalkerware'), 'com.whatsapp'));
  });
});

describe('restricted settings (Android 13 and later)', () => {
  const PARCEL = 'com.example.parcel.tracking';
  const fromFile = (text: string): string => text.replace('    packageSource=1\n', '    packageSource=3\n');

  it('screen-reading access on an app installed from a file is high: someone unlocked it on purpose', () => {
    const r = scanPinned(withDump('banking-trojan', fromFile));
    assert.ok(appRules(r, PARCEL).includes('app.restricted-setting-unlocked'));
    const f = r.apps.find((a) => a.pkg === PARCEL)?.findings.find((x) => x.ruleId === 'app.restricted-setting-unlocked');
    assert.equal(f?.severity, 'high');
    assert.ok(f?.evidence.some((e) => e.includes('HelperService')));
  });

  it('an app put there by another app is not covered by that block, so the rule stays quiet', () => {
    const r = scanFixture('banking-trojan');
    assert.ok(!appRules(r, PARCEL).includes('app.restricted-setting-unlocked'));
    assert.ok(appRules(r, PARCEL).includes('app.accessibility-nonstore'));
    assert.ok(!appRules(r, 'com.example.player.hd').includes('app.restricted-setting-unlocked'), 'from a file, but without the access');
  });

  it('does not apply before Android 13', () => {
    const r = scanFixture('stalkerware');
    assert.ok(!appRules(r, 'com.systemservice').includes('app.restricted-setting-unlocked'));
    assert.ok(!r.notChecked.some((n) => n.ruleId === 'app.restricted-setting-unlocked'));
  });
});
