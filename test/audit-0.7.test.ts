import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { analyse } from '../src/commands/scan.ts';
import { parseDumpsysPackage } from '../src/parsers/dumpsys-package.ts';
import { en } from '../src/i18n/en.ts';
import type { Report } from '../src/report/report.ts';
import { FIXED_NOW, ROOT, appRules, loadFixture, pinnedIndicators } from './helpers.ts';

// Third-audit fixes (0.7.0). The banking-trojan snapshot is changed in memory only.

const APP = 'com.example.parcel.tracking';

function scanWith(edit: (dump: string) => string): Report {
  const snap = loadFixture('banking-trojan');
  const out = snap.outputs.get('dumpsys_package');
  assert.ok(out, 'fixture has a package dump');
  const changed = edit(out.stdout);
  assert.notEqual(changed, out.stdout, 'the edit changed the dump');
  out.stdout = changed;
  return analyse(snap, pinnedIndicators(), { recentDays: 30, now: FIXED_NOW, deep: false });
}

const installers = (installer: string, initiating: string) => (dump: string): string =>
  dump
    .replace('    installerPackageName=com.example.player.hd\n    installerPackageUid=10301\n    initiatingPackageName=com.example.player.hd', `    installerPackageName=${installer}\n    installerPackageUid=10301\n    initiatingPackageName=${initiating}`);

describe('adb install with a store name set by hand (adb install -i com.android.vending)', () => {
  it('is still an install from a computer, outside any store', () => {
    const r = scanWith(installers('com.android.vending', 'com.android.shell'));
    const rules = appRules(r, APP);
    for (const id of ['app.installed-by-adb', 'app.adb-strong-access', 'app.monitoring-combo', 'app.sms-role-nonstore']) assert.ok(rules.includes(id), `${id} in ${rules.join(', ')}`);
    assert.ok(!rules.includes('app.monitoring-combo-store'));
    assert.equal(r.apps.find((a) => a.pkg === APP)?.severity, 'high');
  });

  it('a real Play install (Play started it) stays a store app', () => {
    const r = scanWith(installers('com.android.vending', 'com.android.vending'));
    const rules = appRules(r, APP);
    assert.ok(!rules.includes('app.installed-by-adb'));
    assert.ok(!rules.includes('app.sms-role-nonstore'));
  });
});

describe('lines added to the package dump through the version name', () => {
  it('a forged "flags=[ SYSTEM ]" line does not make the app a built-in app', () => {
    const r = scanWith((d) => d.replace(`    versionName=2.4.1\n`, `    versionName=2.4.1\n    flags=[ SYSTEM ]\n`));
    const rules = appRules(r, APP);
    assert.ok(rules.includes('app.dump-altered'), rules.join(', '));
    assert.ok(rules.includes('app.sms-role-nonstore'), 'still checked as an app from outside a store');
    assert.equal(r.apps.find((a) => a.pkg === APP)?.severity, 'high');
  });

  it('a forged section header cuts the app off: marked as altered, and the dump as partial', () => {
    const forged = (d: string): string => d.replace(`    versionName=2.4.1\n`, `    versionName=2.4.1\nHidden system packages:\n`);
    const snap = loadFixture('banking-trojan');
    const dp = parseDumpsysPackage(forged(snap.outputs.get('dumpsys_package')?.stdout ?? ''));
    assert.equal(dp.truncated, true);
    assert.equal(dp.packages.get(APP)?.tampered, true);
    assert.ok(appRules(scanWith(forged), APP).includes('app.dump-altered'));
  });

  it('the untouched fixture has no altered entries', () => {
    const dp = parseDumpsysPackage(loadFixture('banking-trojan').outputs.get('dumpsys_package')?.stdout ?? '');
    assert.deepEqual([...dp.packages.values()].filter((p) => p.tampered).map((p) => p.pkg), []);
  });
});

describe('texts', () => {
  it('advice that turns something off or removes it carries a safety caution', () => {
    const risky = /turn (?:it|this) off|remove paired|uninstall/i;
    const safe = /when it is safe|advocate|may notice|can be noticed/i;
    for (const [key, text] of Object.entries(en)) {
      if (!key.endsWith('.next') || !risky.test(text)) continue;
      assert.match(text, safe, key);
    }
  });

  it('README names the same release in the install and the verification command', () => {
    const version = (JSON.parse(readFileSync(path.join(ROOT, 'package.json'), 'utf8')) as { version: string }).version;
    const readme = readFileSync(path.join(ROOT, 'README.md'), 'utf8');
    const named = [...readme.matchAll(/safetycatch-stalkerware-check-(\d+\.\d+\.\d+)\.tgz/g)].map((m) => m[1]);
    assert.ok(named.length >= 2);
    for (const v of named) assert.equal(v, version);
  });
});
