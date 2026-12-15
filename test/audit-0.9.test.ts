import assert from 'node:assert/strict';
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import type { ExecResult } from '../src/adb/exec.ts';
import { collectSnapshot } from '../src/collect/collector.ts';
import { COLLECT_STEPS, STEP_IDS } from '../src/collect/steps.ts';
import { analyse } from '../src/commands/scan.ts';
import { countPackages, mergeIndicatorSets, parseIndicatorJson, toJson } from '../src/iocs/indicators.ts';
import { loadIndicators, type LoadedIndicators } from '../src/iocs/store.ts';
import { parseSettingsFile } from '../src/parsers/settings.ts';
import { renderHtml } from '../src/report/html.ts';
import { renderTerminal } from '../src/report/terminal.ts';
import { manifestFingerprint, prepareSnapshotDir, readSnapshotDir, sha256OfText, stderrFileName, type Snapshot } from '../src/snapshot/snapshot.ts';
import { fakeAdb, FIXED_NOW, fixtureDir, loadFixture, pinnedIndicators, ROOT, syntheticIndicators, tempDir } from './helpers.ts';

// Round-4 review (0.9.0): what the snapshot check can and cannot show (G8), no
// green headline when the app list could not be read (G9), and a downloaded
// indicator file that cannot replace the shipped list by its own say-so (G10).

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

async function collected(dir: string): Promise<string> {
  const out = path.join(dir, 'snap');
  prepareSnapshotDir(out);
  const fake = fakeAdb(responsesFromFixture('clean'));
  await collectSnapshot({ client: { adbPath: 'adb', exec: fake.exec }, serial: 'TESTSERIAL01', deep: false, outDir: out, now: () => FIXED_NOW });
  return out;
}

/** Remove a step's file and its manifest record together, as someone tidying up evidence would. */
function dropStep(out: string, id: string, file: string, edit: (m: Record<string, unknown>) => void = () => undefined): void {
  rmSync(path.join(out, file));
  const manifest = JSON.parse(readFileSync(path.join(out, 'manifest.json'), 'utf8')) as Record<string, unknown> & { steps: Array<{ id: string }> };
  manifest.steps = manifest.steps.filter((s) => s.id !== id);
  edit(manifest);
  writeFileSync(path.join(out, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);
}

const scan = (snap: Snapshot, loaded: LoadedIndicators = pinnedIndicators()) => analyse(snap, loaded, { recentDays: 30, now: FIXED_NOW, deep: false });

describe('G8: the snapshot check says what it can show', () => {
  it('an untouched snapshot is "consistent" and the report shows the manifest fingerprint', async () => {
    const { dir, cleanup } = tempDir();
    try {
      const out = await collected(dir);
      const snap = readSnapshotDir(out);
      assert.equal(snap.integrity.status, 'consistent');
      const hash = sha256OfText(readFileSync(path.join(out, 'manifest.json'), 'utf8'));
      assert.equal(snap.integrity.manifestSha256, hash);
      assert.equal(manifestFingerprint(out), hash);
      const report = scan(snap);
      assert.ok(report.about.some((line) => line.includes(hash)), report.about.join('\n'));
      assert.ok(report.about.some((line) => /cannot show that a file and the manifest were not changed together/.test(line)));
      assert.equal(report.source.manifestSha256, hash);
    } finally {
      cleanup();
    }
  });

  it('a step removed together with its manifest record is reported, and the fingerprint changes', async () => {
    const { dir, cleanup } = tempDir();
    try {
      const out = await collected(dir);
      const before = manifestFingerprint(out);
      dropStep(out, STEP_IDS.dumpsysPackage, 'dumpsys_package.txt');
      const snap = readSnapshotDir(out);
      assert.equal(snap.integrity.status, 'modified');
      assert.ok(snap.integrity.problems.some((p) => p.startsWith('dumpsys_package.txt is missing')), snap.integrity.problems.join('; '));
      assert.notEqual(snap.integrity.manifestSha256, before);
    } finally {
      cleanup();
    }
  });

  it('a step this version always collects is expected; older and interrupted snapshots are judged on the core steps only', async () => {
    const { dir, cleanup } = tempDir();
    try {
      const out = await collected(dir);
      dropStep(out, STEP_IDS.users, 'pm_list_users.txt');
      assert.equal(readSnapshotDir(out).integrity.status, 'modified', 'same version: every planned step');
      const older = JSON.parse(readFileSync(path.join(out, 'manifest.json'), 'utf8')) as { tool: { version: string } };
      older.tool.version = '0.7.0';
      writeFileSync(path.join(out, 'manifest.json'), JSON.stringify(older));
      assert.equal(readSnapshotDir(out).integrity.status, 'consistent', 'older version: pm list users did not exist yet');
      dropStep(out, STEP_IDS.getprop, 'getprop.txt', (m) => {
        m['aborted'] = 'Collection stopped early: device disconnected';
      });
      assert.equal(readSnapshotDir(out).integrity.status, 'consistent', 'interrupted: missing steps are expected');
    } finally {
      cleanup();
    }
  });
});

describe('G9: no green headline when the app list could not be read', () => {
  const unreadable = (): Snapshot => {
    const snap = loadFixture('clean');
    for (const id of [STEP_IDS.pmPaths, STEP_IDS.pmInstallers, STEP_IDS.pmSystem, STEP_IDS.pmThirdParty, STEP_IDS.pmDisabled, STEP_IDS.dumpsysPackage]) {
      const o = snap.outputs.get(id);
      if (o) o.stdout = 'Error: could not access the package manager. Is the system running?\n';
    }
    return snap;
  };

  it('says "not checked" instead of "none found"', () => {
    const report = scan(unreadable());
    assert.equal(report.overall, 'none');
    assert.equal(report.summary.incomplete, true);
    assert.match(report.summary.headline, /not a clean result/);
    const text = renderTerminal(report, { color: false, width: 100 });
    assert.ok(!text.includes('NONE FOUND'), 'terminal');
    assert.ok(text.includes('NOT CHECKED'));
    const html = renderHtml(report);
    assert.ok(!html.includes('NONE FOUND'), 'html');
    assert.ok(html.includes('sev-unchecked'));
  });

  it('an ordinary clean snapshot keeps its result', () => {
    const report = scan(loadFixture('clean'));
    assert.equal(report.summary.incomplete, false);
  });
});

describe('G10: a downloaded indicator file cannot replace the shipped list by itself', () => {
  const pinnedFile = path.join(ROOT, 'data', 'echap-indicators.json');
  const now = new Date('2026-12-16T12:00:00Z');
  const shipped = () => parseIndicatorJson(readFileSync(pinnedFile, 'utf8'));

  it('a tiny file, or one dated in the future, is not used and the reason is shown', () => {
    const { dir, cleanup } = tempDir();
    try {
      const tiny = syntheticIndicators();
      tiny.source.commitDate = '2026-12-01T00:00:00Z';
      writeFileSync(path.join(dir, 'echap-indicators.json'), JSON.stringify(toJson(tiny)));
      let r = loadIndicators({ dataDir: dir, pinnedFile, now });
      assert.equal(r.origin, 'pinned');
      assert.match(r.warnings.join(' '), /was not used \(only 2 apps/);

      const future = shipped();
      future.source.commitDate = '2099-01-01T00:00:00Z';
      writeFileSync(path.join(dir, 'echap-indicators.json'), JSON.stringify(toJson(future)));
      r = loadIndicators({ dataDir: dir, pinnedFile, now });
      assert.equal(r.origin, 'pinned');
      assert.match(r.warnings.join(' '), /future/);
      const report = scan(loadFixture('clean'), r);
      assert.ok(report.about.some((line) => /future/.test(line)), 'the report says why');
    } finally {
      cleanup();
    }
  });

  it('a newer valid file adds to the shipped list and cannot remove from it', () => {
    const { dir, cleanup } = tempDir();
    try {
      const base = shipped();
      const newer = shipped();
      const dropped = newer.apps.shift();
      assert.ok(dropped);
      newer.apps.push({ name: 'ExampleNewApp', aliases: [], type: 'stalkerware', packages: ['com.example.newapp'], certificates: [] });
      newer.source.commitDate = '2026-12-10T00:00:00Z';
      writeFileSync(path.join(dir, 'echap-indicators.json'), JSON.stringify(toJson(newer)));
      const r = loadIndicators({ dataDir: dir, pinnedFile, now });
      assert.equal(r.origin, 'updated');
      const names = new Set(r.set.apps.map((a) => a.name));
      assert.ok(names.has('ExampleNewApp'));
      assert.ok(names.has(dropped.name), 'a shipped app stays');
      assert.equal(r.set.apps.length, base.apps.length + 1);
    } finally {
      cleanup();
    }
  });

  it('counts shown in the report come from the list, not from the file statistics', () => {
    const set = syntheticIndicators();
    set.source.stats.apps = 99_999;
    set.source.stats.packages = 99_999;
    const merged = mergeIndicatorSets(set, syntheticIndicators());
    assert.equal(merged.apps.length, 2);
    assert.equal(countPackages(merged), 3);
    const loaded: LoadedIndicators = { set, origin: 'explicit', path: 'x.json', warnings: [] };
    const report = scan(loadFixture('clean'), loaded);
    assert.equal(report.indicators.apps, 2);
    assert.equal(report.indicators.packages, 3);
    assert.ok(!report.about.join(' ').includes('99999'));
  });
});
