import assert from 'node:assert/strict';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import type { ExecResult } from '../src/adb/exec.ts';
import { collectSnapshot } from '../src/collect/collector.ts';
import { COLLECT_STEPS, STEP_IDS } from '../src/collect/steps.ts';
import { parseSettingsFile } from '../src/parsers/settings.ts';
import { prepareSnapshotDir, readSnapshotDir, sha256OfText, stderrFileName } from '../src/snapshot/snapshot.ts';
import { fakeAdb, FIXED_NOW, fixtureDir, tempDir } from './helpers.ts';

// Round-5 review (0.9.1, GRD-F7): an error-output file added to a snapshot after collection was read, joined to the
// step's output and parsed (as extra package lines, for example) while the snapshot still counted as consistent.

function responsesFromFixture(name: string): Map<string, Partial<ExecResult>> {
  const dir = fixtureDir(name);
  const map = new Map<string, Partial<ExecResult>>();
  for (const step of COLLECT_STEPS) {
    const file = path.join(dir, step.file);
    if (!existsSync(file)) continue;
    map.set(step.args.join(' '), { stdout: readFileSync(file, 'utf8'), stderr: '', exitCode: 0 });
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

describe('GRD-F7: error files the manifest does not list', () => {
  it('an added error file makes the snapshot "modified" and its text is not used', async () => {
    const t = tempDir();
    try {
      const out = await collected(t.dir);
      assert.equal(readSnapshotDir(out).integrity.status, 'consistent');
      const step = COLLECT_STEPS.find((s) => s.id === STEP_IDS.pmThirdParty);
      assert.ok(step);
      const errFile = stderrFileName(step.file);
      assert.equal(existsSync(path.join(out, errFile)), false, 'the clean collection wrote no error file');
      writeFileSync(path.join(out, errFile), 'package:com.example.planted\n');
      const snap = readSnapshotDir(out);
      assert.equal(snap.integrity.status, 'modified');
      assert.ok(snap.integrity.problems.some((p) => p.includes(errFile) && p.includes('not listed')));
      assert.equal(snap.outputs.get(STEP_IDS.pmThirdParty)?.stderr, '');
    } finally {
      t.cleanup();
    }
  });
  it('a listed error file is used, and still checked against its hash', async () => {
    const t = tempDir();
    try {
      const out = await collected(t.dir);
      const step = COLLECT_STEPS.find((x) => x.id === STEP_IDS.pmThirdParty);
      assert.ok(step);
      const errFile = stderrFileName(step.file);
      const manifestPath = path.join(out, 'manifest.json');
      const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as { steps: Array<{ id: string; stderrFile?: string; stderrSha256?: string }> };
      const record = manifest.steps.find((x) => x.id === step.id);
      assert.ok(record);
      writeFileSync(path.join(out, errFile), 'Warning: something\n');
      record.stderrFile = errFile;
      record.stderrSha256 = sha256OfText('Warning: something\n');
      writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
      const ok = readSnapshotDir(out);
      assert.equal(ok.integrity.status, 'consistent');
      assert.equal(ok.outputs.get(step.id)?.stderr, 'Warning: something\n');
      writeFileSync(path.join(out, errFile), 'package:com.example.planted\n');
      const changed = readSnapshotDir(out);
      assert.equal(changed.integrity.status, 'modified');
      assert.ok(changed.integrity.problems.some((p) => p.includes(errFile) && p.includes('changed')));
    } finally {
      t.cleanup();
    }
  });
});
