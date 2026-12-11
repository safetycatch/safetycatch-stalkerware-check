import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { main } from '../../src/cli.ts';
import { LINKS } from '../../src/i18n/links.ts';
import { accountChecklist } from '../../src/report/checklist.ts';
import { renderHtml, renderJson } from '../../src/report/html.ts';
import { renderTerminal } from '../../src/report/terminal.ts';
import { fixtureDir, scanFixture, tempDir, testIO } from '../helpers.ts';

// 0.4: the accounts, linked devices and trackers checklist (what adb cannot see).

describe('accounts and trackers checklist', () => {
  it('covers linked devices, Google sessions, location sharing, trackers, iPhone and passwords', () => {
    const list = accountChecklist();
    assert.deepEqual(
      list.items.map((i) => i.id),
      ['messaging', 'google', 'location', 'findhub', 'trackers', 'iphone', 'passwords'],
    );
    for (const item of list.items) {
      assert.ok(item.title.length > 10 && item.steps.length > 60, item.id);
      assert.ok(item.link !== undefined, `${item.id} has an official help link`);
      assert.ok((Object.values(LINKS) as string[]).includes(item.link.url), `${item.id} link comes from the verified list`);
    }
    // safety first: look before you change anything, and say that changes can be noticed
    assert.match(list.caution, /screenshot/);
    assert.match(list.caution, /noticed/);
    assert.match(list.items.find((i) => i.id === 'iphone')?.steps ?? '', /Emergency Reset.*notice/);
    // 0.5: tags and devices shared through Find Hub (who else can see where a tag is)
    const findHub = list.items.find((i) => i.id === 'findhub');
    assert.match(findHub?.steps ?? '', /Settings.*Stop sharing/);
    assert.equal(findHub?.link?.url, LINKS.findHubSharing);
  });

  it('is part of every report: terminal, HTML and JSON', () => {
    const report = scanFixture('clean');
    const text = renderTerminal(report, { color: false, width: 100 });
    assert.match(text, /ACCOUNTS, LINKED DEVICES AND TRACKERS/);
    assert.ok(text.indexOf('ACCOUNTS, LINKED DEVICES') > text.indexOf('WHAT WE COULD NOT CHECK'));
    assert.ok(text.includes(LINKS.unknownTrackers));
    const html = renderHtml(report);
    assert.match(html, /<section aria-labelledby="checklist-h"><h2 id="checklist-h">Accounts, linked devices and trackers/);
    assert.ok(html.includes(`href="${LINKS.appleSafetyCheck}"`));
    assert.doesNotMatch(html, /<script/i);
    const json = JSON.parse(renderJson(report)) as { checklist: { items: unknown[] } };
    assert.equal(json.checklist.items.length, 7);
  });

  it('the checklist command needs no phone and can save HTML or print JSON', async () => {
    const io = testIO();
    assert.equal(await main(['checklist'], io), 0);
    assert.match(io.out.join(''), /^ACCOUNTS, LINKED DEVICES AND TRACKERS/);
    assert.match(io.out.join(''), /Scan now/);
    const j = testIO();
    assert.equal(await main(['checklist', '--json'], j), 0);
    assert.equal((JSON.parse(j.out.join('')) as { items: unknown[] }).items.length, 7);
    const { dir, cleanup } = tempDir();
    try {
      const file = path.join(dir, 'checklist.html');
      assert.equal(await main(['checklist', '--html', file], testIO()), 0);
      const html = readFileSync(file, 'utf8');
      assert.match(html, /^<!doctype html>/);
      assert.match(html, /default-src 'none'/);
    } finally {
      cleanup();
    }
    assert.equal(await main(['checklist', '--serial', 'x'], testIO()), 2, 'phone options are refused');
    assert.ok(fixtureDir('clean').length > 0);
  });
});
