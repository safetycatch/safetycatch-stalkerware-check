import { writeFileSync } from 'node:fs';
import path from 'node:path';
import { t } from '../i18n/index.ts';
import { accountChecklist } from '../report/checklist.ts';
import { renderChecklistHtml } from '../report/html.ts';
import { checklistLines } from '../report/terminal.ts';
import { CliError, type CliIO, type Flags } from './context.ts';

/** `safetycatch-phone checklist`: the accounts, linked devices and trackers checklist. Needs no phone, adb or network. */
export function checklistCommand(io: CliIO, flags: Flags): number {
  const list = accountChecklist();
  if (flags.html !== undefined) {
    const file = path.resolve(io.cwd, flags.html);
    try {
      writeFileSync(file, renderChecklistHtml(list), 'utf8');
    } catch (error) {
      throw new CliError(t('error.htmlWrite', { error: (error as Error).message }));
    }
    io.stderr(`${t('scan.htmlWritten', { file })}\n`);
  }
  if (flags.json) {
    io.stdout(`${JSON.stringify(list, null, 2)}\n`);
    return 0;
  }
  const color = flags.color && io.stdoutIsTTY && io.env['NO_COLOR'] === undefined;
  const lines = checklistLines(list, io.columns, (text) => (color ? `\u001b[1m${text}\u001b[0m` : text));
  io.stdout(`${lines.slice(1).join('\n')}\n`);
  return 0;
}
