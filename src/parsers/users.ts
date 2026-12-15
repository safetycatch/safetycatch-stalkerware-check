import { capText, toLines } from '../util/text.ts';

// 0.8: parser for `pm list users`. AOSP prints a "Users:" line, then one line
// per user: a tab, `UserInfo{<id>:<name>:<flags in hex>}`, and " running" when
// the user is started (UserManagerServiceShellCommand.runListUsers; the source
// says this format "should not be changed"). Flags are UserInfo.FLAG_* bits.
//
// The name is chosen by whoever set up the user and is never kept: it may be a
// person's name. The pattern is anchored at both ends, so a name that holds
// ":" or "}" stays part of its own line and cannot add a user.
// Built from AOSP source and synthetic samples; not yet run on a real phone.

type UserKind = 'work' | 'profile' | 'guest' | 'user';

interface PhoneUser {
  id: number;
  flags: number;
  running: boolean;
  kind: UserKind;
  /** Quiet mode: a paused work profile or a locked Private Space. */
  paused: boolean;
}

export interface UsersResult {
  status: 'ok' | 'denied' | 'unsupported' | 'error';
  users: PhoneUser[];
  /** A user id appeared twice: the list was not printed by Android alone. */
  tampered: boolean;
}

const USER_LINE_RE = /^\s*UserInfo\{(\d{1,6}):(.*):([0-9a-fA-F]{1,8})\}( running)?\s*$/;
const FLAG_GUEST = 0x4;
const FLAG_MANAGED_PROFILE = 0x20;
const FLAG_QUIET_MODE = 0x80;
const FLAG_PROFILE = 0x1000;
const MAX_USERS = 32;

function kindOf(flags: number): UserKind {
  if (flags & FLAG_MANAGED_PROFILE) return 'work';
  if (flags & FLAG_PROFILE) return 'profile';
  if (flags & FLAG_GUEST) return 'guest';
  return 'user';
}

export function parseUserList(output: string): UsersResult {
  const result: UsersResult = { status: 'error', users: [], tampered: false };
  const lines = toLines(capText(output, 1024 * 1024).text);
  let header = false;
  const seen = new Set<number>();
  for (const line of lines) {
    if (line.trim() === 'Users:') {
      header = true;
      continue;
    }
    const m = USER_LINE_RE.exec(line);
    if (!m || m[1] === undefined || m[3] === undefined) continue;
    const id = Number.parseInt(m[1], 10);
    if (seen.has(id)) {
      result.tampered = true;
      continue;
    }
    seen.add(id);
    if (result.users.length >= MAX_USERS) continue;
    const flags = Number.parseInt(m[3], 16);
    result.users.push({ id, flags, running: m[4] !== undefined, kind: kindOf(flags), paused: (flags & FLAG_QUIET_MODE) !== 0 });
  }
  if (header && result.users.length > 0) result.status = 'ok';
  else if (/Permission denied|Permission Denial|SecurityException/i.test(output.slice(0, 2000))) result.status = 'denied';
  else if (/Unknown (option|command)|not found/i.test(output.slice(0, 2000))) result.status = 'unsupported';
  return result;
}

/**
 * The text kept in the snapshot folder: the same lines with every user's name
 * replaced, and any other line dropped (an unknown layout could hold a name).
 */
export function redactUserNames(output: string): string {
  const out: string[] = [];
  for (const line of toLines(capText(output, 1024 * 1024).text)) {
    if (line.trim() === 'Users:') {
      out.push('Users:');
      continue;
    }
    const m = USER_LINE_RE.exec(line);
    if (m) out.push(`\tUserInfo{${m[1]}:name-not-kept:${m[3]}}${m[4] ?? ''}`);
    else if (/^(?:Error|Exception|java\.lang\.\w*Exception|Security exception|Permission Denial|Unknown (?:option|command))/i.test(line.trim())) out.push(line.trim().slice(0, 200));
    else if (line.trim().length > 0) out.push('# line not kept');
  }
  return out.length > 0 ? `${out.join('\n')}\n` : '';
}
