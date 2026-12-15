import { isThirdPartyApkPath } from '../util/validate.ts';

// The read-only policy. Every command sent to the phone is checked here first
// (defence in depth: the collection list is also tested against this). If a
// command is not on this list, it is refused before adb is even started.
//
// Allowed commands only READ state. Nothing here can install, uninstall,
// change a setting, start an app, or copy personal data (messages, photos,
// contacts, call logs, notifications, browser history, backups, logcat).
// With --deep, small pieces of installed app files (the programs themselves,
// under /data/app; never an app's own data) are read to find who signed them.

/** Settings we read, by namespace. `settings get` only, never `put`. */
export const SETTINGS_KEYS = {
  global: [
    'package_verifier_enable',
    'package_verifier_user_consent',
    'upload_apk_enable',
    'verifier_verify_adb_installs',
    'adb_enabled',
    'adb_wifi_enabled',
    'development_settings_enabled',
    'install_non_market_apps',
    'http_proxy',
    'global_http_proxy_host',
    'global_http_proxy_port',
    'private_dns_mode',
    'private_dns_specifier',
  ],
  secure: [
    'enabled_accessibility_services',
    'accessibility_enabled',
    'enabled_notification_listeners',
    'install_non_market_apps',
    'always_on_vpn_app',
    'always_on_vpn_lockdown',
    'sms_default_application',
    'dialer_default_application',
    'assistant',
    'voice_interaction_service',
    'default_input_method',
    'enabled_input_methods',
    'advanced_protection_mode',
  ],
} as const;

export type SettingsNamespace = keyof typeof SETTINGS_KEYS;

/** dumpsys services we read, with the exact extra arguments allowed. */
const DUMPSYS_ALLOWED: Readonly<Record<string, readonly (readonly string[])[]>> = {
  package: [[]],
  device_policy: [[]],
  role: [[]],
  deviceidle: [['whitelist']],
  vpn_management: [[]],
};

/** App-op names we may query (who is allowed to do X). */
export const APPOPS_QUERIED = [
  'REQUEST_INSTALL_PACKAGES',
  'SYSTEM_ALERT_WINDOW',
  'GET_USAGE_STATS',
  'MANAGE_EXTERNAL_STORAGE',
] as const;

/** Folders we may list (names only, never file contents). */
const LS_ALLOWED = ['/data/misc/user/0/cacerts-added', '/sys/class/net'] as const;

const DATE_FORMATS = ['+%s', '+%Y-%m-%dT%H:%M:%S%z'] as const;

const PM_LIST_FLAGS = ['-f', '-i', '-s', '-3', '-d'] as const;

export const LAUNCHER_QUERY = [
  'cmd',
  'package',
  'query-activities',
  '--brief',
  '-a',
  'android.intent.action.MAIN',
  '-c',
  'android.intent.category.LAUNCHER',
] as const;

/** Max number of APK paths hashed per `sha256sum` call in --deep mode. */
export const SHA256_BATCH = 20;

/** --deep: the largest piece of an installed app file read in one `xxd` call. */
export const MAX_APK_READ = 4 * 1024 * 1024;

const DIGITS_RE = /^(?:0|[1-9][0-9]{0,9})$/;

// Every token must be made only of these characters: no spaces, quotes,
// semicolons, pipes, redirects, `$`, backticks or globbing characters.
const TOKEN_RE = /^[A-Za-z0-9_.:+%/=~,-]{1,512}$/;

function same(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

/**
 * Returns undefined when the device-side command is allowed, or a reason
 * string when it must be refused.
 */
export function checkReadOnlyCommand(args: readonly string[]): string | undefined {
  if (args.length === 0) return 'empty command';
  for (const token of args) {
    if (!TOKEN_RE.test(token)) return `unsafe characters in argument: ${JSON.stringify(token.slice(0, 80))}`;
  }
  const [cmd, ...rest] = args;
  switch (cmd) {
    case 'getprop':
      return rest.length === 0 ? undefined : 'getprop takes no arguments here';
    case 'date':
      return rest.length === 1 && (DATE_FORMATS as readonly string[]).includes(rest[0] ?? '')
        ? undefined
        : 'date is only allowed with a read-only format string';
    case 'pm': {
      // 0.8: "pm list users" exactly (no -v, which adds more detail; nothing that creates or removes a user).
      if (same(rest, ['list', 'users'])) return undefined;
      if (rest[0] !== 'list' || rest[1] !== 'packages') return 'only "pm list packages" and "pm list users" are allowed';
      const flags = rest.slice(2);
      if (flags.length > 1) return 'at most one pm list flag';
      if (flags.length === 1 && !(PM_LIST_FLAGS as readonly string[]).includes(flags[0] ?? '')) {
        return 'pm list flag not allowed';
      }
      return undefined;
    }
    case 'dumpsys': {
      const service = rest[0] ?? '';
      const allowed = DUMPSYS_ALLOWED[service];
      if (!allowed) return `dumpsys ${service} is not on the allowlist`;
      return allowed.some((extra) => same(extra, rest.slice(1))) ? undefined : 'dumpsys arguments not allowed';
    }
    case 'cmd':
      return same(args, LAUNCHER_QUERY) ? undefined : 'only the launcher query is allowed via cmd';
    case 'settings': {
      if (rest.length !== 3 || rest[0] !== 'get') return 'only "settings get <namespace> <key>" is allowed';
      const ns = rest[1] as SettingsNamespace;
      const keys = SETTINGS_KEYS[ns] as readonly string[] | undefined;
      if (!keys) return 'settings namespace not allowed';
      return keys.includes(rest[2] ?? '') ? undefined : 'settings key not on the allowlist';
    }
    case 'appops': {
      if (rest.length !== 5 || rest[0] !== 'query-op' || rest[1] !== '--user' || rest[2] !== '0' || rest[4] !== 'allow') {
        return 'only "appops query-op --user 0 <OP> allow" is allowed';
      }
      return (APPOPS_QUERIED as readonly string[]).includes(rest[3] ?? '') ? undefined : 'app-op not allowed';
    }
    case 'ls':
      return rest.length === 1 && (LS_ALLOWED as readonly string[]).includes(rest[0] ?? '')
        ? undefined
        : 'ls path not allowed';
    case 'service':
      return same(rest, ['list']) ? undefined : 'only "service list" is allowed';
    case 'which':
      return same(rest, ['su']) ? undefined : 'only "which su" is allowed';
    case 'sha256sum':
      if (rest.length === 0 || rest.length > SHA256_BATCH) return 'sha256sum needs 1 to 20 paths';
      return rest.every((p) => isThirdPartyApkPath(p)) ? undefined : 'sha256sum only on installed app files under /data/app';
    case 'stat':
      // Size of one installed app file, in bytes.
      return rest.length === 3 && rest[0] === '-c' && rest[1] === '%s' && isThirdPartyApkPath(rest[2] ?? '')
        ? undefined
        : 'stat is only allowed as "stat -c %s <installed app file under /data/app>"';
    case 'xxd': {
      // A bounded piece of one installed app file, as hexadecimal text.
      if (rest.length !== 6 || rest[0] !== '-p' || rest[1] !== '-s' || rest[3] !== '-l') return 'xxd is only allowed as "xxd -p -s <offset> -l <length> <file>"';
      const offset = rest[2] ?? '';
      const length = rest[4] ?? '';
      if (!DIGITS_RE.test(offset) || !DIGITS_RE.test(length)) return 'xxd offset and length must be plain numbers';
      if (Number(length) < 1 || Number(length) > MAX_APK_READ) return 'xxd length out of range';
      return isThirdPartyApkPath(rest[5] ?? '') ? undefined : 'xxd only on installed app files under /data/app';
    }
    default:
      return `command "${cmd}" is not on the read-only allowlist`;
  }
}

