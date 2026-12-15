import type { IndicatorApp, IndicatorSample } from '../iocs/indicators.ts';

// The device model is what rules look at: a normalised, version-independent
// view built from whichever raw outputs were available. Every fact is
// true / false / undefined, where undefined means "we could not tell".

export const SOURCE_IDS = [
  'deviceTime',
  'getprop',
  'packages',
  'dumpsysPackage',
  'launcher',
  'devicePolicy',
  'roles',
  'deviceIdle',
  'appops',
  'settings',
  'userCaCerts',
  'network',
  'vpn',
  'services',
  'su',
  'apkHashes',
  'apkCerts',
  // 0.8: `pm list users`
  'users',
] as const;
export type SourceId = (typeof SOURCE_IDS)[number];

type SourceStatus = 'ok' | 'partial' | 'missing' | 'denied' | 'unsupported' | 'error' | 'not-requested';

export interface SourceState {
  status: SourceStatus;
  detail?: string;
}

export const APP_FACTS = [
  'system',
  'nonStore',
  'installedByAdb',
  'notInstalledForMainUser',
  'indicatorStalkerware',
  'indicatorWatchware',
  'indicatorSample',
  'indicatorCert',
  'indicatorCertWatchware',
  'onlyInOtherProfile',
  'installedFromFile',
  'accessibility',
  'notificationListener',
  'deviceAdmin',
  'deviceManager',
  'smsRole',
  'dialerRole',
  'assistantRole',
  'keyboard',
  'overlay',
  'smsAccess',
  'callLogAccess',
  'backgroundLocation',
  'camera',
  'microphone',
  'requestsInstallPackages',
  'canInstallPackages',
  'usageAccess',
  'allFilesAccess',
  'nfcHce',
  'nfcPermission',
  'noLauncherIcon',
  'secretDialCode',
  'recentlyInstalled',
  'batteryExempt',
  'alwaysOnVpnApp',
  // 0.6: a device setting, repeated on every app so that an app rule can combine it with the app's own access
  'playProtectOff',
  // 0.7: the app's entry in the package dump has lines that real dumps never repeat, or claims to be built in while
  // everything else says it is not
  'dumpAltered',
  // 0.8: the app's signing key was changed (key rotation, from the package dump)
  'keyRotated',
  // 0.8: the app file's earlier keys were read and compared with the list (--deep)
  'keyHistoryMatched',
] as const;
export type AppFact = (typeof APP_FACTS)[number];

export const DEVICE_FACTS = [
  'playProtectOff',
  'playProtectOn',
  'adbInstallVerifyOff',
  'unknownSourcesLegacy',
  'devOptionsOn',
  'wirelessDebuggingOn',
  'userCaCerts',
  'userCaPlusVpn',
  'globalProxy',
  'privateDnsCustom',
  'vpnActive',
  'alwaysOnVpn',
  'alwaysOnVpnNonStore',
  'alwaysOnVpnStore',
  'patchRecent',
  'patchOld',
  'patchVeryOld',
  'androidUnsupported',
  'aapmAvailable',
  'aapmOn',
  'aapmOff',
  'rootSigns',
  'bootloaderUnlocked',
  'extraProfiles',
] as const;
export type DeviceFact = (typeof DEVICE_FACTS)[number];

export type InstallSource = 'system' | 'play' | 'oem-store' | 'other-store' | 'package-installer' | 'adb' | 'other-app' | 'unknown';

interface AppDetails {
  accessibilityServices: string[];
  notificationListeners: string[];
  deviceAdmins: string[];
  hceServices: string[];
  roles: string[];
  keyboard?: string;
  grantedSensitive: string[];
}

export interface AppModel {
  pkg: string;
  system: boolean | undefined;
  updatedSystem: boolean;
  installer: string | null | undefined;
  initiatingInstaller: string | null | undefined;
  installSource: InstallSource;
  installerName?: string;
  apkPath?: string;
  firstInstallTime?: string;
  installAgeDays?: number;
  versionName?: string;
  targetSdk?: number;
  disabled: boolean;
  dataTruncated: boolean;
  indicatorMatches: IndicatorApp[];
  sampleMatch?: IndicatorSample;
  /** --deep: SHA-1 fingerprints of the certificates that signed the app file. */
  certSha1?: string[];
  /** Indicator apps signed with one of those certificates. */
  certMatches: IndicatorApp[];
  /** Users and profiles other than the main user in which the app is installed. */
  otherUsers: number[];
  /** 0.8: how many earlier signing keys the package dump names (short codes only). */
  pastSignatures?: number;
  apkSha256?: string;
  details: AppDetails;
  facts: Partial<Record<AppFact, boolean | undefined>>;
}

export interface DeviceInfo {
  manufacturer?: string;
  brand?: string;
  model?: string;
  androidVersion?: string;
  sdk?: number;
  securityPatch?: string;
  patchAgeDays?: number;
  buildFingerprint?: string;
  buildType?: string;
  deviceTimeLocal?: string;
}

interface DeviceDetails {
  userCaFiles: string[];
  proxy?: string;
  privateDns?: string;
  vpnInterfaces: string[];
  vpnApp?: string;
  alwaysOnVpnApp?: string;
  alwaysOnVpnLockdown?: boolean;
  suPaths: string[];
  rootApps: string[];
  bootSignals: string[];
  intrusionLoggingService: boolean;
  playProtectValues: string[];
  /** Users and profiles other than the main user, with how many apps are installed only there. */
  otherUsers: { id: number; apps: number; onlyThere: number; onlyThereNonStore: number }[];
  /** 0.8: users and profiles from `pm list users` other than the main user (never their names). */
  users: { id: number; kind: 'work' | 'profile' | 'guest' | 'user'; running: boolean; paused: boolean }[];
}

export interface DeviceModel {
  info: DeviceInfo;
  sources: Map<SourceId, SourceState>;
  apps: Map<string, AppModel>;
  facts: Partial<Record<DeviceFact, boolean | undefined>>;
  details: DeviceDetails;
  /** Reference "now" used for ages (phone clock if known). */
  nowMs: number;
  nowSource: 'phone' | 'snapshot' | 'computer';
  recentDays: number;
}
