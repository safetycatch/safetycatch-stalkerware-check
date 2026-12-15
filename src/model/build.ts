import { APPOPS_QUERIED } from '../adb/policy.ts';
import { appopsStepId, STEP_IDS } from '../collect/steps.ts';
import type { IndicatorIndex } from '../iocs/indicators.ts';
import { parseDevicePolicy } from '../parsers/device-policy.ts';
import { parseDumpsysPackage, SECRET_CODE_SCHEME, type DumpsysPackageResult } from '../parsers/dumpsys-package.ts';
import { parseGetprop } from '../parsers/getprop.ts';
import { parsePmList, type PmListResult } from '../parsers/pm-list.ts';
import { parseRoles } from '../parsers/roles.ts';
import { parseUserList } from '../parsers/users.ts';
import { parseSettingsFile, splitComponentList, type SettingsResult } from '../parsers/settings.ts';
import {
  parseApkCerts,
  parseAppOpsQuery,
  parseDeviceIdleWhitelist,
  parseDeviceTime,
  parseLauncherActivities,
  parseNetInterfaces,
  parseServiceList,
  parseSha256sum,
  parseUserCaListing,
  parseVpnManagement,
  parseWhichSu,
  type ReadStatus,
} from '../parsers/simple.ts';
import type { Snapshot, StepOutput } from '../snapshot/snapshot.ts';
import { parseComponent } from '../util/validate.ts';
import type { AppModel, DeviceModel, InstallSource, SourceId, SourceState } from './types.ts';
import { SOURCE_IDS } from './types.ts';

// ---------------------------------------------------------------------------
// Reference lists. Kept small and explicit; see docs/rules.md.

const PLAY_INSTALLERS: ReadonlyMap<string, string> = new Map([
  ['com.android.vending', 'Google Play Store'],
  ['com.google.android.feedback', 'Google Play Store (older Android)'],
]);

const OEM_STORES: ReadonlyMap<string, string> = new Map([
  ['com.sec.android.app.samsungapps', 'Samsung Galaxy Store'],
  ['com.huawei.appmarket', 'Huawei AppGallery'],
  ['com.hihonor.appmarket', 'Honor App Market'],
  ['com.xiaomi.market', 'Xiaomi app store'],
  ['com.xiaomi.mipicks', 'Xiaomi GetApps'],
  ['com.heytap.market', 'OPPO / realme / OnePlus App Market'],
  ['com.oppo.market', 'OPPO App Market'],
  ['com.bbk.appstore', 'vivo App Store'],
  ['com.amazon.venezia', 'Amazon Appstore'],
]);

const OTHER_STORES: ReadonlyMap<string, string> = new Map([
  ['org.fdroid.fdroid', 'F-Droid'],
  ['org.fdroid.basic', 'F-Droid Basic'],
  ['com.looker.droidify', 'Droid-ify (F-Droid client)'],
  ['com.machiav3lli.fdroid', 'Neo Store (F-Droid client)'],
  ['com.aurora.store', 'Aurora Store'],
]);

const PACKAGE_INSTALLERS: ReadonlySet<string> = new Set([
  'com.google.android.packageinstaller',
  'com.android.packageinstaller',
  'com.samsung.android.packageinstaller',
  'com.miui.packageinstaller',
]);

const ROOT_MANAGER_APPS: ReadonlySet<string> = new Set([
  'com.topjohnwu.magisk',
  'io.github.vvb2060.magisk',
  'io.github.huskydg.magisk',
  'eu.chainfire.supersu',
  'me.weishu.kernelsu',
  'me.bmax.apatch',
  'com.koushikdutta.superuser',
  'com.noshufou.android.su',
  'com.thirdparty.superuser',
  'com.kingroot.kinguser',
  'com.kingo.root',
]);

/** Public DNS-over-TLS resolvers that do not give a third party a per-person log. */
const PUBLIC_PRIVATE_DNS: ReadonlySet<string> = new Set([
  'dns.google',
  'one.one.one.one',
  '1dot1dot1dot1.cloudflare-dns.com',
  'security.cloudflare-dns.com',
  'family.cloudflare-dns.com',
  'dns.quad9.net',
  'dns.adguard.com',
  'dns.adguard-dns.com',
  'dns-unfiltered.adguard.com',
  'unfiltered.adguard-dns.com',
  'dns.mullvad.net',
]);

const SYSTEM_PARTITIONS = /^\/(system|system_ext|product|vendor|odm|oem|apex)\//;

const P = (name: string): string => `android.permission.${name}`;
const SMS_PERMS = [P('READ_SMS'), P('RECEIVE_SMS'), P('RECEIVE_MMS'), P('RECEIVE_WAP_PUSH')];
const SENSITIVE_LABELS: [string, string][] = [
  [P('READ_SMS'), 'read SMS'],
  [P('RECEIVE_SMS'), 'receive SMS'],
  [P('SEND_SMS'), 'send SMS'],
  [P('READ_CALL_LOG'), 'call log'],
  [P('READ_CONTACTS'), 'contacts'],
  [P('ACCESS_FINE_LOCATION'), 'precise location'],
  [P('ACCESS_BACKGROUND_LOCATION'), 'location in the background'],
  [P('CAMERA'), 'camera'],
  [P('RECORD_AUDIO'), 'microphone'],
  [P('READ_PHONE_STATE'), 'phone status'],
  [P('READ_EXTERNAL_STORAGE'), 'files and photos'],
  [P('READ_MEDIA_IMAGES'), 'photos'],
];

export const ROLE_SMS = 'android.app.role.SMS';
export const ROLE_DIALER = 'android.app.role.DIALER';
export const ROLE_ASSISTANT = 'android.app.role.ASSISTANT';

// ---------------------------------------------------------------------------

export interface BuildOptions {
  indicators: IndicatorIndex;
  recentDays: number;
  /** The computer's clock; used only when the phone's clock is unknown. */
  hostNow: Date;
  deepRequested: boolean;
}

function out(snapshot: Snapshot, id: string): StepOutput | undefined {
  return snapshot.outputs.get(id);
}

function textOf(o: StepOutput | undefined): string {
  if (!o) return '';
  return o.stderr.length > 0 ? `${o.stdout}\n${o.stderr}` : o.stdout;
}

function stateFromRead(status: ReadStatus, detail?: string): SourceState {
  const s: SourceState = { status };
  if (detail !== undefined) s.detail = detail;
  return s;
}

/** Local wall-clock "YYYY-MM-DD HH:MM:SS" → ms, treating it as UTC (both sides use the same convention). */
function wallClockMs(local: string): number | undefined {
  const ms = Date.parse(`${local.replace(' ', 'T')}Z`);
  return Number.isFinite(ms) ? ms : undefined;
}

function classifyInstaller(installer: string | null | undefined, system: boolean | undefined, initiating?: string | null): { source: InstallSource; name?: string } {
  // 0.7: "adb install -i com.android.vending" sets the installer name to the Play Store, but Android keeps the real
  // initiating package (com.android.shell for adb). AOSP: "adb installs can override the installingPackageName, but
  // not the initiatingPackageName" (third audit).
  if (system !== true && initiating === 'com.android.shell') {
    return { source: 'adb', name: installer && installer !== 'com.android.shell' ? `${installer} (name set from a computer)` : 'com.android.shell' };
  }
  if (installer === undefined) return { source: system === true ? 'system' : 'unknown' };
  if (installer !== null) {
    const play = PLAY_INSTALLERS.get(installer);
    if (play) return { source: 'play', name: play };
    const oem = OEM_STORES.get(installer);
    if (oem) return { source: 'oem-store', name: oem };
    const other = OTHER_STORES.get(installer);
    if (other) return { source: 'other-store', name: other };
    if (PACKAGE_INSTALLERS.has(installer)) return { source: 'package-installer', name: installer };
    if (installer === 'com.android.shell') return { source: 'adb', name: installer };
    return { source: system === true ? 'system' : 'other-app', name: installer };
  }
  return { source: system === true ? 'system' : 'unknown' };
}

export function buildModel(snapshot: Snapshot, options: BuildOptions): DeviceModel {
  const sources = new Map<SourceId, SourceState>();
  for (const id of SOURCE_IDS) sources.set(id, { status: 'missing' });

  // --- device info -------------------------------------------------------
  const getpropOut = out(snapshot, STEP_IDS.getprop);
  const props = getpropOut ? parseGetprop(getpropOut.stdout) : undefined;
  if (props) sources.set('getprop', props.props.size > 0 ? { status: props.truncated ? 'partial' : 'ok' } : { status: 'error' });
  const prop = (k: string): string | undefined => props?.props.get(k)?.trim() || undefined;
  const sdkNum = Number.parseInt(prop('ro.build.version.sdk') ?? '', 10);
  const sdk = Number.isFinite(sdkNum) && sdkNum > 0 && sdkNum < 100 ? sdkNum : undefined;

  const time = parseDeviceTime(out(snapshot, STEP_IDS.timeEpoch)?.stdout, out(snapshot, STEP_IDS.timeLocal)?.stdout);
  let nowMs: number;
  let nowSource: DeviceModel['nowSource'];
  if (time.epochMs !== undefined) {
    nowMs = time.epochMs;
    nowSource = 'phone';
    sources.set('deviceTime', { status: 'ok' });
  } else if (snapshot.manifest?.createdAt && Number.isFinite(Date.parse(snapshot.manifest.createdAt))) {
    nowMs = Date.parse(snapshot.manifest.createdAt);
    nowSource = 'snapshot';
  } else {
    nowMs = options.hostNow.getTime();
    nowSource = 'computer';
  }
  // For comparing with install times (phone local time without a zone).
  const nowWall = (time.local !== undefined ? wallClockMs(time.local) : undefined) ?? nowMs;

  const model: DeviceModel = {
    info: {},
    sources,
    apps: new Map(),
    facts: {},
    details: { userCaFiles: [], vpnInterfaces: [], suPaths: [], rootApps: [], bootSignals: [], intrusionLoggingService: false, playProtectValues: [], otherUsers: [], users: [] },
    nowMs,
    nowSource,
    recentDays: options.recentDays,
  };
  const info = model.info;
  const setInfo = <K extends keyof typeof info>(key: K, value: (typeof info)[K] | undefined): void => {
    if (value !== undefined) info[key] = value;
  };
  setInfo('manufacturer', prop('ro.product.manufacturer'));
  setInfo('brand', prop('ro.product.brand'));
  setInfo('model', prop('ro.product.model'));
  setInfo('androidVersion', prop('ro.build.version.release_or_codename') ?? prop('ro.build.version.release'));
  setInfo('sdk', sdk);
  setInfo('buildFingerprint', prop('ro.build.fingerprint'));
  setInfo('buildType', prop('ro.build.type'));
  setInfo('deviceTimeLocal', time.local);
  const patch = prop('ro.build.version.security_patch');
  if (patch !== undefined && /^\d{4}-\d{2}-\d{2}$/.test(patch)) {
    info.securityPatch = patch;
    const patchMs = Date.parse(`${patch}T00:00:00Z`);
    if (Number.isFinite(patchMs)) info.patchAgeDays = Math.max(0, Math.floor((nowMs - patchMs) / 86_400_000));
  }

  // --- package lists -----------------------------------------------------
  const pm = (id: string): PmListResult | undefined => {
    const o = out(snapshot, id);
    return o ? parsePmList(textOf(o)) : undefined;
  };
  const pmPaths = pm(STEP_IDS.pmPaths);
  const pmInstallers = pm(STEP_IDS.pmInstallers);
  const pmSystem = pm(STEP_IDS.pmSystem);
  const pmThird = pm(STEP_IDS.pmThirdParty);
  const pmDisabled = pm(STEP_IDS.pmDisabled);
  const pmUsable = (r: PmListResult | undefined): boolean => r !== undefined && r.packages.size > 0 && r.error === undefined;
  if (pmUsable(pmPaths) || pmUsable(pmSystem) || pmUsable(pmThird)) {
    const partial = [pmPaths, pmInstallers, pmSystem, pmThird].some((r) => !pmUsable(r) || (r?.truncated ?? false));
    sources.set('packages', { status: partial ? 'partial' : 'ok' });
  } else if (pmPaths || pmSystem || pmThird) {
    sources.set('packages', { status: 'error', detail: pmPaths?.error ?? pmSystem?.error ?? 'no packages listed' });
  }

  // --- dumpsys package ----------------------------------------------------
  const dpOut = out(snapshot, STEP_IDS.dumpsysPackage);
  let dp: DumpsysPackageResult | undefined;
  if (dpOut) {
    dp = parseDumpsysPackage(dpOut.stdout);
    const truncatedByAdb = dpOut.record?.truncated === true || dpOut.record?.timedOut === true;
    if (!dp.looksValid) {
      sources.set('dumpsysPackage', { status: 'error', detail: dp.error ?? 'output not recognised' });
      dp = undefined;
    } else {
      sources.set('dumpsysPackage', { status: dp.truncated || truncatedByAdb ? 'partial' : 'ok' });
    }
  }

  const allPkgs = new Set<string>();
  for (const r of [pmPaths, pmInstallers, pmSystem, pmThird]) for (const k of r?.packages.keys() ?? []) allPkgs.add(k);
  for (const k of dp?.packages.keys() ?? []) allPkgs.add(k);

  // --- settings -----------------------------------------------------------
  const settingsOut = out(snapshot, STEP_IDS.settings);
  let settings: SettingsResult | undefined;
  if (settingsOut) {
    settings = parseSettingsFile(settingsOut.stdout);
    const status = settings.values.size === 0 ? 'error' : settings.errors.size > 0 ? 'partial' : 'ok';
    sources.set('settings', { status });
  }
  const setting = (key: string): string | null | undefined => (settings?.values.has(key) ? settings.values.get(key) : undefined);
  const settingRead = (key: string): boolean => settings?.values.has(key) ?? false;

  let accessibilityServices = settingRead('secure/enabled_accessibility_services') ? splitComponentList(setting('secure/enabled_accessibility_services')) : undefined;
  if (accessibilityServices && setting('secure/accessibility_enabled') === '0') accessibilityServices = [];
  const notificationListeners = settingRead('secure/enabled_notification_listeners') ? splitComponentList(setting('secure/enabled_notification_listeners')) : undefined;
  const imeRaw = setting('secure/default_input_method');
  const keyboardPkg = settingRead('secure/default_input_method') ? (imeRaw ? parseComponent(imeRaw.split(';')[0] ?? '')?.pkg ?? null : null) : undefined;
  const alwaysOnVpnApp = setting('secure/always_on_vpn_app');

  // --- roles --------------------------------------------------------------
  const roleOut = out(snapshot, STEP_IDS.role);
  const roles = roleOut ? parseRoles(textOf(roleOut)) : undefined;
  let roleHolders: Map<string, string[]> | undefined;
  if (roles?.looksValid) {
    sources.set('roles', { status: 'ok' });
    roleHolders = roles.holders;
  } else if (settings && (settingRead('secure/sms_default_application') || settingRead('secure/dialer_default_application'))) {
    // Android 9 and older keep defaults in settings instead of RoleManager.
    sources.set('roles', { status: 'partial', detail: 'from settings' });
    roleHolders = new Map();
    const sms = setting('secure/sms_default_application');
    if (sms) roleHolders.set(ROLE_SMS, [sms]);
    const dialer = setting('secure/dialer_default_application');
    if (dialer) roleHolders.set(ROLE_DIALER, [dialer]);
    const assistant = setting('secure/assistant') ?? setting('secure/voice_interaction_service');
    const assistantPkg = assistant ? parseComponent(assistant)?.pkg : undefined;
    if (assistantPkg) roleHolders.set(ROLE_ASSISTANT, [assistantPkg]);
  } else if (roleOut) {
    sources.set('roles', { status: roles?.error ? 'unsupported' : 'error' });
  }
  const holds = (role: string, pkg: string): boolean | undefined => (roleHolders ? (roleHolders.get(role) ?? []).includes(pkg) : undefined);

  // --- device policy ------------------------------------------------------
  const dpmOut = out(snapshot, STEP_IDS.devicePolicy);
  const dpm = dpmOut ? parseDevicePolicy(textOf(dpmOut)) : undefined;
  if (dpm) sources.set('devicePolicy', dpm.looksValid ? { status: 'ok' } : { status: 'error', detail: dpm.error ?? 'output not recognised' });
  const dpmOk = dpm?.looksValid === true;
  const adminsByPkg = new Map<string, string[]>();
  for (const a of dpm?.activeAdmins ?? []) {
    if (a.user !== 0) continue;
    adminsByPkg.set(a.pkg, [...(adminsByPkg.get(a.pkg) ?? []), a.component]);
  }
  const managers = new Set<string>();
  if (dpm?.deviceOwner) managers.add(dpm.deviceOwner.pkg);
  for (const po of dpm?.profileOwners ?? []) managers.add(po.pkg);

  // --- battery exemptions ----------------------------------------------------
  const idleOut = out(snapshot, STEP_IDS.deviceIdle);
  const idle = idleOut ? parseDeviceIdleWhitelist(textOf(idleOut)) : undefined;
  if (idle) sources.set('deviceIdle', stateFromRead(idle.status));

  // --- app ops ------------------------------------------------------------
  const appops = new Map<string, Set<string> | undefined>();
  let appopsOk = 0;
  let appopsSeen = 0;
  for (const op of APPOPS_QUERIED) {
    const o = out(snapshot, appopsStepId(op));
    if (!o) continue;
    appopsSeen++;
    const parsed = parseAppOpsQuery(textOf(o));
    if (parsed.status === 'ok') {
      appopsOk++;
      appops.set(op, parsed.packages);
    }
  }
  if (appopsSeen > 0) sources.set('appops', { status: appopsOk === APPOPS_QUERIED.length ? 'ok' : appopsOk > 0 ? 'partial' : 'error' });
  const opAllowed = (op: string, pkg: string): boolean | undefined => {
    const set = appops.get(op);
    return set ? set.has(pkg) : undefined;
  };

  // --- launcher icons ------------------------------------------------------
  const launcherOut = out(snapshot, STEP_IDS.launcher);
  let launcherPkgs: Set<string> | undefined;
  const launcher = launcherOut ? parseLauncherActivities(textOf(launcherOut)) : undefined;
  if (launcher && launcher.status === 'ok') {
    launcherPkgs = launcher.packages;
    sources.set('launcher', { status: 'ok' });
  } else if (dp) {
    // Fallback: resolver table entries for MAIN + LAUNCHER, minus components the user (or app) disabled.
    launcherPkgs = new Set();
    for (const e of dp.activities.get('android.intent.action.MAIN') ?? []) {
      if (!e.categories.includes('android.intent.category.LAUNCHER')) continue;
      const info = dp.packages.get(e.pkg);
      if (info?.user0?.disabledComponents.has(e.cls)) continue;
      launcherPkgs.add(e.pkg);
    }
    sources.set('launcher', { status: 'partial', detail: 'estimated from the package dump' });
  } else if (launcher) {
    sources.set('launcher', stateFromRead(launcher.status));
  }

  // --- secret dialer codes ("*#*#<code>#*#*" opens the app) --------------------
  // Receivers the user (or app) disabled do not count. Unknown when the package dump is missing.
  let secretCodePkgs: Set<string> | undefined;
  if (dp) {
    secretCodePkgs = new Set();
    for (const e of dp.receivers.get(SECRET_CODE_SCHEME) ?? []) {
      if (dp.packages.get(e.pkg)?.user0?.disabledComponents.has(e.cls)) continue;
      secretCodePkgs.add(e.pkg);
    }
  }

  // --- user CA certificates, network, VPN, services, root -------------------
  const caOut = out(snapshot, STEP_IDS.userCaCerts);
  const ca = caOut ? parseUserCaListing(textOf(caOut), caOut.record?.exitCode) : undefined;
  if (ca) {
    sources.set('userCaCerts', ca.status === 'absent' ? { status: 'ok', detail: 'folder not present' } : stateFromRead(ca.status));
    model.details.userCaFiles = ca.files;
  }
  const netOut = out(snapshot, STEP_IDS.netInterfaces);
  const net = netOut ? parseNetInterfaces(textOf(netOut)) : undefined;
  if (net) {
    sources.set('network', stateFromRead(net.status));
    model.details.vpnInterfaces = net.vpnInterfaces;
  }
  const vpnOut = out(snapshot, STEP_IDS.vpn);
  const vpn = vpnOut ? parseVpnManagement(textOf(vpnOut)) : undefined;
  if (vpn) {
    sources.set('vpn', stateFromRead(vpn.status));
    const v = vpn.vpnPackages.get(0);
    if (v !== undefined) model.details.vpnApp = v;
  }
  const svcOut = out(snapshot, STEP_IDS.services);
  const services = svcOut ? parseServiceList(textOf(svcOut)) : undefined;
  if (services) sources.set('services', stateFromRead(services.status));
  const suOut = out(snapshot, STEP_IDS.su);
  const su = suOut ? parseWhichSu(suOut.stdout) : undefined;
  if (su) {
    sources.set('su', { status: 'ok' });
    model.details.suPaths = su.paths;
  }

  // --- deep: APK hashes ------------------------------------------------------
  const hashOut = out(snapshot, STEP_IDS.apkHashes);
  const hashes = hashOut ? parseSha256sum(hashOut.stdout) : undefined;
  if (hashes) sources.set('apkHashes', { status: hashes.errors > 0 ? 'partial' : 'ok' });
  else if (!options.deepRequested) sources.set('apkHashes', { status: 'not-requested' });

  // --- deep: who signed each app file -----------------------------------------
  const certOut = out(snapshot, STEP_IDS.apkCerts);
  const certs = certOut ? parseApkCerts(certOut.stdout) : undefined;
  if (certs) {
    if (certs.certificates.size === 0 && (certs.failed.size > 0 || certs.errors > 0)) sources.set('apkCerts', { status: 'error', detail: 'no app file could be read' });
    else sources.set('apkCerts', { status: certs.failed.size > 0 || certs.errors > 0 ? 'partial' : 'ok' });
  } else if (!options.deepRequested) sources.set('apkCerts', { status: 'not-requested' });

  // --- HCE services from the package dump -------------------------------------
  const hceByPkg = new Map<string, string[]>();
  for (const action of ['android.nfc.cardemulation.action.HOST_APDU_SERVICE', 'android.nfc.cardemulation.action.OFF_HOST_APDU_SERVICE']) {
    for (const e of dp?.services.get(action) ?? []) hceByPkg.set(e.pkg, [...(hceByPkg.get(e.pkg) ?? []), e.component]);
  }

  // --- per-app model --------------------------------------------------------
  const pkgSourceOk = sources.get('packages')?.status === 'ok' || sources.get('packages')?.status === 'partial';
  for (const pkg of allPkgs) {
    const info = dp?.packages.get(pkg);
    const path = pmPaths?.packages.get(pkg)?.path;
    // 0.7: the SYSTEM flag in the dump counts only when the rest agrees. An app on /data/app that is not an update of
    // a built-in app, or that "pm list packages -3" lists as third-party, cannot be a built-in app: the flag was
    // added to the dump (see the parser), and the app is checked as an ordinary app.
    const codePath = info?.codePath ?? path;
    const flagSystem = info?.flags.has('SYSTEM') === true;
    const flagContradicted =
      flagSystem &&
      !(pmSystem?.packages.has(pkg) ?? false) &&
      ((pmThird?.packages.has(pkg) ?? false) || (codePath !== undefined && codePath.startsWith('/data/app/') && !(dp?.hiddenSystemPackages.has(pkg) ?? false)));
    let system: boolean | undefined;
    if ((flagSystem && !flagContradicted) || pmSystem?.packages.has(pkg) || (path !== undefined && SYSTEM_PARTITIONS.test(path))) system = true;
    else if ((info !== undefined && info.flags.size > 0) || pmThird?.packages.has(pkg) || pmUsable(pmSystem)) system = false;
    const updatedSystem = (info?.flags.has('UPDATED_SYSTEM_APP') === true && !flagContradicted) || (dp?.hiddenSystemPackages.has(pkg) ?? false);

    let installer: string | null | undefined;
    if (info && Object.prototype.hasOwnProperty.call(info, 'installer')) installer = info.installer;
    else if (info && !info.truncated) installer = null; // dumpsys omits the line when there is no installer
    if (installer === undefined && pmInstallers?.packages.get(pkg)?.installer !== undefined) installer = pmInstallers.packages.get(pkg)?.installer;
    const cls = classifyInstaller(installer, system, info?.initiatingInstaller);
    const firstInstall = info?.user0?.firstInstallTime ?? info?.firstInstallTime;
    const installMs = firstInstall !== undefined ? wallClockMs(firstInstall) : undefined;
    const installAgeDays = installMs !== undefined ? Math.floor((nowWall - installMs) / 86_400_000) : undefined;
    const disabled = (info?.user0?.enabled !== undefined && info.user0.enabled >= 2) || (pmDisabled?.packages.has(pkg) ?? false);
    const granted = info?.grantedPermissions;
    const requested = info?.requestedPermissions;

    const app: AppModel = {
      pkg,
      system,
      updatedSystem,
      installer,
      initiatingInstaller: info?.initiatingInstaller,
      installSource: cls.source,
      disabled,
      dataTruncated: info?.truncated === true || (dp !== undefined && !info),
      indicatorMatches: options.indicators.matchPackage(pkg),
      certMatches: [],
      otherUsers: info ? [...info.otherUsers].filter(([, installed]) => installed === true).map(([id]) => id) : [],
      details: {
        accessibilityServices: (accessibilityServices ?? []).filter((c) => c.pkg === pkg).map((c) => c.component),
        notificationListeners: (notificationListeners ?? []).filter((c) => c.pkg === pkg).map((c) => c.component),
        deviceAdmins: adminsByPkg.get(pkg) ?? [],
        hceServices: hceByPkg.get(pkg) ?? [],
        roles: [ROLE_SMS, ROLE_DIALER, ROLE_ASSISTANT].filter((r) => holds(r, pkg) === true),
        grantedSensitive: granted ? SENSITIVE_LABELS.filter(([perm]) => granted.has(perm)).map(([, label]) => label) : [],
      },
      facts: {},
    };
    if (cls.name !== undefined) app.installerName = cls.name;
    if (path !== undefined) app.apkPath = path;
    if (firstInstall !== undefined) app.firstInstallTime = firstInstall;
    if (installAgeDays !== undefined) app.installAgeDays = installAgeDays;
    if (info?.versionName !== undefined) app.versionName = info.versionName;
    if (info?.targetSdk !== undefined) app.targetSdk = info.targetSdk;
    if (info?.pastSignatures !== undefined) app.pastSignatures = info.pastSignatures;
    if (keyboardPkg === pkg && imeRaw) app.details.keyboard = imeRaw;
    if (path !== undefined && hashes) {
      const h = hashes.hashes.get(path);
      if (h !== undefined) {
        app.apkSha256 = h;
        const sample = options.indicators.matchSha256(h);
        if (sample) app.sampleMatch = sample;
      }
    }
    // undefined = the app file's signature could not be read: "could not check", never "no match".
    let certChecked: boolean | undefined = certs ? false : undefined;
    if (certs && path !== undefined) {
      const list = certs.certificates.get(path);
      if (list) {
        app.certSha1 = list;
        for (const sha1 of list) for (const match of options.indicators.matchCertificate(sha1)) if (!app.certMatches.includes(match)) app.certMatches.push(match);
        certChecked = true;
      } else if (certs.failed.has(path) || (system === false && path.startsWith('/data/app/'))) {
        certChecked = undefined;
      }
    }

    const f = app.facts;
    const hasPerm = (perm: string): boolean | undefined => (granted ? granted.has(perm) : undefined);
    f.system = system;
    f.nonStore = system === true ? false : system === false ? (installer === undefined ? undefined : !(cls.source === 'play' || cls.source === 'oem-store')) : undefined;
    f.installedByAdb = installer === undefined && cls.source !== 'adb' ? undefined : cls.source === 'adb';
    if (cls.source === 'adb' && system !== true) f.nonStore = true;
    f.dumpAltered = info === undefined ? undefined : info.tampered === true || flagContradicted;
    // 0.8: key rotation (signature scheme v3) exists from Android 9 (SDK 28); older phones cannot have it.
    f.keyRotated = info?.keyRotated ?? (sdk !== undefined && sdk < 28 && info !== undefined && !info.truncated ? false : undefined);
    f.keyHistoryMatched = certChecked === true;
    f.notInstalledForMainUser = info?.user0 ? info.user0.installed === false : pkgSourceOk ? false : undefined;
    f.indicatorStalkerware = app.indicatorMatches.some((m) => m.type === 'stalkerware');
    f.indicatorWatchware = app.indicatorMatches.some((m) => m.type === 'watchware');
    f.indicatorSample = hashes ? app.sampleMatch !== undefined : undefined;
    f.indicatorCert = certChecked === undefined ? undefined : app.certMatches.some((m) => m.type === 'stalkerware');
    f.indicatorCertWatchware = certChecked === undefined ? undefined : app.certMatches.some((m) => m.type === 'watchware');
    f.onlyInOtherProfile = info?.user0 ? info.user0.installed === false && app.otherUsers.length > 0 : undefined;
    // Android 13 and later record how an app arrived; 3 = a file on the phone, 4 = a downloaded file.
    // Those are the installs "restricted settings" applies to.
    f.installedFromFile = sdk === undefined ? undefined : sdk < 33 ? false : info && !info.truncated ? info.packageSource === 3 || info.packageSource === 4 : undefined;
    f.accessibility = accessibilityServices ? app.details.accessibilityServices.length > 0 : undefined;
    f.notificationListener = notificationListeners ? app.details.notificationListeners.length > 0 : undefined;
    f.deviceAdmin = dpmOk ? adminsByPkg.has(pkg) : undefined;
    f.deviceManager = dpmOk ? managers.has(pkg) : undefined;
    f.smsRole = holds(ROLE_SMS, pkg);
    f.dialerRole = holds(ROLE_DIALER, pkg);
    f.assistantRole = holds(ROLE_ASSISTANT, pkg);
    f.keyboard = keyboardPkg === undefined ? undefined : keyboardPkg === pkg;
    const saw = opAllowed('SYSTEM_ALERT_WINDOW', pkg);
    const legacySaw = info !== undefined && (info.targetSdk ?? 99) < 23 && requested?.has(P('SYSTEM_ALERT_WINDOW')) === true;
    f.overlay = saw === undefined ? (legacySaw ? true : undefined) : saw || legacySaw;
    const smsPerm = granted ? SMS_PERMS.some((p) => granted.has(p)) : undefined;
    f.smsAccess = smsPerm === true || f.smsRole === true ? true : smsPerm;
    f.callLogAccess = hasPerm(P('READ_CALL_LOG'));
    const bg = hasPerm(P('ACCESS_BACKGROUND_LOCATION'));
    const anyLocation = granted ? granted.has(P('ACCESS_FINE_LOCATION')) || granted.has(P('ACCESS_COARSE_LOCATION')) : undefined;
    f.backgroundLocation = sdk !== undefined && sdk < 29 ? anyLocation : bg;
    f.camera = hasPerm(P('CAMERA'));
    f.microphone = hasPerm(P('RECORD_AUDIO'));
    f.requestsInstallPackages = requested ? requested.has(P('REQUEST_INSTALL_PACKAGES')) : undefined;
    f.canInstallPackages = opAllowed('REQUEST_INSTALL_PACKAGES', pkg);
    f.usageAccess = opAllowed('GET_USAGE_STATS', pkg);
    f.allFilesAccess = opAllowed('MANAGE_EXTERNAL_STORAGE', pkg);
    f.nfcHce = dp ? hceByPkg.has(pkg) : undefined;
    f.nfcPermission = requested ? requested.has(P('NFC')) : undefined;
    f.noLauncherIcon = launcherPkgs ? !disabled && !launcherPkgs.has(pkg) : undefined;
    f.secretDialCode = secretCodePkgs ? secretCodePkgs.has(pkg) : undefined;
    f.recentlyInstalled = installAgeDays === undefined ? undefined : installAgeDays <= options.recentDays && installAgeDays >= -1;
    f.batteryExempt = idle && idle.status === 'ok' ? idle.user.has(pkg) : undefined;
    f.alwaysOnVpnApp = settingRead('secure/always_on_vpn_app') ? alwaysOnVpnApp === pkg : undefined;

    model.apps.set(pkg, app);
  }

  // --- device facts ------------------------------------------------------------
  const df = model.facts;

  // Other users and profiles (work profile, Private Space, second user, clone), from the package dump.
  if (dp) {
    const users = new Map<number, { id: number; apps: number; onlyThere: number; onlyThereNonStore: number }>();
    for (const [pkg, info] of dp.packages) {
      for (const [id, installed] of info.otherUsers) {
        const u = users.get(id) ?? { id, apps: 0, onlyThere: 0, onlyThereNonStore: 0 };
        users.set(id, u);
        if (installed !== true) continue;
        u.apps++;
        if (info.user0?.installed === false) {
          u.onlyThere++;
          if (model.apps.get(pkg)?.facts.nonStore === true) u.onlyThereNonStore++;
        }
      }
    }
    model.details.otherUsers = [...users.values()].sort((a, b) => a.id - b.id).slice(0, 16);
    df.extraProfiles = users.size > 0 ? true : dp.truncated ? undefined : false;
  }
  // 0.8: the user list says which users exist and which are running (a stopped or locked one cannot be read at all).
  const usersOut = out(snapshot, STEP_IDS.users);
  const userList = usersOut ? parseUserList(textOf(usersOut)) : undefined;
  if (userList) {
    sources.set('users', userList.status === 'ok' ? (userList.tampered ? { status: 'partial', detail: 'a user appeared twice' } : { status: 'ok' }) : { status: userList.status });
    if (userList.status === 'ok') {
      model.details.users = userList.users.filter((u) => u.id !== 0).slice(0, 16).map((u) => ({ id: u.id, kind: u.kind, running: u.running, paused: u.paused }));
      if (model.details.users.length > 0) df.extraProfiles = true;
    }
  }
  const pv = setting('global/package_verifier_enable');
  const pc = setting('global/package_verifier_user_consent');
  const pvRead = settingRead('global/package_verifier_enable') || settingRead('global/package_verifier_user_consent');
  if (pvRead) {
    model.details.playProtectValues = [`package_verifier_enable=${pv ?? 'null'}`, `package_verifier_user_consent=${pc ?? 'null'}`];
    const off = pv === '0' || pc === '-1';
    const on = !off && (pc === '1' || pv === '1');
    df.playProtectOff = off ? true : on ? false : undefined;
    df.playProtectOn = on ? true : off ? false : undefined;
  }
  // 0.6: unknown stays unknown, so the app rule that uses it reports "could not check" and never a false "fine"
  for (const app of model.apps.values()) app.facts.playProtectOff = df.playProtectOff;
  if (settingRead('global/verifier_verify_adb_installs')) df.adbInstallVerifyOff = setting('global/verifier_verify_adb_installs') === '0';
  if (sdk !== undefined && settings) {
    df.unknownSourcesLegacy = sdk < 26 ? setting('secure/install_non_market_apps') === '1' || setting('global/install_non_market_apps') === '1' : false;
  }
  if (settingRead('global/development_settings_enabled')) df.devOptionsOn = setting('global/development_settings_enabled') === '1';
  if (settingRead('global/adb_wifi_enabled')) df.wirelessDebuggingOn = setting('global/adb_wifi_enabled') === '1';
  if (ca && (ca.status === 'ok' || ca.status === 'absent')) df.userCaCerts = ca.files.length > 0;
  if (settingRead('global/http_proxy') || settingRead('global/global_http_proxy_host')) {
    const httpProxy = setting('global/http_proxy');
    const host = setting('global/global_http_proxy_host');
    const port = setting('global/global_http_proxy_port');
    const proxy = httpProxy && httpProxy !== ':0' && httpProxy.trim() !== '' ? httpProxy : host ? `${host}${port ? `:${port}` : ''}` : undefined;
    df.globalProxy = proxy !== undefined;
    if (proxy !== undefined) model.details.proxy = proxy;
  }
  if (settingRead('global/private_dns_mode')) {
    const mode = setting('global/private_dns_mode');
    const spec = (setting('global/private_dns_specifier') ?? '').trim().toLowerCase();
    df.privateDnsCustom = mode === 'hostname' && spec.length > 0 && !PUBLIC_PRIVATE_DNS.has(spec);
    if (mode === 'hostname' && spec.length > 0) model.details.privateDns = spec;
  }
  const vpnIfaceKnown = net?.status === 'ok';
  df.vpnActive = vpnIfaceKnown ? model.details.vpnInterfaces.length > 0 : undefined;
  if (settingRead('secure/always_on_vpn_app')) {
    df.alwaysOnVpn = alwaysOnVpnApp !== null && alwaysOnVpnApp !== undefined && alwaysOnVpnApp.length > 0;
    if (df.alwaysOnVpn && alwaysOnVpnApp) {
      model.details.alwaysOnVpnApp = alwaysOnVpnApp;
      model.details.alwaysOnVpnLockdown = setting('secure/always_on_vpn_lockdown') === '1';
      const vpnAppModel = model.apps.get(alwaysOnVpnApp);
      const nonStore = vpnAppModel?.facts.nonStore;
      df.alwaysOnVpnNonStore = nonStore === undefined ? (vpnAppModel ? undefined : true) : nonStore;
      df.alwaysOnVpnStore = nonStore === false;
    } else {
      df.alwaysOnVpnNonStore = false;
      df.alwaysOnVpnStore = false;
    }
  }
  if (df.userCaCerts !== undefined) {
    const vpnAny = df.vpnActive === true || df.alwaysOnVpn === true ? true : df.vpnActive === undefined && df.alwaysOnVpn === undefined ? undefined : false;
    df.userCaPlusVpn = df.userCaCerts === false ? false : vpnAny;
  }
  if (info.patchAgeDays !== undefined) {
    df.patchRecent = info.patchAgeDays <= 90;
    df.patchOld = info.patchAgeDays > 90 && info.patchAgeDays <= 365;
    df.patchVeryOld = info.patchAgeDays > 365;
  }
  if (sdk !== undefined) df.androidUnsupported = sdk < 33;
  model.details.intrusionLoggingService = services?.names.has('intrusion_detection') === true;
  const aapmService = services?.names.has('advanced_protection') === true;
  if (sdk !== undefined || services) df.aapmAvailable = (sdk !== undefined && sdk >= 36) || aapmService;
  if (df.aapmAvailable === true && settingRead('secure/advanced_protection_mode')) {
    df.aapmOn = setting('secure/advanced_protection_mode') === '1';
    df.aapmOff = !df.aapmOn;
  } else if (df.aapmAvailable === false) {
    df.aapmOn = false;
    df.aapmOff = false;
  }

  // Root signs: su binary, root-manager apps, debuggable production build.
  model.details.rootApps = [...allPkgs].filter((p) => ROOT_MANAGER_APPS.has(p));
  const debuggableUser = prop('ro.debuggable') === '1' && prop('ro.build.type') === 'user';
  if (su || pkgSourceOk || props) {
    df.rootSigns = model.details.suPaths.length > 0 || model.details.rootApps.length > 0 || debuggableUser;
    if (debuggableUser) model.details.bootSignals.push('ro.debuggable=1 on a "user" build');
  }
  const locked = prop('ro.boot.flash.locked');
  const vbState = prop('ro.boot.verifiedbootstate');
  const vbmeta = prop('ro.boot.vbmeta.device_state');
  if (locked !== undefined || vbState !== undefined || vbmeta !== undefined) {
    const signals: string[] = [];
    if (locked === '0') signals.push('ro.boot.flash.locked=0');
    if (vbState === 'orange') signals.push('ro.boot.verifiedbootstate=orange');
    if (vbmeta === 'unlocked') signals.push('ro.boot.vbmeta.device_state=unlocked');
    df.bootloaderUnlocked = signals.length > 0;
    model.details.bootSignals.push(...signals);
  }
  return model;
}

