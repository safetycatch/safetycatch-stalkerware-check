import { INDICATORS_FORMAT } from '../product.ts';
import { isPackageName, isSha1Hex, isSha256Hex } from '../util/validate.ts';

// The normalised indicator set we ship and store. It is derived from Echap's
// stalkerware-indicators (CC-BY-4.0) and keeps only what the scan uses:
// app names, type, package names, signing-certificate SHA-1 fingerprints and
// sample SHA-256 hashes. Network indicators (websites, C2 domains and IPs)
// are deliberately dropped so no live malicious hostnames are stored.

export type IndicatorType = 'stalkerware' | 'watchware';

export interface IndicatorApp {
  name: string;
  aliases: string[];
  type: IndicatorType;
  packages: string[];
  certificates: string[];
}

export interface IndicatorSample {
  sha256: string;
  pkg: string;
  app: string;
}

export interface IndicatorFileRef {
  name: string;
  url: string;
  sha256: string;
  bytes: number;
}

interface IndicatorSource {
  name: string;
  repository: string;
  commit: string | null;
  commitDate: string | null;
  retrievedAt: string;
  license: string;
  attribution: string;
  changes: string;
  files: IndicatorFileRef[];
  stats: {
    apps: number;
    stalkerware: number;
    watchware: number;
    packages: number;
    certificates: number;
    samples: number;
    skippedPackages: number;
    skippedSamples: number;
  };
}

export interface IndicatorSet {
  format: typeof INDICATORS_FORMAT;
  source: IndicatorSource;
  apps: IndicatorApp[];
  samples: IndicatorSample[];
}

/** On disk, samples are stored as compact [sha256, package, app] tuples. */
export interface IndicatorSetJson {
  format: typeof INDICATORS_FORMAT;
  source: IndicatorSource;
  apps: IndicatorApp[];
  samples: [string, string, string][];
}

export class IndicatorFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'IndicatorFormatError';
  }
}

/** Distinct package names in the list (counted, not taken from the file's statistics). */
export function countPackages(set: IndicatorSet): number {
  const seen = new Set<string>();
  for (const app of set.apps) for (const pkg of app.packages) seen.add(pkg);
  return seen.size;
}

const unique = (values: readonly string[]): string[] => [...new Set(values)];

/**
 * 0.9.0: the downloaded list combined with the copy that came with the tool.
 * Apps are matched by type and name (the list has the same name once as
 * stalkerware and once as watchware for some apps).
 * Apps with the same name get the package names, certificates and aliases of
 * both; samples are joined by hash. A downloaded file can therefore add
 * indicators but never remove the shipped ones. (An app taken off the list
 * upstream stays in until the next release of the tool ships a new copy.)
 */
export function mergeIndicatorSets(primary: IndicatorSet, extra: IndicatorSet): IndicatorSet {
  const apps = new Map<string, IndicatorApp>();
  for (const app of [...primary.apps, ...extra.apps]) {
    const key = `${app.type}:${app.name.toLowerCase()}`;
    const have = apps.get(key);
    if (have === undefined) {
      apps.set(key, { ...app, aliases: [...app.aliases], packages: [...app.packages], certificates: [...app.certificates] });
    } else {
      have.aliases = unique([...have.aliases, ...app.aliases]);
      have.packages = unique([...have.packages, ...app.packages]);
      have.certificates = unique([...have.certificates, ...app.certificates]);
    }
  }
  const samples = new Map<string, IndicatorSample>();
  for (const s of [...primary.samples, ...extra.samples]) if (!samples.has(s.sha256)) samples.set(s.sha256, s);
  return { format: primary.format, source: primary.source, apps: [...apps.values()], samples: [...samples.values()] };
}

export function toJson(set: IndicatorSet): IndicatorSetJson {
  return { format: set.format, source: set.source, apps: set.apps, samples: set.samples.map((s) => [s.sha256, s.pkg, s.app]) };
}

const MAX_APPS = 5000;
const MAX_LIST = 5000;
const MAX_SAMPLES = 200_000;

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function str(v: unknown, field: string, max = 500): string {
  if (typeof v !== 'string' || v.length === 0 || v.length > max) throw new IndicatorFormatError(`invalid ${field}`);
  return v;
}

function strList(v: unknown, field: string, check: (s: string) => boolean): string[] {
  if (!Array.isArray(v) || v.length > MAX_LIST) throw new IndicatorFormatError(`invalid ${field}`);
  return v.map((item) => {
    if (typeof item !== 'string' || !check(item)) throw new IndicatorFormatError(`invalid entry in ${field}`);
    return item;
  });
}

/** Validate an indicator file loaded from disk (treated as untrusted input). */
export function parseIndicatorJson(text: string): IndicatorSet {
  if (text.length > 64 * 1024 * 1024) throw new IndicatorFormatError('indicator file is too large');
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new IndicatorFormatError('indicator file is not valid JSON');
  }
  if (!isRecord(data) || data['format'] !== INDICATORS_FORMAT) throw new IndicatorFormatError('unknown indicator file format');
  const src = data['source'];
  if (!isRecord(src)) throw new IndicatorFormatError('missing source information');
  const statsRaw = isRecord(src['stats']) ? src['stats'] : {};
  const num = (k: string): number => (typeof statsRaw[k] === 'number' && Number.isFinite(statsRaw[k]) ? (statsRaw[k] as number) : 0);
  const filesRaw = Array.isArray(src['files']) ? src['files'] : [];
  const source: IndicatorSource = {
    name: str(src['name'], 'source.name'),
    repository: str(src['repository'], 'source.repository'),
    commit: typeof src['commit'] === 'string' && /^[0-9a-f]{7,40}$/.test(src['commit']) ? src['commit'] : null,
    commitDate: typeof src['commitDate'] === 'string' && src['commitDate'].length <= 40 ? src['commitDate'] : null,
    retrievedAt: str(src['retrievedAt'], 'source.retrievedAt', 40),
    license: str(src['license'], 'source.license', 40),
    attribution: str(src['attribution'], 'source.attribution', 2000),
    changes: str(src['changes'], 'source.changes', 2000),
    files: filesRaw.slice(0, 10).filter(isRecord).map((f) => ({
      name: str(f['name'], 'file.name', 100),
      url: str(f['url'], 'file.url', 500),
      sha256: typeof f['sha256'] === 'string' && isSha256Hex(f['sha256']) ? f['sha256'] : '',
      bytes: typeof f['bytes'] === 'number' ? f['bytes'] : 0,
    })),
    stats: {
      apps: num('apps'),
      stalkerware: num('stalkerware'),
      watchware: num('watchware'),
      packages: num('packages'),
      certificates: num('certificates'),
      samples: num('samples'),
      skippedPackages: num('skippedPackages'),
      skippedSamples: num('skippedSamples'),
    },
  };
  const appsRaw = data['apps'];
  if (!Array.isArray(appsRaw) || appsRaw.length === 0 || appsRaw.length > MAX_APPS) throw new IndicatorFormatError('invalid apps list');
  const apps: IndicatorApp[] = appsRaw.map((a) => {
    if (!isRecord(a)) throw new IndicatorFormatError('invalid app entry');
    const type = a['type'];
    if (type !== 'stalkerware' && type !== 'watchware') throw new IndicatorFormatError('invalid app type');
    return {
      name: str(a['name'], 'app.name', 200),
      aliases: strList(a['aliases'] ?? [], 'app.aliases', (s) => s.length > 0 && s.length <= 200),
      type,
      packages: strList(a['packages'] ?? [], 'app.packages', isPackageName),
      certificates: strList(a['certificates'] ?? [], 'app.certificates', isSha1Hex),
    };
  });
  const samplesRaw = data['samples'] ?? [];
  if (!Array.isArray(samplesRaw) || samplesRaw.length > MAX_SAMPLES) throw new IndicatorFormatError('invalid samples list');
  const samples: IndicatorSample[] = samplesRaw.map((s) => {
    if (!Array.isArray(s) || s.length !== 3) throw new IndicatorFormatError('invalid sample entry');
    const [sha, pkg, app] = s as unknown[];
    if (typeof sha !== 'string' || !isSha256Hex(sha)) throw new IndicatorFormatError('invalid sample hash');
    if (typeof pkg !== 'string' || pkg.length > 255) throw new IndicatorFormatError('invalid sample package');
    if (typeof app !== 'string' || app.length > 200) throw new IndicatorFormatError('invalid sample app');
    return { sha256: sha.toLowerCase(), pkg, app };
  });
  return { format: INDICATORS_FORMAT, source, apps, samples };
}

/**
 * Certificates whose private key is public: the four test keys in the Android
 * source tree (build/target/product/security: testkey, platform, shared,
 * media; fingerprints computed from those files on 2026-12-11). Anyone can
 * sign an app with them, and hobby apps and custom system images do, so a
 * match says nothing about who made an app. They are never matched, even if
 * an indicator list names one.
 */
export const PUBLIC_TEST_CERTIFICATES: ReadonlySet<string> = new Set([
  '61ED377E85D386A8DFEE6B864BD85B0BFAA5AF81',
  '27196E386B875E76ADF700E7EA84E4C6EEE33DFA',
  '5B368CFF2DA2686996BC95EAC190EAA4F5630FE5',
  'B79DF4A82E90B57EA76525AB7037AB238A42F5D3',
]);

/** Fast lookups built once per scan. */
export class IndicatorIndex {
  readonly set: IndicatorSet;
  readonly byPackage: Map<string, IndicatorApp[]>;
  readonly bySha256: Map<string, IndicatorSample>;
  readonly byCertificate: Map<string, IndicatorApp[]>;
  readonly appByName: Map<string, IndicatorApp>;

  constructor(set: IndicatorSet) {
    this.set = set;
    this.byPackage = new Map();
    this.bySha256 = new Map();
    this.byCertificate = new Map();
    this.appByName = new Map();
    for (const app of set.apps) {
      this.appByName.set(app.name, app);
      for (const pkg of app.packages) {
        const list = this.byPackage.get(pkg) ?? [];
        if (!list.includes(app)) list.push(app);
        this.byPackage.set(pkg, list);
      }
      for (const cert of app.certificates) {
        const key = cert.toUpperCase();
        if (PUBLIC_TEST_CERTIFICATES.has(key)) continue;
        const list = this.byCertificate.get(key) ?? [];
        if (!list.includes(app)) list.push(app);
        this.byCertificate.set(key, list);
      }
    }
    for (const s of set.samples) this.bySha256.set(s.sha256, s);
  }

  matchPackage(pkg: string): IndicatorApp[] {
    return this.byPackage.get(pkg) ?? [];
  }

  /** Indicator apps signed with this certificate (SHA-1 fingerprint, any case). */
  matchCertificate(sha1: string): IndicatorApp[] {
    return this.byCertificate.get(sha1.toUpperCase()) ?? [];
  }

  matchSha256(sha256: string): IndicatorSample | undefined {
    return this.bySha256.get(sha256.toLowerCase());
  }

  get packageCount(): number {
    return this.byPackage.size;
  }
}
