import { existsSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { pinnedIndicatorsPath, UPDATED_INDICATORS_FILE } from '../paths.ts';
import { checkAcceptable } from './echap.ts';
import { IndicatorFormatError, mergeIndicatorSets, parseIndicatorJson, type IndicatorSet } from './indicators.ts';

export type IndicatorOrigin = 'explicit' | 'updated' | 'pinned';

export interface LoadedIndicators {
  set: IndicatorSet;
  origin: IndicatorOrigin;
  path: string;
  /** Problems with other candidate files (for example a corrupt downloaded copy). */
  warnings: string[];
}

const MAX_FILE = 64 * 1024 * 1024;

function readSet(file: string): IndicatorSet {
  const size = statSync(file).size;
  if (size > MAX_FILE) throw new IndicatorFormatError('indicator file is too large');
  return parseIndicatorJson(readFileSync(file, 'utf8'));
}

function dateOf(set: IndicatorSet): number {
  const d = Date.parse(set.source.commitDate ?? set.source.retrievedAt);
  return Number.isFinite(d) ? d : 0;
}

/**
 * Pick the indicator set for a scan: an explicit --iocs file, else the newer
 * of the downloaded copy (update-iocs) and the copy shipped with the tool.
 */
export function loadIndicators(options: { explicitFile?: string; dataDir: string; pinnedFile?: string; now?: Date }): LoadedIndicators {
  if (options.explicitFile !== undefined) {
    return { set: readSet(options.explicitFile), origin: 'explicit', path: options.explicitFile, warnings: [] };
  }
  const warnings: string[] = [];
  const pinnedPath = options.pinnedFile ?? pinnedIndicatorsPath();
  let pinned: IndicatorSet | undefined;
  try {
    pinned = readSet(pinnedPath);
  } catch (error) {
    warnings.push(`The indicator copy shipped with the tool could not be read: ${(error as Error).message}`);
  }
  const updatedPath = path.join(options.dataDir, UPDATED_INDICATORS_FILE);
  let updated: IndicatorSet | undefined;
  if (existsSync(updatedPath)) {
    try {
      updated = readSet(updatedPath);
    } catch (error) {
      warnings.push(`The downloaded indicator copy at ${updatedPath} could not be read and was ignored: ${(error as Error).message}`);
    }
  }
  // 0.9.0: the downloaded copy chooses itself by its own date, so a planted or
  // damaged file must not replace the shipped list: it must pass the same size
  // check as update-iocs, must not be dated in the future, and is combined with
  // the shipped copy instead of replacing it.
  if (updated) {
    const nowMs = (options.now ?? new Date()).getTime();
    const problem = checkAcceptable(updated) ?? (dateOf(updated) > nowMs + 86_400_000 ? 'its date is in the future' : undefined);
    if (problem !== undefined) {
      warnings.push(`The downloaded indicator copy at ${updatedPath} was not used (${problem}); the copy that came with the tool was used instead.`);
      updated = undefined;
    }
  }
  if (updated && (!pinned || dateOf(updated) >= dateOf(pinned))) {
    return { set: pinned ? mergeIndicatorSets(updated, pinned) : updated, origin: 'updated', path: updatedPath, warnings };
  }
  if (pinned) return { set: pinned, origin: 'pinned', path: pinnedPath, warnings };
  throw new IndicatorFormatError(warnings.join(' '));
}

export function indicatorAgeDays(set: IndicatorSet, now: Date): number | undefined {
  const d = dateOf(set);
  if (d === 0) return undefined;
  return Math.floor((now.getTime() - d) / 86_400_000);
}
