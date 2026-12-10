# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.4.0] - 2026-12-10

### Added

- **Accounts, linked devices and trackers checklist.** Every report now has a section for what adb cannot see, and `safetycatch-phone checklist` prints it on its own (`--html FILE`, `--json`) with no phone, adb or network, so iPhone users can use it too. Six items, each with an official help link: messaging accounts linked to another device (WhatsApp, Signal, Telegram; GhostPairing and Signal QR-code phishing, both reported in 2025), devices signed in to the Google account, Google location sharing, Android's manual unknown-tracker scan, iPhone Safety Check, and shared passwords. It opens with "take a screenshot first, and think about safety: logging out a device can be noticed".
- Five new verified links in `docs/links.md`. The Google and Apple steps were checked against their help pages on 2026-12-10. The WhatsApp, Signal and Telegram pages could not be read automatically that day, so the checklist names only their "Linked devices" / "Devices" screens; please report wording that has changed.

## [0.3.0] - 2026-12-09

### Added

- **Hidden apps that open with a secret dial code** (`app.secret-code-nonstore`, high, heuristic). An app from outside an app store that has no icon and is set up to open when a code such as `*#*#543210#*#*` is dialled is reported. The Catwatchful stalkerware worked this way (TechCrunch, July 2025). Read from the receiver table of `dumpsys package`, which the scan already collects (the `android_secret_code` part was skipped until now); no new command runs on the phone. Tested on written examples of the dump format only, not yet on a phone with such an app.
- **Signed build provenance** for the release download: `gh attestation verify <file>.tgz -R safetycatch/safetycatch-stalkerware-check` checks that the file was built by this repository's release workflow from the tagged commit.

## [0.2.0] - 2026-12-09

### Added

- **One-command install.** Each version tag now makes a GitHub release with a ready-made npm package (`safetycatch-stalkerware-check-<version>.tgz`) and `SHA256SUMS.txt`, built by `.github/workflows/release.yml` from the tagged source after the full check. Install with `npm install -g <address of the .tgz>` (README, "Install"); no pnpm, no build and no copy of the engine are needed, and `safetycatch-phone` works in any folder. `scripts/pack.ts` (`pnpm run release:pack`) makes the package with a package.json that has no build scripts or development tools, then installs it into a throw-away folder and starts it before anything is published.

### Changed

- Switched from npm to pnpm 11 (`packageManager: pnpm@11.29.0`, `pnpm-lock.yaml`). pnpm keeps one shared copy of each package on disk and hard-links it into every project, which cut the suite's dependency footprint on a development PC. pnpm 11 is used because it is plain JavaScript; pnpm 12 ships an unsigned native executable. Dependency install scripts are not allowed to run (`pnpm-workspace.yaml`). Package scripts chain with `node --run`.
- CI uses `pnpm/action-setup` and current pinned versions of `actions/checkout` and `actions/setup-node`.
- `safetycatch-phone` turns on Node's on-disk compile cache (`module.enableCompileCache()`, compiled code only, no
  phone data), so starts after the first reuse compiled code: `dist/safetycatch-phone.mjs` is now a small launcher
  that enables the cache and then loads the unchanged CLI bundle `dist/safetycatch-phone-bin-<hash>.mjs`. If the
  cache cannot be used the CLI starts without it; `NODE_DISABLE_COMPILE_CACHE=1` turns it off. Measured
  saving on this repository's small bundle: about 2-4 ms for `--help` and 3-14 ms for a fixture scan (see
  [docs/PERFORMANCE.md](docs/PERFORMANCE.md)).

### Added

- `pnpm run knip` (Knip 6 via `pnpm dlx`, with `KNIP_DISABLE_RAW_TRANSFER=1` for low-memory PCs) and a
  Knip job in CI on Linux.

### Removed

- `export` from 35 names that Knip found are used only inside their own file.

## [0.1.0] - 2026-11-26

### Added
- `safetycatch-phone doctor`: finds adb (`--adb`, PATH, SDK folders, common unzip folders), checks the phone is connected and authorised, and explains fixes in plain language with links to Google's official pages.
- `safetycatch-phone collect`: read-only snapshot of a phone (raw outputs, `manifest.json`, `SHA256SUMS`); `--deep` adds on-phone SHA-256 of installed app files.
- `safetycatch-phone scan`: analyses a snapshot or a connected phone; terminal, `--json` and self-contained `--html` reports, safety guidance first.
- `safetycatch-phone update-iocs`: downloads Echap stalkerware indicators (the only network command); pinned copy of commit 426156175adc in `data/`.
- 48 declarative rules: Echap package and sample-hash matches, powerful access (Accessibility, notification access, device admin and owner, default SMS/phone/assistant, keyboard, usage access, install permission), install source (sideloaded, adb-installed, hidden icon, recent, battery-exempt), banking-fraud and NFC-relay signs, and phone posture (Play Protect, USB install verification, unknown sources, wireless debugging, user CA certificates, proxy, always-on VPN, VPN, Private DNS, patch age, Android version, root, bootloader, Advanced Protection and intrusion logging).
- Read-only command allowlist enforced before adb runs.
- Parsers for `getprop`, `pm list packages`, `dumpsys package` (Android 5 to 16 layouts), `dumpsys device_policy`, `dumpsys role`, `dumpsys deviceidle`, `appops query-op`, launcher query, settings, CA folder listing, network interfaces, `dumpsys vpn_management`, `service list`, `which su`, `sha256sum`.
- Synthetic fixtures: clean phone, indicator-listed stalkerware, banking-trojan-like app, user CA plus always-on VPN, malformed/truncated output, Android 5.1, Android 16 with Advanced Protection.
