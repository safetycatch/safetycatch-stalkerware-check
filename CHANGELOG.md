# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.9.1] - 2026-12-17

### Fixed

- **An error file added to a snapshot after collection was read as evidence (round-5 finding GRD-F7).** For each step, `<step>.stderr.txt` was read whenever it existed and joined to the step's output before parsing (for the package lists, roles, device policy, app operations and launcher reads), but it was compared with the manifest only when the manifest listed one. Collection writes and lists an error file only when there was error output, so an unlisted one was added later: it could add fake package lines while the snapshot still showed "consistent". Such a file is now not used, and the snapshot shows "modified" with the file named. A listed error file is used and checked against its hash as before.

### Added

- `AGENTS.md` (rules for coding agents) and `scripts/check-docs.ts`, run by `pnpm run check` and therefore in CI: the version has a CHANGELOG heading, SECURITY.md names the current release line, repository-relative links resolve, and the scripts AGENTS.md names exist. SECURITY.md now names 0.9.x.

### Checked

- `test/audit-0.9.1.test.ts` (2 tests). Built from AOSP formats and synthetic snapshots; not run on a real phone.

## [0.9.0] - 2026-12-16

Fixes from the round-4 review (multi-agent audit with an independent check of every finding).

### Changed

- **The snapshot check no longer says "verified".** It compared each file only with the manifest stored next to it, so editing a file and its manifest record together, or deleting a step and its record, still read "all files match". The status is now `consistent` (also in the JSON report's `source.integrity`, which said `verified`), and the About line says what it cannot show. `collect` now prints the SHA-256 of `manifest.json` at the end, to be written down or photographed and kept apart from the snapshot; the report shows the same fingerprint (About section, and `source.manifestSha256` in JSON) so the two can be compared. A finished snapshot that lacks a step every snapshot has (the package lists, the package dump, `getprop`, settings), or any planned step when it was made by this same version, is now `modified` with the missing file named. Interrupted snapshots are not judged this way. docs/advocates.md explains it.
- **No green "none found" when the app list could not be read.** When the package lists or the package dump could not be read at all, no app check could run, yet the report opened with the green "[NONE FOUND] Overall: no warning signs found in the checks we could run". It now shows "[NOT CHECKED] Overall: not checked. The list of apps on the phone could not be read, so most checks could not run." and a headline that says this is not a clean result (JSON: `summary.incomplete: true`). The exit code is still 0, as documented.

### Security

- **A downloaded indicator file could replace the shipped list by its own date.** The copy saved by `update-iocs` was preferred whenever its self-declared date was newer, with no size check, so a stale-looking but future-dated or planted file with one app replaced the 176-app list, and the report printed the file's own app and package counts. Now the downloaded copy must pass the same "looks complete" check as `update-iocs` (at least 50 apps and 100 package names, counted from the list itself), must not be dated more than a day in the future, and is **combined** with the shipped copy instead of replacing it, so it can add indicators but never remove them (an app taken off the list upstream stays in until the next release of this tool). A rejected copy is named, with the reason, on the console and in the report's About section. The app and package counts shown are counted from the list in use.

### Deferred

- Leftover files of removed Hoverwatch/Snoopza installs on shared storage: only a talk abstract describes them; see ROADMAP.

- 8 tests in `test/audit-0.9.test.ts` (259 in all); one loader test rewritten for the stricter check.

## [0.8.0] - 2026-12-16

Two items from the second audit, written against AOSP source. **Built from AOSP source and synthetic test files; not yet run on a real phone.**

### Added

- **Signing-key history.** `dumpsys package` prints, for each app, `past signatures:[…]` (AOSP `PackageSignatures`). An app whose key was changed lists its earlier keys there, but only as short hash codes, which cannot be compared with Echap's certificate list. New low rule **`app.key-rotated`** for apps from outside a store: "signing key was changed; its earlier keys were not compared", with the advice to run `--deep`. With `--deep`, the earlier certificates are now read from the APK's v3 "proof of rotation" and matched like the current one, and the note goes away. An empty list counts as "not changed"; a line cut inside the list counts as "could not tell", never as "not changed"; a forged empty line cannot hide a real one.
- **Users and profiles.** New read-only step `pm list users` (exactly; `-v`, `create-user` and anything else are refused). The parser keeps the user number, flags and running state and **never the name**: names are replaced before the output is written to the snapshot, and a name containing `:` or `}` cannot add a user. "This phone has more than one user or profile" now also fires from this list, and says for each profile whether it is a work profile, another profile (Private Space, app copies), a guest or another user, and whether it is running or "locked or stopped: its settings could not be read".

### Checked

- 251 tests (14 new).

## [0.7.0] - 2026-12-15

Fixes from the third audit (a multi-agent review of the code against attacks seen in 2026).

### Fixed

- **An adb install with a store name set by hand is still an adb install.** `adb install -i com.android.vending app.apk` makes Android record the Play Store as the installer, but it keeps the real initiating package (`com.android.shell`); AOSP says adb "can override the installingPackageName, but not the initiatingPackageName". Such an app counted as a Play app, so every rule for apps from outside a store and both adb rules stayed silent (high fell to medium in the banking-trojan test phone). The initiating package now decides, and the installer is shown as "com.android.vending (name set from a computer)".
- **An app can no longer hide by adding lines to the package dump.** An app controls its own version name, and a line break in it can add a line such as `flags=[ SYSTEM ]` to `dumpsys package`; the app then counted as a part of Android and was skipped by every heuristic rule. The parser now reads lines that Android prints once per package only once, notes a repeat, marks a package block that ends without its user lines and a section header that appears twice, and the SYSTEM flag only counts when the app is not an ordinary `/data/app` install and not listed by `pm list packages -3`. Such an app gets the new high rule **`app.dump-altered`** and is checked as an ordinary app. Not yet confirmed on a real phone that Android prints a line break in a version name unchanged; the check costs nothing when it does not.
- The wireless-debugging advice now carries the same safety caution as the other rules (turning it off or removing paired computers can be noticed: talk to an advocate first). A test checks every "turn off / remove / uninstall" advice for such a caution, which also changed the text for store apps that may install other apps.
- The README's verification command named the 0.4.0 file; a test now checks that every file name in the README matches the version.

### Checked

- 237 tests (8 new).

## [0.6.0] - 2026-12-15

### Added

- **`app.strong-access-protect-off`** (high). An app from outside an app store that holds Accessibility, notification access or device admin, on a phone where Google Play Protect is turned off. Each sign alone was already reported; together they are the usual state of a phone on which someone installed a monitoring app by hand, because Play Protect has to be switched off (or its warning dismissed) first. The finding links to the Play Protect steps.
- **After the check:** the report now says in plain words that a check like this cannot prove that nothing is watching, that a trained tech-safety advocate may be needed to know for sure, and that restoring apps from a backup after a reset can bring a monitoring app back.

## [0.5.0] - 2026-12-11

From an audit against 2025-2026 reports. The theme is reach: what the checks did not get to see.

### Added

- **Signing-certificate matching (`--deep`).** The 486 certificate fingerprints in Echap's list were shipped but never used. Sellers rename a stalkerware app and its package and keep the certificate, so the certificate finds what the name list misses. New rules `ioc.stalkerware-cert` (critical) and `ioc.watchware-cert` (high, only when nothing stronger already says so).
  - The app file is not copied. The phone is asked for its size (`stat -c %s`) and for a few small pieces as hexadecimal text (`xxd -p -s <offset> -l <length>`): the end of the file and the APK signing block before the list of files (v2, v3, v3.1), which is two reads of a few kilobytes for a typical app; for apps with only the old JAR signature, the list of files and the one signature file as well. Both commands are on the read-only allowlist for validated `/data/app/...apk` paths only, with plain-number offsets and at most 4 MB per read.
  - The snapshot gets `deep_apk_certs.txt`: one line per app file with the scheme and SHA-1 fingerprints, or `failed` and why.
  - An app file whose signature could not be read is reported as "partly checked", and a phone on which nothing could be read as "could not check". Neither is ever shown as "no match".
  - The four test keys published in the Android source tree are never matched (anyone can sign with them).
- **Other users and profiles.** The package dump is now read for every user, not only the main one. `device.extra-profile-present` (low, neutral wording: "it may be yours") says when the phone has a work profile, Private Space, second user or clone, with how many apps exist only there. `app.other-profile-nonstore` (medium) reports an app from outside a store that is installed only in another profile. Listed package names were already matched in every profile.
- **`app.restricted-setting-unlocked`** (high). Android 13 and later refuse Accessibility and notification access to an app installed from a file until someone chooses "Allow restricted settings" for it. An app that arrived as a file (`packageSource` 3 or 4 in the package dump) and has that access means someone took that step on the unlocked phone.
- **`app.adb-strong-access`** (high): installed from a computer over a cable and holding Accessibility, notification access or device admin. Installed from a computer alone stays medium.
- **Checklist: tags and devices shared through Find Hub** (who else can see where a tag is, and where to end it), with the Android Help page in `docs/links.md` (read 2026-12-11).

### Limits of this release

- No Android phone was available while this was written. The certificate reads follow the Android signing documents, the ZIP format and the source of the phone's `xxd` (options `-p` and `-s` exist from Android 8), and are tested with synthetic app files, a simulated phone and 6,000 damaged files; a real-phone run is still to do. A phone that answers differently gives "could not check".
- What apps in another profile may do (read the screen, notifications) is not read yet; the report says so in the finding.
- "Restricted settings" is judged from how the app arrived. An app installed by another app in the way stores do is not covered by Android's block, so the rule stays quiet for it (the existing medium rule still fires).
- Certificates that appear only in a v3 rotation history are not read.

### Tests

35 new (228 in all): signing-block and JAR-signature parsing, a rotated key, a ZIP comment, an oversized block, old `xxd`, policy refusals (other files, `..`, hex or negative numbers, oversize reads), collection from a simulated phone, the new rules, and the package dump with a second profile.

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
