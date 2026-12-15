# Roadmap

## Next milestones

### APK certificate checks (`--deep`): done in 0.5.0, to be confirmed on real phones
Echap's 486 signing-certificate fingerprints are matched since 0.5.0, from a few small reads per app file instead of the whole file (see docs/collection.md). Still open: a run against real phones of several makers and Android versions (the reads were built from documentation and tested against synthetic files); certificates that appear only in a v3 rotation history; app labels from `resources.arsc`, so reports show the name people see on screen (this needs much more of the file).

### Other users and profiles
Since 0.5.0 the report says when a phone has another user or profile and what is installed only there. Next: read the Accessibility and notification-access settings of each profile (`settings --user N get ...`) so the access rules cover them, after checking on real Android 15 and 16 phones what adb may read from a locked Private Space. A read that is refused must show as "could not check".

### 0.3: Android 16 intrusion-log analysis
Android 16 Advanced Protection can keep encrypted, user-owned intrusion logs (unlock attempts, ADB activity, app installs, DNS/connection events by package). Plan: accept an exported log (as produced by androidqf / Google's export), parse it read-only, and add rules such as "ADB session or app install while the phone was away", "DNS to indicator domains" (would need Echap's network indicators, kept out of the repo today and loaded only at runtime). Pixel-only and must be enabled before an incident, so the report should keep recommending it after a safety plan.

### 0.4: Guided GUI / PWA for advocates
A browser app using **WebUSB + an ADB-over-WebUSB implementation** (for example the open-source ya-webadb / Tango ADB) so no `adb` install is needed on Chrome/Edge desktop. Same rule engine and report (the core is already pure TypeScript with injected I/O). Must keep: strict CSP, no remote code, everything local, a quick-exit button, a "this computer may be shared" reminder, and clear consent screens. Option to keep: the CLI for offline and scripted use.

### 0.5: Translations
All strings are in `src/i18n/en.ts`. Priority languages from Coalition Against Stalkerware partner regions (Spanish, French, German, Portuguese, Italian). Machine translations must be marked "machine translation, needs native review" until reviewed, and safety texts reviewed by advocates first.

### Later
- **Encrypted snapshots** (androidqf uses `age`): optional `collect --encrypt-to <recipient>` with a pure-JS implementation, so evidence on a shared computer is protected.
- **Secondary users and work profiles**: per-user runtime permissions, profile owners and apps installed only in a profile.
- **Screen-lock and account posture**: whether a screen lock is set, Google accounts present (count only), Find My Device state; needs careful privacy review.
- **Dual-use app list** (idea from ISDi): apps that are legitimate but often misused (family locators, remote-access tools), authored by us under CC BY 4.0, shown as "check you chose this".
- **Clock and timeline view**: a simple timeline of install / update times for advocates, flagging installs at times the survivor says the phone was away.
- **Report diff**: compare two snapshots of the same phone (what was installed or changed between checks).
- **Leftovers of removed monitoring apps** (round-4 review, deferred): a Hack.lu 2026 talk abstract (pretalx.com/hack-lu-2026/talk/JA8RSF, 20 Oct 2026) says Hoverwatch/Snoopza keeps the Android ID on shared storage at `/sdcard/dev_<model>` and that it survives uninstall. Only the abstract was readable: whether it is a file or a folder and its exact name are unconfirmed, and listing `/sdcard/` reads the names of all top-level folders. Build it (allow exactly `ls /sdcard/`, keep only names matching `^dev_[A-Za-z0-9 _-]{1,40}$` before anything is stored, a medium "probably installed at some time; may no longer be installed" finding, "Permission denied" = could not check) once the slides or a sample confirm the name.
- **Root-hiding signals**: Magisk hides its package; look at mount namespaces or SELinux status only if it can be done read-only and without false alarms.

## iOS: what is and is not possible
A computer can only see what Apple exposes: an (encrypted) backup, sysdiagnose, crash logs and the app list via `libimobiledevice`-style protocols. Consumer stalkerware on iOS usually means a jailbreak (rare now) or, much more often, **account compromise** (iCloud credentials, Family Sharing, Find My sharing, shared Apple ID). A first "account check" guide shipped in 0.4.0 (`safetycatch-phone checklist`, including iPhone Safety Check); Lockdown Mode guidance is still future work. MVT already handles iOS forensics for experts.

## Prior-art check (2026-11-26, about ten minutes) and what we do differently

| Tool | What it is | What we do differently / ideas taken |
| --- | --- | --- |
| [MVT](https://github.com/mvt-project/mvt) | Amnesty's forensic toolkit, Python, MVT License (consensual-use restriction, not OSI). "Not intended for end-user self-assessment." | We are survivor-facing, plain-language, safety-first, Apache-2.0, Windows-friendly Node, and refuse to collect personal content. MVT remains the expert path (and parses intrusion logs). |
| [androidqf](https://github.com/mvt-project/androidqf) | MVT's Android acquisition tool (Go): getprop, settings, dumpsys, packages, APKs, logcat, backups, bug reports, intrusion logs; optional age encryption; `acquisition.json` and `hashes.csv`. | We copied the *idea* of a manifest with per-step status and SHA-256s, but collect far less (no logcat, backups, bug reports, browser history). Encrypted snapshots are on the list above. |
| [spytrap-adb](https://github.com/spytrap-org/spytrap-adb) | Rust CLI/TUI using Echap indicators over ADB; flags sideloaded apps and accessibility services; GPL-3.0. | We add a full plain-language report (terminal/HTML/JSON), safety guidance first, snapshots for later analysis, device posture (CA certs, VPN, proxy, patch age, AAPM), banking-fraud/NFC heuristics, and explicit "could not check" states. |
| [ISDi](https://github.com/stopipv/isdi) | Clinic-oriented Python/Flask tool from the Clinic to End Tech Abuse; downloads a ~47 MB app database; collects usage stats, appops, netstats; native Windows Android support missing. | We run natively on Windows, need no download to work, and avoid usage/network history. Idea taken: a curated "dual-use apps" list (roadmap). |
| [Bugbane](https://f-droid.org/packages/org.osservatorionessuno.bugbane.beta/) | On-phone app (GPL-3.0) that pairs with the phone's own Wireless ADB, no computer needed; MVT indicators; encrypted exports. | Different trade-off: we need a computer but install nothing on a possibly-monitored phone. Idea: a phone-only mode via wireless-debugging self-pairing for people with no computer (would need careful thought, because installing an app on a monitored phone may be seen). |
| [Sweep](https://f-droid.org/packages/io.github.munzzyy.sweep/), [AndroDR](https://github.com/yasirhamza/androdr) | On-device scanners (Echap list; general spyware/EDR). | On-device apps only see what Android lets a normal app see; ADB sees much more (other apps' grants, device admins, settings). Complementary. |
| [SpyGuard](https://github.com/SpyGuard/SpyGuard) (TinyCheck fork) | Network-based check via a Wi-Fi access point; IOCs are CC BY-NC-SA. | We look at device configuration, not traffic. SpyGuard's non-commercial IOCs cannot be bundled; Echap's CC BY data can. |
| [Echap stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators) | The CC BY 4.0 data we use. | We ship a converted, attributed subset (no network indicators in the repo) and an `update-iocs` path. Contributions of new samples go upstream to Echap. |
| TinyCheck (Kaspersky), Hypatia | Repository gone / archived. | Gap this project fills. |

## Known gaps
- No app labels yet; the certificate check has not been run on a real phone yet (see above).
- What apps in another user or profile may do is not read (see above).
- User-installed CA certificates are usually unreadable without root; the report then gives manual steps.
- The launcher-icon fallback for old phones (no `cmd`) estimates from the package dump.
- Install-source rules treat F-Droid and other alternative stores as "outside an app store" (as the brief requires); the report names the store so people can judge.
- Rules are tuned on synthetic fixtures; feedback from advocates on real (consented) cases is needed to tune severities.
