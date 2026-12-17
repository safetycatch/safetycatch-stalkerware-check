# Instructions for coding agents: safetycatch-stalkerware-check (`safetycatch-phone`)

This file is for AI coding agents and the people who direct them. CONTRIBUTING.md has the full contributor guide; this page lists the rules that most often go wrong. They apply to every task in this repository.

## Commands

```bash
pnpm install --frozen-lockfile
pnpm run check                        # docs check, typecheck, all tests, build: must pass
node --test --test-concurrency=2 "test/**/*.test.ts"   # tests only, gentle on low-memory machines
pnpm run knip                         # unused files, exports, dependencies (CI runs it)
pnpm run release:pack                 # builds and installs the release package into a temp folder
```

Never run a bare `node --test` without the test glob.

## Rules for every change

- Read the files you change and the code that calls them first. `docs/architecture.md` gives the map; `THREAT_MODEL.md` says what must stay true.
- Never write a working attack payload, real credential or real victim data to disk, not even in a test. Build attack shapes from harmless fragments (see the test helpers) and use reserved hosts such as `example.test`.
- Never weaken or delete a test to make a change pass. A test that encodes the old, wrong behaviour may be changed only with a CHANGELOG line that says why.
- A check that fails must never look like "safe": report "could not check" (or fail closed where the code already does).
- No network use and no telemetry in the product. No new runtime dependency without a reason in the CHANGELOG; no native binaries.
- Plain language in everything a person reads (warnings, README, CHANGELOG).
- Every user-visible change gets a CHANGELOG entry, updated README/docs where they describe the behaviour, and tests. When it adds or changes a requirement, update the matching `PHN-` requirement in the suite's SRS (https://github.com/safetycatch/safetycatch/tree/main/docs) or say in the pull request that it needs one.
- Commits: follow CONTRIBUTING.md. Do not tag, publish or release unless the maintainer asked for it.

## Specific to this repository

- Every adb command goes through the allow-list policy (`src/adb/policy.ts`); never add a command that changes the phone, installs or removes anything, or reads files outside the documented ones.
- Tests use synthetic dumps built from AOSP formats. Do not add real phone dumps: they hold personal data.
- Report wording must never say the phone "is clean"; an incomplete read says "not a clean result" (a test enforces it).
- The person being protected may be watched: nothing in the tool may leave traces on the phone beyond what `docs/collection.md` lists.
