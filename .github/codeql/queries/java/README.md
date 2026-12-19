# MASTG custom CodeQL queries (Java/Kotlin)

Pack `tfm/mastg-android-java`: 57 `problem` queries for the Android app
(`apps/android`), one or more per MASTG test that the standard
`security-extended` suite misses.

Every query is tagged `security` and `mastg/MASTG-TEST-XXXX`. Queries detect
code patterns, never demo names or `SINK` markers. Queries with
`@precision low` are **inventory** queries: they list resilience and
device-state checks (root, emulator, debugger, Frida, `isDeviceSecure`) that the
MASTG tests ask a reviewer to find, rather than flagging a defect.

## How it runs in CI

`.github/workflows/codeql-android.yml` builds the app with
`build-mode: manual` on the self-hosted Linux runner and analyzes it with
`.github/codeql/codeql-config.yml`, which runs `security-extended` plus this
pack. Results appear under **Security → Code scanning**.

The workflow runs on pushes and pull requests that touch `apps/android/`,
`.github/codeql/` or the workflow itself, weekly, and on demand.

To add a query, put the `.ql` file in the matching category folder with a unique
`@id` under `mastg/android/`, plus `@kind problem`, `@problem.severity`,
`@security-severity` and the `security` and `mastg/...` tags. Shared helpers
go in `MastgCommon.qll`. CI picks up new queries with no further configuration.

`codeql-pack.lock.yml` pins the library dependencies (`codeql/java-all`
9.3.4). Commit it, and update it with `codeql pack upgrade` when you need
newer libraries.

## Kotlin extraction notes (`MastgCommon.qll`)

- Kotlin inlines Java `static final` and `const val` constants. Queries
  therefore match literal values, such as `0x8000` for `DEVICE_CREDENTIAL`,
  `"ECB"`, `"android.permission.READ_CONTACTS"` and `"_display_name"`.
- Extension calls (`file.writeText(...)`) pass the receiver as argument 0.
  Default arguments add a `$default` suffix to the method name. Use
  `receiverOf` and `calledName`.
- `kotlinValueStep` / `kotlinTaintStep` add flow the default models miss:
  - scope functions (`use`, `let`, `apply`, `also`, `run`)
  - `mapOf`/`to`/`listOf` and map lookups
  - `when`/elvis results
  - companion-object property getters
  - numeric conversions and arithmetic
- CodeQL reports XML attributes (manifest, network security config, backup
  rules) at their element's start line, not the attribute's.

## Queries by category

| Folder | Queries (`mastg/android/...`) | MASTG tests |
|---|---|---|
| crypto | hardcoded-crypto-key, weak-cipher-transformation, keystore-ecb-block-mode, insufficient-key-size, explicit-security-provider, multi-purpose-key, insecure-random-secret, non-random-source, predictable-seed | 0204, 0205, 0208, 0212, 0221, 0232, 0307, 0312, 0350 |
| network | permissive-hostname-verifier, trustmanager-accepts-all, sslsocket-no-hostname-verification, webview-ssl-error-proceed, nsc-user-certificates, safe-browsing-disabled | 0234, 0282, 0283, 0284, 0286, 0399 |
| storage | external-storage-sensitive-write, shared-prefs-plaintext, datastore-plaintext, room-plaintext, sqlite-plaintext, sensitive-logging | 0202, 0203, 0287, 0304, 0305, 0306 |
| manifest | manifest-debuggable, manifest-allow-backup, manifest-legacy-external-storage, dangerous-permission, exported-component-no-permission, deep-link-unverified, backup-rules-include-all, fileprovider-broad-paths | 0202, 0216, 0226, 0254, 0262, 0357, 0364, 0393 |
| platform | webview-file-content-access, webviewclient-no-url-validation, javascript-interface-exposure, recents-screenshot-enabled, compose-secure-off, compose-visual-transformation-none, notification-public-visibility, notification-sensitive-content, keyboard-cache-sensitive-input, accessibility-data-not-sensitive, overlay-unprotected-action, overlay-window, implicit-intent-with-extras, insecure-pending-intent, exported-component-exposure, deep-link-sensitive-action | 0250, 0258, 0292, 0293, 0315, 0316, 0334, 0340, 0365, 0372, 0381, 0394, 0398, 0403 |
| auth | biometric-credential-fallback, biometric-no-confirmation, extended-auth-validity, device-security-check (inventory) | 0247, 0326, 0329, 0330 |
| privacy | analytics-pii | 0319 |
| code | unsafe-deserialization, provider-filename-path-traversal, provider-traversal-filename | 0337, 0375 |
| resilience | root-detection, emulator-detection, debugger-detection, frida-detection (all inventory) | 0324, 0341, 0351, 0352 |

## Running locally

With the [CodeQL CLI](https://github.com/github/codeql-cli-binaries), from the
repository root:

```sh
codeql pack install .github/codeql/queries/java

codeql database create codeql-db --language=java-kotlin --build-mode=manual \
  --command="apps/android/gradlew --no-daemon --no-build-cache -p apps/android \
    -Pkotlin.compiler.execution.strategy=in-process clean :app:assembleDebug"

codeql database analyze codeql-db .github/codeql/queries/java \
  --format=sarif-latest --output=custom.sarif
```

Kotlin is only extracted when it is actually compiled, so the build must be
clean, bypass the Gradle build cache and run the Kotlin compiler in-process.
To iterate on one query, pass its file or folder instead of the whole pack and
add `--rerun`; the database does not need rebuilding unless the app changes.
