# LicenseSeat Rust SDK

[![Crates.io](https://img.shields.io/crates/v/licenseseat.svg)](https://crates.io/crates/licenseseat)
[![Tauri Plugin](https://img.shields.io/crates/v/tauri-plugin-licenseseat.svg?label=tauri-plugin)](https://crates.io/crates/tauri-plugin-licenseseat)
[![Documentation](https://docs.rs/licenseseat/badge.svg)](https://docs.rs/licenseseat)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

The official LicenseSeat SDK for Rust applications and Tauri 2 desktop apps. The workspace contains:

| Package | Purpose |
| --- | --- |
| [`licenseseat`](crates/licenseseat) | Async Rust SDK for licensing, entitlements, signed offline operation, and release discovery |
| [`tauri-plugin-licenseseat`](crates/tauri-plugin-licenseseat) | Tauri 2 plugin, capability definitions, and Rust command bridge |
| [`@licenseseat/tauri-plugin`](crates/tauri-plugin-licenseseat) | Typed JavaScript API and serialized state subscriptions |

The standalone `licenseseat` crate supports Rust 1.85+ and has no Tauri
dependency. The Tauri plugin in this workspace requires Rust 1.88+.
The core, the plugin and its JavaScript guest share one version and one
release tag. Use the same version of all three.
Client applications must embed a publishable `pk_*` key. A secret `sk_*` key
is server authority and must never ship in an application.

## Production quick start

### Rust

Use the [0.7.2 release](https://github.com/licenseseat/licenseseat-rust/releases/tag/v0.7.2)
from GitHub. Commit the generated `Cargo.lock` so later builds resolve the
same revision. See [Registry installs](#registry-installs) before using
crates.io or npm instead.

Use the first example in a fresh Rust application. Replace the product slug,
publishable key and entitlement. For a first activation, supply
`LICENSESEAT_LICENSE_KEY` through the local environment and run
`cargo run -- --activate` once. On later launches, use `cargo run`.
In a desktop app, get the key from the activation form instead.

```toml
[dependencies]
licenseseat = { git = "https://github.com/licenseseat/licenseseat-rust.git", tag = "v0.7.2" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

```rust,no_run
use licenseseat::{Config, LicenseSeat};

#[tokio::main]
async fn main() -> Result<(), &'static str> {
    run().await.map_err(|_| "Could not confirm the license.")
}

async fn run() -> licenseseat::Result<()> {
    let sdk = LicenseSeat::try_new(Config::new(
        "pk_live_your_publishable_key",
        "your-product",
    ))?;

    // Check before restoring. A refusal can remove the saved activation.
    let had_saved_license = sdk.current_license().is_some();
    let restored = sdk.restore_license().await;
    if !restored.restored {
        if had_saved_license || restored.error.is_some() || restored.validation.is_some() {
            eprintln!("Check your existing license before continuing.");
            return Ok(());
        }
        if !std::env::args_os().skip(1).any(|arg| arg == "--activate") {
            eprintln!("This installation needs activation.");
            return Ok(());
        }
        let Ok(key) = std::env::var("LICENSESEAT_LICENSE_KEY") else {
            eprintln!("Supply a license key for activation.");
            return Ok(());
        };
        sdk.activate(&key).await?;
    }

    // These helpers fail closed unless this process has established trust.
    if sdk.has_entitlement("pro-features") {
        // Enable the paid capability.
    }

    Ok(())
}
```

Use `LicenseSeat::try_new` in production so invalid configuration or unavailable durable storage becomes a recoverable startup error. `LicenseSeat::new` enforces the same checks but panics on failure.

### Tauri 2

The native plugin and the frontend guest are a pair. Install both halves
of 0.7.2 from the same GitHub release and commit both lockfiles. Run these
commands from the application root, beside `src-tauri/`.

```bash
(cd src-tauri && cargo add tauri-plugin-licenseseat --git https://github.com/licenseseat/licenseseat-rust.git --tag v0.7.2)

mkdir -p vendor && cd vendor
curl -fLO https://github.com/licenseseat/licenseseat-rust/releases/download/v0.7.2/licenseseat-tauri-plugin-0.7.2.tgz
curl -fLO https://github.com/licenseseat/licenseseat-rust/releases/download/v0.7.2/licenseseat-tauri-plugin-0.7.2.tgz.sha256
sha256sum -c licenseseat-tauri-plugin-0.7.2.tgz.sha256 && cd .. &&
  npm install ./vendor/licenseseat-tauri-plugin-0.7.2.tgz
```

The guest is installed only after the checksum command prints
`licenseseat-tauri-plugin-0.7.2.tgz: OK`. On macOS use `shasum -a 256 -c`.
Keep the verified tarball in the project. `package.json` refers to it by
path and `package-lock.json` pins its hash. The plugin includes the matching
core SDK as `tauri_plugin_licenseseat::licenseseat`.

The [plugin guide](crates/tauri-plugin-licenseseat) covers configuration,
capabilities and a build from source.

Register the plugin on the existing builder in `src-tauri/src/main.rs`.

```rust,ignore
fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_licenseseat::init())
        .run(tauri::generate_context!())
        .expect("failed to run Tauri application");
}
```

Merge this online configuration into `src-tauri/tauri.conf.json`. Replace
the publishable key and product slug. For offline startup, add the real
`signingPublicKey` and `signingKeyId` from your trusted release configuration.

```json
{
  "plugins": {
    "licenseseat": {
      "apiKey": "pk_live_your_publishable_key",
      "productSlug": "your-product"
    }
  }
}
```

Use the plugin's default permission for a trusted application window.
If you also call `subscribeState()`, grant `core:event:allow-listen` and
`core:event:allow-unlisten` in the same capability.

```json
{
  "identifier": "main",
  "windows": ["main"],
  "permissions": ["licenseseat:default"]
}
```

```typescript
import {
  activateAndGetState,
  bootstrapState,
  stateHasEntitlement,
  type LicenseSeatState,
} from '@licenseseat/tauri-plugin';

function hasPro(state: LicenseSeatState): boolean {
  return state.isValid && stateHasEntitlement(state, 'pro-features');
}

export async function restorePro() {
  return hasPro(await bootstrapState());
}

// Invoke only when the user submits a license key.
export async function activatePro(licenseKey: string) {
  return hasPro(await activateAndGetState(licenseKey));
}
```

Call `restorePro()` on startup. Keep paid features disabled until the
result is true, including while a request is pending or if it rejects.
Offer recovery after an unsuccessful restore. Recheck access before using
a paid feature. You can also use `subscribeState()` to update the UI.

### Registry installs

The GitHub release is the reference source for 0.7.2. crates.io and npm are
optional sources for the same version. Check each one before relying on it.
A command that fails means that registry does not serve 0.7.2.

```bash
cargo info --registry crates-io licenseseat@0.7.2
cargo info --registry crates-io tauri-plugin-licenseseat@0.7.2
npm view @licenseseat/tauri-plugin@0.7.2 version
```

For each check that succeeds and reports 0.7.2, the registry form is
`licenseseat = "0.7.2"` in `Cargo.toml`,
`cargo add tauri-plugin-licenseseat@=0.7.2` and
`npm install --save-exact @licenseseat/tauri-plugin@0.7.2`. Otherwise keep
the GitHub install. In one application, take the core and the plugin from the
same source. A registry core beside a GitHub plugin builds two separate
copies of the SDK.

## Version-gated licenses

Set `config.software_version = Some("3.2.1".into())` before constructing the
client, including on startup before restore. The corresponding Tauri setting
`softwareVersion` requires plugin 0.7.0 or later. A 0.6 plugin cannot send
this field.
This optional declaration is sent on activation, validation, heartbeats,
machine-file and legacy offline-token requests even when `telemetry_enabled`
is false.
Use 1–64 visible ASCII characters. `app_version` remains telemetry-only.
Check `valid` on successful validation responses. An HTTP 200 result with
`valid: false` and `version_not_entitled` still denies access.

## Trust and state model

The SDK separates “data exists on disk” from “this process may grant access.”

| Situation | Status | Entitlements grant? |
| --- | --- | --- |
| No cached activation | `inactive` | No |
| Unsigned online cache loaded after restart | `pending` | No |
| Activation or current online validation succeeded | `active` | Yes, while the license and entitlement are active |
| Pinned-key signed artifact verified locally | `offline_valid` | Yes, within every signed and host-side time limit |
| Online or offline validation denied the grant | `invalid` / `offline_invalid` | No |

Use `status()`, `get_status()`, `has_entitlement()`, and `active_entitlements()` for authorization. Use `state_snapshot()` when several related fields must cross an IPC/UI boundary coherently. `current_license()` intentionally exposes persisted diagnostic data and must not be treated as an authorization decision.

Every server response is bound to the requested product, license, installation fingerprint, and activation where applicable before it can commit state. A stale async request cannot overwrite a newer activation, deactivation, reset, or validation. Exact authoritative denial codes leave a durable fail-closed tombstone before cached grants are removed; transport failures, malformed responses, and unrelated client errors do not erase the last trusted in-process grant.

## Installation identity and privacy

By default the SDK creates a random, durable, product-scoped installation identifier in private application-data storage. It does not derive the identifier from hardware and does not automatically send raw hostname or hardware identifiers.

`send_fingerprint_components` / `sendFingerprintComponents` is an explicit opt-in for legacy interoperability. A caller can also supply an explicit component map for one machine-file request. Telemetry is a separate option and defaults on; it contains SDK/app version, OS/architecture, coarse capacity, locale/language, and timezone fields. Disable it when that data is not appropriate for the host application's privacy policy.

## Offline operation

Machine files are the preferred offline artifact. They are encrypted with AES-256-GCM, signed with Ed25519, and bound to the license, product, activation, and installation fingerprint. Legacy offline tokens are disabled unless `enable_legacy_offline_tokens` is enabled.

Automatic refresh uses the plan's default lifetime on both endpoints.
Direct checkout can request a different lifetime within the server limit.
A license expiry or local `max_offline_days` cap can shorten the usable
window. A perpetual license also needs a fresh grant once that window ends.

Production offline startup requires a pinned pair:

- `signing_public_key` / `signingPublicKey`
- `signing_key_id` / `signingKeyId`

A key fetched from the API can verify artifacts during the current online process. Its persisted copy is diagnostic cache and is deliberately not accepted as a trust anchor in a new process.

The verifier enforces the signed issue/not-before/expiry window, optional license expiry, fingerprint, product, activation, algorithm, schema, entitlement expiry, maximum clock skew, and optional `max_offline_days` age cap. A monotonic last-seen watermark detects meaningful clock rollback. An online denial always outranks an older signed grant.

When offline refresh is enabled, a successful online restore immediately
requests a missing offline grant in the background. Keep the client alive
until `OfflineAssetsRefreshed` before testing a disconnected restart. An
online validation alone does not confirm that an offline grant was saved.

After an online restore, the first refresh accounts for time since the cached
grant was issued. A grant older than a day, a third of its effective lifetime,
or the configured interval (whichever comes first) is refreshed immediately.
A zero refresh interval disables this timer. A cache entry by itself never
starts a network request or authorizes use.

### Fallback policy

| Mode | May consult a signed offline artifact after |
| --- | --- |
| `NetworkOnly` (default) | Transport failure, timeout, HTTP 408, or 5xx |
| `Always` | Everything above plus HTTP 429 rate limiting |

Neither mode falls back for authentication/configuration failures, ordinary business/client errors, malformed or identity-substituted responses, or superseded local operations.

Set `network_recheck_interval` or `offline_token_refresh_interval` to zero to disable that worker. Zero does not create a busy loop. Machine-file refresh is attempted before any enabled legacy-token refresh.

## TLS, transport, and persistence

- Remote API URLs must use HTTPS.
- Plain HTTP and disabled certificate verification are accepted only for loopback development endpoints.
- The default `rustls` feature provides TLS. `native-tls` can be selected independently.
- A no-default-features build without either TLS backend supports loopback HTTP testing only and rejects HTTPS configuration with an actionable error.
- Requests and responses are bounded before allocation/processing; retries are limited to transport, HTTP 408/429, and 5xx conditions as appropriate.
- URLs containing license keys and bearer credentials are stripped from logs and surfaced transport errors.
- Cache files use private permissions where supported, bounded reads, atomic replacement, symlink/reparse-point rejection, opaque SHA-256 product scoping, and transactional one-way legacy migration.

When upgrading an installation with an existing pre-0.6 cache, stop every old
SDK process before the first 0.6 launch. The two formats intentionally use
different lock names, and a successful hardened write removes the legacy copy;
rolling the storage back to an older SDK after migration is therefore not a
supported authorization-state rollback path.

To use system TLS, replace the `licenseseat` entry under `[dependencies]` in the quick start.

```toml
licenseseat = { git = "https://github.com/licenseseat/licenseseat-rust.git", tag = "v0.7.2", default-features = false, features = ["native-tls", "offline"] }
```

## Tauri capability boundary

`licenseseat:default` is intentionally smaller than the entire plugin API. Additional sets are:

| Permission set | Adds |
| --- | --- |
| `licenseseat:diagnostics` | Detailed admin snapshot with cached artifacts and local paths |
| `licenseseat:advanced-lifecycle` | Explicit key/fingerprint operations and destructive reset |
| `licenseseat:offline-management` | Raw artifact checkout, verification, signing-key lookup, and refresh |
| `licenseseat:releases` | Release lookup and license-bound download-token generation |

Do not load untrusted remote content into a window that has LicenseSeat permissions. The generic renderer API necessarily handles customer-entered license keys and returns license state. Higher-assurance apps should keep the generic permissions off the renderer, manage the re-exported core SDK in Rust, and expose a narrow app-specific command facade with redacted state and native entitlement gates.

## Releases and downloads

The SDK can list releases, select the latest release by channel/platform, and request a short-lived license-bound download token. It validates returned product/channel/platform metadata and token expiry before returning it. A consuming download endpoint must still verify the token's signature and bind its subject, product, release, and platform claims to the requested artifact.

Packaging, code signing, update installation, rollout, and rollback remain host/application responsibilities in this release.

## Local release verification

GitHub Actions may be unavailable independently of code health. The release gate is reproducible locally:

```bash
cargo fmt --all -- --check
cargo +1.85.0 check -p licenseseat --all-features --locked
cargo +1.88.0 check -p tauri-plugin-licenseseat --all-features --locked
cargo test --workspace --all-features --locked
cargo test -p licenseseat --no-default-features --locked
cargo test -p licenseseat --no-default-features --features rustls --locked
cargo test -p licenseseat --no-default-features --features native-tls --locked
cargo test -p licenseseat --no-default-features --features rustls,offline --locked
cargo test -p licenseseat --no-default-features --features native-tls,offline --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked
cargo package -p licenseseat --locked
cargo package --workspace --locked
cargo audit

cd crates/tauri-plugin-licenseseat
npm ci
npm test
npm run pack:check
```

The cross-language fixtures under `crates/licenseseat/tests/fixtures` are generated by the LicenseSeat Ruby core and prove that Ruby-issued offline tokens and machine files verify in Rust, including tampering, product/fingerprint/activation substitution, cache restart, denial precedence, and clock rollback cases.

See [the core SDK guide](crates/licenseseat/README.md), [the Tauri guide](crates/tauri-plugin-licenseseat/README.md), [the changelog](CHANGELOG.md), and [the production hardening audit](docs/releases/production-hardening-audit.md).

## License

MIT. See [LICENSE](LICENSE).
