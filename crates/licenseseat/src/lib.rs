//! # LicenseSeat Rust SDK
//!
//! Official Rust SDK for [LicenseSeat](https://licenseseat.com) - the simple, secure
//! licensing platform for apps, games, and plugins.
//!
//! ## Features
//!
//! - **License Lifecycle** - Activate, validate, and deactivate licenses
//! - **Offline Validation** - Machine-file-first Ed25519 + AES-256-GCM verification
//! - **Automatic Re-validation** - Background validation with configurable intervals
//! - **Heartbeat** - Periodic health-check pings for real-time seat tracking
//! - **Entitlement Management** - Fine-grained feature access control
//! - **Optional Telemetry** - Configurable platform and app-version metadata
//! - **Network Resilience** - Automatic retry with exponential backoff
//!
//! ## Quick Start
//!
//! Use a `pk_*` publishable API key in client applications.
//! Keep `sk_*` secret keys server-side only.
//!
//! ```rust,no_run
//! use licenseseat::{LicenseSeat, Config};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), licenseseat::Error> {
//!     // Fail fast if configuration or durable storage is unavailable.
//!     let sdk = LicenseSeat::try_new(Config {
//!         api_key: "pk_live_xxx".into(),
//!         product_slug: "your-product".into(),
//!         ..Default::default()
//!     })?;
//!
//!     // Restore at startup. A missing grant leaves paid features disabled.
//!     let restored = sdk.restore_license().await;
//!     if restored.restored && sdk.has_entitlement("pro-features") {
//!         println!("Pro features enabled!");
//!     }
//!
//!     // Call sdk.activate(key).await only on explicit key submission.
//!     // Reserve sdk.deactivate().await for a request to release this device.
//!
//!     Ok(())
//! }
//! ```
//!
//! ## Feature Flags
//!
//! - `default` - Uses rustls for TLS and enables offline support
//! - `native-tls` - Use system TLS instead of rustls
//! - `offline` - Enable offline support when you disable default features

#![warn(missing_docs)]
#![warn(rustdoc::missing_crate_level_docs)]

mod cache;
mod client;
mod config;
mod device;
mod error;
mod events;
mod models;
mod strict_json;
mod telemetry;

#[cfg(feature = "offline")]
mod offline;

#[cfg(feature = "offline")]
pub use client::MachineFileCheckoutOptions;
pub use client::{ActivationOptions, LicenseSeat, ReleaseListOptions};
pub use config::{Config, OfflineFallbackMode};
pub use error::{Error, Result};
pub use events::{Event, EventData, EventKind};
pub use models::{
    ActivationNested, ActivationResponse, ClientStatus, DeactivationResponse, DownloadToken,
    Entitlement, EntitlementReason, EntitlementStatus, HealthResponse, HeartbeatResponse, License,
    LicenseIdentity, LicenseResponse, LicenseStateSnapshot, LicenseStatus, LicenseStatusDetails,
    MachineFile, MachineFilePayload, MachineFileVerificationResult, OfflineEntitlement,
    OfflineTokenPayload, OfflineTokenResponse, OfflineTokenSignature, Product, Release,
    ReleaseList, RestoreResult, SigningKeyResponse, TrustedLicenseSource, ValidationResult,
    ValidationWarning,
};

/// SDK version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// SDK name (used in telemetry)
pub const SDK_NAME: &str = "rust";
