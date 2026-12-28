//! DevHeartbeat - Startup and heartbeat demo for LicenseSeat Rust SDK
//!
//! This example follows the startup sequence of a desktop application:
//! 1. Restores the saved activation and waits for the result. Startup never
//!    activates, so a relaunch does not take another seat.
//! 2. Activates only when run with `--activate`, and only on an installation
//!    with no saved license.
//! 3. Sends periodic heartbeats to keep the license alive
//! 4. Keeps the activation on shutdown so the next run restores it. Pass
//!    `--release-seat` to deactivate on shutdown instead.
//!
//! First run on an installation:
//!   LICENSESEAT_API_KEY=pk_live_xxx \
//!   LICENSESEAT_PRODUCT_SLUG=your_product \
//!   LICENSESEAT_LICENSE_KEY=your_license_key \
//!   cargo run --example dev_heartbeat -- --activate
//!
//! Later runs restore the saved activation and need no license key:
//!   LICENSESEAT_API_KEY=pk_live_xxx \
//!   LICENSESEAT_PRODUCT_SLUG=your_product \
//!   cargo run --example dev_heartbeat
//!
//! Use a `pk_*` publishable API key for client-side examples.
//!
//! This demo is online only. To wait for the first offline setup after an
//! activation, see `activate_and_wait` in `examples/support/offline_setup.rs`.
//!
//! Optional environment variables:
//!   LICENSESEAT_BASE_URL - API base URL (default: https://licenseseat.com/api/v1)
//!   HEARTBEAT_INTERVAL_SECS - Heartbeat interval in seconds (default: 30)

use licenseseat::{Config, EventKind, LicenseSeat};
use std::env;
use std::time::Duration;
use tokio::signal;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize tracing for logging
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("licenseseat=debug".parse()?),
        )
        .init();

    println!("=== LicenseSeat DevHeartbeat Demo ===\n");

    // Seat operations are explicit. Nothing here runs them by default.
    let args: Vec<_> = env::args_os().skip(1).collect();
    if let Some(unknown) = args
        .iter()
        .find(|arg| *arg != "--activate" && *arg != "--release-seat")
    {
        return Err(format!(
            "Unknown argument {}. Supported: --activate, --release-seat",
            unknown.to_string_lossy()
        )
        .into());
    }
    let activate_requested = args.iter().any(|arg| arg == "--activate");
    let release_seat_on_exit = args.iter().any(|arg| arg == "--release-seat");

    // Read configuration from environment
    let api_key =
        env::var("LICENSESEAT_API_KEY").expect("LICENSESEAT_API_KEY environment variable required");
    let product_slug = env::var("LICENSESEAT_PRODUCT_SLUG")
        .expect("LICENSESEAT_PRODUCT_SLUG environment variable required");

    let base_url = env::var("LICENSESEAT_BASE_URL")
        .unwrap_or_else(|_| "https://licenseseat.com/api/v1".to_string());
    let heartbeat_interval: u64 = env::var("HEARTBEAT_INTERVAL_SECS")
        .unwrap_or_else(|_| "30".to_string())
        .parse()
        .unwrap_or(30);

    println!("Configuration:");
    println!("  Product: {product_slug}");
    println!("  Base URL: {base_url}");
    println!("  Heartbeat interval: {heartbeat_interval}s\n");

    // Build SDK configuration
    let config = Config {
        api_key,
        product_slug,
        api_base_url: base_url,
        heartbeat_interval: Duration::from_secs(heartbeat_interval),
        telemetry_enabled: true,
        app_version: Some("1.0.0-demo".to_string()),
        ..Default::default()
    };

    // Create SDK instance. `try_new` reports invalid configuration or
    // unavailable storage as an error instead of panicking.
    let sdk = LicenseSeat::try_new(config)?;

    // Set up event subscriber to monitor SDK events
    let mut event_rx = sdk.subscribe();
    tokio::spawn(async move {
        while let Ok(event) = event_rx.recv().await {
            match event.kind {
                EventKind::HeartbeatSuccess => {
                    println!("[EVENT] Heartbeat sent successfully");
                }
                EventKind::HeartbeatError => {
                    println!("[EVENT] Heartbeat failed");
                }
                EventKind::ValidationSuccess => {
                    println!("[EVENT] License validated");
                }
                EventKind::ValidationFailed => {
                    println!("[EVENT] Validation failed");
                }
                EventKind::ActivationSuccess => {
                    println!("[EVENT] Activation successful");
                }
                EventKind::ActivationError => {
                    println!("[EVENT] Activation failed");
                }
                EventKind::DeactivationSuccess => {
                    println!("[EVENT] Deactivation successful");
                }
                EventKind::DeactivationError => {
                    println!("[EVENT] Deactivation failed");
                }
                kind => {
                    println!("[EVENT] {kind:?}");
                }
            }
        }
    });

    // Step 1: Restore the saved activation and wait for the result before
    // gating anything. Check for a saved license first: a refusal can remove it.
    println!("Step 1: Restoring the saved license...");
    let had_saved_license = sdk.current_license().is_some();
    let restored = sdk.restore_license().await;

    if restored.restored {
        println!("  Saved license restored. No activation needed.");
        if activate_requested {
            println!("  Ignoring --activate: this installation already holds a seat.");
        }
    } else if had_saved_license || restored.error.is_some() || restored.validation.is_some() {
        // Never answer a failed restore with a new activation.
        println!("  The saved license could not be confirmed.");
        if let Some(error) = &restored.error {
            println!("  Restore error: {error}");
        }
        println!("  Check the existing license, then run the demo again.");
        return Ok(());
    } else if !activate_requested {
        println!("  This installation has no saved license.");
        println!("  Run once with `-- --activate` and LICENSESEAT_LICENSE_KEY set.");
        return Ok(());
    } else {
        // Step 2: Activate once, on explicit request only.
        let Ok(license_key) = env::var("LICENSESEAT_LICENSE_KEY") else {
            println!("  Set LICENSESEAT_LICENSE_KEY to activate with --activate.");
            return Ok(());
        };
        println!("\nStep 2: Activating this installation (--activate)...");
        match sdk.activate(&license_key).await {
            Ok(license) => {
                println!("  License activated successfully!");
                println!("  Device ID: {}", license.device_id);
                println!("  Activation ID: {:?}", license.activation_id);
            }
            Err(e) => {
                println!("  Activation error: {e}");
                return Ok(());
            }
        }
    }

    // Restore and activation both leave a trusted grant. No extra validation
    // request is needed before reading entitlements.
    println!(
        "\nActive entitlements: {:?}",
        sdk.active_entitlements().len()
    );

    // Step 3: Start heartbeat loop
    println!("\nStep 3: Starting heartbeat loop (Ctrl+C to stop)...\n");

    let sdk_clone = sdk.clone();
    let heartbeat_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(heartbeat_interval));
        let mut heartbeat_count = 0u64;

        loop {
            interval.tick().await;
            heartbeat_count += 1;

            print!("[{heartbeat_count}] Sending heartbeat... ");
            match sdk_clone.heartbeat().await {
                Ok(response) => {
                    println!("OK (received_at: {})", response.received_at);
                }
                Err(e) => {
                    println!("FAILED: {e}");
                }
            }
        }
    });

    // Wait for Ctrl+C signal
    if release_seat_on_exit {
        println!("Press Ctrl+C to stop the demo and release this seat.\n");
    } else {
        println!("Press Ctrl+C to stop the demo. The activation stays in place.\n");
    }

    signal::ctrl_c().await?;
    println!("\n\nReceived shutdown signal...");

    // Abort the heartbeat loop
    heartbeat_handle.abort();

    // Step 4: Keep the activation on shutdown. Release the seat only on
    // explicit request.
    if release_seat_on_exit {
        println!("\nStep 4: Deactivating license (--release-seat)...");
        match sdk.deactivate().await {
            Ok(_) => {
                println!("  License deactivated successfully!");
            }
            Err(e) => {
                println!("  Deactivation error: {e} (this is normal if already deactivated)");
            }
        }
    } else {
        sdk.stop_background_tasks();
        println!("\nStep 4: Keeping the activation. The next run restores it.");
    }

    println!("\n=== DevHeartbeat Demo Complete ===");
    Ok(())
}
