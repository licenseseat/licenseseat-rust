use licenseseat::{EventKind, LicenseSeat};
use std::time::Duration;

pub(crate) async fn activate_and_wait(
    sdk: &LicenseSeat,
    license_key: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    // Activation starts the initial checkout even with periodic refresh disabled.
    // Subscribe first so a fast checkout cannot finish before we start listening.
    let mut events = sdk.subscribe();
    sdk.activate(license_key).await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let event = tokio::time::timeout_at(deadline, events.recv())
            .await
            .map_err(|_| "Activation succeeded, but offline setup timed out")??;
        if event.kind == EventKind::OfflineAssetsRefreshed {
            return Ok(());
        }
    }
}
