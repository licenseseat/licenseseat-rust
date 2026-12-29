//! Restart with a cached license and no saved offline artifact.
//!
//! When the API accepts the restore, the SDK must fetch the missing machine
//! file straight away. It used to wait one whole refresh interval, 72 hours by
//! default, so an app that is reopened but never stays open that long never got
//! one, and its next start without a network had nothing to restore from.
//!
//! Nothing else may fetch: not a restart that is offline, denied or opted out,
//! not a cached record that was never restored, and not an activation, which
//! runs its own initial sync. Every test uses the default 72 hour interval
//! unless it says otherwise, a mock API on loopback, and the signed
//! cross-language fixture.

#![cfg(feature = "offline")]

mod common;

use common::{activation_responder, invalid_validation_responder, validation_responder};
use licenseseat::{Config, Event, EventKind, LicenseSeat, LicenseStatus};
use serde_json::Value;
use std::time::Duration;
use tokio::sync::broadcast::Receiver;
use wiremock::matchers::{method, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// How long a test waits before it counts requests that must not have been
/// sent. A refresh loop with something to send sends it within milliseconds
/// of starting, as the tests that expect a request show.
const SETTLE: Duration = Duration::from_millis(750);

/// How long the API holds a machine file back in the tests that change the
/// license state while the checkout is in flight. Long enough that the change
/// always lands first, even on a loaded machine.
const ANSWER_DELAY: Duration = Duration::from_millis(1500);

/// Nothing listens here, so every request fails at once.
const UNREACHABLE: &str = "http://127.0.0.1:9";

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/ruby_compat.json")).unwrap()
}

fn license_key(fixture: &Value) -> &str {
    fixture["license_key"].as_str().unwrap()
}

/// The application's configuration. `offline_token_refresh_interval` is left
/// at its default.
fn config(api_base_url: &str, storage: &tempfile::TempDir, fixture: &Value) -> Config {
    Config {
        api_key: "pk_test_offline_restore_refresh".into(),
        product_slug: fixture["product_slug"].as_str().unwrap().into(),
        api_base_url: api_base_url.into(),
        storage_path: Some(storage.path().into()),
        device_identifier: Some(fixture["fingerprint"].as_str().unwrap().into()),
        signing_public_key: Some(fixture["public_key"].as_str().unwrap().into()),
        signing_key_id: Some(fixture["key_id"].as_str().unwrap().into()),
        auto_validate_interval: Duration::ZERO,
        heartbeat_interval: Duration::ZERO,
        network_recheck_interval: Duration::ZERO,
        max_retries: 0,
        telemetry_enabled: false,
        ..Default::default()
    }
}

fn machine_file_response(fixture: &Value) -> ResponseTemplate {
    ResponseTemplate::new(201).set_body_json(serde_json::json!({
        "data": {
            "type": "machine-files",
            "attributes": {
                "certificate": fixture["machine_file"]["certificate"],
                "algorithm": fixture["machine_file"]["algorithm"],
                "ttl": fixture["machine_file"]["ttl"],
                "issued": fixture["machine_file"]["issued_at"],
                "expiry": fixture["machine_file"]["expires_at"]
            },
            "relationships": {
                "license": { "data": { "type": "licenses", "id": fixture["license_key"] } },
                "machine": { "data": { "type": "machines", "id": fixture["fingerprint"] } }
            }
        }
    }))
}

async fn mount(server: &MockServer, action: &str, response: impl wiremock::Respond + 'static) {
    Mock::given(method("POST"))
        .and(path_regex(format!("/{action}$")))
        .respond_with(response)
        .mount(server)
        .await;
}

async fn requests_to(server: &MockServer, action: &str) -> usize {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.url.path().ends_with(&format!("/{action}")))
        .count()
}

/// Wait until `kind` is emitted. The cap only guards against a hang: the wait
/// ends as soon as the event arrives.
async fn wait_for_event(events: &mut Receiver<Event>, kind: EventKind) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match events.recv().await {
                Ok(event) if event.kind == kind => return,
                Ok(_) => {}
                Err(error) => panic!("event stream broke before {kind:?}: {error}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{kind:?} was never emitted"));
}

/// Wait until the API has received `count` requests for `action`.
async fn wait_for_requests(server: &MockServer, action: &str, count: usize) {
    tokio::time::timeout(Duration::from_secs(30), async {
        while requests_to(server, action).await < count {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the API never received {count} {action} request(s)"));
}

/// First launch: the activation is saved and the machine file is not, because
/// its checkout failed. The process ends before the activation's retry.
async fn first_launch_saving_no_machine_file(storage: &tempfile::TempDir, fixture: &Value) {
    let server = MockServer::start().await;
    mount(&server, "activate", activation_responder()).await;
    mount(&server, "machine-file", ResponseTemplate::new(503)).await;

    let sdk = LicenseSeat::try_new(config(&server.uri(), storage, fixture)).unwrap();
    let mut events = sdk.subscribe();
    sdk.activate(license_key(fixture)).await.unwrap();
    wait_for_event(&mut events, EventKind::MachineFileFetchError).await;
    sdk.stop_background_tasks();
    assert!(sdk.current_machine_file().is_none());
}

/// First launch that does save the machine file.
async fn first_launch_saving_the_machine_file(storage: &tempfile::TempDir, fixture: &Value) {
    let server = MockServer::start().await;
    mount(&server, "activate", activation_responder()).await;
    mount(&server, "machine-file", machine_file_response(fixture)).await;

    let sdk = LicenseSeat::try_new(config(&server.uri(), storage, fixture)).unwrap();
    let mut events = sdk.subscribe();
    sdk.activate(license_key(fixture)).await.unwrap();
    wait_for_event(&mut events, EventKind::OfflineAssetsRefreshed).await;
    sdk.stop_background_tasks();
    assert!(sdk.current_machine_file().is_some());
}

/// An API that accepts the restore and issues the machine file.
async fn healthy_api(fixture: &Value) -> MockServer {
    let server = MockServer::start().await;
    mount(&server, "validate", validation_responder()).await;
    mount(&server, "machine-file", machine_file_response(fixture)).await;
    server
}

// ============================================================================
// The failure
// ============================================================================

#[tokio::test]
async fn online_restore_fetches_a_missing_machine_file_for_the_next_offline_start() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_no_machine_file(&storage, &fixture).await;

    // Restart with the API reachable. The process is short-lived: it ends as
    // soon as the file has arrived.
    let server = healthy_api(&fixture).await;
    let sdk = LicenseSeat::try_new(config(&server.uri(), &storage, &fixture)).unwrap();
    assert!(sdk.current_machine_file().is_none());
    let mut events = sdk.subscribe();

    let restore = sdk.restore_license().await;
    assert!(restore.restored, "{:?}", restore.error);
    assert!(matches!(restore.status, LicenseStatus::Active { .. }));

    wait_for_event(&mut events, EventKind::OfflineAssetsRefreshed).await;
    assert!(sdk.current_machine_file().is_some());

    // One checkout, and the loop then waits for its interval.
    tokio::time::sleep(SETTLE).await;
    assert_eq!(requests_to(&server, "machine-file").await, 1);
    assert_eq!(requests_to(&server, "validate").await, 1);
    sdk.stop_background_tasks();
    drop(sdk);

    // Next start, no network: the file fetched above restores the license.
    let mut offline = config(UNREACHABLE, &storage, &fixture);
    offline.request_timeout = Duration::from_millis(500);
    let sdk = LicenseSeat::try_new(offline).unwrap();
    let restore = sdk.restore_license().await;
    assert!(restore.restored, "{:?}", restore.error);
    assert!(matches!(restore.status, LicenseStatus::OfflineValid { .. }));
    sdk.stop_background_tasks();
}

#[tokio::test]
async fn a_failed_fetch_is_one_request_and_the_next_start_tries_again() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_no_machine_file(&storage, &fixture).await;

    // The restore is accepted, the checkout is not.
    let server = MockServer::start().await;
    mount(&server, "validate", validation_responder()).await;
    mount(&server, "machine-file", ResponseTemplate::new(503)).await;
    let sdk = LicenseSeat::try_new(config(&server.uri(), &storage, &fixture)).unwrap();
    let mut events = sdk.subscribe();
    assert!(sdk.restore_license().await.restored);
    wait_for_event(&mut events, EventKind::MachineFileFetchError).await;

    // No retry loop, and validating again does not ask a second time.
    for _ in 0..3 {
        assert!(sdk.validate().await.unwrap().valid);
    }
    tokio::time::sleep(SETTLE).await;
    assert_eq!(requests_to(&server, "machine-file").await, 1);
    assert!(sdk.current_machine_file().is_none());
    assert!(matches!(sdk.status(), LicenseStatus::Active { .. }));
    sdk.stop_background_tasks();
    drop(sdk);

    // The next start does.
    let server = healthy_api(&fixture).await;
    let sdk = LicenseSeat::try_new(config(&server.uri(), &storage, &fixture)).unwrap();
    let mut events = sdk.subscribe();
    assert!(sdk.restore_license().await.restored);
    wait_for_event(&mut events, EventKind::OfflineAssetsRefreshed).await;
    assert!(sdk.current_machine_file().is_some());
    sdk.stop_background_tasks();
}

#[tokio::test]
async fn simultaneous_and_repeated_restores_fetch_once() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_no_machine_file(&storage, &fixture).await;

    let server = healthy_api(&fixture).await;
    let sdk = LicenseSeat::try_new(config(&server.uri(), &storage, &fixture)).unwrap();
    let mut events = sdk.subscribe();

    // Plugin setup and the frontend may both ask for the restore at startup.
    let (first, second) = tokio::join!(sdk.restore_license(), sdk.restore_license());
    assert!(first.restored && second.restored);
    wait_for_event(&mut events, EventKind::OfflineAssetsRefreshed).await;

    assert!(sdk.restore_license().await.restored);
    for _ in 0..3 {
        assert!(sdk.validate().await.unwrap().valid);
    }
    tokio::time::sleep(SETTLE).await;
    assert_eq!(requests_to(&server, "machine-file").await, 1);
    sdk.stop_background_tasks();
}

#[tokio::test]
async fn online_restore_falls_back_to_a_legacy_token_when_the_host_enabled_them() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_no_machine_file(&storage, &fixture).await;

    let server = MockServer::start().await;
    mount(&server, "validate", validation_responder()).await;
    mount(&server, "machine-file", ResponseTemplate::new(503)).await;
    mount(
        &server,
        "offline-token",
        ResponseTemplate::new(200).set_body_json(fixture["offline_token"].clone()),
    )
    .await;
    let mut legacy = config(&server.uri(), &storage, &fixture);
    legacy.enable_legacy_offline_tokens = true;
    let sdk = LicenseSeat::try_new(legacy).unwrap();
    let mut events = sdk.subscribe();

    assert!(sdk.restore_license().await.restored);
    wait_for_event(&mut events, EventKind::OfflineAssetsRefreshed).await;
    assert!(sdk.current_offline_token().is_some());
    assert!(sdk.current_machine_file().is_none());

    tokio::time::sleep(SETTLE).await;
    assert_eq!(requests_to(&server, "machine-file").await, 1);
    assert_eq!(requests_to(&server, "offline-token").await, 1);
    sdk.stop_background_tasks();
}

// ============================================================================
// Restarts that must not fetch
// ============================================================================

#[tokio::test]
async fn opted_out_restart_fetches_only_when_the_host_asks() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_no_machine_file(&storage, &fixture).await;

    let server = healthy_api(&fixture).await;
    let mut opted_out = config(&server.uri(), &storage, &fixture);
    opted_out.offline_token_refresh_interval = Duration::ZERO;
    let sdk = LicenseSeat::try_new(opted_out).unwrap();

    let restore = sdk.restore_license().await;
    assert!(restore.restored, "{:?}", restore.error);
    tokio::time::sleep(SETTLE).await;
    assert_eq!(requests_to(&server, "machine-file").await, 0);
    assert!(sdk.current_machine_file().is_none());

    // The explicit call is unaffected.
    sdk.sync_offline_assets().await.unwrap();
    assert!(sdk.current_machine_file().is_some());
    assert_eq!(requests_to(&server, "machine-file").await, 1);
    sdk.stop_background_tasks();
}

#[tokio::test]
async fn denied_restart_does_not_fetch() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_no_machine_file(&storage, &fixture).await;

    let server = MockServer::start().await;
    mount(&server, "validate", invalid_validation_responder()).await;
    mount(&server, "machine-file", machine_file_response(&fixture)).await;
    let sdk = LicenseSeat::try_new(config(&server.uri(), &storage, &fixture)).unwrap();

    let restore = sdk.restore_license().await;
    assert!(!restore.restored);
    tokio::time::sleep(SETTLE).await;
    assert_eq!(requests_to(&server, "validate").await, 1);
    assert_eq!(requests_to(&server, "machine-file").await, 0);
    assert!(sdk.current_machine_file().is_none());
    sdk.stop_background_tasks();
}

#[tokio::test]
async fn offline_restart_with_nothing_saved_does_not_fetch() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_no_machine_file(&storage, &fixture).await;

    // The API answers, but it is down: there is no online grant.
    let server = MockServer::start().await;
    mount(&server, "validate", ResponseTemplate::new(503)).await;
    mount(&server, "machine-file", machine_file_response(&fixture)).await;
    let sdk = LicenseSeat::try_new(config(&server.uri(), &storage, &fixture)).unwrap();

    let restore = sdk.restore_license().await;
    assert!(!restore.restored);
    assert!(restore.error.is_some());
    tokio::time::sleep(SETTLE).await;
    assert_eq!(requests_to(&server, "validate").await, 1);
    assert_eq!(requests_to(&server, "machine-file").await, 0);
    sdk.stop_background_tasks();
}

#[tokio::test]
async fn offline_restart_from_a_saved_machine_file_does_not_fetch() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_the_machine_file(&storage, &fixture).await;

    let server = MockServer::start().await;
    mount(&server, "validate", ResponseTemplate::new(503)).await;
    mount(&server, "machine-file", machine_file_response(&fixture)).await;
    let sdk = LicenseSeat::try_new(config(&server.uri(), &storage, &fixture)).unwrap();

    // Restored, but by the signed file, not by the API.
    let restore = sdk.restore_license().await;
    assert!(restore.restored, "{:?}", restore.error);
    assert!(matches!(restore.status, LicenseStatus::OfflineValid { .. }));
    tokio::time::sleep(SETTLE).await;
    assert_eq!(requests_to(&server, "machine-file").await, 0);
    sdk.stop_background_tasks();
}

#[tokio::test]
async fn a_cached_license_that_was_never_restored_sends_nothing() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_no_machine_file(&storage, &fixture).await;

    let server = healthy_api(&fixture).await;
    let sdk = LicenseSeat::try_new(config(&server.uri(), &storage, &fixture)).unwrap();
    assert!(matches!(sdk.status(), LicenseStatus::Pending { .. }));
    tokio::time::sleep(SETTLE).await;
    assert!(server.received_requests().await.unwrap().is_empty());

    // Starting the tasks by hand is not a restore either.
    sdk.start_background_tasks();
    tokio::time::sleep(SETTLE).await;
    assert!(server.received_requests().await.unwrap().is_empty());
    sdk.stop_background_tasks();
}

// ============================================================================
// Activation keeps its own initial sync
// ============================================================================

#[tokio::test]
async fn fresh_activation_fetches_once_however_often_it_is_validated_or_restored() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    let server = healthy_api(&fixture).await;
    mount(&server, "activate", activation_responder()).await;
    let sdk = LicenseSeat::try_new(config(&server.uri(), &storage, &fixture)).unwrap();
    let mut events = sdk.subscribe();

    sdk.activate(license_key(&fixture)).await.unwrap();
    wait_for_event(&mut events, EventKind::OfflineAssetsRefreshed).await;
    for _ in 0..3 {
        assert!(sdk.validate().await.unwrap().valid);
        assert!(sdk.restore_license().await.restored);
    }
    tokio::time::sleep(SETTLE).await;
    assert_eq!(requests_to(&server, "machine-file").await, 1);
    sdk.stop_background_tasks();
}

#[tokio::test]
async fn activation_whose_first_fetch_fails_leaves_the_retry_to_its_own_schedule() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    let server = MockServer::start().await;
    mount(&server, "activate", activation_responder()).await;
    mount(&server, "machine-file", ResponseTemplate::new(503)).await;
    let sdk = LicenseSeat::try_new(config(&server.uri(), &storage, &fixture)).unwrap();
    let mut events = sdk.subscribe();

    sdk.activate(license_key(&fixture)).await.unwrap();
    wait_for_event(&mut events, EventKind::MachineFileFetchError).await;

    // The activation retries after five seconds. The refresh loop, which also
    // started with nothing saved, must not send a request of its own first.
    tokio::time::sleep(SETTLE).await;
    assert_eq!(requests_to(&server, "machine-file").await, 1);
    sdk.stop_background_tasks();
}

// ============================================================================
// A fetch in flight when the license state changes
// ============================================================================

/// A stopped refresh loop must not save the answer to a checkout it had
/// already sent. Before this fix the first refresh after a restore was never
/// due at once, so a stop rarely met one in flight.
#[tokio::test]
async fn stopping_the_tasks_drops_a_fetch_that_is_still_in_flight() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_no_machine_file(&storage, &fixture).await;

    let server = MockServer::start().await;
    mount(&server, "validate", validation_responder()).await;
    mount(
        &server,
        "machine-file",
        machine_file_response(&fixture).set_delay(ANSWER_DELAY),
    )
    .await;
    let sdk = LicenseSeat::try_new(config(&server.uri(), &storage, &fixture)).unwrap();
    let mut events = sdk.subscribe();

    assert!(sdk.restore_license().await.restored);
    wait_for_requests(&server, "machine-file", 1).await;
    sdk.stop_background_tasks();

    // Past the moment the answer would have arrived.
    tokio::time::sleep(ANSWER_DELAY + Duration::from_millis(500)).await;
    assert!(sdk.current_machine_file().is_none());
    while let Ok(event) = events.try_recv() {
        assert!(
            !matches!(
                event.kind,
                EventKind::MachineFileFetched
                    | EventKind::MachineFileReady
                    | EventKind::OfflineAssetsRefreshed
            ),
            "a stopped refresh loop reported {:?}",
            event.kind
        );
    }
    // The license itself is untouched.
    assert!(matches!(sdk.status(), LicenseStatus::Active { .. }));
    assert_eq!(requests_to(&server, "machine-file").await, 1);
}

#[tokio::test]
async fn resetting_drops_a_fetch_that_is_still_in_flight() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_no_machine_file(&storage, &fixture).await;

    let server = MockServer::start().await;
    mount(&server, "validate", validation_responder()).await;
    mount(
        &server,
        "machine-file",
        machine_file_response(&fixture).set_delay(ANSWER_DELAY),
    )
    .await;
    let sdk = LicenseSeat::try_new(config(&server.uri(), &storage, &fixture)).unwrap();

    assert!(sdk.restore_license().await.restored);
    wait_for_requests(&server, "machine-file", 1).await;
    sdk.try_reset().unwrap();

    tokio::time::sleep(ANSWER_DELAY + Duration::from_millis(500)).await;
    assert!(sdk.current_machine_file().is_none());
    assert!(sdk.current_license().is_none());
    assert_eq!(requests_to(&server, "machine-file").await, 1);
}
