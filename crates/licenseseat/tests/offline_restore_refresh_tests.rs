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
//!
//! The same holds when the API is out of reach at the start and comes back
//! while the app is still running, whether the app restores again or the SDK's
//! own recovery check finds the API first. The last section covers that.

#![cfg(feature = "offline")]

mod common;

use common::{
    activation_responder, heartbeat_responder, invalid_validation_responder, validation_responder,
};
use licenseseat::OfflineFallbackMode;
use licenseseat::{Config, Event, EventKind, LicenseSeat, LicenseStatus};
use serde_json::Value;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::broadcast::Receiver;
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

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

// ============================================================================
// The API comes back while the app is still running
// ============================================================================

/// How often the recovery check runs in the tests that turn it on. The default
/// is 30 seconds.
const RECHECK: Duration = Duration::from_millis(100);

/// A mock API the test can take out of service and bring back. While it is
/// out, the license routes and the health check answer `outage`.
struct Api {
    server: MockServer,
    in_service: Arc<AtomicBool>,
}

/// What a route answers: `response` in service, `outage` out of it.
struct InService<R> {
    in_service: Arc<AtomicBool>,
    outage: u16,
    response: R,
}

impl<R: Respond> Respond for InService<R> {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        if self.in_service.load(Ordering::SeqCst) {
            self.response.respond(request)
        } else {
            ResponseTemplate::new(self.outage)
        }
    }
}

impl Api {
    /// An API that is out of service until `come_back`. 503 is what the SDK
    /// treats like a network that is not there, 429 is a rate limit.
    async fn out_of_service(
        outage: u16,
        validate: impl Respond + 'static,
        machine_file: impl Respond + 'static,
    ) -> Self {
        let api = Self {
            server: MockServer::start().await,
            in_service: Arc::new(AtomicBool::new(false)),
        };
        let health = ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "object": "health",
            "status": "healthy",
            "api_version": "2026-01-01",
            "timestamp": "2025-01-01T00:00:00Z"
        }));
        Mock::given(method("GET"))
            .and(path("/health"))
            .respond_with(api.route(outage, health))
            .mount(&api.server)
            .await;
        mount(&api.server, "validate", api.route(outage, validate)).await;
        mount(&api.server, "machine-file", api.route(outage, machine_file)).await;
        api
    }

    fn route<R: Respond>(&self, outage: u16, response: R) -> InService<R> {
        InService {
            in_service: self.in_service.clone(),
            outage,
            response,
        }
    }

    fn come_back(&self) {
        self.in_service.store(true, Ordering::SeqCst);
    }

    fn go_down(&self) {
        self.in_service.store(false, Ordering::SeqCst);
    }

    async fn requests_to(&self, action: &str) -> usize {
        requests_to(&self.server, action).await
    }

    /// Machine-file checkouts sent for `license_key`.
    async fn checkouts_for(&self, license_key: &str) -> usize {
        self.server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.url.path().ends_with("/machine-file"))
            .filter(|request| {
                serde_json::from_slice::<Value>(&request.body).unwrap()["license_key"]
                    == license_key
            })
            .count()
    }
}

/// The start of every test below: the API is out of reach, the restore is not
/// accepted, and with nothing saved there is no signed file to fall back on.
/// Nothing is fetched, as before.
async fn start_while_the_api_is_out_of_reach(sdk: &LicenseSeat, api: &Api) {
    let restore = sdk.restore_license().await;
    assert!(!restore.restored);
    assert!(restore.error.is_some());
    assert!(sdk.current_machine_file().is_none());
    assert_eq!(api.requests_to("machine-file").await, 0);
}

/// The first form of the failure: the app starts with the API out of reach,
/// and restores again once it is back. The second restore was accepted and
/// the file was still not fetched, because the support tasks the failed start
/// had left running were already waiting out their 72 hours.
#[tokio::test]
async fn a_later_restore_fetches_the_file_an_offline_start_could_not() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_no_machine_file(&storage, &fixture).await;

    // No recovery check here: only the app's own second restore brings the
    // license back.
    let api =
        Api::out_of_service(503, validation_responder(), machine_file_response(&fixture)).await;
    let sdk = LicenseSeat::try_new(config(&api.server.uri(), &storage, &fixture)).unwrap();
    start_while_the_api_is_out_of_reach(&sdk, &api).await;

    api.come_back();
    let mut events = sdk.subscribe();
    let restore = sdk.restore_license().await;
    assert!(restore.restored, "{:?}", restore.error);
    assert!(matches!(restore.status, LicenseStatus::Active { .. }));
    wait_for_event(&mut events, EventKind::OfflineAssetsRefreshed).await;
    assert!(sdk.current_machine_file().is_some());

    // One checkout. The seat is neither released nor taken again.
    for _ in 0..3 {
        assert!(sdk.validate().await.unwrap().valid);
        assert!(sdk.restore_license().await.restored);
    }
    tokio::time::sleep(SETTLE).await;
    assert_eq!(api.requests_to("machine-file").await, 1);
    assert_eq!(api.requests_to("activate").await, 0);
    assert_eq!(api.requests_to("deactivate").await, 0);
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

/// The second failure: the app does nothing more after its offline start, and
/// the SDK's own recovery check makes the license active again. No checkout
/// followed for the rest of the run.
#[tokio::test]
async fn the_recovery_check_fetches_the_file_an_offline_start_could_not() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_no_machine_file(&storage, &fixture).await;

    let api =
        Api::out_of_service(503, validation_responder(), machine_file_response(&fixture)).await;
    let mut app = config(&api.server.uri(), &storage, &fixture);
    app.network_recheck_interval = RECHECK;
    let sdk = LicenseSeat::try_new(app).unwrap();
    start_while_the_api_is_out_of_reach(&sdk, &api).await;

    let mut events = sdk.subscribe();
    api.come_back();
    wait_for_event(&mut events, EventKind::OfflineAssetsRefreshed).await;
    assert!(matches!(sdk.status(), LicenseStatus::Active { .. }));
    assert!(sdk.current_machine_file().is_some());

    tokio::time::sleep(SETTLE).await;
    assert_eq!(api.requests_to("machine-file").await, 1);
    assert_eq!(api.requests_to("activate").await, 0);
    assert_eq!(api.requests_to("deactivate").await, 0);
    sdk.stop_background_tasks();
}

/// The app need not restore again. A validation or a heartbeat of its own that
/// the API accepts puts the license back on its grant as well, and the tasks
/// the failed start left running were the only thing that could fetch.
#[tokio::test]
async fn a_validation_or_heartbeat_the_api_accepts_fetches_the_file_too() {
    for way_back in ["validate", "heartbeat"] {
        let fixture = fixture();
        let storage = tempfile::tempdir().unwrap();
        first_launch_saving_no_machine_file(&storage, &fixture).await;

        let api =
            Api::out_of_service(503, validation_responder(), machine_file_response(&fixture)).await;
        mount(
            &api.server,
            "heartbeat",
            api.route(503, heartbeat_responder()),
        )
        .await;
        let sdk = LicenseSeat::try_new(config(&api.server.uri(), &storage, &fixture)).unwrap();
        start_while_the_api_is_out_of_reach(&sdk, &api).await;

        api.come_back();
        let mut events = sdk.subscribe();
        match way_back {
            "validate" => assert!(sdk.validate().await.unwrap().valid),
            _ => drop(sdk.heartbeat().await.unwrap()),
        }
        wait_for_event(&mut events, EventKind::OfflineAssetsRefreshed).await;
        assert!(matches!(sdk.status(), LicenseStatus::Active { .. }));
        assert!(sdk.current_machine_file().is_some());

        tokio::time::sleep(SETTLE).await;
        assert_eq!(api.requests_to("machine-file").await, 1, "after {way_back}");
        assert_eq!(api.requests_to("activate").await, 0);
        assert_eq!(api.requests_to("deactivate").await, 0);
        sdk.stop_background_tasks();
    }
}

/// The app's restores and the recovery check can all find the API in the same
/// moment. Whichever of them is answered first, the file is fetched once.
#[tokio::test]
async fn simultaneous_restores_and_the_recovery_check_fetch_once() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_no_machine_file(&storage, &fixture).await;

    let api =
        Api::out_of_service(503, validation_responder(), machine_file_response(&fixture)).await;
    let mut app = config(&api.server.uri(), &storage, &fixture);
    app.network_recheck_interval = RECHECK;
    let sdk = LicenseSeat::try_new(app).unwrap();
    start_while_the_api_is_out_of_reach(&sdk, &api).await;

    let mut events = sdk.subscribe();
    api.come_back();
    // A restore that the recovery check overtakes may report the license as
    // still pending. What counts is that the license comes back and how many
    // checkouts that takes.
    let _ = tokio::join!(
        sdk.restore_license(),
        sdk.restore_license(),
        sdk.restore_license()
    );
    wait_for_event(&mut events, EventKind::OfflineAssetsRefreshed).await;
    assert!(sdk.restore_license().await.restored);
    assert!(sdk.current_machine_file().is_some());

    tokio::time::sleep(SETTLE).await;
    assert_eq!(api.requests_to("machine-file").await, 1);
    sdk.stop_background_tasks();
}

/// A checkout the API refuses on recovery is one request. Nothing asks again
/// before the next interval: not validating or restoring, and not a second
/// outage that the recovery check gets over.
#[tokio::test]
async fn a_recovery_whose_checkout_is_refused_asks_once() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_no_machine_file(&storage, &fixture).await;

    let api = Api::out_of_service(503, validation_responder(), ResponseTemplate::new(429)).await;
    let mut app = config(&api.server.uri(), &storage, &fixture);
    app.network_recheck_interval = RECHECK;
    let sdk = LicenseSeat::try_new(app).unwrap();
    start_while_the_api_is_out_of_reach(&sdk, &api).await;

    let mut events = sdk.subscribe();
    api.come_back();
    wait_for_event(&mut events, EventKind::MachineFileFetchError).await;
    assert!(matches!(sdk.status(), LicenseStatus::Active { .. }));
    for _ in 0..3 {
        assert!(sdk.validate().await.unwrap().valid);
        assert!(sdk.restore_license().await.restored);
    }

    // A second outage. With nothing saved the license stays on the grant the
    // API gave it, so getting over the outage brings nothing new to fetch for.
    api.go_down();
    assert!(sdk.validate().await.is_err());
    let mut events = sdk.subscribe();
    api.come_back();
    wait_for_event(&mut events, EventKind::ValidationSuccess).await;

    tokio::time::sleep(SETTLE).await;
    assert_eq!(api.requests_to("machine-file").await, 1);
    assert!(sdk.current_machine_file().is_none());
    assert!(matches!(sdk.status(), LicenseStatus::Active { .. }));
    sdk.stop_background_tasks();
}

/// A rate-limited API is reachable and has granted nothing. With
/// `OfflineFallbackMode::Always` it leaves the support tasks running, like an
/// outage, and they must fetch nothing until a restore is accepted.
#[tokio::test]
async fn a_rate_limited_api_is_not_a_recovery() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_no_machine_file(&storage, &fixture).await;

    let api =
        Api::out_of_service(429, validation_responder(), machine_file_response(&fixture)).await;
    let mut app = config(&api.server.uri(), &storage, &fixture);
    app.offline_fallback_mode = OfflineFallbackMode::Always;
    app.network_recheck_interval = RECHECK;
    let sdk = LicenseSeat::try_new(app).unwrap();
    for _ in 0..3 {
        start_while_the_api_is_out_of_reach(&sdk, &api).await;
    }
    assert!(sdk.validate().await.is_err());
    tokio::time::sleep(SETTLE).await;
    assert_eq!(api.requests_to("validate").await, 4);
    assert_eq!(api.requests_to("machine-file").await, 0);
    assert!(!matches!(sdk.status(), LicenseStatus::Active { .. }));

    // The limit lifts and the app restores.
    api.come_back();
    let mut events = sdk.subscribe();
    assert!(sdk.restore_license().await.restored);
    wait_for_event(&mut events, EventKind::OfflineAssetsRefreshed).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(api.requests_to("machine-file").await, 1);
    sdk.stop_background_tasks();
}

#[tokio::test]
async fn a_recovery_the_api_denies_does_not_fetch() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_no_machine_file(&storage, &fixture).await;

    let api = Api::out_of_service(
        503,
        invalid_validation_responder(),
        machine_file_response(&fixture),
    )
    .await;
    let mut app = config(&api.server.uri(), &storage, &fixture);
    app.network_recheck_interval = RECHECK;
    let sdk = LicenseSeat::try_new(app).unwrap();
    start_while_the_api_is_out_of_reach(&sdk, &api).await;

    // The recovery check reaches the API, and the API says no.
    let mut events = sdk.subscribe();
    api.come_back();
    wait_for_event(&mut events, EventKind::ValidationFailed).await;
    assert!(!sdk.restore_license().await.restored);

    tokio::time::sleep(SETTLE).await;
    assert_eq!(api.requests_to("machine-file").await, 0);
    assert!(sdk.current_machine_file().is_none());
    assert!(!matches!(sdk.status(), LicenseStatus::Active { .. }));
    sdk.stop_background_tasks();
}

/// The API is back, and what it answers is not about this license. An answer
/// that does not verify grants nothing, so there is nothing to fetch for.
#[tokio::test]
async fn a_recovery_whose_answer_does_not_verify_does_not_fetch() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_no_machine_file(&storage, &fixture).await;

    let someone_elses = ResponseTemplate::new(200).set_body_json(serde_json::json!({
        "object": "validation_result",
        "valid": true,
        "code": null,
        "message": null,
        "warnings": null,
        "license": {
            "object": "license",
            "key": "SOMEONE-ELSES-LICENSE",
            "status": "active",
            "starts_at": null,
            "expires_at": null,
            "mode": "hardware_locked",
            "plan_key": "pro",
            "seat_limit": 5,
            "active_seats": 1,
            "active_entitlements": [],
            "metadata": null,
            "product": { "slug": fixture["product_slug"], "name": "Test App" }
        },
        "activation": null
    }));
    let api = Api::out_of_service(503, someone_elses, machine_file_response(&fixture)).await;
    let mut app = config(&api.server.uri(), &storage, &fixture);
    app.network_recheck_interval = RECHECK;
    let sdk = LicenseSeat::try_new(app).unwrap();
    start_while_the_api_is_out_of_reach(&sdk, &api).await;

    // The recovery check gets the answer first, then the app's own restore.
    let mut events = sdk.subscribe();
    api.come_back();
    wait_for_event(&mut events, EventKind::ValidationError).await;
    assert!(!sdk.restore_license().await.restored);

    tokio::time::sleep(SETTLE).await;
    assert_eq!(api.requests_to("machine-file").await, 0);
    assert!(sdk.current_machine_file().is_none());
    assert!(!matches!(sdk.status(), LicenseStatus::Active { .. }));
    sdk.stop_background_tasks();
}

#[tokio::test]
async fn an_opted_out_app_does_not_fetch_when_the_api_comes_back() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_no_machine_file(&storage, &fixture).await;

    let api =
        Api::out_of_service(503, validation_responder(), machine_file_response(&fixture)).await;
    let mut opted_out = config(&api.server.uri(), &storage, &fixture);
    opted_out.offline_token_refresh_interval = Duration::ZERO;
    opted_out.network_recheck_interval = RECHECK;
    let sdk = LicenseSeat::try_new(opted_out).unwrap();
    start_while_the_api_is_out_of_reach(&sdk, &api).await;

    // Both ways back: the recovery check first, then the app's own restore.
    let mut events = sdk.subscribe();
    api.come_back();
    wait_for_event(&mut events, EventKind::ValidationSuccess).await;
    assert!(sdk.restore_license().await.restored);
    assert!(matches!(sdk.status(), LicenseStatus::Active { .. }));

    tokio::time::sleep(SETTLE).await;
    assert_eq!(api.requests_to("machine-file").await, 0);
    assert!(sdk.current_machine_file().is_none());
    sdk.stop_background_tasks();
}

/// The compatibility file was issued in 2025 and is usable until 2099.
/// It is still valid, but past the one-day refresh deadline. A successful
/// network recheck should refresh it exactly once, as on an online restart.
#[tokio::test]
async fn recovery_refreshes_an_overdue_but_still_valid_file_once() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_the_machine_file(&storage, &fixture).await;

    let api =
        Api::out_of_service(503, validation_responder(), machine_file_response(&fixture)).await;
    let mut app = config(&api.server.uri(), &storage, &fixture);
    app.network_recheck_interval = RECHECK;
    let sdk = LicenseSeat::try_new(app).unwrap();
    let restore = sdk.restore_license().await;
    assert!(restore.restored, "{:?}", restore.error);
    assert!(matches!(restore.status, LicenseStatus::OfflineValid { .. }));

    let mut events = sdk.subscribe();
    api.come_back();
    wait_for_event(&mut events, EventKind::ValidationSuccess).await;
    assert!(matches!(sdk.status(), LicenseStatus::Active { .. }));
    wait_for_requests(&api.server, "machine-file", 1).await;
    assert!(sdk.restore_license().await.restored);

    tokio::time::sleep(SETTLE).await;
    assert_eq!(api.requests_to("machine-file").await, 1);
    sdk.stop_background_tasks();
}

/// The tasks a failed start left running are stopped by the host before the
/// API comes back. The restore that follows starts new ones, and the file is
/// fetched once, by those.
#[tokio::test]
async fn a_restore_after_the_host_stopped_the_tasks_fetches_once() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_no_machine_file(&storage, &fixture).await;

    let api =
        Api::out_of_service(503, validation_responder(), machine_file_response(&fixture)).await;
    let sdk = LicenseSeat::try_new(config(&api.server.uri(), &storage, &fixture)).unwrap();
    start_while_the_api_is_out_of_reach(&sdk, &api).await;
    sdk.stop_background_tasks();

    api.come_back();
    let mut events = sdk.subscribe();
    assert!(sdk.restore_license().await.restored);
    wait_for_event(&mut events, EventKind::OfflineAssetsRefreshed).await;

    tokio::time::sleep(SETTLE).await;
    assert_eq!(api.requests_to("machine-file").await, 1);
    sdk.stop_background_tasks();
}

#[tokio::test]
async fn stopping_the_tasks_drops_a_recovery_fetch_that_is_still_in_flight() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_no_machine_file(&storage, &fixture).await;

    let api = Api::out_of_service(
        503,
        validation_responder(),
        machine_file_response(&fixture).set_delay(ANSWER_DELAY),
    )
    .await;
    let sdk = LicenseSeat::try_new(config(&api.server.uri(), &storage, &fixture)).unwrap();
    start_while_the_api_is_out_of_reach(&sdk, &api).await;

    api.come_back();
    let mut events = sdk.subscribe();
    assert!(sdk.restore_license().await.restored);
    wait_for_requests(&api.server, "machine-file", 1).await;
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
    assert!(matches!(sdk.status(), LicenseStatus::Active { .. }));
    assert_eq!(api.requests_to("machine-file").await, 1);
}

/// The license changes while the checkout a recovery sent is still out. Its
/// answer belongs to a license that is no longer this installation's, and the
/// new activation fetches for itself.
#[tokio::test]
async fn activating_another_license_drops_a_recovery_fetch_that_is_still_in_flight() {
    const OTHER_LICENSE: &str = "OTHER-FIXTURE-LICENSE";
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();
    first_launch_saving_no_machine_file(&storage, &fixture).await;

    let api = Api::out_of_service(
        503,
        validation_responder(),
        machine_file_response(&fixture).set_delay(ANSWER_DELAY),
    )
    .await;
    mount(&api.server, "activate", activation_responder()).await;
    let sdk = LicenseSeat::try_new(config(&api.server.uri(), &storage, &fixture)).unwrap();
    start_while_the_api_is_out_of_reach(&sdk, &api).await;

    api.come_back();
    assert!(sdk.restore_license().await.restored);
    wait_for_requests(&api.server, "machine-file", 1).await;
    sdk.activate(OTHER_LICENSE).await.unwrap();

    // Past both answers. Each is the fixture's file, signed for the first
    // license: the old checkout may not save it, and the new activation's own
    // checkout refuses it and retries five seconds later.
    wait_for_requests(&api.server, "machine-file", 2).await;
    tokio::time::sleep(ANSWER_DELAY + Duration::from_millis(500)).await;
    assert_eq!(sdk.current_license().unwrap().license_key, OTHER_LICENSE);
    assert!(sdk.current_machine_file().is_none());
    assert_eq!(api.checkouts_for(license_key(&fixture)).await, 1);
    assert_eq!(api.checkouts_for(OTHER_LICENSE).await, 1);
    sdk.stop_background_tasks();
}

/// An outage that follows a new activation is not a restore. The file the
/// activation saved is kept and no second checkout is sent for it.
#[tokio::test]
async fn an_outage_after_a_fresh_activation_fetches_nothing_more() {
    let fixture = fixture();
    let storage = tempfile::tempdir().unwrap();

    let api =
        Api::out_of_service(503, validation_responder(), machine_file_response(&fixture)).await;
    mount(&api.server, "activate", activation_responder()).await;
    api.come_back();
    let mut app = config(&api.server.uri(), &storage, &fixture);
    app.network_recheck_interval = RECHECK;
    let sdk = LicenseSeat::try_new(app).unwrap();
    let mut events = sdk.subscribe();
    sdk.activate(license_key(&fixture)).await.unwrap();
    wait_for_event(&mut events, EventKind::OfflineAssetsRefreshed).await;

    api.go_down();
    assert!(sdk.validate().await.unwrap().offline);
    let mut events = sdk.subscribe();
    api.come_back();
    wait_for_event(&mut events, EventKind::ValidationSuccess).await;
    assert!(matches!(sdk.status(), LicenseStatus::Active { .. }));

    tokio::time::sleep(SETTLE).await;
    assert_eq!(api.requests_to("machine-file").await, 1);
    sdk.stop_background_tasks();
}
