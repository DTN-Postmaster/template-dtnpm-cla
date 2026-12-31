use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use dtnpm_core::security::{Direction, DirectionalKeyStore, KeyEntry, sign_bundle_with_key};
use hardy_async::{TaskPool, async_trait};
use hardy_bpa::cla::{Acceptance, Cla, ClaAddress, ForwardBundleResult, Sink, TransferOutcome};
use hardy_bpa::stream::{Receiver, RecvError, Segment};
use hardy_bpv7::builder::Builder;
use hardy_bpv7::creation_timestamp::CreationTimestamp;
use hardy_bpv7::eid::{Eid, NodeId};
use tokio::sync::{Mutex, Notify, RwLock, mpsc};

use template_dtnpm_cla::{
    ClaConfig, ContactWindow, DEFAULT_MAX_ACTIVE_SESSIONS, Driver, DriverDeps, Error,
    LifecycleState, LoopbackTransport, OperatingMode, PeerEntry, RetryBackoffConfig,
    ScheduleMetadata, SessionCancelController, TemplateCla, Transport, from_cla_address,
    to_cla_address,
};

type TestResult = std::result::Result<(), Box<dyn std::error::Error + Send + Sync>>;

// ── Test doubles ────────────────────────────────────────────────────────────

#[derive(Default)]
struct MockSinkState {
    add_peer_calls: Vec<(ClaAddress, Vec<NodeId>)>,
    remove_peer_calls: Vec<ClaAddress>,
    dispatched: Vec<(Option<NodeId>, Option<ClaAddress>, Bytes)>,
    unregister_calls: usize,
}

#[derive(Clone, Default)]
struct MockSink {
    state: Arc<Mutex<MockSinkState>>,
    dispatch_delay: Option<Duration>,
}

impl MockSink {
    fn new() -> Self {
        Self::default()
    }

    async fn add_peer_count(&self) -> usize {
        self.state.lock().await.add_peer_calls.len()
    }

    async fn remove_peer_count(&self) -> usize {
        self.state.lock().await.remove_peer_calls.len()
    }

    async fn removed_addresses(&self) -> Vec<ClaAddress> {
        self.state.lock().await.remove_peer_calls.clone()
    }

    async fn dispatched_count(&self) -> usize {
        self.state.lock().await.dispatched.len()
    }

    async fn unregister_count(&self) -> usize {
        self.state.lock().await.unregister_calls
    }
}

#[async_trait]
impl Sink for MockSink {
    async fn unregister(&self) {
        self.state.lock().await.unregister_calls += 1;
    }

    async fn dispatch(
        &self,
        peer_node: Option<&NodeId>,
        peer_addr: Option<&ClaAddress>,
        stream: &mut dyn Receiver<Segment>,
    ) -> hardy_bpa::cla::Result<Acceptance> {
        if let Some(delay) = self.dispatch_delay {
            tokio::time::sleep(delay).await;
        }
        let mut buf = Vec::new();
        loop {
            let seg = stream.recv().await.map_err(|e| {
                hardy_bpa::cla::Error::Internal(Box::new(std::io::Error::other(e.to_string())))
            })?;
            match seg {
                Segment::Next(chunk) => buf.extend_from_slice(&chunk),
                Segment::Final(chunk) => {
                    buf.extend_from_slice(&chunk);
                    break;
                }
            }
        }
        self.state.lock().await.dispatched.push((
            peer_node.cloned(),
            peer_addr.cloned(),
            Bytes::from(buf),
        ));
        Ok(Acceptance::Accepted)
    }

    async fn add_peer(
        &self,
        cla_addr: ClaAddress,
        node_ids: &[NodeId],
    ) -> hardy_bpa::cla::Result<bool> {
        self.state
            .lock()
            .await
            .add_peer_calls
            .push((cla_addr, node_ids.to_vec()));
        Ok(true)
    }

    async fn remove_peer(&self, cla_addr: &ClaAddress) -> hardy_bpa::cla::Result<bool> {
        self.state
            .lock()
            .await
            .remove_peer_calls
            .push(cla_addr.clone());
        Ok(true)
    }

    async fn transfer_outcome(
        &self,
        _bundle_id: &hardy_bpv7::bundle::Id,
        _outcome: TransferOutcome,
    ) -> hardy_bpa::cla::Result<()> {
        Ok(())
    }
}

struct CountingTransport {
    connect_calls: AtomicUsize,
    transmit_calls: AtomicUsize,
}

impl CountingTransport {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            connect_calls: AtomicUsize::new(0),
            transmit_calls: AtomicUsize::new(0),
        })
    }

    fn connects(&self) -> usize {
        self.connect_calls.load(Ordering::SeqCst)
    }

    fn transmits(&self) -> usize {
        self.transmit_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl Transport for CountingTransport {
    async fn connect(&self, _target: &str) -> template_dtnpm_cla::Result<()> {
        self.connect_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn transmit(
        &self,
        _target: &str,
        _data: Bytes,
    ) -> template_dtnpm_cla::Result<ForwardBundleResult> {
        self.transmit_calls.fetch_add(1, Ordering::SeqCst);
        Ok(ForwardBundleResult::Sent)
    }
}

struct BlockingTransport {
    entered_tx: Notify,
    entered_count: AtomicUsize,
    delay: Duration,
}

impl BlockingTransport {
    fn new(delay: Duration) -> Arc<Self> {
        Arc::new(Self {
            entered_tx: Notify::new(),
            entered_count: AtomicUsize::new(0),
            delay,
        })
    }

    async fn wait_for_tx_entry(&self) {
        if self.entered_count.load(Ordering::SeqCst) > 0 {
            return;
        }
        self.entered_tx.notified().await;
    }
}

#[async_trait]
impl Transport for BlockingTransport {
    async fn connect(&self, _target: &str) -> template_dtnpm_cla::Result<()> {
        Ok(())
    }

    async fn transmit(
        &self,
        _target: &str,
        _data: Bytes,
    ) -> template_dtnpm_cla::Result<ForwardBundleResult> {
        self.entered_count.fetch_add(1, Ordering::SeqCst);
        self.entered_tx.notify_waiters();
        tokio::time::sleep(self.delay).await;
        Ok(ForwardBundleResult::Sent)
    }
}

struct FlakyTransport {
    failures_before_success: usize,
    connect_calls: AtomicUsize,
    attempt_notify: Notify,
}

impl FlakyTransport {
    fn fail_n_then_succeed(failures: usize) -> Arc<Self> {
        Arc::new(Self {
            failures_before_success: failures,
            connect_calls: AtomicUsize::new(0),
            attempt_notify: Notify::new(),
        })
    }

    fn always_fail() -> Arc<Self> {
        Arc::new(Self {
            failures_before_success: usize::MAX,
            connect_calls: AtomicUsize::new(0),
            attempt_notify: Notify::new(),
        })
    }

    fn connects(&self) -> usize {
        self.connect_calls.load(Ordering::SeqCst)
    }

    async fn wait_for_attempts(&self, min_attempts: usize) {
        while self.connects() < min_attempts {
            self.attempt_notify.notified().await;
        }
    }
}

#[async_trait]
impl Transport for FlakyTransport {
    async fn connect(&self, _target: &str) -> template_dtnpm_cla::Result<()> {
        let prev = self.connect_calls.fetch_add(1, Ordering::SeqCst);
        self.attempt_notify.notify_waiters();
        if prev < self.failures_before_success {
            Err(Error::ConnectionFailed)
        } else {
            Ok(())
        }
    }

    async fn transmit(
        &self,
        _target: &str,
        _data: Bytes,
    ) -> template_dtnpm_cla::Result<ForwardBundleResult> {
        Ok(ForwardBundleResult::Sent)
    }
}

struct StallingStream {
    delay: Duration,
}

#[async_trait]
impl Receiver<Segment> for StallingStream {
    async fn recv(&mut self) -> std::result::Result<Segment, RecvError> {
        tokio::time::sleep(self.delay).await;
        Ok(Segment::Final(Bytes::new()))
    }
}

fn test_bundle_id() -> Result<hardy_bpv7::bundle::Id, Box<dyn std::error::Error + Send + Sync>> {
    Ok(hardy_bpv7::bundle::Id {
        source: "dtn://station-a/app".parse()?,
        timestamp: CreationTimestamp::now(),
        fragment_info: None,
    })
}

fn build_unsigned_and_signed_bundles(
    secret: &[u8],
) -> Result<(Bytes, Bytes), Box<dyn std::error::Error + Send + Sync>> {
    let src_eid: Eid = "dtn://station-b/app".parse()?;
    let dst_eid: Eid = "dtn://station-a/app".parse()?;
    let (bundle, unsigned_vec) = Builder::new(src_eid, dst_eid)
        .with_lifetime(Duration::from_secs(3600))
        .with_payload(b"BPv7 test payload".to_vec().into())
        .build(CreationTimestamp::now())
        .map_err(|e| std::io::Error::other(e.to_string()))?;

    let key = KeyEntry {
        id: "k1".to_string(),
        direction: Direction::Outbound,
        pattern: "dtn://station-a/*".to_string(),
        label: Some("test-key".to_string()),
        secret: secret.to_vec(),
        created_at: "2026-01-01T00:00:00Z".to_string(),
    };
    let signed_vec = sign_bundle_with_key(&bundle, &unsigned_vec, &key, None)?;
    Ok((Bytes::from(unsigned_vec), Bytes::from(signed_vec)))
}

async fn wait_until<F, Fut>(timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if pred().await {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn fast_backoff(max_retries: Option<u32>) -> RetryBackoffConfig {
    RetryBackoffConfig {
        initial_delay: Duration::from_millis(15),
        max_delay: Duration::from_millis(40),
        multiplier: 2.0,
        jitter_ratio: 0.1,
        max_retries,
    }
}

// ── 1. Configuration & Address Roundtrip Tests ──────────────────────────────

#[test]
fn test_cla_config_validation() -> TestResult {
    let mut config = ClaConfig::default();
    assert!(config.enabled);
    assert_eq!(config.schedule.mode, OperatingMode::Continuous);
    assert!(!config.allow_unauthenticated_opt_in);
    assert!(config.validate().is_ok());

    config.max_frame_size = 10;
    assert!(config.validate().is_err());

    config.max_frame_size = 1024;
    config.connect_timeout = Duration::ZERO;
    assert!(config.validate().is_err());

    config.connect_timeout = Duration::from_secs(5);
    config.session_idle_timeout = Duration::ZERO;
    assert!(config.validate().is_err());

    config.session_idle_timeout = Duration::from_secs(60);
    config.backoff.initial_delay = Duration::ZERO;
    assert!(config.validate().is_err());

    config.backoff = RetryBackoffConfig::default();
    config.backoff.multiplier = 0.5;
    assert!(config.validate().is_err());

    config.backoff = RetryBackoffConfig::default();
    config.backoff.jitter_ratio = 0.95;
    assert!(config.validate().is_err());

    config.backoff = RetryBackoffConfig::default();
    config.schedule = ScheduleMetadata {
        mode: OperatingMode::Continuous,
        window: None,
        cron: Some("*/5 * * * *".to_string()),
        window_duration: Some(Duration::from_secs(60)),
    };
    assert!(config.validate().is_err());

    config.schedule = ScheduleMetadata {
        mode: OperatingMode::Scheduled,
        window: None,
        cron: Some("not a cron".to_string()),
        window_duration: Some(Duration::from_secs(60)),
    };
    assert!(config.validate().is_err());

    config.schedule = ScheduleMetadata {
        mode: OperatingMode::Scheduled,
        window: None,
        cron: Some("*/5 * * * *".to_string()),
        window_duration: None,
    };
    assert!(config.validate().is_err());

    config.schedule = ScheduleMetadata {
        mode: OperatingMode::Scheduled,
        window: None,
        cron: Some("*/5 * * * *".to_string()),
        window_duration: Some(Duration::from_secs(60)),
    };
    assert!(config.validate().is_ok());

    let bad_window = ContactWindow {
        start_epoch_ms: 2_000,
        end_epoch_ms: 1_000,
    };
    assert!(bad_window.validate().is_err());
    Ok(())
}

#[test]
fn test_example_toml_config_parses_and_validates() -> TestResult {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/examples/cla_config.example.toml"
    ))?;
    let parsed: ClaConfig = toml::from_str(&raw)?;
    parsed.validate()?;
    assert!(parsed.enabled);
    assert!(!parsed.allow_unauthenticated_opt_in);
    assert!(parsed.peers.contains_key("dtn://remote-node/"));
    Ok(())
}

#[test]
fn test_cla_address_conversion_roundtrip() {
    let target = "127.0.0.1:4556";
    let cla_addr = to_cla_address(target);
    let extracted = from_cla_address(&cla_addr);
    assert_eq!(extracted.as_deref(), Some(target));
}

#[tokio::test]
async fn test_cla_init_parameters() {
    let config = ClaConfig {
        max_frame_size: 32_768,
        ..Default::default()
    };
    let cla = TemplateCla::new(config);
    let init = cla.cla_init();
    assert_eq!(init.max_bundle_size.map(|v| v.get()), Some(32_768));
    assert_eq!(init.lane_count.map(|v| v.get()), Some(1));
}

// ── 2. Dynamic peer_resolver() Resolution ───────────────────────────────────

#[tokio::test]
async fn test_peer_registration_and_dynamic_resolver() -> TestResult {
    let mut config = ClaConfig::default();
    let static_addr: SocketAddr = "127.0.0.1:8888".parse()?;
    config.peers.insert(
        "dtn://station-b/".to_string(),
        PeerEntry::new("dtn://station-b/", static_addr),
    );

    let cla = TemplateCla::new(config);
    let static_id: NodeId = "dtn://station-b/".parse()?;
    let resolved = cla
        .peer_resolver(&static_id)
        .await
        .ok_or("static peer should resolve before registration")?;
    assert_eq!(
        from_cla_address(&resolved).as_deref(),
        Some("127.0.0.1:8888")
    );

    let unknown_id: NodeId = "dtn://unknown/".parse()?;
    assert!(cla.peer_resolver(&unknown_id).await.is_none());

    // Register CLA with BPA sink and dynamically add a new peer
    let sink = MockSink::new();
    cla.on_register(Box::new(sink.clone()), &[], None).await;

    let dynamic_addr: SocketAddr = "127.0.0.1:9999".parse()?;
    cla.register_peer(PeerEntry::new("dtn://station-c/", dynamic_addr))
        .await?;

    let dynamic_id: NodeId = "dtn://station-c/".parse()?;
    let dyn_resolved = cla
        .peer_resolver(&dynamic_id)
        .await
        .ok_or("dynamically registered peer must resolve via peer_resolver")?;
    assert_eq!(
        from_cla_address(&dyn_resolved).as_deref(),
        Some("127.0.0.1:9999")
    );

    // Updating the same peer dynamically updates peer_resolver
    let updated_addr: SocketAddr = "127.0.0.1:10000".parse()?;
    cla.register_peer(PeerEntry::new("dtn://station-c/", updated_addr))
        .await?;
    let updated_resolved = cla
        .peer_resolver(&dynamic_id)
        .await
        .ok_or("updated peer should resolve")?;
    assert_eq!(
        from_cla_address(&updated_resolved).as_deref(),
        Some("127.0.0.1:10000")
    );

    cla.unregister().await;
    Ok(())
}

// ── 3. Dormant Startup & Mid-Window Catch-Up (ADR 0026 §5-§6) ──────────────

#[tokio::test]
async fn test_dormant_startup_when_disabled_and_enable_in_place() -> TestResult {
    let transport = CountingTransport::new();
    let mut config = ClaConfig {
        enabled: false,
        allow_unauthenticated_opt_in: true,
        ..Default::default()
    };
    let peer_addr: SocketAddr = "127.0.0.1:4557".parse()?;
    config.peers.insert(
        "dtn://station-b/".to_string(),
        PeerEntry::new("dtn://station-b/", peer_addr),
    );

    let cla = TemplateCla::new(config).with_transport(transport.clone());
    let sink = MockSink::new();
    cla.on_register(Box::new(sink.clone()), &[], None).await;

    tokio::time::sleep(Duration::from_millis(30)).await;

    let snap_disabled = cla.snapshot().await?;
    assert!(!snap_disabled.enabled);
    assert_eq!(snap_disabled.state, LifecycleState::Disabled);
    let peer_snap = snap_disabled
        .peers
        .get("dtn://station-b/")
        .ok_or("peer slot missing")?;
    assert!(peer_snap.enabled, "peer persisted enabled flag preserved");
    assert_eq!(peer_snap.state, LifecycleState::Disabled);
    assert!(!peer_snap.route_registered);
    assert_eq!(
        transport.connects(),
        0,
        "disabled startup must perform zero dials"
    );
    assert_eq!(
        transport.transmits(),
        0,
        "disabled startup must perform zero transmits"
    );
    assert_eq!(
        sink.add_peer_count().await,
        0,
        "disabled startup must register zero routes"
    );

    // TX returns NoNeighbour and RX is rejected while dormant/disabled
    let mut payload = Bytes::from_static(b"blocked");
    let res = cla
        .forward(
            None,
            &to_cla_address("127.0.0.1:4557"),
            &test_bundle_id()?,
            payload.len() as u64,
            &mut payload,
        )
        .await?;
    assert!(matches!(res, ForwardBundleResult::NoNeighbour));
    assert!(
        matches!(
            cla.deliver_inbound(None, "127.0.0.1:4557", Bytes::from_static(b"rx"))
                .await,
            Err(Error::Inactive(_))
        ),
        "inbound delivery must be rejected when DISABLED"
    );
    assert_eq!(sink.dispatched_count().await, 0);

    // First Enable executes in-place on the exact same Driver and Sink
    cla.enable().await?;
    assert!(
        wait_until(Duration::from_secs(1), || async {
            sink.add_peer_count().await >= 1
        })
        .await,
        "peer route should register after enable"
    );
    let snap_enabled = cla.snapshot().await?;
    assert_eq!(
        snap_enabled.driver_instance_id, snap_disabled.driver_instance_id,
        "enable must reuse the exact same Driver instance in-place"
    );
    assert_eq!(sink.unregister_count().await, 0);
    assert_eq!(snap_enabled.state, LifecycleState::Active);
    assert_eq!(
        snap_enabled.peers.get("dtn://station-b/").map(|p| p.state),
        Some(LifecycleState::Active)
    );
    assert!(transport.connects() >= 1);

    let mut enabled_payload = Bytes::from_static(b"after-enable");
    let fwd = cla
        .forward(
            None,
            &to_cla_address("127.0.0.1:4557"),
            &test_bundle_id()?,
            enabled_payload.len() as u64,
            &mut enabled_payload,
        )
        .await?;
    assert!(matches!(fwd, ForwardBundleResult::Sent));
    assert_eq!(transport.transmits(), 1);

    cla.unregister().await;
    Ok(())
}

#[tokio::test]
async fn test_scheduled_and_oneshot_dormant_outside_window_vs_mid_window_catchup() -> TestResult {
    let now = SystemTime::now();
    let future_window = ContactWindow::from_system_times(
        now + Duration::from_secs(3600),
        now + Duration::from_secs(7200),
    )?;
    let peer_addr: SocketAddr = "127.0.0.1:4558".parse()?;

    // Case A: Scheduled outside window -> IDLE_SCHEDULED dormant, zero dials
    let sched_transport = CountingTransport::new();
    let mut sched_cfg = ClaConfig {
        enabled: true,
        schedule: ScheduleMetadata::scheduled(Some(future_window)),
        ..Default::default()
    };
    sched_cfg.peers.insert(
        "dtn://station-b/".to_string(),
        PeerEntry::new("dtn://station-b/", peer_addr),
    );
    let sched_cla = TemplateCla::new(sched_cfg).with_transport(sched_transport.clone());
    let sched_sink = MockSink::new();
    sched_cla
        .on_register(Box::new(sched_sink.clone()), &[], None)
        .await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    let snap = sched_cla.snapshot().await?;
    assert_eq!(snap.state, LifecycleState::IdleScheduled);
    assert_eq!(sched_transport.connects(), 0);
    assert_eq!(sched_sink.add_peer_count().await, 0);
    sched_cla.unregister().await;

    // Case B: One-shot outside window -> IDLE_MANUAL dormant, zero dials
    let oneshot_transport = CountingTransport::new();
    let mut oneshot_cfg = ClaConfig {
        enabled: true,
        schedule: ScheduleMetadata::one_shot(Some(future_window)),
        ..Default::default()
    };
    oneshot_cfg.peers.insert(
        "dtn://station-b/".to_string(),
        PeerEntry::new("dtn://station-b/", peer_addr),
    );
    let oneshot_cla = TemplateCla::new(oneshot_cfg).with_transport(oneshot_transport.clone());
    let oneshot_sink = MockSink::new();
    oneshot_cla
        .on_register(Box::new(oneshot_sink.clone()), &[], None)
        .await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    let snap = oneshot_cla.snapshot().await?;
    assert_eq!(snap.state, LifecycleState::IdleManual);
    assert_eq!(oneshot_transport.connects(), 0);
    assert_eq!(oneshot_sink.add_peer_count().await, 0);
    oneshot_cla.unregister().await;

    // Case C: Scheduled mid-window catch-up -> ACTIVE immediately for remaining duration,
    // then transitions back to IDLE_SCHEDULED and withdraws peer route on expiry.
    let active_window = ContactWindow::around(
        SystemTime::now(),
        Duration::from_secs(10),
        Duration::from_millis(120),
    )?;
    let catchup_transport = CountingTransport::new();
    let mut catchup_cfg = ClaConfig {
        enabled: true,
        schedule: ScheduleMetadata::scheduled(Some(active_window)),
        ..Default::default()
    };
    catchup_cfg.peers.insert(
        "dtn://station-b/".to_string(),
        PeerEntry::new("dtn://station-b/", peer_addr),
    );
    let catchup_cla = TemplateCla::new(catchup_cfg).with_transport(catchup_transport.clone());
    let catchup_sink = MockSink::new();
    catchup_cla
        .on_register(Box::new(catchup_sink.clone()), &[], None)
        .await;

    assert!(
        wait_until(Duration::from_millis(100), || async {
            catchup_sink.add_peer_count().await >= 1
        })
        .await,
        "mid-window catch-up should immediately dial and register peer"
    );
    let snap_mid = catchup_cla.snapshot().await?;
    assert_eq!(snap_mid.state, LifecycleState::Active);
    assert!(snap_mid.has_active_window);
    assert!(catchup_transport.connects() >= 1);

    // Wait for the remaining window to expire -> returns to IDLE_SCHEDULED and withdraws route
    assert!(
        wait_until(Duration::from_secs(1), || async {
            catchup_cla
                .snapshot()
                .await
                .is_ok_and(|s| s.state == LifecycleState::IdleScheduled)
        })
        .await,
        "scheduled CLA must transition back to IDLE_SCHEDULED once catch-up window expires"
    );
    assert!(catchup_sink.remove_peer_count().await >= 1);
    catchup_cla.unregister().await;

    Ok(())
}

// ── 4. In-Place Disable/Enable/Pause/Resume, Cascading & TX Abort ──────────

#[tokio::test]
async fn test_in_place_disable_enable_and_pause_resume_cascade_and_preserve_peer_disabled()
-> TestResult {
    let mut config = ClaConfig {
        enabled: true,
        allow_unauthenticated_opt_in: true,
        ..Default::default()
    };

    let peer_a_addr: SocketAddr = "127.0.0.1:5001".parse()?;
    let peer_b_addr: SocketAddr = "127.0.0.1:5002".parse()?;
    let peer_c_addr: SocketAddr = "127.0.0.1:5003".parse()?;

    let peer_a = PeerEntry::new("dtn://peer-a/", peer_a_addr);
    let peer_b = PeerEntry::new("dtn://peer-b/", peer_b_addr);
    let mut peer_c = PeerEntry::new("dtn://peer-c/", peer_c_addr);
    peer_c.enabled = false;

    config.peers.insert(peer_a.node_id.clone(), peer_a);
    config.peers.insert(peer_b.node_id.clone(), peer_b);
    config.peers.insert(peer_c.node_id.clone(), peer_c);

    let cla = TemplateCla::new(config);
    let sink = MockSink::new();
    cla.on_register(Box::new(sink.clone()), &[], None).await;

    // Wait for enabled peers A and B to register routes (C must stay Disabled)
    assert!(
        wait_until(Duration::from_secs(1), || async {
            sink.add_peer_count().await == 2
        })
        .await,
        "only the 2 enabled peers should register routes"
    );
    let snap0 = cla.snapshot().await?;
    let initial_driver_id = snap0.driver_instance_id;
    assert_eq!(snap0.state, LifecycleState::Active);
    assert_eq!(snap0.peers["dtn://peer-a/"].state, LifecycleState::Active);
    assert_eq!(snap0.peers["dtn://peer-b/"].state, LifecycleState::Active);
    assert_eq!(snap0.peers["dtn://peer-c/"].state, LifecycleState::Disabled);
    assert!(!snap0.peers["dtn://peer-c/"].enabled);

    // Individually pause peer B: A remains Active, B becomes PausedByUser and withdraws route
    cla.pause_peer("dtn://peer-b/").await?;
    let snap_pb = cla.snapshot().await?;
    assert_eq!(snap_pb.peers["dtn://peer-a/"].state, LifecycleState::Active);
    assert_eq!(
        snap_pb.peers["dtn://peer-b/"].state,
        LifecycleState::PausedByUser
    );
    assert!(
        sink.removed_addresses()
            .await
            .contains(&to_cla_address("127.0.0.1:5002"))
    );

    // TX to paused peer B returns NoNeighbour, while TX to active peer A succeeds
    let mut buf_b = Bytes::from_static(b"to-b");
    let res_b = cla
        .forward(
            None,
            &to_cla_address("127.0.0.1:5002"),
            &test_bundle_id()?,
            buf_b.len() as u64,
            &mut buf_b,
        )
        .await?;
    assert!(matches!(res_b, ForwardBundleResult::NoNeighbour));

    let mut buf_a = Bytes::from_static(b"to-a");
    let res_a = cla
        .forward(
            None,
            &to_cla_address("127.0.0.1:5001"),
            &test_bundle_id()?,
            buf_a.len() as u64,
            &mut buf_a,
        )
        .await?;
    assert!(matches!(res_a, ForwardBundleResult::Sent));

    // Pause CLA -> cascades to all enabled peers, preserves peer C as Disabled, withdraws A route
    cla.pause().await?;
    let snap_paused = cla.snapshot().await?;
    assert_eq!(snap_paused.driver_instance_id, initial_driver_id);
    assert_eq!(sink.unregister_count().await, 0);
    assert_eq!(snap_paused.state, LifecycleState::PausedByUser);
    assert_eq!(
        snap_paused.peers["dtn://peer-a/"].state,
        LifecycleState::PausedByUser
    );
    assert_eq!(
        snap_paused.peers["dtn://peer-b/"].state,
        LifecycleState::PausedByUser
    );
    assert_eq!(
        snap_paused.peers["dtn://peer-c/"].state,
        LifecycleState::Disabled
    );
    assert!(
        sink.removed_addresses()
            .await
            .contains(&to_cla_address("127.0.0.1:5001"))
    );

    // Inbound rejected while PAUSED_BY_USER
    assert!(matches!(
        cla.deliver_inbound(None, "127.0.0.1:5001", Bytes::from_static(b"rx"))
            .await,
        Err(Error::Inactive(_))
    ));

    // Resume CLA -> uniformly clears PAUSED_BY_USER on CLA and BOTH A and B (ADR 0026 §4),
    // while keeping individually disabled peer C Disabled!
    cla.resume().await?;
    assert!(
        wait_until(Duration::from_secs(1), || async {
            cla.snapshot().await.is_ok_and(|s| {
                s.peers["dtn://peer-a/"].route_registered
                    && s.peers["dtn://peer-b/"].route_registered
            })
        })
        .await
    );
    let snap_resumed = cla.snapshot().await?;
    assert_eq!(snap_resumed.driver_instance_id, initial_driver_id);
    assert_eq!(sink.unregister_count().await, 0);
    assert_eq!(snap_resumed.state, LifecycleState::Active);
    assert_eq!(
        snap_resumed.peers["dtn://peer-a/"].state,
        LifecycleState::Active
    );
    assert_eq!(
        snap_resumed.peers["dtn://peer-b/"].state,
        LifecycleState::Active
    );
    assert_eq!(
        snap_resumed.peers["dtn://peer-c/"].state,
        LifecycleState::Disabled
    );
    assert!(!snap_resumed.peers["dtn://peer-c/"].enabled);

    // Disable CLA -> cascades to all peers, withdraws routes, rejects pause/resume while disabled
    cla.disable().await?;
    let snap_dis = cla.snapshot().await?;
    assert_eq!(snap_dis.driver_instance_id, initial_driver_id);
    assert_eq!(sink.unregister_count().await, 0);
    assert_eq!(snap_dis.state, LifecycleState::Disabled);
    assert!(snap_dis.peers["dtn://peer-a/"].enabled);
    assert!(snap_dis.peers["dtn://peer-b/"].enabled);
    assert!(!snap_dis.peers["dtn://peer-c/"].enabled);
    assert!(matches!(cla.pause().await, Err(Error::Inactive(_))));
    assert!(matches!(cla.resume().await, Err(Error::Inactive(_))));

    // Enable CLA -> reuses same Driver & Sink, activates A & B only, keeps C Disabled
    cla.enable().await?;
    let snap_en = cla.snapshot().await?;
    assert_eq!(snap_en.driver_instance_id, initial_driver_id);
    assert_eq!(sink.unregister_count().await, 0);
    assert_eq!(snap_en.state, LifecycleState::Active);
    assert_eq!(snap_en.peers["dtn://peer-a/"].state, LifecycleState::Active);
    assert_eq!(snap_en.peers["dtn://peer-b/"].state, LifecycleState::Active);
    assert_eq!(
        snap_en.peers["dtn://peer-c/"].state,
        LifecycleState::Disabled
    );

    // Peer-level disable / enable / pause / resume / abort controls
    cla.disable_peer("dtn://peer-a/").await?;
    let snap_da = cla.snapshot().await?;
    assert_eq!(
        snap_da.peers["dtn://peer-a/"].state,
        LifecycleState::Disabled
    );
    assert!(!snap_da.peers["dtn://peer-a/"].enabled);

    cla.enable_peer("dtn://peer-a/").await?;
    let snap_ea = cla.snapshot().await?;
    assert_eq!(snap_ea.peers["dtn://peer-a/"].state, LifecycleState::Active);
    assert!(snap_ea.peers["dtn://peer-a/"].enabled);
    assert_eq!(
        snap_ea.peers["dtn://peer-c/"].state,
        LifecycleState::Disabled
    );

    cla.pause_peer("dtn://peer-a/").await?;
    assert_eq!(
        cla.snapshot().await?.peers["dtn://peer-a/"].state,
        LifecycleState::PausedByUser
    );
    cla.resume_peer("dtn://peer-a/").await?;
    assert_eq!(
        cla.snapshot().await?.peers["dtn://peer-a/"].state,
        LifecycleState::Active
    );

    assert!(
        wait_until(Duration::from_secs(1), || async {
            cla.snapshot()
                .await
                .is_ok_and(|s| s.peers["dtn://peer-a/"].route_registered)
        })
        .await
    );
    cla.abort_peer("dtn://peer-a/").await?;
    let snap_ab = cla.snapshot().await?;
    assert!(!snap_ab.peers["dtn://peer-a/"].route_registered);
    assert_eq!(snap_ab.state, LifecycleState::Active);

    cla.unregister().await;
    assert_eq!(sink.unregister_count().await, 1);
    Ok(())
}

#[tokio::test]
async fn test_inflight_tx_aborted_immediately_on_pause_disable_and_abort() -> TestResult {
    let blocking = BlockingTransport::new(Duration::from_secs(10));
    let mut config = ClaConfig {
        connect_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let peer_addr: SocketAddr = "127.0.0.1:5100".parse()?;
    config.peers.insert(
        "dtn://peer-a/".to_string(),
        PeerEntry::new("dtn://peer-a/", peer_addr),
    );

    let cla = TemplateCla::new(config).with_transport(blocking.clone());
    let sink = MockSink::new();
    cla.on_register(Box::new(sink.clone()), &[], None).await;

    // 1. Abort in-flight TX via Pause
    let cla_tx = cla.clone();
    let tx_task = tokio::spawn(async move {
        let mut payload = Bytes::from_static(b"inflight-pause");
        let id = test_bundle_id().map_err(|e| e.to_string())?;
        cla_tx
            .forward(
                None,
                &to_cla_address("127.0.0.1:5100"),
                &id,
                payload.len() as u64,
                &mut payload,
            )
            .await
            .map_err(|e| e.to_string())
    });

    blocking.wait_for_tx_entry().await;
    let started = tokio::time::Instant::now();
    cla.pause().await?;
    let tx_err = tx_task.await?;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "in-flight TX must abort immediately without waiting for connect_timeout"
    );
    let err_msg = tx_err.err().ok_or("expected aborted TX error")?;
    assert!(
        err_msg.contains("aborted"),
        "expected aborted error, got: {err_msg}"
    );

    // Resume and verify Abort also immediately cancels in-flight TX
    cla.resume().await?;
    blocking.entered_count.store(0, Ordering::SeqCst);
    let cla_tx2 = cla.clone();
    let tx_task2 = tokio::spawn(async move {
        let mut payload = Bytes::from_static(b"inflight-abort");
        let id = test_bundle_id().map_err(|e| e.to_string())?;
        cla_tx2
            .forward(
                None,
                &to_cla_address("127.0.0.1:5100"),
                &id,
                payload.len() as u64,
                &mut payload,
            )
            .await
            .map_err(|e| e.to_string())
    });

    blocking.wait_for_tx_entry().await;
    cla.abort().await?;
    let tx_err2 = tx_task2.await?;
    let err_msg2 = tx_err2
        .err()
        .ok_or("expected aborted TX error on abort()")?;
    assert!(err_msg2.contains("aborted"), "got: {err_msg2}");

    // Verify Disable also immediately cancels in-flight TX
    blocking.entered_count.store(0, Ordering::SeqCst);
    let cla_tx3 = cla.clone();
    let tx_task3 = tokio::spawn(async move {
        let mut payload = Bytes::from_static(b"inflight-disable");
        let id = test_bundle_id().map_err(|e| e.to_string())?;
        cla_tx3
            .forward(
                None,
                &to_cla_address("127.0.0.1:5100"),
                &id,
                payload.len() as u64,
                &mut payload,
            )
            .await
            .map_err(|e| e.to_string())
    });

    blocking.wait_for_tx_entry().await;
    cla.disable().await?;
    let tx_err3 = tx_task3.await?;
    let err_msg3 = tx_err3
        .err()
        .ok_or("expected aborted TX error on disable()")?;
    assert!(err_msg3.contains("aborted"), "got: {err_msg3}");

    cla.unregister().await;
    Ok(())
}

// ── 5. Timeouts (ADR 0002) ──────────────────────────────────────────────────

#[tokio::test]
async fn test_send_bundle_and_forward_timeout_return_error_timeout() -> TestResult {
    let slow_transport = BlockingTransport::new(Duration::from_secs(5));
    let config = ClaConfig {
        connect_timeout: Duration::from_millis(50),
        ..Default::default()
    };

    // Direct Driver::send_bundle() timeout -> Error::Timeout
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let mut driver = Driver::new(DriverDeps {
        config: config.clone(),
        sink: Arc::new(MockSink::new()),
        tasks: Arc::new(TaskPool::new()),
        peers: Arc::new(RwLock::new(HashMap::new())),
        transport: slow_transport.clone(),
        keystore: Arc::new(DirectionalKeyStore::empty()),
        cancel_ctrl: Arc::new(SessionCancelController::new()),
        cmd_rx,
    });
    let direct_res = driver
        .send_bundle("127.0.0.1:5200", Bytes::from_static(b"slow-frame"))
        .await;
    assert!(
        matches!(direct_res, Err(Error::Timeout)),
        "expected Error::Timeout from Driver::send_bundle"
    );

    // TemplateCla::forward() timeout -> ClaError wrapping Error::Timeout
    let cla = TemplateCla::new(config).with_transport(slow_transport);
    cla.on_register(Box::new(MockSink::new()), &[], None).await;

    let mut payload = Bytes::from_static(b"slow-forward");
    let fwd_res = cla
        .forward(
            None,
            &to_cla_address("127.0.0.1:5200"),
            &test_bundle_id()?,
            payload.len() as u64,
            &mut payload,
        )
        .await;
    let err = fwd_res
        .err()
        .ok_or("expected timeout error from forward()")?;
    assert!(
        err.to_string().contains("timed out"),
        "expected timeout error, got: {err}"
    );

    // Stalling stream also triggers Error::Timeout in TemplateCla::forward()
    let mut stalling = StallingStream {
        delay: Duration::from_secs(5),
    };
    let stream_res = cla
        .forward(
            None,
            &to_cla_address("127.0.0.1:5200"),
            &test_bundle_id()?,
            16,
            &mut stalling,
        )
        .await;
    let stream_err = stream_res
        .err()
        .ok_or("expected timeout error on stalling stream")?;
    assert!(
        stream_err.to_string().contains("timed out"),
        "expected timeout error on stalling stream, got: {stream_err}"
    );

    cla.unregister().await;
    Ok(())
}

// ── 6. BPSec Strict Enforcement & Explicit Unauthenticated Opt-In ──────────

#[tokio::test]
async fn test_inbound_bpsec_strict_default_and_unauthenticated_opt_in() -> TestResult {
    let secret = b"test_ham_bpsec_key_0000000000001";
    let (unsigned_bundle, signed_bundle) = build_unsigned_and_signed_bundles(secret)?;

    // Configure strict keystore with inbound key for dtn://station-b/*
    let keystore = Arc::new(DirectionalKeyStore::empty());
    keystore.add_key(
        Direction::Inbound,
        "dtn://station-b/*".to_string(),
        secret.to_vec(),
        Some("Station B".to_string()),
    )?;
    keystore.set_policy(dtnpm_core::security::VerifyPolicy::Strict)?;

    // Default config: allow_unauthenticated_opt_in = false (strict!)
    let strict_cla = TemplateCla::new(ClaConfig::default()).with_keystore(keystore.clone());
    let strict_sink = MockSink::new();
    strict_cla
        .on_register(Box::new(strict_sink.clone()), &[], None)
        .await;

    // Unsigned bundle is REJECTED under strict default
    let unsigned_res = strict_cla
        .deliver_inbound(None, "127.0.0.1:5300", unsigned_bundle.clone())
        .await;
    assert!(
        matches!(unsigned_res, Err(Error::Unauthenticated(_))),
        "unsigned inbound bundle must be rejected by default, got: {unsigned_res:?}"
    );
    assert_eq!(strict_sink.dispatched_count().await, 0);

    // Tampered signed bundle is REJECTED under strict default
    let mut tampered = signed_bundle.to_vec();
    if let Some(pos) = tampered.windows(4).position(|w| w == b"BPv7") {
        tampered[pos] ^= 0xFF;
    }
    let tampered_res = strict_cla
        .deliver_inbound(None, "127.0.0.1:5300", Bytes::from(tampered))
        .await;
    assert!(
        matches!(tampered_res, Err(Error::Unauthenticated(_))),
        "tampered signed bundle must be rejected"
    );
    assert_eq!(strict_sink.dispatched_count().await, 0);

    // Validly signed bundle is ACCEPTED and dispatched to BPA sink
    let src_node: NodeId = "dtn://station-b/".parse()?;
    strict_cla
        .deliver_inbound(Some(src_node), "127.0.0.1:5300", signed_bundle)
        .await?;
    assert_eq!(strict_sink.dispatched_count().await, 1);

    strict_cla.unregister().await;

    // Opt-in config: allow_unauthenticated_opt_in = true -> unsigned bundle is ACCEPTED
    let opt_in_cfg = ClaConfig {
        allow_unauthenticated_opt_in: true,
        ..Default::default()
    };
    let opt_in_cla = TemplateCla::new(opt_in_cfg);
    let opt_in_sink = MockSink::new();
    opt_in_cla
        .on_register(Box::new(opt_in_sink.clone()), &[], None)
        .await;

    opt_in_cla
        .deliver_inbound(None, "127.0.0.1:5301", unsigned_bundle)
        .await?;
    assert_eq!(opt_in_sink.dispatched_count().await, 1);

    opt_in_cla.unregister().await;
    Ok(())
}

// ── 7. ExponentialBackoff Retry, Reset, max_retries & Window Expiry ────────

#[tokio::test]
async fn test_exponential_backoff_retries_and_resets_on_connect() -> TestResult {
    let flaky = FlakyTransport::fail_n_then_succeed(2);
    let peer_addr: SocketAddr = "127.0.0.1:5400".parse()?;
    let config = ClaConfig {
        enabled: true,
        schedule: ScheduleMetadata::one_shot(None), // Start dormant so we control exact dial timing
        backoff: fast_backoff(Some(5)),
        ..Default::default()
    };

    let cla = TemplateCla::new(config).with_transport(flaky.clone());
    let sink = MockSink::new();
    cla.on_register(Box::new(sink.clone()), &[], None).await;
    cla.register_peer(PeerEntry::new("dtn://peer-flaky/", peer_addr))
        .await?;
    assert_eq!(
        flaky.connects(),
        0,
        "dormant one-shot peer must not dial yet"
    );

    // Open a manual window and explicitly dial peer: fails twice, succeeds on 3rd attempt
    cla.open_peer_window("dtn://peer-flaky/", Duration::from_secs(5))
        .await?;
    assert!(
        wait_until(Duration::from_secs(2), || async {
            sink.add_peer_count().await >= 1
        })
        .await,
        "peer should connect after 2 failures and register route"
    );

    let snap = cla.snapshot().await?;
    assert!(flaky.connects() >= 3);
    assert_eq!(
        snap.peers["dtn://peer-flaky/"].backoff_attempts, 0,
        "backoff attempt counter must reset to 0 after successful connect"
    );

    cla.unregister().await;
    Ok(())
}

#[tokio::test]
async fn test_exponential_backoff_max_retries_exhausted() -> TestResult {
    let failing = FlakyTransport::always_fail();
    let peer_addr: SocketAddr = "127.0.0.1:5401".parse()?;

    // Direct transport-level backoff hits RetriesExhausted after 1 initial + 3 retries
    let (_cmd_tx, cmd_rx) = mpsc::channel(4);
    let direct_driver = Driver::new(DriverDeps {
        config: ClaConfig {
            backoff: fast_backoff(Some(3)),
            ..Default::default()
        },
        sink: Arc::new(MockSink::new()),
        tasks: Arc::new(TaskPool::new()),
        peers: Arc::new(RwLock::new(HashMap::new())),
        transport: failing.clone(),
        keystore: Arc::new(DirectionalKeyStore::empty()),
        cancel_ctrl: Arc::new(SessionCancelController::new()),
        cmd_rx,
    });

    let err = direct_driver
        .connect_transport_with_backoff("127.0.0.1:5401", None)
        .await;
    assert!(
        matches!(err, Err(Error::RetriesExhausted { attempts: 3 })),
        "expected RetriesExhausted(3), got: {err:?}"
    );
    assert_eq!(
        failing.connects(),
        4,
        "1 initial try + 3 retries = 4 attempts"
    );

    // Per-peer max_retries override through TemplateCla::connect_peer
    let failing_peer = FlakyTransport::always_fail();
    let cla = TemplateCla::new(ClaConfig {
        enabled: true,
        backoff: fast_backoff(None),
        ..Default::default()
    })
    .with_transport(failing_peer);
    cla.on_register(Box::new(MockSink::new()), &[], None).await;

    let mut override_peer = PeerEntry::new("dtn://peer-override/", peer_addr);
    override_peer.max_retries = Some(2);
    override_peer.enabled = false;
    cla.register_peer(override_peer).await?;
    cla.enable_peer("dtn://peer-override/").await?;
    let peer_err = cla.connect_peer("dtn://peer-override/").await;
    assert!(
        matches!(peer_err, Err(Error::RetriesExhausted { attempts: 2 })),
        "expected RetriesExhausted(2) from connect_peer, got: {peer_err:?}"
    );

    cla.unregister().await;
    Ok(())
}

#[tokio::test]
async fn test_exponential_backoff_resets_on_pause_and_disable() -> TestResult {
    let failing = FlakyTransport::always_fail();
    let peer_addr: SocketAddr = "127.0.0.1:5402".parse()?;
    let mut config = ClaConfig {
        enabled: true,
        backoff: RetryBackoffConfig {
            initial_delay: Duration::from_millis(25),
            max_delay: Duration::from_millis(100),
            multiplier: 2.0,
            jitter_ratio: 0.0,
            max_retries: None,
        },
        ..Default::default()
    };
    config.peers.insert(
        "dtn://peer-reset/".to_string(),
        PeerEntry::new("dtn://peer-reset/", peer_addr),
    );

    let cla = TemplateCla::new(config).with_transport(failing.clone());
    cla.on_register(Box::new(MockSink::new()), &[], None).await;

    // Wait until at least 2 failed attempts are recorded in backoff
    failing.wait_for_attempts(2).await;
    assert!(
        wait_until(Duration::from_secs(1), || async {
            cla.snapshot()
                .await
                .is_ok_and(|s| s.peers["dtn://peer-reset/"].backoff_attempts >= 2)
        })
        .await,
        "backoff attempts should advance on consecutive failures"
    );

    // Pause MUST cancel retries and reset backoff attempts to 0
    cla.pause().await?;
    let snap_paused = cla.snapshot().await?;
    assert_eq!(
        snap_paused.peers["dtn://peer-reset/"].backoff_attempts, 0,
        "backoff must reset to 0 on Pause"
    );

    // Resume -> retries restart from attempt 0 and advance again
    cla.resume().await?;
    assert!(
        wait_until(Duration::from_secs(1), || async {
            cla.snapshot()
                .await
                .is_ok_and(|s| s.peers["dtn://peer-reset/"].backoff_attempts >= 1)
        })
        .await,
        "backoff attempts should advance again after Resume"
    );

    // Disable MUST cancel retries and reset backoff attempts to 0
    cla.disable().await?;
    let snap_disabled = cla.snapshot().await?;
    assert_eq!(
        snap_disabled.peers["dtn://peer-reset/"].backoff_attempts, 0,
        "backoff must reset to 0 on Disable"
    );

    let connects_at_disable = failing.connects();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        failing.connects(),
        connects_at_disable,
        "no dial attempts may occur while disabled"
    );

    cla.unregister().await;
    Ok(())
}

#[tokio::test]
async fn test_exponential_backoff_stops_unconditionally_on_window_expiry() -> TestResult {
    let failing = FlakyTransport::always_fail();
    let peer_addr: SocketAddr = "127.0.0.1:5403".parse()?;
    let mut config = ClaConfig {
        enabled: true,
        schedule: ScheduleMetadata::scheduled(None),
        backoff: RetryBackoffConfig {
            initial_delay: Duration::from_millis(15),
            max_delay: Duration::from_millis(30),
            multiplier: 2.0,
            jitter_ratio: 0.0,
            max_retries: None,
        },
        ..Default::default()
    };
    config.peers.insert(
        "dtn://peer-win/".to_string(),
        PeerEntry::new("dtn://peer-win/", peer_addr),
    );

    let cla = TemplateCla::new(config).with_transport(failing.clone());
    cla.on_register(Box::new(MockSink::new()), &[], None).await;

    // Dormant initially: zero dials
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(failing.connects(), 0);

    // Open a short bounded window (100ms): dials start, fail with backoff, and stop unconditionally at expiry
    cla.open_window(Duration::from_millis(100)).await?;
    failing.wait_for_attempts(1).await;

    // Wait for window expiry to return CLA to IDLE_SCHEDULED
    assert!(
        wait_until(Duration::from_secs(1), || async {
            cla.snapshot()
                .await
                .is_ok_and(|s| s.state == LifecycleState::IdleScheduled)
        })
        .await,
        "CLA must return to IDLE_SCHEDULED when contact window expires"
    );

    let connects_after_expiry = failing.connects();
    assert!(connects_after_expiry >= 1);

    // Verify ZERO additional dial attempts occur after window expiry
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        failing.connects(),
        connects_after_expiry,
        "retries MUST stop unconditionally when contact window expires"
    );

    // Direct connect_transport_with_backoff also returns Error::WindowExpired
    let (_cmd_tx, cmd_rx) = mpsc::channel(4);
    let direct = Driver::new(DriverDeps {
        config: ClaConfig {
            backoff: fast_backoff(None),
            ..Default::default()
        },
        sink: Arc::new(MockSink::new()),
        tasks: Arc::new(TaskPool::new()),
        peers: Arc::new(RwLock::new(HashMap::new())),
        transport: failing,
        keystore: Arc::new(DirectionalKeyStore::empty()),
        cancel_ctrl: Arc::new(SessionCancelController::new()),
        cmd_rx,
    });
    let res = direct
        .connect_transport_with_backoff(
            "127.0.0.1:5403",
            Some(tokio::time::Instant::now() + Duration::from_millis(45)),
        )
        .await;
    assert!(
        matches!(res, Err(Error::WindowExpired)),
        "expected Error::WindowExpired, got: {res:?}"
    );

    cla.unregister().await;
    Ok(())
}

#[tokio::test]
async fn test_direct_driver_deliver_inbound_guards_silent_states() -> TestResult {
    let (_cmd_tx, cmd_rx) = mpsc::channel(4);
    let sink = Arc::new(MockSink::new());
    let mut driver = Driver::new(DriverDeps {
        config: ClaConfig {
            enabled: true,
            allow_unauthenticated_opt_in: true,
            ..Default::default()
        },
        sink: sink.clone(),
        tasks: Arc::new(TaskPool::new()),
        peers: Arc::new(RwLock::new(HashMap::new())),
        transport: Arc::new(LoopbackTransport),
        keystore: Arc::new(DirectionalKeyStore::empty()),
        cancel_ctrl: Arc::new(SessionCancelController::new()),
        cmd_rx,
    });

    // Active -> accepted
    driver
        .deliver_inbound(None, "127.0.0.1:5500", Bytes::from_static(b"ok"))
        .await?;
    assert_eq!(sink.dispatched_count().await, 1);

    // Paused -> rejected
    driver.apply_pause().await?;
    assert!(matches!(
        driver
            .deliver_inbound(None, "127.0.0.1:5500", Bytes::from_static(b"blocked"))
            .await,
        Err(Error::Inactive(_))
    ));
    assert_eq!(sink.dispatched_count().await, 1);

    // Disabled -> rejected
    driver.apply_disable().await?;
    assert!(matches!(
        driver
            .deliver_inbound(None, "127.0.0.1:5500", Bytes::from_static(b"blocked"))
            .await,
        Err(Error::Inactive(_))
    ));
    assert_eq!(sink.dispatched_count().await, 1);

    // Re-enabled -> accepted again
    driver.apply_enable(SystemTime::now()).await?;
    driver
        .deliver_inbound(None, "127.0.0.1:5500", Bytes::from_static(b"ok2"))
        .await?;
    assert_eq!(sink.dispatched_count().await, 2);

    Ok(())
}

// ── 8. ADR-Auditor Regression Tests ─────────────────────────────────────────

#[tokio::test]
async fn test_resume_cla_does_not_orphan_already_active_peer_tx_token() -> TestResult {
    let blocking = BlockingTransport::new(Duration::from_secs(10));
    let mut config = ClaConfig {
        connect_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let peer_a_addr: SocketAddr = "127.0.0.1:5601".parse()?;
    let peer_b_addr: SocketAddr = "127.0.0.1:5602".parse()?;
    config.peers.insert(
        "dtn://peer-a/".to_string(),
        PeerEntry::new("dtn://peer-a/", peer_a_addr),
    );
    config.peers.insert(
        "dtn://peer-b/".to_string(),
        PeerEntry::new("dtn://peer-b/", peer_b_addr),
    );

    let cla = TemplateCla::new(config).with_transport(blocking.clone());
    cla.on_register(Box::new(MockSink::new()), &[], None).await;

    // Pause peer B while peer A remains active and starts an in-flight TX
    cla.pause_peer("dtn://peer-b/").await?;

    let cla_tx = cla.clone();
    let tx_task = tokio::spawn(async move {
        let mut payload = Bytes::from_static(b"peer-a-inflight");
        let id = test_bundle_id().map_err(|e| e.to_string())?;
        cla_tx
            .forward(
                None,
                &to_cla_address("127.0.0.1:5601"),
                &id,
                payload.len() as u64,
                &mut payload,
            )
            .await
            .map_err(|e| e.to_string())
    });

    blocking.wait_for_tx_entry().await;

    // Resume CLA (unpauses B while A is already Active) — MUST NOT orphan A's live TX token!
    cla.resume().await?;

    // Now pause_peer(A) must immediately cancel A's in-flight TX
    let started = tokio::time::Instant::now();
    cla.pause_peer("dtn://peer-a/").await?;
    let tx_res = tx_task.await?;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "pause_peer(A) after cla.resume() must still immediately abort A's in-flight TX"
    );
    let err_msg = tx_res.err().ok_or("expected aborted error on peer A")?;
    assert!(err_msg.contains("aborted"), "got: {err_msg}");

    // Repeat with idempotent enable() and disable_peer(A)
    cla.resume_peer("dtn://peer-a/").await?;
    blocking.entered_count.store(0, Ordering::SeqCst);
    let cla_tx2 = cla.clone();
    let tx_task2 = tokio::spawn(async move {
        let mut payload = Bytes::from_static(b"peer-a-inflight-2");
        let id = test_bundle_id().map_err(|e| e.to_string())?;
        cla_tx2
            .forward(
                None,
                &to_cla_address("127.0.0.1:5601"),
                &id,
                payload.len() as u64,
                &mut payload,
            )
            .await
            .map_err(|e| e.to_string())
    });

    blocking.wait_for_tx_entry().await;
    cla.enable().await?;

    let started2 = tokio::time::Instant::now();
    cla.disable_peer("dtn://peer-a/").await?;
    let tx_res2 = tx_task2.await?;
    assert!(
        started2.elapsed() < Duration::from_secs(1),
        "disable_peer(A) after idempotent cla.enable() must abort A's in-flight TX"
    );
    let err_msg2 = tx_res2
        .err()
        .ok_or("expected aborted error on disable_peer")?;
    assert!(err_msg2.contains("aborted"), "got: {err_msg2}");

    cla.unregister().await;
    Ok(())
}

#[tokio::test]
async fn test_repeated_open_window_does_not_leak_duplicate_dial_tasks() -> TestResult {
    let failing = FlakyTransport::always_fail();
    let peer_addr: SocketAddr = "127.0.0.1:5603".parse()?;
    let mut config = ClaConfig {
        enabled: true,
        schedule: ScheduleMetadata::one_shot(None),
        backoff: RetryBackoffConfig {
            initial_delay: Duration::from_millis(15),
            max_delay: Duration::from_millis(30),
            multiplier: 2.0,
            jitter_ratio: 0.0,
            max_retries: None,
        },
        ..Default::default()
    };
    config.peers.insert(
        "dtn://peer-reopen/".to_string(),
        PeerEntry::new("dtn://peer-reopen/", peer_addr),
    );

    let cla = TemplateCla::new(config).with_transport(failing.clone());
    cla.on_register(Box::new(MockSink::new()), &[], None).await;

    // Open peer window twice in quick succession, then pause_peer -> ZERO dials may leak afterward
    cla.open_peer_window("dtn://peer-reopen/", Duration::from_secs(5))
        .await?;
    failing.wait_for_attempts(1).await;
    cla.open_peer_window("dtn://peer-reopen/", Duration::from_secs(5))
        .await?;
    tokio::time::sleep(Duration::from_millis(30)).await;

    cla.pause_peer("dtn://peer-reopen/").await?;
    // Allow any in-progress async step to wind down cleanly
    tokio::time::sleep(Duration::from_millis(20)).await;
    let count_after_pause = failing.connects();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        failing.connects(),
        count_after_pause,
        "repeated open_peer_window must not leak orphaned dial tasks past pause_peer"
    );

    // Resume and open CLA window twice, then wait for window expiry -> ZERO dials may leak
    cla.resume_peer("dtn://peer-reopen/").await?;
    cla.open_window(Duration::from_millis(200)).await?;
    cla.open_window(Duration::from_millis(80)).await?;
    assert!(
        wait_until(Duration::from_secs(1), || async {
            cla.snapshot()
                .await
                .is_ok_and(|s| s.state == LifecycleState::IdleManual)
        })
        .await,
        "tightened open_window must expire and return to IdleManual"
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
    let count_after_expiry = failing.connects();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        failing.connects(),
        count_after_expiry,
        "repeated open_window must not leak orphaned dial tasks past expiry"
    );

    cla.unregister().await;
    Ok(())
}

#[test]
fn test_cron_scheduled_mid_window_catchup_and_dormancy() -> TestResult {
    // 2026-03-27 08:00:00 UTC is a Friday (dow = 5)
    let fri_0800 = std::time::UNIX_EPOCH + Duration::from_secs(1_774_598_400);
    // 2026-03-28 00:02:00 UTC is Saturday 00:02 UTC (2 min after midnight)
    let sat_0002 = std::time::UNIX_EPOCH + Duration::from_secs(1_774_656_120);

    let cron_schedule = ScheduleMetadata {
        mode: OperatingMode::Scheduled,
        window: None,
        cron: Some("0 8 * * 5".to_string()),
        window_duration: Some(Duration::from_secs(600)), // 10 minutes: [08:00, 08:10)
    };
    cron_schedule.validate()?;

    let make_driver_at = |sched: ScheduleMetadata, now: SystemTime| {
        let (_cmd_tx, cmd_rx) = mpsc::channel(4);
        Driver::new_at(
            DriverDeps {
                config: ClaConfig {
                    enabled: true,
                    schedule: sched,
                    ..Default::default()
                },
                sink: Arc::new(MockSink::new()),
                tasks: Arc::new(TaskPool::new()),
                peers: Arc::new(RwLock::new(HashMap::new())),
                transport: Arc::new(LoopbackTransport),
                keystore: Arc::new(DirectionalKeyStore::empty()),
                cancel_ctrl: Arc::new(SessionCancelController::new()),
                cmd_rx,
            },
            now,
        )
    };

    // 1 second before Friday 08:00 -> dormant IdleScheduled
    let before = make_driver_at(cron_schedule.clone(), fri_0800 - Duration::from_secs(1));
    assert_eq!(before.state(), LifecycleState::IdleScheduled);
    assert!(!before.snapshot().has_active_window);

    // 3 minutes into Friday 08:00..08:10 -> Active mid-window catch-up with 420s remaining
    let mid_time = fri_0800 + Duration::from_secs(180);
    assert_eq!(
        cron_schedule.active_remaining_at(mid_time),
        Some(Duration::from_secs(420))
    );
    let mid = make_driver_at(cron_schedule.clone(), mid_time);
    assert_eq!(mid.state(), LifecycleState::Active);
    assert!(mid.snapshot().has_active_window);

    // Exact end boundary 08:10:00 (exclusive) -> dormant IdleScheduled
    let at_end = make_driver_at(cron_schedule.clone(), fri_0800 + Duration::from_secs(600));
    assert_eq!(at_end.state(), LifecycleState::IdleScheduled);
    assert!(!at_end.snapshot().has_active_window);

    // Wrong day of week (Saturday 08:03) -> dormant IdleScheduled
    let wrong_day = make_driver_at(cron_schedule, fri_0800 + Duration::from_secs(86_400 + 180));
    assert_eq!(wrong_day.state(), LifecycleState::IdleScheduled);

    // Midnight-crossing cron window: daily 23:55 for 10 min -> at 00:02 next day, 3 min remain
    let midnight_cron = ScheduleMetadata {
        mode: OperatingMode::Scheduled,
        window: None,
        cron: Some("55 23 * * *".to_string()),
        window_duration: Some(Duration::from_secs(600)),
    };
    midnight_cron.validate()?;
    assert_eq!(
        midnight_cron.active_remaining_at(sat_0002),
        Some(Duration::from_secs(180))
    );
    let midnight_driver = make_driver_at(midnight_cron, sat_0002);
    assert_eq!(midnight_driver.state(), LifecycleState::Active);
    assert!(midnight_driver.snapshot().has_active_window);

    Ok(())
}

#[tokio::test]
async fn test_connect_transport_with_backoff_guards_non_active_states() -> TestResult {
    let make_driver = |cfg: ClaConfig, transport: Arc<CountingTransport>| {
        let (_cmd_tx, cmd_rx) = mpsc::channel(4);
        Driver::new(DriverDeps {
            config: cfg,
            sink: Arc::new(MockSink::new()),
            tasks: Arc::new(TaskPool::new()),
            peers: Arc::new(RwLock::new(HashMap::new())),
            transport,
            keystore: Arc::new(DirectionalKeyStore::empty()),
            cancel_ctrl: Arc::new(SessionCancelController::new()),
            cmd_rx,
        })
    };

    // Disabled
    let t_disabled = CountingTransport::new();
    let d_disabled = make_driver(
        ClaConfig {
            enabled: false,
            ..Default::default()
        },
        t_disabled.clone(),
    );
    assert!(matches!(
        d_disabled
            .connect_transport_with_backoff("127.0.0.1:5700", None)
            .await,
        Err(Error::Inactive(_))
    ));
    assert_eq!(t_disabled.connects(), 0);

    // PausedByUser
    let t_paused = CountingTransport::new();
    let mut d_paused = make_driver(ClaConfig::default(), t_paused.clone());
    d_paused.apply_pause().await?;
    assert!(matches!(
        d_paused
            .connect_transport_with_backoff("127.0.0.1:5700", None)
            .await,
        Err(Error::Inactive(_))
    ));
    assert_eq!(t_paused.connects(), 0);

    // IdleScheduled
    let t_sched = CountingTransport::new();
    let d_sched = make_driver(
        ClaConfig {
            enabled: true,
            schedule: ScheduleMetadata::scheduled(None),
            ..Default::default()
        },
        t_sched.clone(),
    );
    assert!(matches!(
        d_sched
            .connect_transport_with_backoff("127.0.0.1:5700", None)
            .await,
        Err(Error::Inactive(_))
    ));
    assert_eq!(t_sched.connects(), 0);

    // IdleManual
    let t_manual = CountingTransport::new();
    let d_manual = make_driver(
        ClaConfig {
            enabled: true,
            schedule: ScheduleMetadata::one_shot(None),
            ..Default::default()
        },
        t_manual.clone(),
    );
    assert!(matches!(
        d_manual
            .connect_transport_with_backoff("127.0.0.1:5700", None)
            .await,
        Err(Error::Inactive(_))
    ));
    assert_eq!(t_manual.connects(), 0);

    Ok(())
}

#[tokio::test]
async fn test_active_sessions_map_is_bounded_with_eviction() -> TestResult {
    let (_cmd_tx, cmd_rx) = mpsc::channel(4);
    let mut driver = Driver::new(DriverDeps {
        config: ClaConfig::default(),
        sink: Arc::new(MockSink::new()),
        tasks: Arc::new(TaskPool::new()),
        peers: Arc::new(RwLock::new(HashMap::new())),
        transport: Arc::new(LoopbackTransport),
        keystore: Arc::new(DirectionalKeyStore::empty()),
        cancel_ctrl: Arc::new(SessionCancelController::new()),
        cmd_rx,
    });

    let total = DEFAULT_MAX_ACTIVE_SESSIONS + 64;
    for idx in 0..total {
        let target = format!("127.0.0.1:{}", 10_000 + idx);
        let res = driver
            .send_bundle(&target, Bytes::from_static(b"bundle"))
            .await?;
        assert!(matches!(res, ForwardBundleResult::Sent));
    }

    assert_eq!(
        driver.snapshot().active_session_count,
        DEFAULT_MAX_ACTIVE_SESSIONS
    );
    Ok(())
}
