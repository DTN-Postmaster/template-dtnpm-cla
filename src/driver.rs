//! Background driver managing transport lifecycle, peer slots, backoff, timeouts, and BPSec delivery.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use dtnpm_core::backoff::ExponentialBackoff;
use dtnpm_core::bounded::BoundedSet;
use dtnpm_core::security::{AuthStatus, DirectionalKeyStore, verify_bundle};
use hardy_async::{CancellationToken, TaskPool, async_trait};
use hardy_bpa::cla::{Acceptance, ClaAddress, ForwardBundleResult, Sink};
use hardy_bpv7::eid::NodeId;
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
use tokio::sync::{RwLock, mpsc, oneshot};
use tokio::time::Instant;
use tracing::{debug, error, info, warn};

use crate::config::{ClaConfig, OperatingMode, PeerEntry, ScheduleMetadata};
use crate::error::{Error, Result};

static NEXT_DRIVER_ID: AtomicU64 = AtomicU64::new(1);

/// Default hard upper bound on tracked active peer sessions in [`Driver`].
pub const DEFAULT_MAX_ACTIVE_SESSIONS: usize = 1024;

/// Exclusive lifecycle state for a CLA or peer slot (ADR 0001 / ADR 0026).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "SCREAMING_SNAKE_CASE"))]
pub enum LifecycleState {
    /// Actively accepting inbound traffic and transmitting outbound bundles.
    Active,
    /// Administratively disabled (`enabled = false`): full TX/RX silence, zero dials.
    Disabled,
    /// Runtime-paused by operator (`PAUSED_BY_USER`): full TX/RX silence, zero dials.
    PausedByUser,
    /// Dormant outside any active scheduled contact window.
    IdleScheduled,
    /// Dormant awaiting manual `open-window` trigger or active one-shot window.
    IdleManual,
}

impl LifecycleState {
    /// Returns `true` when the slot is actively accepting TX/RX traffic.
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Returns `true` when the slot enforces full TX/RX silence (`DISABLED` or `PAUSED_BY_USER`).
    #[must_use]
    pub const fn is_silent(self) -> bool {
        matches!(self, Self::Disabled | Self::PausedByUser)
    }

    /// Returns `true` when the slot is not active.
    #[must_use]
    pub const fn is_dormant(self) -> bool {
        !self.is_active()
    }
}

/// Converts a string target into a canonical [`ClaAddress`].
#[must_use]
pub fn to_cla_address(target: &str) -> ClaAddress {
    ClaAddress::Private(Bytes::from(target.as_bytes().to_vec()))
}

/// Extracts a target string from a [`ClaAddress`].
#[must_use]
pub fn from_cla_address(addr: &ClaAddress) -> Option<String> {
    match addr {
        ClaAddress::Private(bytes) => std::str::from_utf8(bytes).ok().map(ToString::to_string),
        _ => None,
    }
}

/// Abstraction over the underlying physical or network transport (TCP, serial, KISS, RF modem).
///
/// Replace [`LoopbackTransport`] with a concrete transport implementation when instantiating
/// this template repository.
#[async_trait]
pub trait Transport: Send + Sync {
    /// Establish a link/session to `target`.
    ///
    /// Executed under a strict `connect_timeout` and retried with [`ExponentialBackoff`].
    async fn connect(&self, target: &str) -> Result<()>;

    /// Transmit a serialized BPv7 bundle frame to `target`.
    ///
    /// Executed under a strict `connect_timeout` and cooperative cancellation guard.
    async fn transmit(&self, target: &str, data: Bytes) -> Result<ForwardBundleResult>;
}

/// Default mock/loopback transport used by the template out of the box.
#[derive(Debug, Default, Clone, Copy)]
pub struct LoopbackTransport;

#[async_trait]
impl Transport for LoopbackTransport {
    async fn connect(&self, _target: &str) -> Result<()> {
        Ok(())
    }

    async fn transmit(&self, _target: &str, _data: Bytes) -> Result<ForwardBundleResult> {
        Ok(ForwardBundleResult::Sent)
    }
}

/// Thread-safe cooperative cancellation hub shared between `TemplateCla` and [`Driver`].
///
/// Calling [`Self::cancel_and_rotate`] immediately cancels the active [`CancellationToken`]
/// (aborting all derived per-peer and per-transfer child tokens) and installs a fresh token so
/// the long-lived [`Driver`] can be re-enabled or resumed in-place without reinstantiation
/// (ADR 0026 §5).
#[derive(Debug)]
pub struct SessionCancelController {
    token: std::sync::Mutex<CancellationToken>,
}

impl Default for SessionCancelController {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionCancelController {
    /// Creates a new cancellation controller initialized with an active token.
    #[must_use]
    pub fn new() -> Self {
        Self {
            token: std::sync::Mutex::new(CancellationToken::new()),
        }
    }

    /// Derives a child cancellation token bound to the current active lifecycle epoch.
    #[must_use]
    pub fn child_token(&self) -> CancellationToken {
        self.token
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .child_token()
    }

    /// Immediately cancels all active operations in the current epoch and rotates to a fresh token.
    pub fn cancel_and_rotate(&self) -> CancellationToken {
        let mut guard = self.token.lock().unwrap_or_else(|p| p.into_inner());
        guard.cancel();
        let next = CancellationToken::new();
        *guard = next.clone();
        next
    }
}

/// Point-in-time lifecycle snapshot for a single peer slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSnapshot {
    pub node_id: String,
    pub address: SocketAddr,
    pub enabled: bool,
    pub state: LifecycleState,
    pub route_registered: bool,
    pub backoff_attempts: u32,
    pub has_active_window: bool,
}

/// Point-in-time lifecycle snapshot of the [`Driver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverSnapshot {
    pub enabled: bool,
    pub state: LifecycleState,
    pub driver_instance_id: u64,
    pub active_session_count: usize,
    pub transport_backoff_attempts: u32,
    pub has_active_window: bool,
    pub peers: HashMap<String, PeerSnapshot>,
}

/// Commands sent to the background [`Driver`] task.
pub enum DriverCommand {
    /// Forward a bundle to a specific peer endpoint.
    ForwardBundle {
        target: String,
        data: Bytes,
        reply: oneshot::Sender<Result<ForwardBundleResult>>,
    },
    /// Deliver an inbound bundle segment received from the transport to the BPA sink.
    DeliverInbound {
        node_id: Option<NodeId>,
        source_addr: String,
        data: Bytes,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Register or update a peer mapping dynamically.
    RegisterPeer {
        peer: PeerEntry,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Dial/connect a registered peer using exponential backoff with jitter.
    ConnectPeer {
        node_id: String,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Transition the CLA to `DISABLED` in-place, cascading to all peer slots.
    Disable { reply: oneshot::Sender<Result<()>> },
    /// Transition the CLA to enabled in-place, activating only peers with `peer.enabled = true`.
    Enable { reply: oneshot::Sender<Result<()>> },
    /// Transition the CLA to `PAUSED_BY_USER` in-place, cascading to all peer slots.
    Pause { reply: oneshot::Sender<Result<()>> },
    /// Clear `PAUSED_BY_USER` on the CLA and all enabled peers in-place.
    Resume { reply: oneshot::Sender<Result<()>> },
    /// Immediately abort active TX/sessions, reset backoffs, and withdraw active peer routes.
    Abort { reply: oneshot::Sender<Result<()>> },
    /// Open a manual/opportunistic bounded contact window on the CLA.
    OpenWindow {
        duration: Duration,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Transition a single peer slot to `DISABLED` in-place.
    DisablePeer {
        node_id: String,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Transition a single peer slot to enabled in-place.
    EnablePeer {
        node_id: String,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Transition a single peer slot to `PAUSED_BY_USER` in-place.
    PausePeer {
        node_id: String,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Clear `PAUSED_BY_USER` on a single peer slot in-place.
    ResumePeer {
        node_id: String,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Abort active TX/dials for a single peer slot and withdraw its BPA route.
    AbortPeer {
        node_id: String,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Open a manual bounded contact window on a single peer slot.
    OpenPeerWindow {
        node_id: String,
        duration: Duration,
        reply: oneshot::Sender<Result<()>>,
    },
    /// Capture a point-in-time snapshot of CLA and peer lifecycle states.
    Snapshot {
        reply: oneshot::Sender<DriverSnapshot>,
    },
    /// Disconnect any active transport session.
    Disconnect { reply: oneshot::Sender<Result<()>> },
    /// Check if driver is currently running.
    Ping { reply: oneshot::Sender<bool> },
    /// Terminate driver loop (used only on CLA unregister/shutdown).
    Shutdown,
}

/// Dependencies required to instantiate a [`Driver`].
pub struct DriverDeps {
    pub config: ClaConfig,
    pub sink: Arc<dyn Sink>,
    pub tasks: Arc<TaskPool>,
    pub peers: Arc<RwLock<HashMap<String, PeerEntry>>>,
    pub transport: Arc<dyn Transport>,
    pub keystore: Arc<DirectionalKeyStore>,
    pub cancel_ctrl: Arc<SessionCancelController>,
    pub cmd_rx: mpsc::Receiver<DriverCommand>,
}

/// State of an active peer session.
#[derive(Debug)]
pub struct Session {
    pub target: String,
    pub node_id: Option<NodeId>,
    pub last_activity: Instant,
}

/// Long-lived per-peer lifecycle state slot managed in-place inside [`Driver`].
struct PeerSlot {
    entry: PeerEntry,
    state: LifecycleState,
    user_paused: bool,
    route_registered: bool,
    backoff: Arc<std::sync::Mutex<ExponentialBackoff>>,
    cancel: CancellationToken,
    dial_cancel: CancellationToken,
    active_window_deadline: Option<Instant>,
    generation: u64,
}

impl PeerSlot {
    fn new(
        entry: PeerEntry,
        state: LifecycleState,
        active_window_deadline: Option<Instant>,
        backoff: ExponentialBackoff,
        parent_cancel: CancellationToken,
    ) -> Self {
        let dial_cancel = parent_cancel.child_token();
        Self {
            entry,
            state,
            user_paused: false,
            route_registered: false,
            backoff: Arc::new(std::sync::Mutex::new(backoff)),
            cancel: parent_cancel,
            dial_cancel,
            active_window_deadline,
            generation: 1,
        }
    }

    fn cla_address(&self) -> ClaAddress {
        to_cla_address(&self.entry.address.to_string())
    }

    fn parsed_node_id(&self) -> Option<NodeId> {
        self.entry.node_id.parse::<NodeId>().ok()
    }

    fn reset_backoff(&self) {
        self.backoff
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .reset();
    }

    fn backoff_attempts(&self) -> u32 {
        self.backoff
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .attempts()
    }

    fn cancel_and_refresh(&mut self, cancel_ctrl: &SessionCancelController) {
        self.generation = self.generation.saturating_add(1);
        self.cancel.cancel();
        self.reset_backoff();
        self.cancel = cancel_ctrl.child_token();
        self.dial_cancel = self.cancel.child_token();
    }

    /// Ensures `cancel` and `dial_cancel` are live children of the current `cancel_ctrl` epoch
    /// without detaching any still-active child tokens owned by in-flight TX/RX or dial tasks.
    fn ensure_active_tokens(&mut self, cancel_ctrl: &SessionCancelController) {
        if self.cancel.is_cancelled() {
            self.cancel = cancel_ctrl.child_token();
            self.dial_cancel = self.cancel.child_token();
        } else if self.dial_cancel.is_cancelled() {
            self.dial_cancel = self.cancel.child_token();
        }
    }

    /// Cancels any active dial task for this peer and resets its backoff counter without
    /// cancelling unrelated in-flight TX/RX tokens bound to `self.cancel`.
    fn cancel_dial_and_reset_backoff(&mut self) {
        self.dial_cancel.cancel();
        self.reset_backoff();
        self.dial_cancel = self.cancel.child_token();
    }

    fn next_dial_token(&mut self) -> CancellationToken {
        self.dial_cancel.cancel();
        self.dial_cancel = self.cancel.child_token();
        self.dial_cancel.clone()
    }

    fn snapshot(&self) -> PeerSnapshot {
        PeerSnapshot {
            node_id: self.entry.node_id.clone(),
            address: self.entry.address,
            enabled: self.entry.enabled,
            state: self.state,
            route_registered: self.route_registered,
            backoff_attempts: self.backoff_attempts(),
            has_active_window: self.active_window_deadline.is_some(),
        }
    }
}

enum DriverEvent {
    PeerConnected {
        node_id: String,
        generation: u64,
        done: Option<oneshot::Sender<Result<()>>>,
    },
    SessionActivity {
        target: String,
        node_id: Option<NodeId>,
        cla_generation: u64,
        peer_generation: Option<(String, u64)>,
    },
}

enum ForwardPrep {
    Early(ForwardBundleResult),
    Ready(PreparedForward),
}

struct PreparedForward {
    target: String,
    data: Bytes,
    node_id: Option<NodeId>,
    cancel: CancellationToken,
    window_deadline: Option<Instant>,
    connect_timeout: Duration,
    transport: Arc<dyn Transport>,
    cla_generation: u64,
    peer_generation: Option<(String, u64)>,
}

struct PreparedInbound {
    node_id: Option<NodeId>,
    source_addr: String,
    bundle_data: Bytes,
    cancel: CancellationToken,
    window_deadline: Option<Instant>,
    connect_timeout: Duration,
    sink: Arc<dyn Sink>,
    cla_generation: u64,
    peer_generation: Option<(String, u64)>,
}

struct DialContext {
    target: String,
    transport: Arc<dyn Transport>,
    connect_timeout: Duration,
    backoff: Arc<std::sync::Mutex<ExponentialBackoff>>,
    cancel: CancellationToken,
    window_deadline: Option<Instant>,
}

/// Background worker managing transport lifecycle, peer slots, backoff, and BPA dispatch.
pub struct Driver {
    driver_instance_id: u64,
    config: ClaConfig,
    state: LifecycleState,
    cla_generation: u64,
    active_window_deadline: Option<Instant>,
    sink: Arc<dyn Sink>,
    tasks: Arc<TaskPool>,
    peers: Arc<RwLock<HashMap<String, PeerEntry>>>,
    peer_slots: HashMap<String, PeerSlot>,
    transport: Arc<dyn Transport>,
    keystore: Arc<DirectionalKeyStore>,
    cancel_ctrl: Arc<SessionCancelController>,
    transport_backoff: Arc<std::sync::Mutex<ExponentialBackoff>>,
    cmd_rx: mpsc::Receiver<DriverCommand>,
    event_tx: mpsc::Sender<DriverEvent>,
    event_rx: mpsc::Receiver<DriverEvent>,
    active_sessions: HashMap<String, Session>,
    session_order: BoundedSet<String>,
}

impl Driver {
    /// Creates a new [`Driver`] evaluated at [`SystemTime::now()`].
    #[must_use]
    pub fn new(deps: DriverDeps) -> Self {
        Self::new_at(deps, SystemTime::now())
    }

    /// Creates a new [`Driver`] evaluated at an explicit wall-clock timestamp `now`
    /// (enables deterministic startup mid-window catch-up testing).
    #[must_use]
    pub fn new_at(deps: DriverDeps, now: SystemTime) -> Self {
        let driver_instance_id = NEXT_DRIVER_ID.fetch_add(1, Ordering::Relaxed);
        let (state, active_window_deadline) =
            compute_cla_state(deps.config.enabled, &deps.config.schedule, now);

        let mut peer_slots = HashMap::with_capacity(deps.config.peers.len());
        for peer in deps.config.peers.values() {
            let (peer_state, peer_deadline) =
                compute_peer_state(state, active_window_deadline, peer, false, now);
            let backoff = ExponentialBackoff::new(deps.config.effective_backoff(peer.max_retries));
            peer_slots.insert(
                peer.node_id.clone(),
                PeerSlot::new(
                    peer.clone(),
                    peer_state,
                    peer_deadline,
                    backoff,
                    deps.cancel_ctrl.child_token(),
                ),
            );
        }

        let transport_backoff = Arc::new(std::sync::Mutex::new(ExponentialBackoff::new(
            deps.config.effective_backoff(None),
        )));
        let (event_tx, event_rx) = mpsc::channel(128);

        Self {
            driver_instance_id,
            config: deps.config,
            state,
            cla_generation: 1,
            active_window_deadline,
            sink: deps.sink,
            tasks: deps.tasks,
            peers: deps.peers,
            peer_slots,
            transport: deps.transport,
            keystore: deps.keystore,
            cancel_ctrl: deps.cancel_ctrl,
            transport_backoff,
            cmd_rx: deps.cmd_rx,
            event_tx,
            event_rx,
            active_sessions: HashMap::new(),
            session_order: BoundedSet::new(DEFAULT_MAX_ACTIVE_SESSIONS),
        }
    }

    /// Spawns the driver worker task.
    pub fn spawn(deps: DriverDeps) -> tokio::task::JoinHandle<()> {
        let mut driver = Self::new(deps);
        tokio::spawn(async move {
            driver.run().await;
        })
    }

    /// Returns the unique instance identifier of this long-lived [`Driver`].
    #[must_use]
    pub const fn instance_id(&self) -> u64 {
        self.driver_instance_id
    }

    /// Returns the current CLA lifecycle state.
    #[must_use]
    pub const fn state(&self) -> LifecycleState {
        self.state
    }

    /// Returns a point-in-time snapshot of CLA and peer lifecycle state.
    #[must_use]
    pub fn snapshot(&self) -> DriverSnapshot {
        let transport_backoff_attempts = self
            .transport_backoff
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .attempts();
        let peers = self
            .peer_slots
            .iter()
            .map(|(k, slot)| (k.clone(), slot.snapshot()))
            .collect();
        DriverSnapshot {
            enabled: self.config.enabled,
            state: self.state,
            driver_instance_id: self.driver_instance_id,
            active_session_count: self.active_sessions.len(),
            transport_backoff_attempts,
            has_active_window: self.active_window_deadline.is_some(),
            peers,
        }
    }

    /// Access the BPA sink instance.
    #[must_use]
    pub fn sink(&self) -> &Arc<dyn Sink> {
        &self.sink
    }

    /// Access the driver's task pool.
    #[must_use]
    pub fn tasks(&self) -> &Arc<TaskPool> {
        &self.tasks
    }

    /// Runs the background driver event loop until [`DriverCommand::Shutdown`] or channel close.
    pub async fn run(&mut self) {
        info!(
            driver_id = self.driver_instance_id,
            state = ?self.state,
            "Driver loop started for template-dtnpm-cla"
        );

        // Pre-instantiate dormant when disabled or outside scheduled/one-shot window (ADR 0026 §5-§6).
        // Only activate peers that are strictly Active at startup (continuous or mid-window catch-up).
        self.spawn_dials_for_active_peers();

        let mut ticker = tokio::time::interval(Duration::from_secs(5));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            let next_deadline = self.earliest_window_deadline();
            tokio::select! {
                _ = ticker.tick() => {
                    self.prune_stale_sessions();
                    self.handle_expired_windows().await;
                }
                _ = sleep_until_optional(next_deadline) => {
                    self.handle_expired_windows().await;
                }
                Some(event) = self.event_rx.recv() => {
                    self.handle_event(event).await;
                }
                cmd = self.cmd_rx.recv() => {
                    let Some(command) = cmd else {
                        break;
                    };
                    if !self.handle_command(command).await {
                        break;
                    }
                }
            }
        }

        // Teardown on shutdown/unregister.
        self.cancel_ctrl.cancel_and_rotate();
        self.withdraw_all_peer_routes().await;
        self.clear_sessions();
        info!(
            driver_id = self.driver_instance_id,
            "Driver loop terminated for template-dtnpm-cla"
        );
    }

    fn record_session(&mut self, target: String, node_id: Option<NodeId>) {
        if self.active_sessions.contains_key(&target) {
            self.session_order.remove(&target);
        }
        if let Some(evicted) = self.session_order.insert_evicting(target.clone()) {
            self.active_sessions.remove(&evicted);
        }
        self.active_sessions.insert(
            target.clone(),
            Session {
                target,
                node_id,
                last_activity: Instant::now(),
            },
        );
    }

    fn remove_session(&mut self, target: &str) {
        self.active_sessions.remove(target);
        self.session_order.remove(target);
    }

    fn clear_sessions(&mut self) {
        self.active_sessions.clear();
        self.session_order.clear();
    }

    async fn handle_event(&mut self, event: DriverEvent) {
        match event {
            DriverEvent::PeerConnected {
                node_id,
                generation,
                done,
            } => {
                let res = self.finalize_peer_connected(&node_id, generation).await;
                if let Some(reply) = done {
                    let _ = reply.send(res);
                }
            }
            DriverEvent::SessionActivity {
                target,
                node_id,
                cla_generation,
                peer_generation,
            } => {
                let peer_still_valid = match peer_generation {
                    Some((ref peer_id, gen_id)) => self
                        .peer_slots
                        .get(peer_id)
                        .is_some_and(|s| s.state.is_active() && s.generation == gen_id),
                    None => self
                        .find_peer_slot_by_target(&target)
                        .is_none_or(|s| s.state.is_active()),
                };
                if self.state.is_active()
                    && self.cla_generation == cla_generation
                    && peer_still_valid
                {
                    self.record_session(target, node_id);
                }
            }
        }
    }

    async fn finalize_peer_connected(&mut self, node_id: &str, generation: u64) -> Result<()> {
        if !self.state.is_active() {
            return Err(Error::Aborted);
        }

        let (cla_addr, parsed_id, already_registered, target) = {
            let Some(slot) = self.peer_slots.get(node_id) else {
                return Err(Error::UnknownPeer(node_id.to_string()));
            };
            if !slot.state.is_active() || slot.generation != generation {
                return Err(Error::Aborted);
            }
            if slot
                .active_window_deadline
                .is_some_and(|d| Instant::now() >= d)
            {
                return Err(Error::WindowExpired);
            }
            (
                slot.cla_address(),
                slot.parsed_node_id(),
                slot.route_registered,
                slot.entry.address.to_string(),
            )
        };

        if !already_registered {
            let node_ids: Vec<NodeId> = parsed_id.iter().cloned().collect();
            match tokio::time::timeout(
                self.config.connect_timeout,
                self.sink.add_peer(cla_addr, &node_ids),
            )
            .await
            {
                Ok(Ok(_)) => {
                    if let Some(slot) = self.peer_slots.get_mut(node_id)
                        && slot.state.is_active()
                        && slot.generation == generation
                    {
                        slot.route_registered = true;
                    }
                }
                Ok(Err(e)) => {
                    warn!(node_id = %node_id, error = %e, "Failed to register peer route with BPA sink");
                }
                Err(_) => {
                    warn!(node_id = %node_id, "Timed out registering peer route with BPA sink");
                }
            }
        }

        self.record_session(target, parsed_id);
        Ok(())
    }

    async fn handle_command(&mut self, command: DriverCommand) -> bool {
        match command {
            DriverCommand::ForwardBundle {
                target,
                data,
                reply,
            } => {
                match self.prepare_forward(&target, data) {
                    Ok(ForwardPrep::Early(res)) => {
                        let _ = reply.send(Ok(res));
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                    Ok(ForwardPrep::Ready(prep)) => {
                        let event_tx = self.event_tx.clone();
                        let target_for_event = prep.target.clone();
                        let node_id_for_event = prep.node_id.clone();
                        let cla_gen = prep.cla_generation;
                        let peer_gen = prep.peer_generation.clone();
                        self.tasks.spawn(async move {
                            let res = execute_transmit_guarded(prep).await;
                            if matches!(res, Ok(ForwardBundleResult::Sent)) {
                                let _ = event_tx.try_send(DriverEvent::SessionActivity {
                                    target: target_for_event,
                                    node_id: node_id_for_event,
                                    cla_generation: cla_gen,
                                    peer_generation: peer_gen,
                                });
                            }
                            let _ = reply.send(res);
                        });
                    }
                }
                true
            }
            DriverCommand::DeliverInbound {
                node_id,
                source_addr,
                data,
                reply,
            } => {
                match self.prepare_inbound(node_id, &source_addr, data) {
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                    Ok(prep) => {
                        let event_tx = self.event_tx.clone();
                        let source_for_event = prep.source_addr.clone();
                        let node_for_event = prep.node_id.clone();
                        let cla_gen = prep.cla_generation;
                        let peer_gen = prep.peer_generation.clone();
                        self.tasks.spawn(async move {
                            let res = execute_inbound_dispatch_guarded(prep).await;
                            if res.is_ok() {
                                let _ = event_tx.try_send(DriverEvent::SessionActivity {
                                    target: source_for_event,
                                    node_id: node_for_event,
                                    cla_generation: cla_gen,
                                    peer_generation: peer_gen,
                                });
                            }
                            let _ = reply.send(res);
                        });
                    }
                }
                true
            }
            DriverCommand::RegisterPeer { peer, reply } => {
                let res = self.register_peer_slot(peer).await;
                let _ = reply.send(res);
                true
            }
            DriverCommand::ConnectPeer { node_id, reply } => {
                self.start_peer_connect_with_reply(&node_id, reply);
                true
            }
            DriverCommand::Disable { reply } => {
                let res = self.apply_disable().await;
                let _ = reply.send(res);
                true
            }
            DriverCommand::Enable { reply } => {
                let res = self.apply_enable(SystemTime::now()).await;
                let _ = reply.send(res);
                true
            }
            DriverCommand::Pause { reply } => {
                let res = self.apply_pause().await;
                let _ = reply.send(res);
                true
            }
            DriverCommand::Resume { reply } => {
                let res = self.apply_resume(SystemTime::now()).await;
                let _ = reply.send(res);
                true
            }
            DriverCommand::Abort { reply } => {
                let res = self.apply_abort().await;
                let _ = reply.send(res);
                true
            }
            DriverCommand::OpenWindow { duration, reply } => {
                let res = self.apply_open_window(duration);
                let _ = reply.send(res);
                true
            }
            DriverCommand::DisablePeer { node_id, reply } => {
                let res = self.apply_disable_peer(&node_id).await;
                let _ = reply.send(res);
                true
            }
            DriverCommand::EnablePeer { node_id, reply } => {
                let res = self.apply_enable_peer(&node_id, SystemTime::now()).await;
                let _ = reply.send(res);
                true
            }
            DriverCommand::PausePeer { node_id, reply } => {
                let res = self.apply_pause_peer(&node_id).await;
                let _ = reply.send(res);
                true
            }
            DriverCommand::ResumePeer { node_id, reply } => {
                let res = self.apply_resume_peer(&node_id, SystemTime::now()).await;
                let _ = reply.send(res);
                true
            }
            DriverCommand::AbortPeer { node_id, reply } => {
                let res = self.apply_abort_peer(&node_id).await;
                let _ = reply.send(res);
                true
            }
            DriverCommand::OpenPeerWindow {
                node_id,
                duration,
                reply,
            } => {
                let res = self.apply_open_peer_window(&node_id, duration);
                let _ = reply.send(res);
                true
            }
            DriverCommand::Snapshot { reply } => {
                let _ = reply.send(self.snapshot());
                true
            }
            DriverCommand::Disconnect { reply } => {
                self.clear_sessions();
                let _ = reply.send(Ok(()));
                true
            }
            DriverCommand::Ping { reply } => {
                let _ = reply.send(true);
                true
            }
            DriverCommand::Shutdown => false,
        }
    }

    async fn register_peer_slot(&mut self, peer: PeerEntry) -> Result<()> {
        peer.validate()?;

        // If replacing an existing peer slot, cancel its sessions and withdraw any old route.
        if let Some(mut existing) = self.peer_slots.remove(&peer.node_id) {
            existing.cancel_and_refresh(&self.cancel_ctrl);
            let old_target = existing.entry.address.to_string();
            self.remove_session(&old_target);
            if existing.route_registered {
                self.withdraw_peer_route(&existing.cla_address()).await;
            }
        }

        let now = SystemTime::now();
        let (peer_state, peer_deadline) =
            compute_peer_state(self.state, self.active_window_deadline, &peer, false, now);
        let backoff = ExponentialBackoff::new(self.config.effective_backoff(peer.max_retries));
        let node_id = peer.node_id.clone();

        {
            let mut shared_peers = self.peers.write().await;
            shared_peers.insert(node_id.clone(), peer.clone());
        }

        self.peer_slots.insert(
            node_id.clone(),
            PeerSlot::new(
                peer,
                peer_state,
                peer_deadline,
                backoff,
                self.cancel_ctrl.child_token(),
            ),
        );

        if peer_state.is_active() {
            self.spawn_peer_connect(&node_id, None);
        }

        Ok(())
    }

    /// Transitions the CLA to `DISABLED` in-place, cascading to all peer slots while preserving
    /// each peer's individual `entry.enabled` flag (ADR 0026 §2, §4, §5).
    pub async fn apply_disable(&mut self) -> Result<()> {
        self.config.enabled = false;
        self.state = LifecycleState::Disabled;
        self.cla_generation = self.cla_generation.saturating_add(1);
        self.active_window_deadline = None;
        self.cancel_ctrl.cancel_and_rotate();
        self.reset_transport_backoff();
        self.clear_sessions();

        let addrs_to_remove = self.cascade_peer_silence(LifecycleState::Disabled);
        for addr in addrs_to_remove {
            self.withdraw_peer_route(&addr).await;
        }
        info!(driver_id = self.driver_instance_id, "CLA disabled in-place");
        Ok(())
    }

    /// Transitions the CLA from `DISABLED` to enabled in-place, activating only peers whose
    /// persisted `entry.enabled` flag is `true` (ADR 0026 §4, §5).
    pub async fn apply_enable(&mut self, now: SystemTime) -> Result<()> {
        let was_cla_active = self.state.is_active();
        self.config.enabled = true;
        if !was_cla_active {
            let (next_state, next_deadline) = compute_cla_state(true, &self.config.schedule, now);
            self.state = next_state;
            self.active_window_deadline = next_deadline;
            self.reset_transport_backoff();
        }

        let mut to_connect = Vec::new();
        for (node_id, slot) in &mut self.peer_slots {
            if !slot.entry.enabled {
                slot.state = LifecycleState::Disabled;
                slot.active_window_deadline = None;
                continue;
            }
            let was_active = slot.state.is_active();
            slot.ensure_active_tokens(&self.cancel_ctrl);
            if was_active {
                continue;
            }
            slot.reset_backoff();
            let (peer_state, peer_deadline) = compute_peer_state(
                self.state,
                self.active_window_deadline,
                &slot.entry,
                slot.user_paused,
                now,
            );
            slot.state = peer_state;
            slot.active_window_deadline = peer_deadline;
            if peer_state.is_active() {
                to_connect.push(node_id.clone());
            }
        }

        for node_id in to_connect {
            self.spawn_peer_connect(&node_id, None);
        }

        info!(
            driver_id = self.driver_instance_id,
            state = ?self.state,
            "CLA enabled in-place"
        );
        Ok(())
    }

    /// Transitions the CLA to `PAUSED_BY_USER` in-place, cascading to all peer slots
    /// without mutating persisted `enabled` flags (ADR 0026 §2, §4, §5).
    pub async fn apply_pause(&mut self) -> Result<()> {
        // Defensively abort and reset backoff even if already disabled.
        self.cancel_ctrl.cancel_and_rotate();
        self.reset_transport_backoff();
        self.clear_sessions();

        if !self.config.enabled || self.state == LifecycleState::Disabled {
            return Err(Error::Inactive(
                "cannot pause a disabled CLA; enable it first".to_string(),
            ));
        }

        self.state = LifecycleState::PausedByUser;
        self.cla_generation = self.cla_generation.saturating_add(1);
        self.active_window_deadline = None;

        let addrs_to_remove = self.cascade_peer_silence(LifecycleState::PausedByUser);
        for addr in addrs_to_remove {
            self.withdraw_peer_route(&addr).await;
        }

        info!(driver_id = self.driver_instance_id, "CLA paused in-place");
        Ok(())
    }

    /// Clears `PAUSED_BY_USER` uniformly on the CLA and all enabled peers, while keeping
    /// individually disabled peers (`peer.enabled = false`) disabled (ADR 0026 §4).
    pub async fn apply_resume(&mut self, now: SystemTime) -> Result<()> {
        if !self.config.enabled || self.state == LifecycleState::Disabled {
            return Err(Error::Inactive(
                "cannot resume a disabled CLA; enable it first".to_string(),
            ));
        }

        if !self.state.is_active() {
            let (next_state, next_deadline) = compute_cla_state(true, &self.config.schedule, now);
            self.state = next_state;
            self.active_window_deadline = next_deadline;
            self.reset_transport_backoff();
        }

        let mut to_connect = Vec::new();
        for (node_id, slot) in &mut self.peer_slots {
            if !slot.entry.enabled {
                slot.state = LifecycleState::Disabled;
                slot.active_window_deadline = None;
                continue;
            }
            // ADR 0026 §4: Resume CLA uniformly clears PAUSED_BY_USER on all enabled peers.
            let was_active = slot.state.is_active();
            slot.user_paused = false;
            slot.ensure_active_tokens(&self.cancel_ctrl);
            if was_active {
                continue;
            }
            slot.reset_backoff();
            let (peer_state, peer_deadline) = compute_peer_state(
                self.state,
                self.active_window_deadline,
                &slot.entry,
                false,
                now,
            );
            slot.state = peer_state;
            slot.active_window_deadline = peer_deadline;
            if peer_state.is_active() {
                to_connect.push(node_id.clone());
            }
        }

        for node_id in to_connect {
            self.spawn_peer_connect(&node_id, None);
        }

        info!(
            driver_id = self.driver_instance_id,
            state = ?self.state,
            "CLA resumed in-place"
        );
        Ok(())
    }

    /// Aborts active TX/sessions, resets all backoffs, closes any active bounded contact window,
    /// and withdraws all active BPA peer routes (ADR 0026 §4).
    pub async fn apply_abort(&mut self) -> Result<()> {
        self.cla_generation = self.cla_generation.saturating_add(1);
        self.cancel_ctrl.cancel_and_rotate();
        self.reset_transport_backoff();
        self.clear_sessions();

        if self.active_window_deadline.take().is_some() && self.state.is_active() {
            self.state = dormant_state_for_mode(self.config.schedule.mode);
        }

        let mut addrs_to_remove = Vec::new();
        for slot in self.peer_slots.values_mut() {
            slot.cancel_and_refresh(&self.cancel_ctrl);
            if slot.active_window_deadline.take().is_some() && slot.state.is_active() {
                slot.state =
                    dormant_state_for_peer(self.config.schedule.mode, slot.entry.schedule.mode);
            }
            if slot.route_registered {
                slot.route_registered = false;
                addrs_to_remove.push(slot.cla_address());
            }
        }

        for addr in addrs_to_remove {
            self.withdraw_peer_route(&addr).await;
        }

        info!(
            driver_id = self.driver_instance_id,
            state = ?self.state,
            "CLA active sessions aborted in-place"
        );
        Ok(())
    }

    fn apply_open_window(&mut self, duration: Duration) -> Result<()> {
        if duration.is_zero() {
            return Err(Error::InvalidConfig(
                "contact window duration cannot be zero".to_string(),
            ));
        }
        if !self.config.enabled || self.state.is_silent() {
            return Err(Error::Inactive(format!(
                "cannot open contact window while CLA is {:?}",
                self.state
            )));
        }

        let deadline = Instant::now().checked_add(duration).ok_or_else(|| {
            Error::InvalidConfig("contact window duration overflows monotonic clock".to_string())
        })?;
        let cla_is_bounded = self.config.schedule.mode != OperatingMode::Continuous;
        self.state = LifecycleState::Active;
        if cla_is_bounded {
            self.active_window_deadline = Some(deadline);
        }
        self.reset_transport_backoff();

        let mut to_connect = Vec::new();
        for (node_id, slot) in &mut self.peer_slots {
            if !slot.entry.enabled || slot.user_paused {
                continue;
            }
            let peer_is_bounded =
                dormant_state_for_peer(self.config.schedule.mode, slot.entry.schedule.mode)
                    .is_dormant();
            let tightening = peer_is_bounded
                && slot.state.is_active()
                && slot
                    .active_window_deadline
                    .is_some_and(|old| deadline < old);
            if tightening {
                slot.cancel_and_refresh(&self.cancel_ctrl);
            } else {
                slot.ensure_active_tokens(&self.cancel_ctrl);
                slot.cancel_dial_and_reset_backoff();
            }
            slot.state = LifecycleState::Active;
            if peer_is_bounded {
                slot.active_window_deadline = Some(deadline);
            }
            to_connect.push(node_id.clone());
        }

        for node_id in to_connect {
            self.spawn_peer_connect(&node_id, None);
        }
        Ok(())
    }

    async fn apply_disable_peer(&mut self, node_id: &str) -> Result<()> {
        let (target_to_remove, route_to_remove, updated_entry) = {
            let Some(slot) = self.peer_slots.get_mut(node_id) else {
                return Err(Error::UnknownPeer(node_id.to_string()));
            };
            slot.entry.enabled = false;
            slot.user_paused = false;
            slot.state = LifecycleState::Disabled;
            slot.active_window_deadline = None;
            slot.cancel_and_refresh(&self.cancel_ctrl);
            let route = if slot.route_registered {
                slot.route_registered = false;
                Some(slot.cla_address())
            } else {
                None
            };
            (slot.entry.address.to_string(), route, slot.entry.clone())
        };

        self.remove_session(&target_to_remove);
        {
            let mut shared = self.peers.write().await;
            shared.insert(node_id.to_string(), updated_entry);
        }
        if let Some(addr) = route_to_remove {
            self.withdraw_peer_route(&addr).await;
        }
        Ok(())
    }

    async fn apply_enable_peer(&mut self, node_id: &str, now: SystemTime) -> Result<()> {
        let (should_connect, updated_entry) = {
            let Some(slot) = self.peer_slots.get_mut(node_id) else {
                return Err(Error::UnknownPeer(node_id.to_string()));
            };
            let was_active = slot.state.is_active();
            slot.entry.enabled = true;
            slot.ensure_active_tokens(&self.cancel_ctrl);
            if was_active {
                (false, slot.entry.clone())
            } else {
                slot.reset_backoff();
                let (peer_state, peer_deadline) = compute_peer_state(
                    self.state,
                    self.active_window_deadline,
                    &slot.entry,
                    slot.user_paused,
                    now,
                );
                slot.state = peer_state;
                slot.active_window_deadline = peer_deadline;
                (peer_state.is_active(), slot.entry.clone())
            }
        };

        {
            let mut shared = self.peers.write().await;
            shared.insert(node_id.to_string(), updated_entry);
        }
        if should_connect {
            self.spawn_peer_connect(node_id, None);
        }
        Ok(())
    }

    async fn apply_pause_peer(&mut self, node_id: &str) -> Result<()> {
        if !self.config.enabled || self.state == LifecycleState::Disabled {
            return Err(Error::Inactive(
                "cannot pause peer while CLA is disabled".to_string(),
            ));
        }

        let (target_to_remove, route_to_remove) = {
            let Some(slot) = self.peer_slots.get_mut(node_id) else {
                return Err(Error::UnknownPeer(node_id.to_string()));
            };
            slot.cancel_and_refresh(&self.cancel_ctrl);
            if !slot.entry.enabled {
                return Err(Error::Inactive(format!("peer '{node_id}' is disabled")));
            }
            slot.user_paused = true;
            slot.state = LifecycleState::PausedByUser;
            slot.active_window_deadline = None;
            let route = if slot.route_registered {
                slot.route_registered = false;
                Some(slot.cla_address())
            } else {
                None
            };
            (slot.entry.address.to_string(), route)
        };

        self.remove_session(&target_to_remove);
        if let Some(addr) = route_to_remove {
            self.withdraw_peer_route(&addr).await;
        }
        Ok(())
    }

    async fn apply_resume_peer(&mut self, node_id: &str, now: SystemTime) -> Result<()> {
        if !self.config.enabled || self.state.is_silent() {
            return Err(Error::Inactive(format!(
                "cannot resume peer while CLA is {:?}",
                self.state
            )));
        }

        let should_connect = {
            let Some(slot) = self.peer_slots.get_mut(node_id) else {
                return Err(Error::UnknownPeer(node_id.to_string()));
            };
            if !slot.entry.enabled {
                return Err(Error::Inactive(format!(
                    "peer '{node_id}' is disabled; enable it first"
                )));
            }
            let was_active = slot.state.is_active();
            slot.user_paused = false;
            slot.ensure_active_tokens(&self.cancel_ctrl);
            if was_active {
                false
            } else {
                slot.reset_backoff();
                let (peer_state, peer_deadline) = compute_peer_state(
                    self.state,
                    self.active_window_deadline,
                    &slot.entry,
                    false,
                    now,
                );
                slot.state = peer_state;
                slot.active_window_deadline = peer_deadline;
                peer_state.is_active()
            }
        };

        if should_connect {
            self.spawn_peer_connect(node_id, None);
        }
        Ok(())
    }

    async fn apply_abort_peer(&mut self, node_id: &str) -> Result<()> {
        let (target_to_remove, route_to_remove) = {
            let Some(slot) = self.peer_slots.get_mut(node_id) else {
                return Err(Error::UnknownPeer(node_id.to_string()));
            };
            slot.cancel_and_refresh(&self.cancel_ctrl);
            if slot.active_window_deadline.take().is_some() && slot.state.is_active() {
                slot.state =
                    dormant_state_for_peer(self.config.schedule.mode, slot.entry.schedule.mode);
            }
            let route = if slot.route_registered {
                slot.route_registered = false;
                Some(slot.cla_address())
            } else {
                None
            };
            (slot.entry.address.to_string(), route)
        };

        self.remove_session(&target_to_remove);
        if let Some(addr) = route_to_remove {
            self.withdraw_peer_route(&addr).await;
        }
        Ok(())
    }

    fn apply_open_peer_window(&mut self, node_id: &str, duration: Duration) -> Result<()> {
        if duration.is_zero() {
            return Err(Error::InvalidConfig(
                "contact window duration cannot be zero".to_string(),
            ));
        }
        if !self.config.enabled || self.state.is_silent() {
            return Err(Error::Inactive(format!(
                "cannot open peer window while CLA is {:?}",
                self.state
            )));
        }

        let deadline = Instant::now().checked_add(duration).ok_or_else(|| {
            Error::InvalidConfig("contact window duration overflows monotonic clock".to_string())
        })?;
        {
            let Some(slot) = self.peer_slots.get_mut(node_id) else {
                return Err(Error::UnknownPeer(node_id.to_string()));
            };
            if !slot.entry.enabled || slot.user_paused {
                return Err(Error::Inactive(format!(
                    "peer '{node_id}' is {:?}",
                    slot.state
                )));
            }
            let peer_is_bounded =
                dormant_state_for_peer(self.config.schedule.mode, slot.entry.schedule.mode)
                    .is_dormant();
            let tightening = peer_is_bounded
                && slot.state.is_active()
                && slot
                    .active_window_deadline
                    .is_some_and(|old| deadline < old);
            if tightening {
                slot.cancel_and_refresh(&self.cancel_ctrl);
            } else {
                slot.ensure_active_tokens(&self.cancel_ctrl);
                slot.cancel_dial_and_reset_backoff();
            }
            slot.state = LifecycleState::Active;
            if peer_is_bounded {
                slot.active_window_deadline = Some(deadline);
            }
        }

        // If CLA was dormant in IdleScheduled/IdleManual, activate CLA for this window too;
        // if CLA already has a shorter bounded window, extend it to cover this peer's window.
        if self.state.is_dormant() {
            self.state = LifecycleState::Active;
            self.active_window_deadline = Some(deadline);
        } else if let Some(existing) = self.active_window_deadline {
            self.active_window_deadline = Some(existing.max(deadline));
        }

        self.spawn_peer_connect(node_id, None);
        Ok(())
    }

    fn cascade_peer_silence(&mut self, target_state: LifecycleState) -> Vec<ClaAddress> {
        let mut addrs_to_remove = Vec::new();
        for slot in self.peer_slots.values_mut() {
            slot.cancel_and_refresh(&self.cancel_ctrl);
            slot.active_window_deadline = None;
            if target_state == LifecycleState::Disabled {
                slot.user_paused = false;
                slot.state = LifecycleState::Disabled;
            } else if slot.entry.enabled {
                slot.state = LifecycleState::PausedByUser;
            } else {
                // Preserve individually disabled peers when CLA is paused (ADR 0026 §4).
                slot.state = LifecycleState::Disabled;
            }
            if slot.route_registered {
                slot.route_registered = false;
                addrs_to_remove.push(slot.cla_address());
            }
        }
        addrs_to_remove
    }

    fn spawn_dials_for_active_peers(&mut self) {
        if !self.state.is_active() {
            return;
        }
        let active_ids: Vec<String> = self
            .peer_slots
            .iter()
            .filter(|(_, slot)| slot.state.is_active())
            .map(|(id, _)| id.clone())
            .collect();
        for node_id in active_ids {
            self.spawn_peer_connect(&node_id, None);
        }
    }

    fn start_peer_connect_with_reply(&mut self, node_id: &str, reply: oneshot::Sender<Result<()>>) {
        if !self.state.is_active() {
            let _ = reply.send(Err(Error::Inactive(format!(
                "CLA is {:?}; cannot dial peer '{node_id}'",
                self.state
            ))));
            return;
        }
        let Some(slot) = self.peer_slots.get(node_id) else {
            let _ = reply.send(Err(Error::UnknownPeer(node_id.to_string())));
            return;
        };
        if !slot.state.is_active() {
            let _ = reply.send(Err(Error::Inactive(format!(
                "peer '{node_id}' is {:?}; cannot dial",
                slot.state
            ))));
            return;
        }
        self.spawn_peer_connect(node_id, Some(reply));
    }

    fn spawn_peer_connect(&mut self, node_id: &str, reply: Option<oneshot::Sender<Result<()>>>) {
        let Some(slot) = self.peer_slots.get_mut(node_id) else {
            if let Some(tx) = reply {
                let _ = tx.send(Err(Error::UnknownPeer(node_id.to_string())));
            }
            return;
        };

        let dial_token = slot.next_dial_token();
        let generation = slot.generation;
        let deadline = min_deadline(self.active_window_deadline, slot.active_window_deadline);
        let ctx = DialContext {
            target: slot.entry.address.to_string(),
            transport: self.transport.clone(),
            connect_timeout: self.config.connect_timeout,
            backoff: slot.backoff.clone(),
            cancel: dial_token,
            window_deadline: deadline,
        };
        let node_id_owned = node_id.to_string();
        let event_tx = self.event_tx.clone();

        self.tasks.spawn(async move {
            match dial_with_backoff(ctx).await {
                Ok(()) => {
                    let event = DriverEvent::PeerConnected {
                        node_id: node_id_owned,
                        generation,
                        done: reply,
                    };
                    if let Err(mpsc::error::SendError(DriverEvent::PeerConnected {
                        done: Some(tx),
                        ..
                    })) = event_tx.send(event).await
                    {
                        let _ = tx.send(Err(Error::DriverClosed));
                    }
                }
                Err(err) => {
                    if let Some(tx) = reply {
                        let _ = tx.send(Err(err));
                    } else {
                        debug!(node_id = %node_id_owned, error = %err, "Background peer dial stopped");
                    }
                }
            }
        });
    }

    fn earliest_window_deadline(&self) -> Option<Instant> {
        let mut earliest = self.active_window_deadline;
        for slot in self.peer_slots.values() {
            earliest = min_deadline(earliest, slot.active_window_deadline);
        }
        earliest
    }

    async fn handle_expired_windows(&mut self) {
        let now = Instant::now();
        let mut addrs_to_remove = Vec::new();

        if self.active_window_deadline.is_some_and(|d| now >= d) {
            self.active_window_deadline = None;
            if self.state.is_active() {
                self.cla_generation = self.cla_generation.saturating_add(1);
                self.state = dormant_state_for_mode(self.config.schedule.mode);
                self.cancel_ctrl.cancel_and_rotate();
                self.reset_transport_backoff();
                self.clear_sessions();
                for slot in self.peer_slots.values_mut() {
                    slot.cancel_and_refresh(&self.cancel_ctrl);
                    slot.active_window_deadline = None;
                    if slot.entry.enabled && !slot.user_paused {
                        slot.state = dormant_state_for_peer(
                            self.config.schedule.mode,
                            slot.entry.schedule.mode,
                        );
                    }
                    if slot.route_registered {
                        slot.route_registered = false;
                        addrs_to_remove.push(slot.cla_address());
                    }
                }
                info!(
                    driver_id = self.driver_instance_id,
                    state = ?self.state,
                    "CLA contact window expired; returned to dormant state"
                );
            }
        }

        for slot in self.peer_slots.values_mut() {
            if slot.active_window_deadline.is_some_and(|d| now >= d) {
                slot.active_window_deadline = None;
                slot.cancel_and_refresh(&self.cancel_ctrl);
                let expired_target = slot.entry.address.to_string();
                self.active_sessions.remove(&expired_target);
                self.session_order.remove(&expired_target);
                if slot.state.is_active() {
                    slot.state =
                        dormant_state_for_peer(self.config.schedule.mode, slot.entry.schedule.mode);
                }
                if slot.route_registered {
                    slot.route_registered = false;
                    addrs_to_remove.push(slot.cla_address());
                }
                info!(
                    node_id = %slot.entry.node_id,
                    state = ?slot.state,
                    "Peer contact window expired; stopped retries and withdrew route"
                );
            }
        }

        for addr in addrs_to_remove {
            self.withdraw_peer_route(&addr).await;
        }
    }

    fn reset_transport_backoff(&self) {
        self.transport_backoff
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .reset();
    }

    async fn withdraw_all_peer_routes(&mut self) {
        let mut addrs = Vec::new();
        for slot in self.peer_slots.values_mut() {
            if slot.route_registered {
                slot.route_registered = false;
                addrs.push(slot.cla_address());
            }
        }
        for addr in addrs {
            self.withdraw_peer_route(&addr).await;
        }
    }

    async fn withdraw_peer_route(&self, cla_addr: &ClaAddress) {
        match tokio::time::timeout(self.config.connect_timeout, self.sink.remove_peer(cla_addr))
            .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => warn!(error = %e, "Failed to withdraw peer route from BPA sink"),
            Err(_) => warn!("Timed out withdrawing peer route from BPA sink"),
        }
    }

    fn find_peer_slot_by_target(&self, target: &str) -> Option<&PeerSlot> {
        self.peer_slots.get(target).or_else(|| {
            self.peer_slots
                .values()
                .find(|slot| slot.entry.address.to_string() == target)
        })
    }

    fn prepare_forward(&self, target: &str, data: Bytes) -> Result<ForwardPrep> {
        if !self.state.is_active() {
            debug!(
                target = %target,
                state = ?self.state,
                "CLA is not active; rejecting outbound bundle"
            );
            return Ok(ForwardPrep::Early(ForwardBundleResult::NoNeighbour));
        }

        if self
            .active_window_deadline
            .is_some_and(|d| Instant::now() >= d)
        {
            return Ok(ForwardPrep::Early(ForwardBundleResult::NoNeighbour));
        }

        let matched_slot = self.find_peer_slot_by_target(target);
        if let Some(slot) = matched_slot {
            if !slot.state.is_active() {
                debug!(
                    target = %target,
                    node_id = %slot.entry.node_id,
                    peer_state = ?slot.state,
                    "Peer slot is not active; rejecting outbound bundle"
                );
                return Ok(ForwardPrep::Early(ForwardBundleResult::NoNeighbour));
            }
            if slot
                .active_window_deadline
                .is_some_and(|d| Instant::now() >= d)
            {
                return Ok(ForwardPrep::Early(ForwardBundleResult::NoNeighbour));
            }
        }

        if data.len() > self.config.max_frame_size {
            return Err(Error::PayloadTooLarge {
                size: data.len() as u64,
                max: self.config.max_frame_size as u64,
            });
        }

        let (cancel, node_id, peer_deadline, peer_generation) = match matched_slot {
            Some(slot) => (
                slot.cancel.child_token(),
                slot.parsed_node_id(),
                slot.active_window_deadline,
                Some((slot.entry.node_id.clone(), slot.generation)),
            ),
            None => (self.cancel_ctrl.child_token(), None, None, None),
        };

        Ok(ForwardPrep::Ready(PreparedForward {
            target: target.to_string(),
            data,
            node_id,
            cancel,
            window_deadline: min_deadline(self.active_window_deadline, peer_deadline),
            connect_timeout: self.config.connect_timeout,
            transport: self.transport.clone(),
            cla_generation: self.cla_generation,
            peer_generation,
        }))
    }

    /// Transmits a bundle frame directly through the driver with lifecycle guards, cancellation,
    /// and strict `connect_timeout` enforcement (ADR 0001 / ADR 0002 / ADR 0026).
    pub async fn send_bundle(&mut self, target: &str, data: Bytes) -> Result<ForwardBundleResult> {
        let prep = match self.prepare_forward(target, data)? {
            ForwardPrep::Early(res) => return Ok(res),
            ForwardPrep::Ready(prep) => prep,
        };

        let target_key = prep.target.clone();
        let node_id = prep.node_id.clone();
        let res = execute_transmit_guarded(prep).await?;

        if matches!(res, ForwardBundleResult::Sent) {
            self.record_session(target_key, node_id);
        }

        Ok(res)
    }

    fn prepare_inbound(
        &self,
        node_id: Option<NodeId>,
        source_addr: &str,
        bundle_data: Bytes,
    ) -> Result<PreparedInbound> {
        if !self.state.is_active() {
            debug!(
                source = %source_addr,
                state = ?self.state,
                "CLA is not active; rejecting inbound bundle"
            );
            return Err(Error::Inactive(format!(
                "CLA is {:?}; inbound traffic rejected",
                self.state
            )));
        }

        if self
            .active_window_deadline
            .is_some_and(|d| Instant::now() >= d)
        {
            return Err(Error::WindowExpired);
        }

        let matched_slot = node_id
            .as_ref()
            .and_then(|nid| self.peer_slots.get(&nid.to_string()))
            .or_else(|| self.find_peer_slot_by_target(source_addr));

        if let Some(slot) = matched_slot {
            if !slot.state.is_active() {
                debug!(
                    source = %source_addr,
                    node_id = %slot.entry.node_id,
                    peer_state = ?slot.state,
                    "Peer slot is not active; rejecting inbound bundle"
                );
                return Err(Error::Inactive(format!(
                    "peer '{}' is {:?}; inbound traffic rejected",
                    slot.entry.node_id, slot.state
                )));
            }
            if slot
                .active_window_deadline
                .is_some_and(|d| Instant::now() >= d)
            {
                return Err(Error::WindowExpired);
            }
        }

        if bundle_data.len() > self.config.max_frame_size {
            return Err(Error::PayloadTooLarge {
                size: bundle_data.len() as u64,
                max: self.config.max_frame_size as u64,
            });
        }

        self.enforce_inbound_auth(source_addr, &bundle_data)?;

        let (cancel, peer_deadline, peer_generation) = match matched_slot {
            Some(slot) => (
                slot.cancel.child_token(),
                slot.active_window_deadline,
                Some((slot.entry.node_id.clone(), slot.generation)),
            ),
            None => (self.cancel_ctrl.child_token(), None, None),
        };

        Ok(PreparedInbound {
            node_id,
            source_addr: source_addr.to_string(),
            bundle_data,
            cancel,
            window_deadline: min_deadline(self.active_window_deadline, peer_deadline),
            connect_timeout: self.config.connect_timeout,
            sink: self.sink.clone(),
            cla_generation: self.cla_generation,
            peer_generation,
        })
    }

    fn enforce_inbound_auth(&self, source_addr: &str, bundle_data: &[u8]) -> Result<()> {
        let auth_status = verify_bundle(bundle_data, &self.keystore);
        if !self.config.allow_unauthenticated_opt_in {
            if auth_status != AuthStatus::Valid {
                warn!(
                    source = %source_addr,
                    auth_status = ?auth_status,
                    "Rejecting inbound bundle under strict BPSec verification policy"
                );
                return Err(Error::Unauthenticated(format!(
                    "strict BPSec verification failed ({auth_status:?}); pass --allow-unauthenticated-bps-opt-in to opt in"
                )));
            }
        } else if auth_status != AuthStatus::Valid {
            warn!(
                source = %source_addr,
                auth_status = ?auth_status,
                "Accepting unauthenticated inbound bundle because allow_unauthenticated_opt_in is enabled"
            );
        }
        Ok(())
    }

    /// Delivers an inbound bundle received from the transport to the BPA sink, enforcing
    /// lifecycle silence (`DISABLED`/`PAUSED_BY_USER`), strict BPSec authentication by default,
    /// cancellation, and `connect_timeout` bounds (ADR 0001 / ADR 0002 / ADR 0026).
    pub async fn deliver_inbound(
        &mut self,
        node_id: Option<&NodeId>,
        source_addr: &str,
        bundle_data: Bytes,
    ) -> Result<()> {
        let prep = self.prepare_inbound(node_id.cloned(), source_addr, bundle_data)?;
        let source_key = prep.source_addr.clone();
        let peer_node = prep.node_id.clone();

        execute_inbound_dispatch_guarded(prep).await?;

        self.record_session(source_key, peer_node);
        Ok(())
    }

    /// Establishes a link to `target` using the CLA's transport-level [`ExponentialBackoff`],
    /// bounded by lifecycle active state, `connect_timeout`, cancellation, and an optional
    /// contact window deadline.
    pub async fn connect_transport_with_backoff(
        &self,
        target: &str,
        window_deadline: Option<Instant>,
    ) -> Result<()> {
        if !self.state.is_active() {
            return Err(Error::Inactive(format!(
                "CLA is {:?}; cannot connect transport",
                self.state
            )));
        }
        if self
            .active_window_deadline
            .is_some_and(|d| Instant::now() >= d)
        {
            return Err(Error::WindowExpired);
        }
        let ctx = DialContext {
            target: target.to_string(),
            transport: self.transport.clone(),
            connect_timeout: self.config.connect_timeout,
            backoff: self.transport_backoff.clone(),
            cancel: self.cancel_ctrl.child_token(),
            window_deadline: min_deadline(self.active_window_deadline, window_deadline),
        };
        dial_with_backoff(ctx).await
    }

    fn prune_stale_sessions(&mut self) {
        let timeout = self.config.session_idle_timeout;
        let now = Instant::now();
        let stale: Vec<String> = self
            .active_sessions
            .iter()
            .filter(|(_, session)| now.duration_since(session.last_activity) >= timeout)
            .map(|(k, _)| k.clone())
            .collect();
        for key in stale {
            self.remove_session(&key);
        }
    }
}

async fn execute_transmit_guarded(prep: PreparedForward) -> Result<ForwardBundleResult> {
    if prep.cancel.is_cancelled() {
        return Err(Error::Aborted);
    }
    if prep
        .window_deadline
        .is_some_and(|deadline| Instant::now() >= deadline)
    {
        return Err(Error::WindowExpired);
    }

    debug!(
        target = %prep.target,
        bytes = prep.data.len(),
        "Forwarding bundle frame via CLA driver"
    );

    let transmit_fut = tokio::time::timeout(
        prep.connect_timeout,
        prep.transport.transmit(&prep.target, prep.data),
    );

    tokio::select! {
        biased;
        _ = prep.cancel.cancelled() => Err(Error::Aborted),
        _ = sleep_until_optional(prep.window_deadline) => Err(Error::WindowExpired),
        res = transmit_fut => match res {
            Ok(inner) => inner,
            Err(_) => Err(Error::Timeout),
        },
    }
}

async fn execute_inbound_dispatch_guarded(mut prep: PreparedInbound) -> Result<()> {
    if prep.cancel.is_cancelled() {
        return Err(Error::Aborted);
    }
    if prep
        .window_deadline
        .is_some_and(|deadline| Instant::now() >= deadline)
    {
        return Err(Error::WindowExpired);
    }

    let cla_addr = to_cla_address(&prep.source_addr);
    let dispatch_fut = tokio::time::timeout(
        prep.connect_timeout,
        prep.sink.dispatch(
            prep.node_id.as_ref(),
            Some(&cla_addr),
            &mut prep.bundle_data,
        ),
    );

    let outcome = tokio::select! {
        biased;
        _ = prep.cancel.cancelled() => return Err(Error::Aborted),
        _ = sleep_until_optional(prep.window_deadline) => return Err(Error::WindowExpired),
        res = dispatch_fut => match res {
            Ok(inner) => inner,
            Err(_) => return Err(Error::Timeout),
        },
    };

    match outcome {
        Ok(Acceptance::Accepted) => {
            debug!(source = %prep.source_addr, "Inbound bundle delivered and accepted by BPA");
            Ok(())
        }
        Ok(Acceptance::Refused) => {
            warn!(source = %prep.source_addr, "Inbound bundle refused by BPA");
            Ok(())
        }
        Err(e) => {
            error!(source = %prep.source_addr, error = %e, "Failed to dispatch bundle to BPA sink");
            Err(Error::Io(std::io::Error::other(e.to_string())))
        }
    }
}

/// Retries [`Transport::connect`] using [`ExponentialBackoff`] with jitter, strict
/// `connect_timeout` per attempt, cancellation on pause/disable/abort, `max_retries` enforcement,
/// and unconditional termination when `window_deadline` expires (ADR 0002 / ADR 0026 §1).
async fn dial_with_backoff(ctx: DialContext) -> Result<()> {
    loop {
        if ctx.cancel.is_cancelled() {
            return Err(Error::Aborted);
        }
        if ctx.window_deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(Error::WindowExpired);
        }

        let attempt_res = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return Err(Error::Aborted),
            _ = sleep_until_optional(ctx.window_deadline) => return Err(Error::WindowExpired),
            res = tokio::time::timeout(ctx.connect_timeout, ctx.transport.connect(&ctx.target)) => {
                match res {
                    Ok(inner) => inner,
                    Err(_) => Err(Error::Timeout),
                }
            }
        };

        match attempt_res {
            Ok(()) => {
                // Re-check cancellation under the lock so we never report success after Pause/Disable.
                let mut guard = ctx.backoff.lock().unwrap_or_else(|p| p.into_inner());
                if ctx.cancel.is_cancelled() {
                    guard.reset();
                    return Err(Error::Aborted);
                }
                guard.reset();
                return Ok(());
            }
            Err(err) => {
                debug!(target = %ctx.target, error = %err, "Transport connect attempt failed");
                if ctx.window_deadline.is_some_and(|d| Instant::now() >= d) {
                    return Err(Error::WindowExpired);
                }

                // Check cancellation while holding the backoff lock to remain race-free with Pause/Disable resets.
                let next_delay = {
                    let mut guard = ctx.backoff.lock().unwrap_or_else(|p| p.into_inner());
                    if ctx.cancel.is_cancelled() {
                        return Err(Error::Aborted);
                    }
                    match guard.next_delay() {
                        Some(delay) => Ok(delay),
                        None => Err(Error::RetriesExhausted {
                            attempts: guard.attempts(),
                        }),
                    }
                }?;

                let sleep_dur = match ctx.window_deadline {
                    Some(deadline) => {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            return Err(Error::WindowExpired);
                        }
                        next_delay.min(remaining)
                    }
                    None => next_delay,
                };

                tokio::select! {
                    biased;
                    _ = ctx.cancel.cancelled() => return Err(Error::Aborted),
                    _ = sleep_until_optional(ctx.window_deadline) => return Err(Error::WindowExpired),
                    _ = tokio::time::sleep(sleep_dur) => {}
                }
            }
        }
    }
}

fn compute_cla_state(
    enabled: bool,
    schedule: &ScheduleMetadata,
    now: SystemTime,
) -> (LifecycleState, Option<Instant>) {
    if !enabled {
        return (LifecycleState::Disabled, None);
    }

    match schedule.mode {
        OperatingMode::Continuous => (LifecycleState::Active, None),
        OperatingMode::Scheduled => match schedule.active_remaining_at(now) {
            Some(remaining) => (
                LifecycleState::Active,
                Instant::now().checked_add(remaining),
            ),
            None => (LifecycleState::IdleScheduled, None),
        },
        OperatingMode::OneShot => match schedule.active_remaining_at(now) {
            Some(remaining) => (
                LifecycleState::Active,
                Instant::now().checked_add(remaining),
            ),
            None => (LifecycleState::IdleManual, None),
        },
    }
}

fn compute_peer_state(
    cla_state: LifecycleState,
    cla_deadline: Option<Instant>,
    peer: &PeerEntry,
    user_paused: bool,
    now: SystemTime,
) -> (LifecycleState, Option<Instant>) {
    if !peer.enabled {
        return (LifecycleState::Disabled, None);
    }

    match cla_state {
        LifecycleState::Disabled => (LifecycleState::Disabled, None),
        LifecycleState::PausedByUser => (LifecycleState::PausedByUser, None),
        LifecycleState::IdleScheduled => (LifecycleState::IdleScheduled, None),
        LifecycleState::IdleManual => (LifecycleState::IdleManual, None),
        LifecycleState::Active => {
            if user_paused {
                return (LifecycleState::PausedByUser, None);
            }
            match peer.schedule.mode {
                OperatingMode::Continuous => (LifecycleState::Active, cla_deadline),
                OperatingMode::Scheduled => match peer.schedule.active_remaining_at(now) {
                    Some(rem) => (
                        LifecycleState::Active,
                        min_deadline(cla_deadline, Instant::now().checked_add(rem)),
                    ),
                    None => (LifecycleState::IdleScheduled, None),
                },
                OperatingMode::OneShot => match peer.schedule.active_remaining_at(now) {
                    Some(rem) => (
                        LifecycleState::Active,
                        min_deadline(cla_deadline, Instant::now().checked_add(rem)),
                    ),
                    None => (LifecycleState::IdleManual, None),
                },
            }
        }
    }
}

const fn dormant_state_for_mode(mode: OperatingMode) -> LifecycleState {
    match mode {
        OperatingMode::Continuous => LifecycleState::Active,
        OperatingMode::Scheduled => LifecycleState::IdleScheduled,
        OperatingMode::OneShot => LifecycleState::IdleManual,
    }
}

const fn dormant_state_for_peer(
    cla_mode: OperatingMode,
    peer_mode: OperatingMode,
) -> LifecycleState {
    match peer_mode {
        OperatingMode::Scheduled => LifecycleState::IdleScheduled,
        OperatingMode::OneShot => LifecycleState::IdleManual,
        OperatingMode::Continuous => dormant_state_for_mode(cla_mode),
    }
}

fn min_deadline(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

async fn sleep_until_optional(deadline: Option<Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending::<()>().await,
    }
}
