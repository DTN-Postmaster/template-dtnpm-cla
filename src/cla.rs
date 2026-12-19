//! BPA Convergence Layer Adapter implementation for `template-dtnpm-cla`.

use std::collections::HashMap;
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use dtnpm_core::security::{DirectionalKeyStore, VerifyPolicy};
use hardy_async::TaskPool;
use hardy_bpa::async_trait;
use hardy_bpa::cla::{
    Cla, ClaAddress, ClaInit, ForwardBundleResult, Result as ClaResult, Segment, Sink,
};
use hardy_bpa::stream::{Receiver, buffer_stream};
use hardy_bpv7::bundle::Id;
use hardy_bpv7::eid::NodeId;
use tokio::sync::{RwLock, mpsc, oneshot};
use tracing::{debug, info};

use crate::config::{ClaConfig, PeerEntry};
use crate::driver::{
    Driver, DriverCommand, DriverDeps, DriverSnapshot, LoopbackTransport, SessionCancelController,
    Transport, from_cla_address, to_cla_address,
};
use crate::error::{Error, Result};

struct ClaInner {
    sink: Arc<dyn Sink>,
    tasks: Arc<TaskPool>,
    cmd_tx: mpsc::Sender<DriverCommand>,
    cancel_ctrl: Arc<SessionCancelController>,
    driver_handle: tokio::task::JoinHandle<()>,
}

/// Convergence Layer Adapter for `template-dtnpm-cla`.
///
/// Implements [`hardy_bpa::cla::Cla`] with long-lived in-place [`Driver`] and [`Sink`] reuse
/// across disable/enable and pause/resume lifecycle transitions (ADR 0001 / ADR 0026).
#[derive(Clone)]
pub struct TemplateCla {
    config: ClaConfig,
    peers: Arc<RwLock<HashMap<String, PeerEntry>>>,
    transport: Arc<dyn Transport>,
    keystore: Arc<DirectionalKeyStore>,
    inner: Arc<RwLock<Option<ClaInner>>>,
}

impl TemplateCla {
    /// Create a new instance of [`TemplateCla`] with the default loopback transport and an
    /// in-memory [`DirectionalKeyStore`] configured to [`VerifyPolicy::Strict`] (unless
    /// `config.allow_unauthenticated_opt_in` is explicitly `true`).
    #[must_use]
    pub fn new(config: ClaConfig) -> Self {
        let keystore = default_keystore_for_config(&config);
        let peers_map: HashMap<String, PeerEntry> = config
            .peers
            .values()
            .map(|p| (p.node_id.clone(), p.clone()))
            .collect();
        Self {
            config,
            peers: Arc::new(RwLock::new(peers_map)),
            transport: Arc::new(LoopbackTransport),
            keystore: Arc::new(keystore),
            inner: Arc::new(RwLock::new(None)),
        }
    }

    /// Overrides the transport implementation used by the background [`Driver`].
    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn Transport>) -> Self {
        self.transport = transport;
        self
    }

    /// Overrides the RFC 9172 BPSec [`DirectionalKeyStore`] used to verify inbound bundles.
    ///
    /// Note: when `config.allow_unauthenticated_opt_in` is `false` (the default), the driver
    /// enforces fail-closed `AuthStatus::Valid`-only verification; passing a keystore configured
    /// with `VerifyPolicy::Ignore` will therefore reject all inbound bundles.
    #[must_use]
    pub fn with_keystore(mut self, keystore: Arc<DirectionalKeyStore>) -> Self {
        self.keystore = keystore;
        self
    }

    /// Returns a reference to the configured [`DirectionalKeyStore`].
    #[must_use]
    pub fn keystore(&self) -> &Arc<DirectionalKeyStore> {
        &self.keystore
    }

    /// Initialisation parameters for BPA registration.
    #[must_use]
    pub fn cla_init(&self) -> ClaInit {
        ClaInit {
            address_type: None,
            lane_count: NonZeroU32::new(1),
            max_bundle_size: NonZeroU64::new(self.config.max_frame_size as u64),
        }
    }

    async fn driver_handles(
        &self,
    ) -> Result<(mpsc::Sender<DriverCommand>, Arc<SessionCancelController>)> {
        let inner_guard = self.inner.read().await;
        let inner = inner_guard.as_ref().ok_or(Error::NotRegistered)?;
        Ok((inner.cmd_tx.clone(), inner.cancel_ctrl.clone()))
    }

    async fn send_driver_request<T, F>(&self, build_cmd: F) -> Result<T>
    where
        F: FnOnce(oneshot::Sender<Result<T>>) -> DriverCommand,
    {
        self.send_driver_request_with_cancel(false, build_cmd).await
    }

    async fn send_driver_request_with_cancel<T, F>(
        &self,
        cancel_active_first: bool,
        build_cmd: F,
    ) -> Result<T>
    where
        F: FnOnce(oneshot::Sender<Result<T>>) -> DriverCommand,
    {
        let (cmd_tx, cancel_ctrl) = self.driver_handles().await?;
        if cancel_active_first {
            cancel_ctrl.cancel_and_rotate();
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        tokio::time::timeout(self.config.connect_timeout, async {
            cmd_tx
                .send(build_cmd(reply_tx))
                .await
                .map_err(|_| Error::DriverClosed)?;
            reply_rx.await.map_err(|_| Error::DriverClosed)?
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    /// Registers (or updates) a peer mapping dynamically so both the [`Driver`] and
    /// [`Self::peer_resolver`] immediately reflect it.
    pub async fn register_peer(&self, peer: PeerEntry) -> Result<()> {
        peer.validate()?;
        self.send_driver_request(|reply| DriverCommand::RegisterPeer { peer, reply })
            .await
    }

    /// Connects/dials a registered peer using exponential backoff with jitter.
    pub async fn connect_peer(&self, node_id: impl Into<String>) -> Result<()> {
        let node_id = node_id.into();
        let (cmd_tx, _) = self.driver_handles().await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tokio::time::timeout(
            self.config.connect_timeout,
            cmd_tx.send(DriverCommand::ConnectPeer {
                node_id,
                reply: reply_tx,
            }),
        )
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::DriverClosed)?;

        // Backoff loop itself enforces per-attempt `connect_timeout`, `max_retries`,
        // cancellation, and scheduled window expiry.
        reply_rx.await.map_err(|_| Error::DriverClosed)?
    }

    /// Transitions the CLA to `DISABLED` in-place (reusing `ClaInner`, `Driver`, and `Sink`),
    /// immediately aborting active TX/sessions, rejecting inbound traffic, and cascading to all
    /// peers while preserving individual `peer.enabled` flags (ADR 0026 §2, §4, §5).
    pub async fn disable(&self) -> Result<()> {
        self.send_driver_request_with_cancel(true, |reply| DriverCommand::Disable { reply })
            .await
    }

    /// Transitions the CLA from `DISABLED` to enabled in-place (reusing `ClaInner`, `Driver`,
    /// and `Sink`), activating only peers whose `peer.enabled` flag is `true` (ADR 0026 §4, §5).
    pub async fn enable(&self) -> Result<()> {
        self.send_driver_request(|reply| DriverCommand::Enable { reply })
            .await
    }

    /// Transitions the CLA to `PAUSED_BY_USER` in-place, immediately aborting active TX/sessions,
    /// rejecting inbound traffic, resetting backoffs, and cascading to all peers (ADR 0026 §2, §4).
    pub async fn pause(&self) -> Result<()> {
        self.send_driver_request_with_cancel(true, |reply| DriverCommand::Pause { reply })
            .await
    }

    /// Clears `PAUSED_BY_USER` uniformly on the CLA and all enabled peers in-place, while
    /// keeping individually disabled peers (`peer.enabled = false`) disabled (ADR 0026 §4).
    pub async fn resume(&self) -> Result<()> {
        self.send_driver_request(|reply| DriverCommand::Resume { reply })
            .await
    }

    /// Immediately aborts active TX/sessions, resets backoffs, and withdraws active peer routes
    /// in-place without tearing down the `Driver` or BPA `Sink` (ADR 0026 §4).
    pub async fn abort(&self) -> Result<()> {
        self.send_driver_request_with_cancel(true, |reply| DriverCommand::Abort { reply })
            .await
    }

    /// Opens a manual/opportunistic bounded contact window of `duration` on the CLA.
    pub async fn open_window(&self, duration: Duration) -> Result<()> {
        self.send_driver_request(|reply| DriverCommand::OpenWindow { duration, reply })
            .await
    }

    /// Disables a single peer slot in-place (`peer.enabled = false`), cancelling its sessions,
    /// resetting its backoff, and withdrawing its BPA route.
    pub async fn disable_peer(&self, node_id: impl Into<String>) -> Result<()> {
        let node_id = node_id.into();
        self.send_driver_request(|reply| DriverCommand::DisablePeer { node_id, reply })
            .await
    }

    /// Enables a single peer slot in-place (`peer.enabled = true`).
    pub async fn enable_peer(&self, node_id: impl Into<String>) -> Result<()> {
        let node_id = node_id.into();
        self.send_driver_request(|reply| DriverCommand::EnablePeer { node_id, reply })
            .await
    }

    /// Pauses a single peer slot in-place (`PAUSED_BY_USER`), cancelling its sessions,
    /// resetting its backoff, and withdrawing its BPA route.
    pub async fn pause_peer(&self, node_id: impl Into<String>) -> Result<()> {
        let node_id = node_id.into();
        self.send_driver_request(|reply| DriverCommand::PausePeer { node_id, reply })
            .await
    }

    /// Resumes a single peer slot in-place from `PAUSED_BY_USER`.
    pub async fn resume_peer(&self, node_id: impl Into<String>) -> Result<()> {
        let node_id = node_id.into();
        self.send_driver_request(|reply| DriverCommand::ResumePeer { node_id, reply })
            .await
    }

    /// Aborts active sessions/dials for a single peer slot in-place and withdraws its BPA route.
    pub async fn abort_peer(&self, node_id: impl Into<String>) -> Result<()> {
        let node_id = node_id.into();
        self.send_driver_request(|reply| DriverCommand::AbortPeer { node_id, reply })
            .await
    }

    /// Opens a manual bounded contact window of `duration` for a single peer slot.
    pub async fn open_peer_window(
        &self,
        node_id: impl Into<String>,
        duration: Duration,
    ) -> Result<()> {
        let node_id = node_id.into();
        self.send_driver_request(|reply| DriverCommand::OpenPeerWindow {
            node_id,
            duration,
            reply,
        })
        .await
    }

    /// Submits an inbound bundle frame through the [`Driver`], enforcing lifecycle state silence,
    /// strict BPSec authentication (unless opted out), cancellation, and `connect_timeout`.
    pub async fn deliver_inbound(
        &self,
        node_id: Option<NodeId>,
        source_addr: impl Into<String>,
        data: Bytes,
    ) -> Result<()> {
        let source_addr = source_addr.into();
        self.send_driver_request(|reply| DriverCommand::DeliverInbound {
            node_id,
            source_addr,
            data,
            reply,
        })
        .await
    }

    /// Captures a point-in-time snapshot of the running [`Driver`] and its peer slots.
    pub async fn snapshot(&self) -> Result<DriverSnapshot> {
        let (cmd_tx, _) = self.driver_handles().await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tokio::time::timeout(self.config.connect_timeout, async {
            cmd_tx
                .send(DriverCommand::Snapshot { reply: reply_tx })
                .await
                .map_err(|_| Error::DriverClosed)?;
            reply_rx.await.map_err(|_| Error::DriverClosed)
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    /// Disconnects any active transport session.
    pub async fn disconnect(&self) -> Result<()> {
        self.send_driver_request(|reply| DriverCommand::Disconnect { reply })
            .await
    }

    /// Close connection associated with an address.
    pub async fn close(&self, cla_addr: &ClaAddress) {
        debug!(cla_address = ?cla_addr, "Close requested for CLA address");
    }

    /// Resolve a DTN [`NodeId`] to a local [`ClaAddress`], covering both static configuration
    /// peers and dynamically registered peers.
    pub async fn peer_resolver(&self, peer: &NodeId) -> Option<ClaAddress> {
        let peer_str = peer.to_string();
        let guard = self.peers.read().await;
        guard
            .get(&peer_str)
            .map(|entry| to_cla_address(&entry.address.to_string()))
    }

    /// Unregisters this CLA from the BPA and shuts down background tasks.
    pub async fn unregister(&self) {
        let inner_opt = {
            let mut inner_guard = self.inner.write().await;
            inner_guard.take()
        };
        if let Some(inner) = inner_opt {
            inner.cancel_ctrl.cancel_and_rotate();
            inner.sink.unregister().await;
            let _ = inner.cmd_tx.send(DriverCommand::Shutdown).await;
            let _ = inner.driver_handle.await;
            inner.tasks.shutdown().await;
        }
    }
}

fn default_keystore_for_config(config: &ClaConfig) -> DirectionalKeyStore {
    let keystore = DirectionalKeyStore::empty();
    let policy = if config.allow_unauthenticated_opt_in {
        VerifyPolicy::Warn
    } else {
        VerifyPolicy::Strict
    };
    let _ = keystore.set_policy(policy);
    keystore
}

#[async_trait]
impl Cla for TemplateCla {
    async fn on_register(
        &self,
        sink: Box<dyn Sink>,
        _node_ids: &[NodeId],
        _max_bundle_size: Option<NonZeroU64>,
    ) {
        info!(
            enabled = self.config.enabled,
            mode = ?self.config.schedule.mode,
            "Registering Template CLA with BPA"
        );
        let sink: Arc<dyn Sink> = sink.into();
        let tasks = Arc::new(TaskPool::new());
        let cancel_ctrl = Arc::new(SessionCancelController::new());
        let (cmd_tx, cmd_rx) = mpsc::channel(64);

        let driver_handle = Driver::spawn(DriverDeps {
            config: self.config.clone(),
            sink: sink.clone(),
            tasks: tasks.clone(),
            peers: self.peers.clone(),
            transport: self.transport.clone(),
            keystore: self.keystore.clone(),
            cancel_ctrl: cancel_ctrl.clone(),
            cmd_rx,
        });

        let previous = {
            let mut inner_guard = self.inner.write().await;
            inner_guard.replace(ClaInner {
                sink,
                tasks,
                cmd_tx,
                cancel_ctrl,
                driver_handle,
            })
        };
        if let Some(prev) = previous {
            prev.cancel_ctrl.cancel_and_rotate();
            let _ = prev.cmd_tx.send(DriverCommand::Shutdown).await;
            let _ = prev.driver_handle.await;
            prev.tasks.shutdown().await;
        }
    }

    async fn on_unregister(&self) {
        info!("Unregistering Template CLA from BPA");
        let inner_opt = {
            let mut inner_guard = self.inner.write().await;
            inner_guard.take()
        };
        if let Some(inner) = inner_opt {
            inner.cancel_ctrl.cancel_and_rotate();
            let _ = inner.cmd_tx.send(DriverCommand::Shutdown).await;
            let _ = inner.driver_handle.await;
            inner.tasks.shutdown().await;
        }
    }

    async fn forward(
        &self,
        _lane: Option<u32>,
        cla_addr: &ClaAddress,
        bundle_id: &Id,
        total_len: u64,
        stream: &mut dyn Receiver<Segment>,
    ) -> ClaResult<ForwardBundleResult> {
        let cmd_tx = {
            let inner_guard = self.inner.read().await;
            let inner = inner_guard
                .as_ref()
                .ok_or(hardy_bpa::cla::Error::Disconnected)?;
            inner.cmd_tx.clone()
        };

        if total_len > self.config.max_frame_size as u64 {
            return Err(hardy_bpa::cla::Error::from(Error::PayloadTooLarge {
                size: total_len,
                max: self.config.max_frame_size as u64,
            }));
        }

        let Some(target) = from_cla_address(cla_addr) else {
            return Ok(ForwardBundleResult::NoNeighbour);
        };

        let bundle_bytes = tokio::time::timeout(
            self.config.connect_timeout,
            buffer_stream(stream, total_len),
        )
        .await
        .map_err(|_| hardy_bpa::cla::Error::from(Error::Timeout))?
        .map_err(Error::Buffer)?;

        debug!(
            bundle_id = %bundle_id,
            target = %target,
            bytes = bundle_bytes.len(),
            "Forwarding bundle frame via CLA"
        );

        let (reply_tx, reply_rx) = oneshot::channel();
        let round_trip = tokio::time::timeout(self.config.connect_timeout, async {
            cmd_tx
                .send(DriverCommand::ForwardBundle {
                    target,
                    data: bundle_bytes,
                    reply: reply_tx,
                })
                .await
                .map_err(|_| hardy_bpa::cla::Error::Disconnected)?;

            match reply_rx.await {
                Ok(Ok(res)) => Ok(res),
                Ok(Err(e)) => Err(hardy_bpa::cla::Error::from(e)),
                Err(_) => Err(hardy_bpa::cla::Error::Disconnected),
            }
        })
        .await;

        match round_trip {
            Ok(res) => res,
            Err(_) => Err(hardy_bpa::cla::Error::from(Error::Timeout)),
        }
    }
}
