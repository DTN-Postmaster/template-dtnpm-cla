//! Template Convergence Layer Adapter (CLA) for DTN Postmaster.
//! Implements [`hardy_bpa::cla::Cla`].

pub mod cla;
pub mod config;
pub mod driver;
pub mod error;

pub use cla::TemplateCla;
pub use config::{
    ClaConfig, ContactWindow, OperatingMode, PeerEntry, RetryBackoffConfig, ScheduleMetadata,
};
pub use driver::{
    DEFAULT_MAX_ACTIVE_SESSIONS, Driver, DriverCommand, DriverDeps, DriverSnapshot, LifecycleState,
    LoopbackTransport, PeerSnapshot, SessionCancelController, Transport, from_cla_address,
    to_cla_address,
};
pub use error::{Error, Result};
