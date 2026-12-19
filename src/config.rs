use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dtnpm_core::backoff::BackoffConfig;
use dtnpm_core::coordinator::cron::CronExpr;
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Default maximum frame size in bytes (64 KiB).
pub const DEFAULT_MAX_FRAME: usize = 65_535;

/// Default connection and frame transmission timeout (10 seconds).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default idle session eviction timeout (5 minutes).
pub const DEFAULT_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Operating mode governing startup dormancy and contact window behavior (ADR 0026 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum OperatingMode {
    /// Always-on CLA: activates unconditionally at startup when `enabled = true`.
    #[default]
    Continuous,
    /// Scheduled CLA: remains dormant (`IDLE_SCHEDULED`) at startup unless strictly inside
    /// an active contact window (mid-window catch-up).
    Scheduled,
    /// One-shot / manual CLA: remains dormant (`IDLE_MANUAL`) at startup unless strictly inside
    /// an active contact window (mid-window catch-up).
    OneShot,
}

/// Bounded UTC contact window defined by half-open Unix epoch millisecond bounds
/// `[start_epoch_ms, end_epoch_ms)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ContactWindow {
    /// Inclusive window start as milliseconds since [`UNIX_EPOCH`].
    pub start_epoch_ms: u64,
    /// Exclusive window end as milliseconds since [`UNIX_EPOCH`].
    pub end_epoch_ms: u64,
}

impl ContactWindow {
    /// Constructs a [`ContactWindow`] from [`SystemTime`] bounds, rejecting `end <= start`.
    pub fn from_system_times(start: SystemTime, end: SystemTime) -> Result<Self> {
        let start_epoch_ms = system_time_to_epoch_ms(start)?;
        let end_epoch_ms = system_time_to_epoch_ms(end)?;
        let window = Self {
            start_epoch_ms,
            end_epoch_ms,
        };
        window.validate()?;
        Ok(window)
    }

    /// Constructs a [`ContactWindow`] centered around `now` with `elapsed` before `now` and
    /// `remaining` after `now` (useful for mid-window catch-up scenarios).
    pub fn around(now: SystemTime, elapsed: Duration, remaining: Duration) -> Result<Self> {
        let start = now
            .checked_sub(elapsed)
            .ok_or_else(|| Error::InvalidConfig("contact window start underflows clock".into()))?;
        let end = now
            .checked_add(remaining)
            .ok_or_else(|| Error::InvalidConfig("contact window end overflows clock".into()))?;
        Self::from_system_times(start, end)
    }

    /// Returns `true` when `now` lies strictly inside `[start_epoch_ms, end_epoch_ms)`.
    #[must_use]
    pub fn is_active_at(&self, now: SystemTime) -> bool {
        self.remaining_at(now).is_some()
    }

    /// Returns the remaining duration if `now` is strictly inside `[start_epoch_ms, end_epoch_ms)`.
    #[must_use]
    pub fn remaining_at(&self, now: SystemTime) -> Option<Duration> {
        let now_ms = system_time_to_epoch_ms(now).ok()?;
        if now_ms >= self.start_epoch_ms && now_ms < self.end_epoch_ms {
            Some(Duration::from_millis(self.end_epoch_ms - now_ms))
        } else {
            None
        }
    }

    /// Validates that `end_epoch_ms > start_epoch_ms`.
    pub fn validate(&self) -> Result<()> {
        if self.end_epoch_ms <= self.start_epoch_ms {
            return Err(Error::InvalidConfig(
                "contact window end_epoch_ms must be strictly greater than start_epoch_ms"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

fn system_time_to_epoch_ms(t: SystemTime) -> Result<u64> {
    let dur = t
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::InvalidConfig("timestamp predates UNIX_EPOCH".to_string()))?;
    u64::try_from(dur.as_millis())
        .map_err(|_| Error::InvalidConfig("timestamp exceeds u64 milliseconds".to_string()))
}

/// Evaluates whether `now` falls strictly inside `[prev_cron_match, prev_cron_match + duration)`
/// for a 5-field UTC [`CronExpr`], returning the remaining window duration if so.
fn cron_active_remaining_at(
    expr: &CronExpr,
    window_duration: Duration,
    now: SystemTime,
) -> Option<Duration> {
    let dur_ms = window_duration.as_millis();
    if dur_ms == 0 {
        return None;
    }
    let now_ms = u128::from(system_time_to_epoch_ms(now).ok()?);
    let now_secs = now_ms / 1_000;
    let mut cand_min = u64::try_from(now_secs / 60).ok()?;

    // Bound scan to windows that can still overlap `now` (capped to ~4 years matching CronExpr).
    const MAX_LOOKBACK_MINUTES: u64 = 366 * 4 * 1_440;
    let lookback_mins = u64::try_from(dur_ms / 60_000)
        .unwrap_or(MAX_LOOKBACK_MINUTES)
        .min(MAX_LOOKBACK_MINUTES);
    let floor_min = cand_min.saturating_sub(lookback_mins.saturating_add(1));

    loop {
        let start_ms = u128::from(cand_min) * 60_000;
        let end_ms = start_ms.saturating_add(dur_ms);
        if end_ms <= now_ms {
            return None;
        }

        let (month, day, dow, hour, minute) = utc_calendar_from_epoch_minute(cand_min);
        let date_matches = (expr.month & (1u16 << month)) != 0
            && (expr.dom & (1u32 << day)) != 0
            && (expr.dow & (1u8 << dow)) != 0;

        if !date_matches {
            let prev_day = (cand_min / 1_440).checked_sub(1)?;
            cand_min = prev_day.saturating_mul(1_440).saturating_add(1_439);
        } else if (expr.hour & (1u32 << hour)) == 0 {
            let prev_hour = (cand_min / 60).checked_sub(1)?;
            cand_min = prev_hour.saturating_mul(60).saturating_add(59);
        } else if (expr.minute & (1u64 << minute)) == 0 {
            cand_min = cand_min.checked_sub(1)?;
        } else if start_ms <= now_ms && now_ms < end_ms {
            let remaining_ms = end_ms - now_ms;
            let rem_u64 = u64::try_from(remaining_ms).unwrap_or(u64::MAX);
            return Some(Duration::from_millis(rem_u64));
        } else {
            return None;
        }

        if cand_min < floor_min {
            return None;
        }
    }
}

/// Converts minutes since `1970-01-01T00:00:00Z` into UTC `(month, day, dow, hour, minute)`
/// where `month` is `1..=12`, `day` is `1..=31`, `dow` is `0..=6` (`0 = Sunday`).
fn utc_calendar_from_epoch_minute(epoch_min: u64) -> (u32, u32, u8, u32, u32) {
    let days = (epoch_min / 1_440) as i64;
    let min_of_day = (epoch_min % 1_440) as u32;
    let hour = min_of_day / 60;
    let minute = min_of_day % 60;
    // 1970-01-01 was Thursday (4), with 0 = Sunday.
    let dow = (days + 4).rem_euclid(7) as u8;

    // Howard Hinnant's exact civil-from-days conversion for proleptic Gregorian UTC dates.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;

    (month, day, dow, hour, minute)
}

/// Schedule metadata for a CLA or individual peer (ADR 0026 §6).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ScheduleMetadata {
    /// Operating mode (`continuous`, `scheduled`, or `one-shot`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub mode: OperatingMode,

    /// Optional explicit contact window used for mid-window catch-up and expiry enforcement.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub window: Option<ContactWindow>,

    /// Optional 5-field UTC cron expression for recurring scheduled contacts.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub cron: Option<String>,

    /// Recurring contact duration (required when `cron` is specified).
    #[cfg_attr(
        feature = "serde",
        serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "dtnpm_core::duration::serde_duration_opt"
        )
    )]
    pub window_duration: Option<Duration>,
}

impl ScheduleMetadata {
    /// Continuous (always-on) schedule metadata.
    #[must_use]
    pub const fn continuous() -> Self {
        Self {
            mode: OperatingMode::Continuous,
            window: None,
            cron: None,
            window_duration: None,
        }
    }

    /// Scheduled operating mode with an optional active/upcoming [`ContactWindow`].
    #[must_use]
    pub const fn scheduled(window: Option<ContactWindow>) -> Self {
        Self {
            mode: OperatingMode::Scheduled,
            window,
            cron: None,
            window_duration: None,
        }
    }

    /// One-shot operating mode with an optional [`ContactWindow`].
    #[must_use]
    pub const fn one_shot(window: Option<ContactWindow>) -> Self {
        Self {
            mode: OperatingMode::OneShot,
            window,
            cron: None,
            window_duration: None,
        }
    }

    /// Returns the remaining duration if `now` falls strictly inside an active contact window
    /// (either an explicit [`ContactWindow`] or a recurring UTC `cron` + `window_duration` slot
    /// in [`OperatingMode::Scheduled`]).
    #[must_use]
    pub fn active_remaining_at(&self, now: SystemTime) -> Option<Duration> {
        let explicit_rem = self.window.and_then(|w| w.remaining_at(now));
        let cron_rem = if self.mode == OperatingMode::Scheduled {
            match (self.cron.as_deref(), self.window_duration) {
                (Some(expr_str), Some(dur)) if !dur.is_zero() => CronExpr::parse(expr_str)
                    .ok()
                    .and_then(|expr| cron_active_remaining_at(&expr, dur, now)),
                _ => None,
            }
        } else {
            None
        };

        match (explicit_rem, cron_rem) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }

    /// Validates schedule consistency and cron syntax.
    pub fn validate(&self) -> Result<()> {
        if let Some(window) = &self.window {
            window.validate()?;
        }

        match self.mode {
            OperatingMode::Continuous => {
                if self.cron.is_some() || self.window.is_some() || self.window_duration.is_some() {
                    return Err(Error::InvalidConfig(
                        "continuous mode cannot specify cron, window, or window_duration"
                            .to_string(),
                    ));
                }
            }
            OperatingMode::OneShot => {
                if self.cron.is_some() {
                    return Err(Error::InvalidConfig(
                        "one-shot mode cannot specify a recurring cron expression".to_string(),
                    ));
                }
                if let Some(dur) = self.window_duration
                    && dur.is_zero()
                {
                    return Err(Error::InvalidConfig(
                        "window_duration cannot be zero".to_string(),
                    ));
                }
            }
            OperatingMode::Scheduled => {
                if let Some(ref expr) = self.cron {
                    CronExpr::parse(expr).map_err(|e| {
                        Error::InvalidConfig(format!("invalid cron expression '{expr}': {e}"))
                    })?;
                    match self.window_duration {
                        Some(dur) if !dur.is_zero() => {}
                        _ => {
                            return Err(Error::InvalidConfig(
                                "scheduled cron requires a non-zero window_duration".to_string(),
                            ));
                        }
                    }
                } else if let Some(dur) = self.window_duration
                    && dur.is_zero()
                {
                    return Err(Error::InvalidConfig(
                        "window_duration cannot be zero".to_string(),
                    ));
                }
            }
        }

        Ok(())
    }
}

/// Serializable exponential backoff settings mapped to [`dtnpm_core::backoff::BackoffConfig`].
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct RetryBackoffConfig {
    /// Initial delay after the first failed connection attempt.
    #[cfg_attr(
        feature = "serde",
        serde(
            default = "default_backoff_initial",
            with = "dtnpm_core::duration::serde_duration"
        )
    )]
    pub initial_delay: Duration,

    /// Upper bound on delay before jitter.
    #[cfg_attr(
        feature = "serde",
        serde(
            default = "default_backoff_max",
            with = "dtnpm_core::duration::serde_duration"
        )
    )]
    pub max_delay: Duration,

    /// Multiplicative growth factor per consecutive failure (`>= 1.0`).
    #[cfg_attr(feature = "serde", serde(default = "default_backoff_multiplier"))]
    pub multiplier: f64,

    /// Symmetric jitter fraction in `[0.0, 0.9]`.
    #[cfg_attr(feature = "serde", serde(default = "default_backoff_jitter"))]
    pub jitter_ratio: f64,

    /// Optional maximum retry attempts before giving up (`None` = unlimited).
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub max_retries: Option<u32>,
}

impl Default for RetryBackoffConfig {
    fn default() -> Self {
        let base = BackoffConfig::default();
        Self {
            initial_delay: base.initial_delay,
            max_delay: base.max_delay,
            multiplier: base.multiplier,
            jitter_ratio: base.jitter_ratio,
            max_retries: base.max_retries,
        }
    }
}

impl RetryBackoffConfig {
    /// Converts to a [`BackoffConfig`], applying an optional per-peer `max_retries` override.
    #[must_use]
    pub fn to_backoff_config(&self, max_retries_override: Option<u32>) -> BackoffConfig {
        BackoffConfig {
            initial_delay: self.initial_delay,
            max_delay: self.max_delay,
            multiplier: self.multiplier,
            jitter_ratio: self.jitter_ratio,
            max_retries: max_retries_override.or(self.max_retries),
        }
    }

    /// Validates backoff bounds and parameters.
    pub fn validate(&self) -> Result<()> {
        if self.initial_delay.is_zero() {
            return Err(Error::InvalidConfig(
                "backoff.initial_delay cannot be zero".to_string(),
            ));
        }
        if self.max_delay < self.initial_delay {
            return Err(Error::InvalidConfig(
                "backoff.max_delay must be greater than or equal to backoff.initial_delay"
                    .to_string(),
            ));
        }
        if !self.multiplier.is_finite() || self.multiplier < 1.0 {
            return Err(Error::InvalidConfig(
                "backoff.multiplier must be finite and >= 1.0".to_string(),
            ));
        }
        if !self.jitter_ratio.is_finite() || !(0.0..=0.9).contains(&self.jitter_ratio) {
            return Err(Error::InvalidConfig(
                "backoff.jitter_ratio must be finite and within [0.0, 0.9]".to_string(),
            ));
        }
        Ok(())
    }
}

/// Static or dynamically registered peer mapping configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct PeerEntry {
    /// Remote node DTN identifier (e.g. `"dtn://station-b/"`).
    pub node_id: String,
    /// Network address of the remote CLA endpoint (e.g. `"127.0.0.1:4556"`).
    pub address: SocketAddr,
    /// Administrative enable flag (`true` by default; preserved across CLA disable/enable and pause/resume).
    #[cfg_attr(feature = "serde", serde(default = "default_true"))]
    pub enabled: bool,
    /// Operating mode and optional contact schedule for this peer.
    #[cfg_attr(feature = "serde", serde(default))]
    pub schedule: ScheduleMetadata,
    /// Optional per-peer maximum failed dial attempts (overrides CLA `backoff.max_retries`).
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub max_retries: Option<u32>,
}

impl PeerEntry {
    /// Creates an enabled continuous [`PeerEntry`] with default schedule and retry settings.
    #[must_use]
    pub fn new(node_id: impl Into<String>, address: SocketAddr) -> Self {
        Self {
            node_id: node_id.into(),
            address,
            enabled: true,
            schedule: ScheduleMetadata::continuous(),
            max_retries: None,
        }
    }

    /// Validates peer entry invariants.
    pub fn validate(&self) -> Result<()> {
        if self.node_id.trim().is_empty() {
            return Err(Error::InvalidConfig(
                "peer node_id cannot be empty".to_string(),
            ));
        }
        self.schedule.validate()
    }
}

/// Convergence Layer Adapter configuration options.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ClaConfig {
    /// Administrative enable flag (`false` pre-instantiates the CLA dormant in `DISABLED`).
    #[cfg_attr(feature = "serde", serde(default = "default_true"))]
    pub enabled: bool,

    /// Operating mode and optional contact schedule (ADR 0026 §6).
    #[cfg_attr(feature = "serde", serde(default))]
    pub schedule: ScheduleMetadata,

    /// Local socket address to bind to (e.g. `"127.0.0.1:4556"`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub bind_address: Option<SocketAddr>,

    /// Maximum frame size supported by this CLA instance (bytes).
    #[cfg_attr(feature = "serde", serde(default = "default_max_frame"))]
    pub max_frame_size: usize,

    /// Connection attempt and frame transmission timeout (ADR 0002).
    #[cfg_attr(
        feature = "serde",
        serde(
            default = "default_connect_timeout",
            with = "dtnpm_core::duration::serde_duration"
        )
    )]
    pub connect_timeout: Duration,

    /// Idle session eviction timeout (ADR 0002).
    #[cfg_attr(
        feature = "serde",
        serde(
            default = "default_session_idle_timeout",
            with = "dtnpm_core::duration::serde_duration"
        )
    )]
    pub session_idle_timeout: Duration,

    /// Exponential backoff with jitter settings for failed dials/connections (ADR 0002 / ADR 0026 §1).
    #[cfg_attr(feature = "serde", serde(default))]
    pub backoff: RetryBackoffConfig,

    /// Explicit opt-in flag to allow unauthenticated or unsigned traffic (defaults to `false`, strict RFC 9172).
    #[cfg_attr(feature = "serde", serde(default))]
    pub allow_unauthenticated_opt_in: bool,

    /// Optional path to an RFC 9172 BPSec directional keystore TOML file.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub keystore_path: Option<PathBuf>,

    /// Static peer lookup table mapping node IDs to peer definitions.
    #[cfg_attr(feature = "serde", serde(default))]
    pub peers: HashMap<String, PeerEntry>,
}

#[cfg(feature = "serde")]
fn default_true() -> bool {
    true
}

#[cfg(feature = "serde")]
fn default_max_frame() -> usize {
    DEFAULT_MAX_FRAME
}

#[cfg(feature = "serde")]
fn default_connect_timeout() -> Duration {
    DEFAULT_CONNECT_TIMEOUT
}

#[cfg(feature = "serde")]
fn default_session_idle_timeout() -> Duration {
    DEFAULT_SESSION_IDLE_TIMEOUT
}

#[cfg(feature = "serde")]
fn default_backoff_initial() -> Duration {
    BackoffConfig::default().initial_delay
}

#[cfg(feature = "serde")]
fn default_backoff_max() -> Duration {
    BackoffConfig::default().max_delay
}

#[cfg(feature = "serde")]
fn default_backoff_multiplier() -> f64 {
    BackoffConfig::default().multiplier
}

#[cfg(feature = "serde")]
fn default_backoff_jitter() -> f64 {
    BackoffConfig::default().jitter_ratio
}

impl Default for ClaConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            schedule: ScheduleMetadata::continuous(),
            bind_address: None,
            max_frame_size: DEFAULT_MAX_FRAME,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            session_idle_timeout: DEFAULT_SESSION_IDLE_TIMEOUT,
            backoff: RetryBackoffConfig::default(),
            allow_unauthenticated_opt_in: false,
            keystore_path: None,
            peers: HashMap::new(),
        }
    }
}

impl ClaConfig {
    /// Builds the effective [`BackoffConfig`] for the CLA or a specific peer override.
    #[must_use]
    pub fn effective_backoff(&self, peer_max_retries: Option<u32>) -> BackoffConfig {
        self.backoff.to_backoff_config(peer_max_retries)
    }

    /// Validate configuration invariants.
    pub fn validate(&self) -> Result<()> {
        if self.max_frame_size < 128 {
            return Err(Error::InvalidConfig(
                "max_frame_size must be at least 128 bytes".to_string(),
            ));
        }
        if self.max_frame_size > 16 * 1024 * 1024 {
            return Err(Error::InvalidConfig(
                "max_frame_size cannot exceed 16 MiB".to_string(),
            ));
        }
        if self.connect_timeout.is_zero() {
            return Err(Error::InvalidConfig(
                "connect_timeout cannot be zero".to_string(),
            ));
        }
        if self.session_idle_timeout.is_zero() {
            return Err(Error::InvalidConfig(
                "session_idle_timeout cannot be zero".to_string(),
            ));
        }
        if let Some(ref path) = self.keystore_path
            && path.as_os_str().is_empty()
        {
            return Err(Error::InvalidConfig(
                "keystore_path cannot be empty".to_string(),
            ));
        }
        self.schedule.validate()?;
        self.backoff.validate()?;
        for (key, peer) in &self.peers {
            if key.trim().is_empty() {
                return Err(Error::InvalidConfig(
                    "peer map key cannot be empty".to_string(),
                ));
            }
            peer.validate()?;
        }
        Ok(())
    }
}
