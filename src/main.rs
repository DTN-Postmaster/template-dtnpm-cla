use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context;
use clap::Parser;
use dtnpm_core::secure_fs::{
    DEFAULT_MAX_TOKEN_FILE_BYTES, open_regular_nofollow, resolve_cli_token, warn_if_permissive_mode,
};
use dtnpm_core::security::{DirectionalKeyStore, VerifyPolicy};
use dtnpm_core::{BpaClient, ExposeSecret, GrpcBpaClient, SecretString, resolve_grpc_port};
use template_dtnpm_cla::{ClaConfig, TemplateCla};
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(
    name = "template-dtnpm-cla",
    about = "Standalone Convergence Layer Adapter (CLA) daemon for Hardy BPA"
)]
struct Args {
    /// gRPC endpoint of the target BPA (e.g. http://127.0.0.1:50051)
    #[arg(long)]
    bpa_grpc: Option<String>,

    /// Name used to register this CLA with the BPA
    #[arg(long, default_value = "template-cla")]
    name: String,

    /// Optional YAML or TOML configuration file path
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Optional Bearer authentication token (deprecated for security: prefer --token-file)
    #[arg(long, env = "DTN_HDY_TOKEN")]
    token: Option<SecretString>,

    /// Path to a file containing the Bearer authentication token
    #[arg(long, env = "DTN_HDY_TOKEN_FILE")]
    token_file: Option<PathBuf>,

    /// Optional Unix Domain Socket path for connecting to a protected local BPA
    #[arg(long, env = "DTN_HDY_SOCKET")]
    socket: Option<String>,

    /// Path to an RFC 9172 BPSec directional keystore TOML file
    #[arg(long, env = "DTN_HDY_KEYSTORE")]
    keystore: Option<PathBuf>,

    /// Explicit opt-in flag to allow unauthenticated or unsigned traffic (violates strict RFC 9172)
    #[arg(
        long,
        env = "DTN_HDY_ALLOW_UNAUTHENTICATED_BPS",
        default_value = "false"
    )]
    allow_unauthenticated_bps_opt_in: bool,
}

fn load_config(path: Option<&Path>) -> anyhow::Result<ClaConfig> {
    let Some(path) = path else {
        return Ok(ClaConfig::default());
    };
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read config file {}", path.display()))?;
    match path.extension().and_then(|e| e.to_str()) {
        Some("toml") => toml::from_str(&raw).context("Invalid TOML config"),
        _ => yaml_serde::from_str(&raw).context("Invalid YAML config"),
    }
}

fn apply_cli_overrides(config: &mut ClaConfig, args: &Args) {
    if args.allow_unauthenticated_bps_opt_in {
        config.allow_unauthenticated_opt_in = true;
    }
    if let Some(ref keystore_path) = args.keystore {
        config.keystore_path = Some(keystore_path.clone());
    }
}

fn build_keystore(
    keystore_path: Option<&Path>,
    allow_unauthenticated_opt_in: bool,
) -> anyhow::Result<DirectionalKeyStore> {
    let keystore = match keystore_path {
        Some(path) => {
            if path.as_os_str().is_empty() {
                anyhow::bail!("Keystore path cannot be empty");
            }
            let load_path = if path.parent() == Some(Path::new("")) {
                Path::new(".").join(path)
            } else {
                path.to_path_buf()
            };
            if std::fs::symlink_metadata(&load_path).is_ok() {
                let _ = open_regular_nofollow(&load_path).map_err(|e| {
                    anyhow::anyhow!("Failed to open keystore '{}': {e}", path.display())
                })?;
                warn_if_permissive_mode(&load_path, "Keystore file");
            }
            DirectionalKeyStore::load_or_init(&load_path)
                .map_err(|e| anyhow::anyhow!("Failed to load keystore '{}': {e}", path.display()))?
        }
        None => DirectionalKeyStore::empty(),
    };

    let target_policy = if allow_unauthenticated_opt_in {
        VerifyPolicy::Warn
    } else {
        VerifyPolicy::Strict
    };

    if keystore.get_policy() != target_policy {
        keystore.set_policy(target_policy).map_err(|e| {
            anyhow::anyhow!("Failed to apply BPSec verification policy {target_policy:?}: {e}")
        })?;
    }

    Ok(keystore)
}

fn resolve_bearer_token(
    inline_token: Option<SecretString>,
    token_file: Option<&Path>,
) -> anyhow::Result<Option<SecretString>> {
    resolve_cli_token(inline_token, token_file, DEFAULT_MAX_TOKEN_FILE_BYTES)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();

    let mut config = load_config(args.config.as_deref())?;
    apply_cli_overrides(&mut config, &args);
    config
        .validate()
        .map_err(|e| anyhow::anyhow!("Configuration validation failed: {e}"))?;

    if config.allow_unauthenticated_opt_in {
        warn!(
            "SECURITY RISK: --allow-unauthenticated-bps-opt-in is active; unauthenticated traffic will be accepted!"
        );
    }

    let keystore = Arc::new(build_keystore(
        config.keystore_path.as_deref(),
        config.allow_unauthenticated_opt_in,
    )?);
    info!(
        policy = ?keystore.get_policy(),
        keystore = ?config.keystore_path,
        "Initialized BPSec directional keystore"
    );

    let token = resolve_bearer_token(args.token, args.token_file.as_deref())?;

    let bpa_endpoint = match args.bpa_grpc {
        Some(ep) => ep,
        None => {
            let port = resolve_grpc_port(None);
            format!("http://127.0.0.1:{port}")
        }
    };

    info!(
        endpoint = %bpa_endpoint,
        socket = ?args.socket,
        cla_name = %args.name,
        enabled = config.enabled,
        mode = ?config.schedule.mode,
        "Connecting CLA to BPA daemon"
    );

    let grpc_client = Arc::new(GrpcBpaClient::with_auth(
        bpa_endpoint,
        token.as_ref().map(ExposeSecret::expose_secret),
        args.socket.as_deref(),
    ));

    let cla = Arc::new(TemplateCla::new(config).with_keystore(keystore));
    let cla_init = cla.cla_init();

    let bpa_reg = grpc_client.as_registration();
    bpa_reg
        .register_cla(args.name.clone(), cla.clone(), None, cla_init)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to register CLA with BPA: {e}"))?;

    info!(cla_name = %args.name, "CLA registered successfully with BPA");
    info!("Running. Press Ctrl+C to terminate.");

    tokio::signal::ctrl_c().await?;
    info!("Shutdown signal received, unregistering CLA...");
    cla.unregister().await;
    info!("CLA cleanly unregistered and shut down.");

    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use dtnpm_core::ExposeSecret;
    use dtnpm_core::security::{Direction, DirectionalKeyStore, VerifyPolicy};
    use template_dtnpm_cla::ClaConfig;

    use super::{Args, apply_cli_overrides, build_keystore, resolve_bearer_token};

    #[test]
    fn test_resolve_bearer_token_from_file() -> anyhow::Result<()> {
        let tmp = tempfile::NamedTempFile::new()?;
        std::fs::write(tmp.path(), "  secret-token-from-file \n")?;
        let token = resolve_bearer_token(None, Some(tmp.path()))?;
        assert_eq!(
            token.as_ref().map(ExposeSecret::expose_secret),
            Some("secret-token-from-file")
        );
        let dbg_tok = format!("{token:?}");
        assert!(!dbg_tok.contains("secret-token-from-file"));
        assert!(dbg_tok.contains("REDACTED"));
        Ok(())
    }

    #[test]
    fn test_resolve_bearer_token_rejects_empty_oversized_and_symlink_file() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let empty = dir.path().join("empty.token");
        std::fs::write(&empty, "   \n")?;
        assert!(resolve_bearer_token(None, Some(&empty)).is_err());

        let oversized = dir.path().join("oversized.token");
        std::fs::write(&oversized, "a".repeat(4097))?;
        assert!(resolve_bearer_token(None, Some(&oversized)).is_err());

        #[cfg(unix)]
        {
            let real = dir.path().join("real.token");
            let link = dir.path().join("link.token");
            std::fs::write(&real, "valid-secret\n")?;
            std::os::unix::fs::symlink(&real, &link)?;
            assert!(resolve_bearer_token(None, Some(&link)).is_err());
        }

        Ok(())
    }

    #[test]
    fn test_args_debug_redacts_token_and_keystore_rejects_symlink() -> anyhow::Result<()> {
        let secret = "cla-secret-bearer-token-12345";
        let args = Args::try_parse_from(["template-dtnpm-cla", "--token", secret])?;
        let dbg = format!("{args:?}");
        assert!(!dbg.contains(secret));
        assert!(dbg.contains("REDACTED"));

        #[cfg(unix)]
        {
            let dir = tempfile::tempdir()?;
            let real = dir.path().join("keystore.toml");
            let link = dir.path().join("keystore-link.toml");
            let _seed = DirectionalKeyStore::load_or_init(&real)?;
            std::os::unix::fs::symlink(&real, &link)?;
            assert!(build_keystore(Some(&link), false).is_err());
        }

        Ok(())
    }

    #[test]
    fn test_cli_allow_unauthenticated_opt_in_wires_into_config() -> anyhow::Result<()> {
        let default_args = Args::try_parse_from(["template-dtnpm-cla"])?;
        let mut default_cfg = ClaConfig::default();
        apply_cli_overrides(&mut default_cfg, &default_args);
        assert!(!default_cfg.allow_unauthenticated_opt_in);

        let opt_in_args = Args::try_parse_from([
            "template-dtnpm-cla",
            "--allow-unauthenticated-bps-opt-in",
            "--keystore",
            "/etc/dtnpm/keystore.toml",
        ])?;
        let mut opt_in_cfg = ClaConfig::default();
        apply_cli_overrides(&mut opt_in_cfg, &opt_in_args);
        assert!(opt_in_cfg.allow_unauthenticated_opt_in);
        assert_eq!(
            opt_in_cfg.keystore_path.as_deref(),
            Some(std::path::Path::new("/etc/dtnpm/keystore.toml"))
        );
        Ok(())
    }

    #[test]
    fn test_build_keystore_enforces_strict_default_and_opt_in_warn() -> anyhow::Result<()> {
        let strict = build_keystore(None, false)?;
        assert_eq!(strict.get_policy(), VerifyPolicy::Strict);

        let warn = build_keystore(None, true)?;
        assert_eq!(warn.get_policy(), VerifyPolicy::Warn);

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("keystore.toml");
        let seed = DirectionalKeyStore::load_or_init(&path)?;
        seed.set_policy(VerifyPolicy::Ignore)?;
        let secret = b"template_cla_inbound_secret_32b!".to_vec();
        seed.add_key(
            Direction::Inbound,
            "dtn://peer/*".to_string(),
            secret.clone(),
            Some("Peer".to_string()),
        )?;

        let loaded_strict = build_keystore(Some(&path), false)?;
        assert_eq!(loaded_strict.get_policy(), VerifyPolicy::Strict);
        let key = loaded_strict
            .find_inbound_key("dtn://peer/app")
            .ok_or_else(|| anyhow::anyhow!("expected persisted inbound key"))?;
        assert_eq!(key.secret, secret);

        assert!(build_keystore(Some(std::path::Path::new("")), false).is_err());
        Ok(())
    }
}
