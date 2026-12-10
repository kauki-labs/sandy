//! `live-acp-guest`: boots an ephemeral QEMU (Linux) or vfkit (macOS) microVM running an ACP
//! harness behind `sandy-agent acp-bridge`, exposing a single-client host UDS (`--acp-socket`)
//! and wiring host-side transparent LLM proxy routes from `SANDY_OPERATOR_SECRETS_DIR` (INV-1, INV-5).
//!
//! Usage:
//! `SANDY_LIVE=1 live-acp-guest --acp-socket <path> [--template <flake#attr|topology.json>]`
//! `  [--allow HOST:PORT]... [--secret NAME=@PATH]... [--input HOST:NAME]... [--timeout SECS]`
//! `  -- <harness-cmd> [args...]`

use std::{path::PathBuf, process::ExitCode};

use clap::Parser;
use sandy::{AllowList, Grants, Input, RunControl, RunSpec, SecretRef, SecretSource, VirtualizationBackend};
use sandy_backend::{QemuBackend, VfkitBackend};
use sandy_cli::live_target::{guest_flake, require_live};

#[derive(Debug, Parser)]
#[command(name = "live-acp-guest")]
struct Args {
    /// Host Unix socket path where `AcpHostBridge` listens (parent dir must be 0700).
    #[arg(long)]
    acp_socket: PathBuf,
    /// Guest topology flake attr or prebuilt topology JSON path.
    #[arg(long)]
    template: Option<String>,
    /// Repeatable `--allow HOST:PORT` CONNECT egress allow-list entry.
    #[arg(long = "allow")]
    allow: Vec<String>,
    /// Enable egress proxy even with an empty CONNECT allow-list (e.g. LLM-proxy-only mode).
    #[arg(long)]
    egress: bool,
    /// Repeatable `--secret NAME=@PATH` staged into `/run/sandy/secrets/NAME` (LLM keys refused).
    #[arg(long = "secret")]
    secrets: Vec<String>,
    /// Repeatable `--input HOST:NAME` read-only input mounted at `/run/sandy/inputs/NAME`.
    #[arg(long = "input")]
    inputs: Vec<String>,
    /// Wall-clock timeout in seconds.
    #[arg(long, default_value_t = 900)]
    timeout: u32,
    /// Guest ACP harness command (`-- <cmd> [args...]`).
    #[arg(last = true, required = true)]
    command: Vec<String>,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("live-acp-guest: FAIL: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn parse_allow_rule(raw: &str) -> Result<sandy::EgressRule, String> {
    let (host, port_str) = raw
        .rsplit_once(':')
        .ok_or_else(|| format!("--allow {raw:?}: expected HOST:PORT"))?;
    let port: u16 = port_str
        .parse()
        .map_err(|e| format!("--allow {raw:?}: invalid port: {e}"))?;
    if host.is_empty() {
        return Err(format!("--allow {raw:?}: empty host"));
    }
    Ok(sandy::EgressRule {
        host: host.to_string(),
        port,
    })
}

fn parse_secret(raw: &str) -> Result<SecretRef, String> {
    let (name, path) = raw
        .split_once("=@")
        .ok_or_else(|| format!("--secret {raw:?}: expected NAME=@PATH"))?;
    if name.is_empty() || path.is_empty() {
        return Err(format!("--secret {raw:?}: empty name or path"));
    }
    Ok(SecretRef {
        name: name.to_string(),
        source: SecretSource::File(PathBuf::from(path)),
        root: None,
    })
}

fn parse_input(raw: &str) -> Result<Input, String> {
    let (host, name) = raw
        .rsplit_once(':')
        .ok_or_else(|| format!("--input {raw:?}: expected HOST:NAME"))?;
    if host.is_empty() || name.is_empty() {
        return Err(format!("--input {raw:?}: empty host or name"));
    }
    Ok(Input {
        host: PathBuf::from(host),
        name: name.to_string(),
        guest_path: None,
        root: None,
    })
}

fn run() -> Result<(), String> {
    require_live().map_err(|e| e.to_string())?;
    let args = Args::parse();

    let secrets: Vec<SecretRef> = args.secrets.iter().map(|s| parse_secret(s)).collect::<Result<_, _>>()?;
    let inputs: Vec<Input> = args.inputs.iter().map(|i| parse_input(i)).collect::<Result<_, _>>()?;
    let staged_secret_names: Vec<String> = secrets.iter().map(|s| s.name.clone()).collect();
    let llm_routes = sandy_egress_proxy::load_llm_routes_from_env(&staged_secret_names)?;

    let rules: Vec<sandy::EgressRule> = args
        .allow
        .iter()
        .map(|a| parse_allow_rule(a))
        .collect::<Result<_, _>>()?;
    let egress = if !rules.is_empty() || !llm_routes.is_empty() || args.egress {
        Some(AllowList { rules })
    } else {
        None
    };

    let template = args.template.unwrap_or_else(|| {
        if cfg!(target_os = "macos") {
            format!("{}#topologies.aarch64-linux.vfkit-acp", guest_flake().display())
        } else {
            format!("{}#topologies.x86_64-linux.qemu-acp", guest_flake().display())
        }
    });

    let grants = Grants {
        secrets: !secrets.is_empty(),
        agent: false,
        shares: !inputs.is_empty(),
    };
    let control = RunControl::with_timeout_secs(args.timeout);
    let spec = RunSpec {
        template: &template,
        command: &args.command,
        inputs: &inputs,
        outputs: &[],
        secrets: &secrets,
        env: &[],
        cpu: None,
        mem: None,
        timeout_secs: args.timeout,
        control: &control,
        grants: &grants,
        outcome_file: None,
        secret_dir: None,
        egress: egress.as_ref(),
        digests: false,
    };

    let outcome = if cfg!(target_os = "macos") {
        let vfkit_bin = std::env::var("SANDY_VFKIT_BIN").unwrap_or_else(|_| "vfkit".to_string());
        VfkitBackend::new(vfkit_bin)
            .with_acp_socket(&args.acp_socket)
            .with_llm_routes(llm_routes)
            .run(&spec)
            .map_err(|e| format!("vfkit run: {e}"))?
    } else {
        QemuBackend::new()
            .with_acp_socket(&args.acp_socket)
            .with_llm_routes(llm_routes)
            .run(&spec)
            .map_err(|e| format!("qemu run: {e}"))?
    };

    println!("live-acp-guest: outcome {outcome:?}");
    if outcome.guest_exit == Some(0) {
        Ok(())
    } else {
        Err(format!("guest ACP harness did not exit zero: {outcome:?}"))
    }
}
