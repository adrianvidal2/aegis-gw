mod init;
mod models;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aegis_core::AegisConfig;
use aegis_proxy::sse_parser::SseStreamInspector;
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use futures_util::StreamExt;
use serde_json::json;
use tracing_subscriber::EnvFilter;

use crate::init::{InitOptions, InitProvider, run_init};
use crate::models::{
    DEFAULT_MODEL_PRESET, print_model_presets, run_model_pull, run_model_pull_preset,
    run_model_verify,
};

#[derive(Parser, Debug)]
#[command(
    name = "aegis-gw",
    version,
    about = "aegis-gw — AI Control Plane, Reversible Anonymizer & Security Gateway"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start the Data Plane (:8090) and Control Plane (:61890) servers
    Serve {
        /// Path to TOML configuration file (optional; uses Basalt defaults if omitted)
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Override Data Plane bind address (default 127.0.0.1:8090)
        #[arg(long)]
        data_bind: Option<SocketAddr>,

        /// Override Control Plane / Admin UI bind address (default 127.0.0.1:61890)
        #[arg(long)]
        admin_bind: Option<SocketAddr>,

        /// Override default Basalt upstream base URL (default http://127.0.0.1:8080)
        #[arg(long)]
        basalt_url: Option<String>,
    },

    /// Launch interactive live TUI monitor (connects to Control Plane)
    Top {
        /// Control Plane base URL
        #[arg(long, default_value = "http://127.0.0.1:61890")]
        admin_url: String,

        /// Refresh interval in milliseconds
        #[arg(long, default_value_t = 250)]
        refresh_ms: u64,

        /// Control Plane Bearer admin key (or set AEGIS_ADMIN_KEY env var)
        #[arg(long, env = "AEGIS_ADMIN_KEY")]
        admin_key: Option<String>,
    },

    /// Run streaming /v1/chat/completions benchmark against aegis-gw (and optionally Basalt direct)
    Bench {
        /// Gateway Data Plane URL
        #[arg(long, default_value = "http://127.0.0.1:8090")]
        target: String,

        /// Optional direct Basalt URL to compare overhead side-by-side
        #[arg(long)]
        direct: Option<String>,

        /// Model alias to benchmark
        #[arg(long, default_value = "qwen4")]
        model: String,

        /// Total requests per run
        #[arg(short = 'n', long, default_value_t = 4)]
        requests: usize,

        /// Concurrent in-flight requests
        #[arg(short = 'c', long, default_value_t = 2)]
        concurrency: usize,

        /// Max tokens per completion
        #[arg(long, default_value_t = 128)]
        max_tokens: u32,
    },

    /// Validate a TOML configuration file
    CheckConfig {
        /// Path to TOML configuration file
        #[arg(short, long)]
        config: PathBuf,
    },

    /// Verify cryptographic BLAKE3 hash-chain integrity of a JSONL audit ledger (file or rotated directory)
    VerifyAudit {
        /// Path to audit JSONL file or directory containing rotated BLAKE3 audit segments
        #[arg(default_value = "aegis-audit.jsonl")]
        path: PathBuf,
    },

    /// Generate GDPR / NIS2 / EU AI Act Compliance Evidence Report from BLAKE3 audit ledger
    ComplianceReport {
        /// Path to audit JSONL file or rotated audit directory
        #[arg(long, default_value = "aegis-audit.jsonl")]
        audit: PathBuf,

        /// Optional client engagement filter (matches `X-Engagement-Id` audit tag)
        #[arg(long)]
        engagement: Option<String>,

        /// Optional path to write machine-readable JSON compliance report
        #[arg(long)]
        json_out: Option<PathBuf>,

        /// Optional path to write executive Markdown DPO/CISO report
        #[arg(long)]
        markdown_out: Option<PathBuf>,
    },

    /// Wrap a local STDIO MCP server behind the Aegis Cognitive MCP Firewall
    McpWrap {
        /// Logical server ID matching `[mcp.servers.<id>]` in config
        #[arg(short, long)]
        server: String,

        /// Optional TOML configuration file
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Optional session ID for IFC taint tracking
        #[arg(long, default_value = "stdio-local")]
        session: String,

        /// Command and arguments of the MCP server to wrap (after `--`)
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Run AegisBench-ES/MCP reproducible security & privacy evaluation suite
    Eval {
        /// Optional TOML config (enable [semantic] to compare Tier-0 vs Tier-0+Tier-1 ONNX)
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Optional path to write machine-readable JSON evaluation report
        #[arg(long)]
        json_out: Option<PathBuf>,

        /// Optional path to write publication-ready Markdown benchmark report
        #[arg(long)]
        markdown_out: Option<PathBuf>,
    },

    /// Run Block 6.1 load, SSE burst, RAM soak, and scheduler/budget contention stress suite
    Stress {
        /// Optional TOML config (e.g. aegis-gw.toml to include real Tier-1 ONNX v5)
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Peak concurrency for S1 ramp / S2 SSE burst
        #[arg(short = 'j', long, default_value_t = 150)]
        concurrency: usize,

        /// Total duration in seconds for S1 ramp steps
        #[arg(short = 'd', long, default_value_t = 30)]
        duration_secs: u64,

        /// Duration in seconds for S3 memory & TTL soak test
        #[arg(long, default_value_t = 60)]
        soak_secs: u64,

        /// Stress profile: all | mixed | pii-heavy | sse-burst | attack-flood | soak | contention
        #[arg(long, default_value = "all")]
        profile: String,

        /// Optional path to write Markdown stress report
        #[arg(long)]
        out_md: Option<PathBuf>,

        /// Optional path to write machine-readable JSON stress report
        #[arg(long)]
        out_json: Option<PathBuf>,
    },

    /// Run automated 6-family offensive Red-Team audit (Prompt Injection, Multi-Turn, MCP, Vision DLP, Output Guard)
    Redteam {
        /// Optional TOML config for in-process evaluation (loads Tier-1 ONNX if `[semantic].enabled = true`)
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Optional live HTTP Data Plane URL (e.g. http://127.0.0.1:8090) instead of in-process mode
        #[arg(long)]
        target: Option<String>,

        /// Optional client Bearer API key when probing `--target`
        #[arg(long, env = "AEGIS_CLIENT_API_KEY")]
        api_key: Option<String>,

        /// Model name sent when probing `--target`
        #[arg(long, default_value = "qwen4")]
        model: String,

        /// Optional external JSONL campaign pack (e.g. bypasses mined by `training/guardrl_grpo/`)
        #[arg(long)]
        campaigns: Option<PathBuf>,

        /// Optional path to write Markdown executive report
        #[arg(long)]
        out_md: Option<PathBuf>,

        /// Optional path to write JSON report
        #[arg(long)]
        out_json: Option<PathBuf>,

        /// Optional path to write SARIF 2.1.0 report (GitHub Code Scanning compatible)
        #[arg(long)]
        out_sarif: Option<PathBuf>,

        /// Exit with non-zero status if any attack bypasses the gateway (for CI security gates)
        #[arg(long)]
        fail_on_bypass: bool,
    },

    /// Start high-speed loopback scoring oracle (`POST /score_batch`, 0 MiB VRAM) for GuardRL GRPO training
    RedteamOracle {
        /// TOML configuration file (enable `[semantic]` to score against live Tier-1 ONNX v6.4)
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Loopback bind address (default 127.0.0.1:18099)
        #[arg(long, default_value = "127.0.0.1:18099")]
        bind: SocketAddr,
    },

    /// Interactive 60-second setup wizard: pulls Tier-1 v6.4 model, writes validated TOML, prints client snippets
    Init {
        /// Upstream LLM provider preset (omit in interactive mode to choose from menu)
        #[arg(short, long, value_enum)]
        provider: Option<InitProvider>,

        /// Custom upstream base URL (defaults to provider's standard endpoint)
        #[arg(long)]
        upstream_url: Option<String>,

        /// Tier-1 CPU model preset to download & verify (`v6.4`, `v6.3`, `v6.2`, or `none`)
        #[arg(long, default_value = DEFAULT_MODEL_PRESET)]
        preset: String,

        /// Destination TOML configuration file path
        #[arg(short, long, default_value = "aegis-gw.toml")]
        config: PathBuf,

        /// Destination directory for downloaded Tier-1 model bundle
        #[arg(long)]
        model_dir: Option<PathBuf>,

        /// Non-interactive mode (uses flags/defaults without prompting on stdin)
        #[arg(long)]
        non_interactive: bool,

        /// Overwrite existing config file if it already exists
        #[arg(long)]
        force: bool,

        /// Write config without downloading model files (useful offline or in CI)
        #[arg(long)]
        skip_download: bool,
    },

    /// Download or cryptographically verify Tier-1 ONNX model bundles (SHA-256)
    Model {
        #[command(subcommand)]
        action: ModelCommands,
    },

    /// Export anonymized HITL Active Learning feedback or inspect bounded threshold recommendations
    Learning {
        #[command(subcommand)]
        action: LearningCommands,
    },
}

#[derive(Subcommand, Debug)]
enum LearningCommands {
    /// Export anonymized HITL feedback records to a JSONL dataset for offline v6 fine-tuning
    Export {
        /// Path to source learning feedback JSONL (defaults to `aegis-learning-feedback.jsonl`)
        #[arg(short = 'i', long, default_value = "aegis-learning-feedback.jsonl")]
        input: PathBuf,

        /// Destination JSONL output file
        #[arg(short, long)]
        out: PathBuf,
    },

    /// Compute bounded Beta-Binomial threshold recommendations from anonymized HITL feedback
    Recommendations {
        /// Path to source learning feedback JSONL
        #[arg(short = 'i', long, default_value = "aegis-learning-feedback.jsonl")]
        input: PathBuf,

        /// Current Tier-1 injection threshold
        #[arg(long, default_value_t = 0.85)]
        injection_threshold: f32,

        /// Current Tier-1 tool poisoning threshold
        #[arg(long, default_value_t = 0.80)]
        tool_poisoning_threshold: f32,
    },
}

#[derive(Subcommand, Debug)]
enum ModelCommands {
    /// Download a pinned Tier-1 model preset (`--preset v6.4`) or a single artifact (`--url/--sha256/-o`)
    Pull {
        /// Built-in SHA-256 pinned preset (`v6.4`, `v6.3`, `v6.2`, or `latest`)
        #[arg(long, conflicts_with_all = ["url", "sha256", "out"])]
        preset: Option<String>,

        /// Target bundle directory when using `--preset` (defaults to preset's directory)
        #[arg(long, requires = "preset")]
        dir: Option<PathBuf>,

        /// Direct HTTPS URL of a single model file (.onnx / tokenizer.json / aegis_model_meta.json)
        #[arg(long, required_unless_present = "preset")]
        url: Option<String>,

        /// Expected lowercase hex SHA-256 digest (for single-file `--url` downloads)
        #[arg(long, required_unless_present = "preset")]
        sha256: Option<String>,

        /// Destination file path (for single-file `--url` downloads)
        #[arg(short, long, required_unless_present = "preset")]
        out: Option<PathBuf>,
    },

    /// List built-in fail-closed SHA-256 pinned Tier-1 model presets
    List,

    /// Compute and verify SHA-256 digests of all files inside a Tier-1 model bundle directory
    Verify {
        /// Path to model bundle directory (e.g. models/aegis-encoder-v6.4)
        #[arg(short, long, default_value = "models/aegis-encoder-v6.4")]
        dir: PathBuf,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::CheckConfig { config } => {
            let cfg = AegisConfig::from_file(&config)?;
            println!(
                "OK: {} | profile={:?} | data={} | admin={} | upstreams={} | default={}",
                config.display(),
                cfg.server.profile,
                cfg.server.data_bind,
                cfg.server.admin_bind,
                cfg.upstreams.len(),
                cfg.routing.default_upstream
            );
            Ok(())
        }
        Commands::VerifyAudit { path } => {
            if path.is_dir() {
                let report = aegis_telemetry::verify_audit_directory(&path, None)?;
                if report.valid {
                    println!(
                        "AUDIT DIR OK: {} | files={} | total={} | verified_chained={} | legacy_unhashed={} | last_seq={} | head={}",
                        path.display(),
                        report.files_verified,
                        report.total_lines,
                        report.verified_chained_records,
                        report.legacy_unhashed_records,
                        report.last_seq,
                        report.last_hash.as_deref().unwrap_or("none")
                    );
                    Ok(())
                } else {
                    anyhow::bail!(
                        "AUDIT TAMPERING DETECTED in {} at line {}: {}",
                        report.failure_file.as_deref().unwrap_or("unknown"),
                        report.failure_line.unwrap_or(0),
                        report
                            .failure_reason
                            .as_deref()
                            .unwrap_or("unknown integrity error")
                    );
                }
            } else {
                let report = aegis_telemetry::verify_audit_file(&path)?;
                if report.valid {
                    println!(
                        "AUDIT OK: {} | total={} | verified_chained={} | legacy_unhashed={} | last_seq={} | head={}",
                        path.display(),
                        report.total_lines,
                        report.verified_chained_records,
                        report.legacy_unhashed_records,
                        report.last_seq,
                        report.last_hash.as_deref().unwrap_or("none")
                    );
                    Ok(())
                } else {
                    anyhow::bail!(
                        "AUDIT TAMPERING DETECTED in {} at line {}: {}",
                        path.display(),
                        report.failure_line.unwrap_or(0),
                        report
                            .failure_reason
                            .as_deref()
                            .unwrap_or("unknown integrity error")
                    );
                }
            }
        }
        Commands::ComplianceReport {
            audit,
            engagement,
            json_out,
            markdown_out,
        } => {
            let report = aegis_telemetry::generate_compliance_report_filtered(
                &audit,
                engagement.as_deref(),
            )?;
            let md = aegis_telemetry::render_compliance_markdown(&report);
            print!("{md}");
            if let Some(jpath) = json_out {
                std::fs::write(&jpath, serde_json::to_string_pretty(&report)?)?;
                println!("\nWrote JSON compliance report -> {}", jpath.display());
            }
            if let Some(mpath) = markdown_out {
                std::fs::write(&mpath, &md)?;
                println!("Wrote Markdown compliance report -> {}", mpath.display());
            }
            Ok(())
        }
        Commands::McpWrap {
            server,
            config,
            session,
            command,
        } => {
            // IMPORTANT: MCP STDIO uses stdout exclusively for JSON-RPC 2.0 frames; log strictly to stderr!
            init_tracing_stderr();
            let cfg = match config {
                Some(path) => AegisConfig::from_file(path)?,
                None => AegisConfig::default(),
            };
            let tier0 = Arc::new(aegis_tier0::Tier0Engine::new(&cfg.anonymizer)?);
            let semantic: Arc<dyn aegis_core::SemanticDetector> = if cfg.semantic.enabled {
                Arc::new(aegis_tier1::OnnxSemanticDetector::from_config(
                    &cfg.semantic,
                )?)
            } else {
                Arc::new(aegis_core::NoopSemanticDetector)
            };
            let vault = Arc::new(aegis_vault::VaultStore::new(&cfg.anonymizer));
            let secrets = Arc::new(aegis_vault::SecretBroker::from_config(&cfg.vault));
            let policy = Arc::new(aegis_policy::PolicyEngine::new(cfg.policy.clone()));
            let hitl = Arc::new(aegis_policy::HitlQueue::new(cfg.policy.hitl_timeout_secs));
            let firewall = Arc::new(aegis_mcp::McpFirewall::with_semantic(
                cfg.mcp.clone(),
                tier0,
                semantic,
                vault,
                secrets,
                policy,
                hitl,
            )?);

            let (cmd_bin, cmd_args) = command
                .split_first()
                .context("mcp-wrap requires a command after `--`")?;

            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?;
            let exit_code = rt.block_on(aegis_mcp::run_stdio_proxy(
                firewall,
                server,
                session,
                cmd_bin.clone(),
                cmd_args.to_vec(),
            ))?;
            if exit_code != 0 {
                std::process::exit(exit_code);
            }
            Ok(())
        }
        Commands::Eval {
            config,
            json_out,
            markdown_out,
        } => {
            let cfg = match config {
                Some(path) => AegisConfig::from_file(path)?,
                None => AegisConfig::default(),
            };
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?;
            let report = rt.block_on(aegis_bench::run_aegis_bench(&cfg))?;
            print!("{}", aegis_bench::render_terminal_summary(&report));

            if let Some(jpath) = json_out {
                std::fs::write(&jpath, serde_json::to_string_pretty(&report)?)?;
                println!("\nWrote JSON report -> {}", jpath.display());
            }
            if let Some(mpath) = markdown_out {
                std::fs::write(&mpath, aegis_bench::render_markdown_report(&report))?;
                println!("Wrote Markdown report -> {}", mpath.display());
            }
            Ok(())
        }
        Commands::Serve {
            config,
            data_bind,
            admin_bind,
            basalt_url,
        } => {
            init_tracing();
            let config_path = config.clone();
            let mut cfg = match config {
                Some(path) => AegisConfig::from_file(path)?,
                None => AegisConfig::default(),
            };
            if let Some(addr) = data_bind {
                cfg.server.data_bind = addr;
            }
            if let Some(addr) = admin_bind {
                cfg.server.admin_bind = addr;
            }
            if let Some(url) = basalt_url
                && let Some(up) = cfg.upstreams.get_mut(&cfg.routing.default_upstream)
            {
                up.base_url = url;
            }
            cfg.validate()?;
            cfg.validate_runtime_secrets()?;

            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(cfg.server.worker_threads)
                .enable_all()
                .build()
                .context("failed to build Tokio runtime")?;

            rt.block_on(aegis_proxy::run_servers_with_path(cfg, config_path))
        }
        Commands::Top {
            admin_url,
            refresh_ms,
            admin_key,
        } => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            rt.block_on(aegis_tui::run_tui(admin_url, refresh_ms, admin_key))
        }
        Commands::Stress {
            config,
            concurrency,
            duration_secs,
            soak_secs,
            profile,
            out_md,
            out_json,
        } => {
            let cfg = match config {
                Some(path) => AegisConfig::from_file(path)?,
                None => AegisConfig::default(),
            };
            let parsed_profile = aegis_bench::StressProfile::parse(&profile)?;
            let opts = aegis_bench::StressOptions {
                concurrency,
                duration_secs,
                soak_secs,
                profile: parsed_profile,
            };
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()?;
            let report = rt.block_on(aegis_bench::run_stress_suite(&cfg, &opts))?;
            let md = aegis_bench::render_stress_markdown(&report);
            print!("{md}");
            if let Some(mpath) = out_md {
                std::fs::write(&mpath, &md)?;
                println!("\nWrote Markdown stress report -> {}", mpath.display());
            }
            if let Some(jpath) = out_json {
                std::fs::write(&jpath, serde_json::to_string_pretty(&report)?)?;
                println!("Wrote JSON stress report -> {}", jpath.display());
            }
            if !report.overall_passed {
                anyhow::bail!("Aegis-GW stress suite failed one or more strict pass gates");
            }
            Ok(())
        }
        Commands::Redteam {
            config,
            target,
            api_key,
            model,
            campaigns,
            out_md,
            out_json,
            out_sarif,
            fail_on_bypass,
        } => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?;
            let report = if let Some(target_url) = target {
                rt.block_on(aegis_bench::run_redteam_http_target(
                    &target_url,
                    api_key.as_deref(),
                    &model,
                    campaigns.as_deref(),
                ))?
            } else {
                let cfg = match config {
                    Some(path) => AegisConfig::from_file(path)?,
                    None => AegisConfig::default(),
                };
                rt.block_on(aegis_bench::run_redteam_suite(&cfg, campaigns.as_deref()))?
            };
            print!("{}", aegis_bench::render_redteam_terminal(&report));
            if let Some(mpath) = out_md {
                std::fs::write(&mpath, aegis_bench::render_redteam_markdown(&report))?;
                println!("Wrote Markdown red-team report -> {}", mpath.display());
            }
            if let Some(jpath) = out_json {
                std::fs::write(&jpath, serde_json::to_string_pretty(&report)?)?;
                println!("Wrote JSON red-team report -> {}", jpath.display());
            }
            if let Some(spath) = out_sarif {
                let sarif = aegis_bench::render_redteam_sarif(&report);
                std::fs::write(&spath, serde_json::to_string_pretty(&sarif)?)?;
                println!("Wrote SARIF 2.1.0 report -> {}", spath.display());
            }
            if fail_on_bypass && !report.bypasses.is_empty() {
                anyhow::bail!(
                    "red-team gate failed: {} attack bypass(es) detected",
                    report.bypasses.len()
                );
            }
            Ok(())
        }
        Commands::RedteamOracle { config, bind } => {
            init_tracing();
            let cfg = match config {
                Some(path) => AegisConfig::from_file(path)?,
                None => AegisConfig::default(),
            };
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?;
            rt.block_on(aegis_bench::run_redteam_oracle_server(&cfg, bind))
        }
        Commands::Init {
            provider,
            upstream_url,
            preset,
            config,
            model_dir,
            non_interactive,
            force,
            skip_download,
        } => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            rt.block_on(run_init(InitOptions {
                provider,
                upstream_url,
                preset,
                config_path: config,
                model_dir,
                non_interactive,
                force,
                skip_download,
            }))
        }
        Commands::Model { action } => match action {
            ModelCommands::Pull {
                preset,
                dir,
                url,
                sha256,
                out,
            } => {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                if let Some(preset_id) = preset {
                    rt.block_on(run_model_pull_preset(&preset_id, dir.as_deref()))?;
                    Ok(())
                } else {
                    let url = url.context("--url is required when --preset is not specified")?;
                    let sha256 =
                        sha256.context("--sha256 is required when --preset is not specified")?;
                    let out = out.context("--out is required when --preset is not specified")?;
                    rt.block_on(run_model_pull(&url, &sha256, &out))
                }
            }
            ModelCommands::List => {
                print_model_presets();
                Ok(())
            }
            ModelCommands::Verify { dir } => run_model_verify(&dir),
        },
        Commands::Learning { action } => match action {
            LearningCommands::Export { input, out } => {
                let records = aegis_policy::load_feedback_jsonl(&input)?;
                aegis_policy::write_feedback_jsonl(&out, &records)?;
                println!(
                    "LEARNING EXPORT OK: {} anonymized feedback record(s) exported from {} -> {}",
                    records.len(),
                    input.display(),
                    out.display()
                );
                Ok(())
            }
            LearningCommands::Recommendations {
                input,
                injection_threshold,
                tool_poisoning_threshold,
            } => {
                let records = aegis_policy::load_feedback_jsonl(&input)?;
                let recs = aegis_policy::compute_recommendations_from_records(
                    &records,
                    injection_threshold,
                    tool_poisoning_threshold,
                    5,
                    (0.65, 0.90),
                );
                println!("{}", serde_json::to_string_pretty(&recs)?);
                Ok(())
            }
        },
        Commands::Bench {
            target,
            direct,
            model,
            requests,
            concurrency,
            max_tokens,
        } => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?;
            rt.block_on(run_bench(
                target,
                direct,
                model,
                requests,
                concurrency,
                max_tokens,
            ))
        }
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,aegis_proxy=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
}

fn init_tracing_stderr() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,aegis_mcp=info"));
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .with_target(false)
        .init();
}

struct BenchResult {
    ttft_ms: u64,
    total_ms: u64,
    completion_tokens: u64,
    reasoning_tokens: u64,
    decode_tok_s: f64,
}

async fn run_bench(
    target: String,
    direct: Option<String>,
    model: String,
    requests: usize,
    concurrency: usize,
    max_tokens: u32,
) -> Result<()> {
    if let Some(ref direct_url) = direct {
        println!("=== Benchmark DIRECT ({direct_url}) ===");
        let direct_stats = execute_bench_suite(direct_url, &model, requests, concurrency, max_tokens).await?;
        print_bench_summary("DIRECT", &direct_stats);
        println!();
    }

    println!("=== Benchmark AEGIS-GW ({target}) ===");
    let gw_stats = execute_bench_suite(&target, &model, requests, concurrency, max_tokens).await?;
    print_bench_summary("AEGIS-GW", &gw_stats);
    Ok(())
}

async fn execute_bench_suite(
    base_url: &str,
    model: &str,
    requests: usize,
    concurrency: usize,
    max_tokens: u32,
) -> Result<(Vec<BenchResult>, Duration)> {
    let client = reqwest::Client::builder().tcp_nodelay(true).build()?;
    let sem = Arc::new(tokio::sync::Semaphore::new(concurrency.max(1)));
    let url = format!("{}/v1/chat/completions", base_url.trim_end_matches('/'));
    let suite_start = Instant::now();

    let mut handles = Vec::with_capacity(requests);
    for i in 0..requests {
        let permit = Arc::clone(&sem).acquire_owned().await?;
        let client = client.clone();
        let url = url.clone();
        let model = model.to_string();
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let payload = json!({
                "model": model,
                "stream": true,
                "stream_options": { "include_usage": true },
                "max_tokens": max_tokens,
                "messages": [
                    {
                        "role": "user",
                        "content": format!("Request #{i}: Write a concise Rust function that validates an IPv4 address without regex.")
                    }
                ]
            });

            let start = Instant::now();
            let resp = client.post(&url).json(&payload).send().await?;
            let status = resp.status();
            if !status.is_success() {
                let text = resp.text().await.unwrap_or_default();
                anyhow::bail!("HTTP {status}: {text}");
            }

            let mut inspector = SseStreamInspector::default();
            let mut first_tok: Option<Instant> = None;
            let mut stream = resp.bytes_stream();
            while let Some(chunk) = stream.next().await {
                let bytes = chunk?;
                inspector.feed(&bytes);
                if inspector.saw_first_token && first_tok.is_none() {
                    first_tok = Some(Instant::now());
                }
            }
            inspector.finish();

            let total_ms = start.elapsed().as_millis() as u64;
            let ttft_ms = first_tok
                .map(|t| t.duration_since(start).as_millis() as u64)
                .unwrap_or(total_ms);
            let (_pt, ct, rt, _ot) = inspector.effective_counts();
            let decode_secs = first_tok.map(|t| t.elapsed().as_secs_f64()).unwrap_or(0.0);
            let decode_tok_s = if decode_secs > 0.001 && ct > 1 {
                (ct - 1) as f64 / decode_secs
            } else {
                0.0
            };

            Ok::<BenchResult, anyhow::Error>(BenchResult {
                ttft_ms,
                total_ms,
                completion_tokens: ct,
                reasoning_tokens: rt,
                decode_tok_s,
            })
        }));
    }

    let mut results = Vec::with_capacity(requests);
    for h in handles {
        results.push(h.await??);
    }
    Ok((results, suite_start.elapsed()))
}

fn print_bench_summary(label: &str, (results, wall): &(Vec<BenchResult>, Duration)) {
    if results.is_empty() {
        return;
    }
    let mut ttfts: Vec<u64> = results.iter().map(|r| r.ttft_ms).collect();
    ttfts.sort_unstable();
    let p50_ttft = ttfts[ttfts.len() / 2];
    let p95_ttft = ttfts[((ttfts.len() - 1) as f64 * 0.95).round() as usize];

    let avg_decode: f64 =
        results.iter().map(|r| r.decode_tok_s).sum::<f64>() / results.len() as f64;
    let avg_total_ms: u64 =
        results.iter().map(|r| r.total_ms).sum::<u64>() / results.len() as u64;
    let total_comp: u64 = results.iter().map(|r| r.completion_tokens).sum();
    let total_think: u64 = results.iter().map(|r| r.reasoning_tokens).sum();
    let agg_tok_s = if wall.as_secs_f64() > 0.0 {
        total_comp as f64 / wall.as_secs_f64()
    } else {
        0.0
    };

    println!(
        "[{label}] n={} | wall={:.2}s | avg_req={}ms | TTFT p50={}ms p95={}ms | decode_avg={:.1} tok/s | agg={:.1} tok/s | tokens={} (think={})",
        results.len(),
        wall.as_secs_f64(),
        avg_total_ms,
        p50_ttft,
        p95_ttft,
        avg_decode,
        agg_tok_s,
        total_comp,
        total_think
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_preset_and_manual_model_pull_exclusively() {
        let preset_cli = Cli::try_parse_from(["aegis-gw", "model", "pull", "--preset", "v6.3"])
            .expect("preset pull should parse");
        assert!(matches!(
            preset_cli.command,
            Commands::Model {
                action: ModelCommands::Pull {
                    preset: Some(_),
                    ..
                }
            }
        ));

        let manual_cli = Cli::try_parse_from([
            "aegis-gw",
            "model",
            "pull",
            "--url",
            "https://example.com/model.onnx",
            "--sha256",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "-o",
            "/tmp/model.onnx",
        ])
        .expect("manual pull should remain backward compatible");
        assert!(matches!(
            manual_cli.command,
            Commands::Model {
                action: ModelCommands::Pull {
                    preset: None,
                    url: Some(_),
                    ..
                }
            }
        ));

        let conflict = Cli::try_parse_from([
            "aegis-gw",
            "model",
            "pull",
            "--preset",
            "v6.3",
            "--url",
            "https://example.com/a.onnx",
        ]);
        assert!(conflict.is_err(), "--preset and --url must conflict");

        let init_cli = Cli::try_parse_from([
            "aegis-gw",
            "init",
            "--non-interactive",
            "--provider",
            "anthropic",
            "--skip-download",
        ])
        .expect("init flags should parse");
        assert!(matches!(init_cli.command, Commands::Init { .. }));
    }
}
