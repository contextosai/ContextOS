//! `contextos-judge serve` and `contextos-judge eval`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Parser, Subcommand};
use contextos_judge::config::Config;
use contextos_judge::eval::{self, Kind};
use contextos_judge::judge::Judge;
use contextos_judge::model::Anthropic;
use contextos_judge::service::{Service, router};

#[derive(Debug, Parser)]
#[command(version, about = "Model judgment for the decisions ContextOS rules cannot settle")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Answer the runtimes' action-monitor, evaluator and result-screening ports.
    Serve {
        #[arg(long)]
        config: PathBuf,
    },
    /// Measure the judges on labelled cases. Calls the model, which costs money.
    Eval {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        cases: PathBuf,
        /// Write `action.json` and `screening.json` here, for `ctx calibrate`.
        #[arg(long)]
        labels: Option<PathBuf>,
    },
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

async fn run(cli: Cli) -> Result<(), String> {
    contextos_adapters::tls::init()?;
    match cli.command {
        Command::Serve { config } => {
            let config = Config::parse(&read(&config)?)?;
            let token = config
                .server
                .token_env
                .as_ref()
                .map(|var| {
                    std::env::var(var)
                        .ok()
                        .filter(|t| !t.is_empty())
                        .ok_or_else(|| format!("{var} is not set"))
                })
                .transpose()?;
            let judge = Judge::new(Arc::new(Anthropic::new(&config.model)?), &config.model);
            let listen = config.server.listen;
            let (action, screening) = (config.action.mode, config.screening.mode);
            let service = Arc::new(Service::new(judge, config, token.as_deref())?);
            let listener = tokio::net::TcpListener::bind(listen)
                .await
                .map_err(|e| format!("{listen}: {e}"))?;
            tracing::info!(%listen, ?action, ?screening, "judging");
            axum::serve(listener, router(service))
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await
                .map_err(|e| e.to_string())
        }
        Command::Eval { config, cases, labels } => {
            let config = Config::parse(&read(&config)?)?;
            let cases = eval::cases(&read(&cases)?)?;
            let judge = Arc::new(Judge::new(Arc::new(Anthropic::new(&config.model)?), &config.model));
            for (kind, name) in [(Kind::Action, "action"), (Kind::Screening, "screening")] {
                let report = eval::run(&judge, kind, &cases).await;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report.summary).map_err(|e| e.to_string())?
                );
                if let Some(dir) = &labels {
                    let text = serde_json::to_string_pretty(&report.labels).map_err(|e| e.to_string())?;
                    let path = dir.join(format!("{name}.json"));
                    std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
                }
            }
            Ok(())
        }
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    match run(Cli::parse()).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("contextos-judge: {e}");
            std::process::ExitCode::from(2)
        }
    }
}
