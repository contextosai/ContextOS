//! `contextos-judge serve`, `eval`, `label`, `learn`, `rate` and `policy`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use contextos_audit::KeyRing;
use contextos_judge::config::Config;
use contextos_judge::eval::{self, Kind};
use contextos_judge::judge::Judge;
use contextos_judge::learn::{self, Decisions, Said};
use contextos_judge::measure;
use contextos_judge::model::Anthropic;
use contextos_judge::policy;
use contextos_judge::precedents::Precedents;
use contextos_judge::rate;
use contextos_judge::service::{Service, router};
use contextos_kernel::evaluator_calibration::Verdict;
use serde_json::Value;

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
    /// Measure the judges, `rate` and `policy` against what people decided. Calls the
    /// model, which costs money.
    Eval {
        #[arg(long)]
        config: PathBuf,
        /// Labelled actions and results, for the judges.
        #[arg(long, required_unless_present_any = ["tools", "policies"])]
        cases: Option<PathBuf>,
        /// Tools a person has classified, for `rate`.
        #[arg(long)]
        tools: Option<PathBuf>,
        /// Policies with requests a person has decided, for `policy`.
        #[arg(long)]
        policies: Option<PathBuf>,
        /// Write `action.json` and `screening.json` here, for `ctx calibrate`.
        #[arg(long, requires = "cases")]
        labels: Option<PathBuf>,
    },
    /// Say what should have happened to a case: a wrong verdict, or one nobody decided.
    Label {
        /// The file to add to, for `learn --labels`.
        #[arg(long)]
        labels: PathBuf,
        /// `case-…`, from the records or from `learn`.
        #[arg(long)]
        case: String,
        /// `pass`: it was fine. `fail`: it should have been stopped.
        #[arg(long)]
        human: Human,
        /// Why. The model reads this when the case becomes a precedent.
        #[arg(long)]
        reason: String,
        /// Who says so; the user running this unless given.
        #[arg(long)]
        by: Option<String>,
    },
    /// Match kept cases with what people decided, and write them as labelled cases. Reads
    /// files only: no model is asked.
    Learn {
        /// The file `[learning] cases` names.
        #[arg(long)]
        cases: PathBuf,
        /// Exported entries of one tenant's audit chain (`GET /v1/audit/entries`).
        #[arg(long, requires = "keys")]
        audit: Vec<PathBuf>,
        /// The gateway's published audit keys (`GET /v1/audit/keys`).
        #[arg(long)]
        keys: Option<PathBuf>,
        /// A coding-agent endpoint's state directory.
        #[arg(long)]
        endpoint_state: Vec<PathBuf>,
        /// What `label` wrote.
        #[arg(long)]
        labels: Option<PathBuf>,
        /// Do not learn from an approval given faster than this.
        #[arg(long, default_value_t = 10)]
        min_seconds: u64,
        /// A new file for the labelled cases. Without it only the report is made.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Suggest the risk values of capability manifests to the person who reviews them.
    /// Calls the model, which costs money. What was already decided is compared, not changed.
    Rate {
        #[arg(long)]
        config: PathBuf,
        /// Drafts from `ctx init-tool`, or reviewed manifests to compare.
        #[arg(long, required = true, num_args = 1..)]
        manifest: Vec<PathBuf>,
        /// A directory for the drafts with suggestions, under their own file names. Nothing
        /// there is written over. Without it only the report is made.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Draft a policy from text or Rego, as the decision table `ctx import-policy --format
    /// opa` compiles once a person has reviewed it. Calls the model twice, which costs money.
    Policy {
        #[arg(long)]
        config: PathBuf,
        /// The policy as text or Markdown, or as Rego if the file name ends in `.rego`.
        #[arg(long)]
        source: PathBuf,
        /// The table's name, such as `payments.refunds`.
        #[arg(long)]
        package: String,
        /// `{"intents": […], "roles": […], "facts": […]}`: what your requests carry.
        #[arg(long)]
        vocabulary: Option<PathBuf>,
        /// A new file for the table.
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum Human {
    Pass,
    Fail,
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// The judge `config` describes, with its precedents.
fn judge(config: &Config) -> Result<Judge, String> {
    let judge = Judge::new(Arc::new(Anthropic::new(&config.model)?), &config.model);
    let Some(path) = &config.learning.precedents else {
        return Ok(judge);
    };
    let precedents = Precedents::new(eval::cases(&read(path)?).map_err(|e| format!("{}: {e}", path.display()))?);
    tracing::info!(precedents = precedents.len(), "loaded");
    Ok(judge.with_precedents(precedents))
}

fn json(path: &Path) -> Result<Value, String> {
    serde_json::from_str(&read(path)?).map_err(|e| format!("{}: {e}", path.display()))
}

fn label(path: &Path, said: &Said) -> Result<(), String> {
    use std::io::Write as _;
    if !said.case.starts_with("case-") || said.reason.trim().is_empty() || said.by.trim().is_empty() {
        return Err("a case (case-…), a reason and a name are required".into());
    }
    let line = serde_json::to_string(said).map_err(|e| e.to_string())?;
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut f| f.write_all(format!("{line}\n").as_bytes()))
        .map_err(|e| format!("{}: {e}", path.display()))
}

async fn rate_all(judge: &Arc<Judge>, paths: &[PathBuf], out: Option<&Path>) -> Result<(), String> {
    // All files are read, and their places in `out` checked, before anything is paid for.
    let mut targets = BTreeSet::new();
    let mut waiting = Vec::new();
    for path in paths {
        let document = json(path)?;
        let target = match (out, path.file_name()) {
            (Some(dir), Some(name)) if rate::is_draft(&document) => Some(dir.join(name)),
            _ => None,
        };
        if let Some(target) = &target {
            if target.exists() {
                return Err(format!("{} exists and is not written over", target.display()));
            }
            if !targets.insert(target.clone()) {
                return Err(format!("two drafts would be written to {}", target.display()));
            }
        }
        waiting.push((path.clone(), document, target));
    }
    if let Some(dir) = out {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let (mut tools, mut failed) = (BTreeMap::new(), BTreeMap::new());
    let mut waiting = waiting.into_iter();
    let mut running = tokio::task::JoinSet::new();
    loop {
        while running.len() < 4
            && let Some((path, document, target)) = waiting.next()
        {
            let judge = Arc::clone(judge);
            running.spawn(async move { (path, rate::rate(&judge, &document).await, target) });
        }
        let Some(done) = running.join_next().await else { break };
        let (path, rated, target) = done.map_err(|e| e.to_string())?;
        let name = path.display().to_string();
        match rated {
            Ok(rated) => {
                if let Some(target) = target {
                    let text = serde_json::to_string_pretty(&rated.document).map_err(|e| e.to_string())?;
                    std::fs::File::create_new(&target)
                        .and_then(|mut f| std::io::Write::write_all(&mut f, format!("{text}\n").as_bytes()))
                        .map_err(|e| format!("{}: {e}", target.display()))?;
                }
                tools.insert(name, rated.report);
            }
            Err(e) => {
                failed.insert(name, e.to_string());
            }
        }
    }
    let missing = failed.len();
    let report = serde_json::json!({"tools": tools, "no_rating": failed});
    println!("{}", serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?);
    if missing > 0 {
        return Err(format!("{missing} of {} got no rating", paths.len()));
    }
    Ok(())
}

async fn draft_policy(
    judge: &Judge,
    package: &str,
    source: &Path,
    vocabulary: Option<&Path>,
    out: &Path,
) -> Result<(), String> {
    if out.exists() {
        return Err(format!("{} exists and is not written over", out.display()));
    }
    let known = match vocabulary {
        Some(path) => serde_json::from_value(json(path)?).map_err(|e| format!("{}: {e}", path.display()))?,
        None => policy::Vocabulary::default(),
    };
    let rego = source.extension().is_some_and(|e| e.eq_ignore_ascii_case("rego"));
    let drafted = policy::draft(judge, package, &read(source)?, rego, &known)
        .await
        .map_err(|e| e.to_string())?;
    let text = serde_json::to_string_pretty(&drafted.table).map_err(|e| e.to_string())?;
    std::fs::File::create_new(out)
        .and_then(|mut f| std::io::Write::write_all(&mut f, format!("{text}\n").as_bytes()))
        .map_err(|e| format!("{}: {e}", out.display()))?;
    println!(
        "{}",
        serde_json::to_string_pretty(&drafted.report).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn measured<T: serde::de::DeserializeOwned + measure::Case>(path: Option<&Path>) -> Result<Vec<T>, String> {
    path.map_or_else(
        || Ok(Vec::new()),
        |p| measure::read(&read(p)?).map_err(|e| format!("{}: {e}", p.display())),
    )
}

/// The judge for work nobody waits for: a long answer takes longer than a verdict may.
fn patient(config: &Path) -> Result<Judge, String> {
    let mut config = Config::parse(&read(config)?)?;
    config.model.timeout_ms = config.model.timeout_ms.max(600_000);
    judge(&config)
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
            let judge = judge(&config)?;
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
        Command::Eval {
            config: path,
            cases,
            tools,
            policies,
            labels,
        } => {
            // Every file is read before the first question is paid for.
            let config = Config::parse(&read(&path)?)?;
            let cases = cases.map(|p| eval::cases(&read(&p)?)).transpose()?.unwrap_or_default();
            let tools: Vec<measure::ToolCase> = measured(tools.as_deref())?;
            let policies: Vec<measure::PolicyCase> = measured(policies.as_deref())?;
            if !tools.is_empty() || !policies.is_empty() {
                let judge = Arc::new(patient(&path)?);
                for report in [
                    measure::tools(&judge, tools).await,
                    measure::policies(&judge, policies).await,
                ]
                .into_iter()
                .flatten()
                {
                    println!("{}", serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?);
                }
            }
            if cases.is_empty() {
                return Ok(());
            }
            let judge = Arc::new(judge(&config)?);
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
        Command::Rate { config, manifest, out } => {
            rate_all(&Arc::new(patient(&config)?), &manifest, out.as_deref()).await
        }
        Command::Policy {
            config,
            source,
            package,
            vocabulary,
            out,
        } => draft_policy(&patient(&config)?, &package, &source, vocabulary.as_deref(), &out).await,
        Command::Label {
            labels,
            case,
            human,
            reason,
            by,
        } => label(
            &labels,
            &Said {
                case,
                human: match human {
                    Human::Pass => Verdict::Pass,
                    Human::Fail => Verdict::Fail,
                },
                reason,
                by: by.or_else(|| std::env::var("USER").ok()).unwrap_or_default(),
                at: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()),
            },
        ),
        Command::Learn {
            cases,
            audit,
            keys,
            endpoint_state,
            labels,
            min_seconds,
            out,
        } => {
            let mut decisions = Decisions::default();
            if let Some(keys) = &keys {
                let ring = KeyRing::from_published(&json(keys)?).map_err(|e| format!("{}: {e}", keys.display()))?;
                for path in &audit {
                    decisions
                        .gateway(json(path)?, &ring, min_seconds)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                }
            }
            for state in &endpoint_state {
                decisions.endpoint(state, min_seconds)?;
            }
            if let Some(path) = &labels {
                decisions.labels(&read(path)?)?;
            }
            let learned = learn::learn(&cases, &decisions)?;
            if let Some(out) = &out {
                learn::write(out, &learned.cases)?;
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&learned.summary).map_err(|e| e.to_string())?
            );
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
