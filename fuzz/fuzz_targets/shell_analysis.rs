//! The coding-agent shell reader and analyzers read text an agent controls: any input
//! parses and analyses without panicking, and the analysis is deterministic.
#![no_main]

use std::path::PathBuf;

use contextos_endpoint::analyze::{Carried, Context, analyze_command};
use contextos_endpoint::paths::Catalog;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(command) = std::str::from_utf8(data) else {
        return;
    };
    let catalog = Catalog {
        home: Some(PathBuf::from("/nonexistent/home")),
        ..Catalog::default()
    };
    let env = |_: &str| None;
    let environments = |_, _: &str| None;
    let ctx = Context {
        cwd: PathBuf::from("/nonexistent/home/repo"),
        home: Some(PathBuf::from("/nonexistent/home")),
        roots: vec![PathBuf::from("/nonexistent/home/repo")],
        catalog: &catalog,
        env: &env,
        environments: &environments,
        admin_programs: vec!["ctx".into()],
        stable_env: true,
        carried: Carried::default(),
    };
    let first = analyze_command(command, &ctx);
    let second = analyze_command(command, &ctx);
    assert_eq!(first, second, "analysis is deterministic");
});
