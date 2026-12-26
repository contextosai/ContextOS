//! Sensitive data a command line carries inside its words: a substitution that reads a
//! credential file (`"?k=$(cat ~/.ssh/id_rsa)"`), or a variable the line filled from
//! one. A network client sends these wherever they stand: a header, the URL, a body.

use std::path::Path;

use super::fs::credential_name;
use super::{Analysis, Context, Facts, MAX_DEPTH, script_into, words};
use crate::observation::{Evidence, Sink};
use crate::shell::{Simple, Word, substitutions};

/// The label of a flow that authenticates a request (a header, `--user`): the policy
/// allows it to an allowed host, as it does a credential from the environment.
pub(crate) const AUTHENTICATION: &str = "authentication";

/// The sensitive sources whose content `word` holds when the command runs.
pub(super) fn sources(word: &Word, ctx: &Context<'_>, cwd: &Path) -> Vec<String> {
    if !word.dynamic {
        return Vec::new();
    }
    let mut out = Vec::new();
    for script in substitutions(&word.text) {
        // The substitution's own operations are recorded where it stands on the line.
        let mut scratch = Analysis::default();
        out.extend(script_into(&script, ctx, cwd, &mut scratch, MAX_DEPTH - 1).sources);
    }
    for name in variables_in(word) {
        out.extend(ctx.tainted.get(&name).into_iter().flatten().cloned());
    }
    out.sort();
    out.dedup();
    out
}

/// The variables `command` assigns, with the sensitive sources each now holds.
pub(super) fn assigned(command: &Simple, ctx: &Context<'_>, cwd: &Path, facts: &Facts) -> Vec<(String, Vec<String>)> {
    if command.program() == Some("read") {
        // `read -r KEY < file`
        let names = command.argv.iter().skip(1).filter(|w| !w.text.starts_with('-'));
        return names.map(|w| (w.text.clone(), facts.sources.clone())).collect();
    }
    words::declared(command)
        .into_iter()
        .map(|(name, value)| (name, sources(&value, ctx, cwd)))
        .collect()
}

/// Records what `word`, part of a request to `host`, sends there. `authenticates`: it
/// is a header or the user, not the URL or the body.
pub(super) fn send(word: &Word, authenticates: bool, host: &str, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    let labels: &[&str] = if authenticates {
        &["secrets", AUTHENTICATION]
    } else {
        &["secrets"]
    };
    for source in sources(word, ctx, cwd) {
        out.labelled_flow(&source, Sink::Network(host.into()), labels, Evidence::Declared);
    }
    for name in variables_in(word).iter().filter(|n| credential_name(n)) {
        out.flow(
            &format!("credential:{name}"),
            Sink::Network(host.into()),
            Evidence::Declared,
        );
    }
}

/// The variables named in `word`.
pub(super) fn variables_in(word: &Word) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = word.text.as_str();
    while let Some(i) = rest.find('$') {
        rest = &rest[i + 1..];
        let r = rest.strip_prefix('{').unwrap_or(rest);
        let name: String = r
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() {
            out.push(name);
        }
    }
    out
}
