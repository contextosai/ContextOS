//! Sensitive data a command line carries inside its words: a substitution that reads a
//! credential file (`"?k=$(cat ~/.ssh/id_rsa)"`), or a variable the line filled from
//! one. A network client sends these wherever they stand: a header, the URL, a body.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::fs::credential_name;
use super::{Analysis, Context, Facts, words};
use crate::observation::{Evidence, Sink};
use crate::shell::{Script, Simple, Word, substitutions};

/// The label of a flow that authenticates a request (a header, `--user`): the policy
/// allows it to an allowed host, as it does a credential from the environment.
pub(crate) const AUTHENTICATION: &str = "authentication";

/// Sources named for one word: each is judged alike, and a chain of assignments would
/// otherwise carry every earlier one along.
const MAX_SOURCES: usize = 16;

/// What the words of the command being analysed may hold.
#[derive(Debug, Clone, Default)]
pub struct Carried {
    /// Variables the line assigned from sensitive data, with the sources they hold.
    tainted: Arc<BTreeMap<String, Vec<String>>>,
    /// The command's own substitutions, with the sources each one prints. Kept from
    /// their analysis: reading them again for each word that holds one would double
    /// the work at every level of nesting.
    substituted: Arc<Vec<(Script, Vec<String>)>>,
}

impl Carried {
    pub(super) fn substitute(&mut self, substituted: Vec<(Script, Vec<String>)>) {
        self.substituted = Arc::new(substituted);
    }

    pub(super) fn assign(&mut self, assigned: Vec<(String, Vec<String>)>) {
        for (name, sources) in assigned {
            if !sources.is_empty() {
                Arc::make_mut(&mut self.tainted).insert(name, sources);
            } else if self.tainted.contains_key(&name) {
                Arc::make_mut(&mut self.tainted).remove(&name);
            }
        }
    }

    /// Whether the line filled `name` from sensitive data.
    pub(super) fn taints(&self, name: &str) -> bool {
        self.tainted.contains_key(name)
    }
}

/// The sensitive sources whose content `word` holds when the command runs.
pub(super) fn sources(word: &Word, ctx: &Context<'_>) -> Vec<String> {
    if !word.dynamic {
        return Vec::new();
    }
    let mut out = Vec::new();
    let known = &ctx.carried.substituted;
    if known.iter().any(|(_, sources)| !sources.is_empty()) {
        for script in substitutions(&word.text) {
            match known.iter().find(|(s, _)| *s == script) {
                Some((_, sources)) => out.extend(sources.iter().cloned()),
                // Its text changed since (a variable's value put in): any of them.
                None => out.extend(known.iter().flat_map(|(_, sources)| sources.iter().cloned())),
            }
        }
    }
    for name in variables_in(word) {
        out.extend(ctx.carried.tainted.get(&name).into_iter().flatten().cloned());
    }
    out.sort();
    out.dedup();
    out.truncate(MAX_SOURCES);
    out
}

/// The variables `command` assigns, with the sensitive sources each now holds.
pub(super) fn assigned(command: &Simple, ctx: &Context<'_>, facts: &Facts) -> Vec<(String, Vec<String>)> {
    if command.program() == Some("read") {
        // `read -r KEY < file`
        let names = command.argv.iter().skip(1).filter(|w| !w.text.starts_with('-'));
        return names.map(|w| (w.text.clone(), facts.sources.clone())).collect();
    }
    words::declared(command)
        .into_iter()
        .map(|(name, value)| (name, sources(&value, ctx)))
        .collect()
}

/// Records what `word`, part of a request to `host`, sends there. `authenticates`: it
/// is a header or the user, not the URL or the body.
pub(super) fn send(word: &Word, authenticates: bool, host: &str, ctx: &Context<'_>, out: &mut Analysis) {
    let labels: &[&str] = if authenticates {
        &["secrets", AUTHENTICATION]
    } else {
        &["secrets"]
    };
    for source in sources(word, ctx) {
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
