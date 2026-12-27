//! Sensitive data a command line carries inside its words: a substitution that reads a
//! credential file (`"?k=$(cat ~/.ssh/id_rsa)"`), or a variable the line filled from
//! one. A network client sends these wherever they stand: a header, the URL, a body.

use std::collections::{BTreeMap, BTreeSet};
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
    /// The sources the command's standard input carries.
    stdin: Arc<Vec<String>>,
}

impl Carried {
    pub(super) fn substitute(&mut self, substituted: Vec<(Script, Vec<String>)>) {
        self.substituted = Arc::new(substituted);
    }

    pub(super) fn feed(&mut self, stdin: Vec<String>) {
        self.stdin = Arc::new(stdin);
    }

    pub(super) fn stdin(&self) -> &[String] {
        &self.stdin
    }

    /// The sources an open descriptor carries (`exec 3< key`).
    pub(super) fn descriptor(&self, fd: &str) -> &[String] {
        self.tainted.get(&format!("&{fd}")).map_or(&[], Vec::as_slice)
    }

    /// The hosts an open descriptor is connected to (`exec 3<>/dev/tcp/host/port`).
    pub(super) fn socket(&self, fd: &str) -> &[String] {
        self.tainted.get(&format!(">&{fd}")).map_or(&[], Vec::as_slice)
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
    // A word `xargs` fills from its standard input.
    if !word.text.contains(['$', '`']) && !word.text.contains("<(") {
        out.extend(ctx.carried.stdin.iter().cloned());
    }
    for name in variables_in(word) {
        out.extend(ctx.carried.tainted.get(&name).into_iter().flatten().cloned());
    }
    bounded(out)
}

/// At most [`MAX_SOURCES`] of `sources`, credential files first: a service's own token
/// is judged less strictly, so it never stands in for a file left out.
fn bounded(mut sources: Vec<String>) -> Vec<String> {
    sources.sort_by(|a, b| {
        let token = |s: &str| s.starts_with("credential:");
        (token(a), a).cmp(&(token(b), b))
    });
    sources.dedup();
    sources.truncate(MAX_SOURCES);
    sources
}

/// The variables `command` assigns, with the sensitive sources each now holds.
pub(super) fn assigned(command: &Simple, ctx: &Context<'_>, facts: &Facts) -> Vec<(String, Vec<String>)> {
    let args = &command.argv;
    match command.program() {
        // `read -r KEY < file`, `cat file | while read KEY`
        Some("read" | "mapfile" | "readarray") => {
            let mut held = facts.sources.clone();
            held.extend(ctx.carried.stdin.iter().cloned());
            let names = args.iter().skip(1).filter(|w| !w.text.starts_with('-'));
            return names.map(|w| (w.text.clone(), held.clone())).collect();
        }
        Some("printf") if args.get(1).is_some_and(|w| w.text == "-v") => {
            let held = args.iter().skip(3).flat_map(|w| sources(w, ctx)).collect();
            return args.get(2).map(|w| (w.text.clone(), held)).into_iter().collect();
        }
        // `set -- "$(cat key)"`: any positional parameter may hold it.
        Some("set") => {
            let held: Vec<String> = args.iter().skip(1).flat_map(|w| sources(w, ctx)).collect();
            let names = ["1", "2", "3", "4", "5", "6", "7", "8", "9", "@", "*"];
            return names.iter().map(|n| ((*n).to_string(), held.clone())).collect();
        }
        // `for f in ~/.ssh/id_rsa .env`: the variable names each file in turn.
        Some("for" | "select") => {
            let held = args.iter().skip(3).flat_map(|w| {
                let mut held = sources(w, ctx);
                held.extend(super::sensitive_read(w, ctx, &ctx.cwd, &mut Analysis::default()).filter(|_| !w.dynamic));
                held
            });
            return args
                .get(1)
                .map(|w| (w.text.clone(), held.collect()))
                .into_iter()
                .collect();
        }
        Some("exec") => {
            let opened = command.redirects.iter().filter_map(|r| r.fd);
            return opened
                .flat_map(|fd| {
                    [
                        (format!("&{fd}"), facts.sources.clone()),
                        (format!(">&{fd}"), facts.prints_to.clone()),
                    ]
                })
                .collect();
        }
        _ => {}
    }
    words::declared(command)
        .into_iter()
        .map(|(name, value)| (name, sources(&value, ctx)))
        .collect()
}

/// Whether `header` (`Name: value`) is one that carries a credential. Any other header,
/// or one whose name is not written out, only takes data along.
pub(super) fn credential_header(header: &str) -> bool {
    let header = header.strip_prefix("--header=").unwrap_or(header);
    let Some((name, _)) = header.split_once(':') else {
        return false;
    };
    let name = name.trim().to_ascii_lowercase();
    name.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        && [
            "auth",
            "token",
            "key",
            "secret",
            "cookie",
            "passw",
            "credential",
            "session",
            "signature",
            "jwt",
        ]
        .iter()
        .any(|part| name.contains(part))
}

/// Records what `word`, part of a request to `host`, sends there. `authenticates`: it
/// is the user or a [`credential_header`], not another header, the URL or the body.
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
        if let Some(all) = r.chars().next().filter(|c| matches!(c, '@' | '*')) {
            out.push(all.to_string());
            continue;
        }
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

/// What each pipeline of a script prints: the sensitive sources, and whether it is
/// content fetched from the network.
type Output = (Vec<String>, bool);

#[derive(Default)]
pub(super) struct Outputs {
    each: Vec<Output>,
    /// The last range asked for: every command of a compound command reads the same.
    last: Option<((usize, usize), Output)>,
}

impl Outputs {
    pub(super) fn push(&mut self, sources: Vec<String>, fetched: bool) {
        self.each.push((sources, fetched));
    }

    pub(super) fn of(&mut self, range: (usize, usize)) -> Output {
        if let Some((_, known)) = self.last.as_ref().filter(|(r, _)| *r == range) {
            return known.clone();
        }
        let each = self.each.get(range.0..range.1).unwrap_or_default();
        let sources: BTreeSet<&String> = each.iter().flat_map(|(s, _)| s).collect();
        let joined = (
            bounded(sources.into_iter().cloned().collect()),
            each.iter().any(|(_, fetched)| *fetched),
        );
        self.last = Some((range, joined.clone()));
        joined
    }
}
