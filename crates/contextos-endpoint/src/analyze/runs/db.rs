//! Database clients whose own commands start shell commands: `psql` (`\!`, `\o |`,
//! `\g |`, `COPY … PROGRAM`), `mysql` and `mariadb` (`system`, `\!`, `pager`),
//! `sqlite3` (`.shell`, `.system`, `.once |`, `.read |`, `.load`) and
//! `redis-cli --eval`. Statements given on the line or on standard input are read;
//! a script file is opaque; text built at run time is dynamic.

use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;

use super::{command, valued, with_text};
use crate::analyze::stdin::{Stdin, code_file, opaque_file, stdin_code};
use crate::analyze::{Analysis, Context, Facts};
use crate::observation::{Evidence, OpKind};
use crate::shell::{Simple, Word};

struct Patterns {
    psql: Regex,
    psql_program: Regex,
    mysql: Regex,
    sqlite: Regex,
    sqlite_pipe: Regex,
    sqlite_load: Regex,
}

fn patterns() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| Patterns {
        psql: Regex::new(r"\\(?:!|[og]\s*\|)\s*([^\n]*)").unwrap(),
        psql_program: Regex::new(r"(?i)\bprogram\s+'((?:[^']|'')*)'").unwrap(),
        mysql: Regex::new(r"(?im)(?:^|;)\s*(?:system|\\!|pager|\\P)\s+([^\n]*)").unwrap(),
        sqlite: Regex::new(r"(?m)^\s*\.(?:shell|system)\s+(.*)$").unwrap(),
        sqlite_pipe: Regex::new(r#"(?m)^\s*\.(?:once|output|read|import)\s+(?:-\S+\s+)*['"]?\|([^'"\n]*)"#).unwrap(),
        sqlite_load: Regex::new(r"(?m)^\s*\.load\s").unwrap(),
    })
}

/// The commands in `text` for `program`'s own command language.
fn shell_commands(program: &str, text: &str) -> (Vec<String>, bool) {
    let p = patterns();
    let mut found = Vec::new();
    let mut loads = false;
    match program {
        "psql" => {
            found.extend(p.psql.captures_iter(text).map(|c| c[1].to_string()));
            found.extend(p.psql_program.captures_iter(text).map(|c| c[1].replace("''", "'")));
        }
        "mysql" | "mariadb" => found.extend(p.mysql.captures_iter(text).map(|c| c[1].to_string())),
        _ => {
            found.extend(p.sqlite.captures_iter(text).map(|c| c[1].to_string()));
            found.extend(p.sqlite_pipe.captures_iter(text).map(|c| c[1].to_string()));
            loads = p.sqlite_load.is_match(text);
        }
    }
    (found, loads)
}

/// Reads one text of statements or client commands.
fn statements(
    program: &str,
    code: &Word,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    depth: usize,
    facts: &mut Facts,
) {
    if code.dynamic {
        out.op(
            OpKind::DynamicCode,
            Some(format!("{program}: {}", code.text)),
            Evidence::Unresolved,
        );
        out.unresolved(format!("`{program}` runs statements built at run time"));
        return;
    }
    let (found, loads) = shell_commands(program, &code.text);
    for cmd in found {
        command(program, &with_text(code, cmd.trim()), ctx, cwd, out, depth, facts);
    }
    if loads {
        out.op(
            OpKind::DynamicCode,
            Some(format!("{program}: .load")),
            Evidence::Unresolved,
        );
        out.unresolved(format!("`{program}` loads an extension library"));
    }
}

/// `psql`, `mysql`, `mariadb`, `sqlite3`, `redis-cli`.
pub(super) fn client(
    program: &str,
    simple: &Simple,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    depth: usize,
    facts: &mut Facts,
) {
    if program == "redis-cli" {
        // A Lua script the server runs; its body is not read.
        for file in valued(simple, None, "eval") {
            opaque_file(&file, ctx, cwd, out);
        }
        return;
    }
    let mut codes: Vec<Word> = Vec::new();
    let mut files: Vec<Word> = Vec::new();
    match program {
        "psql" => {
            codes.extend(valued(simple, Some("c"), "command"));
            files.extend(valued(simple, Some("f"), "file"));
        }
        "mysql" | "mariadb" => {
            codes.extend(valued(simple, Some("e"), "execute"));
            for pager in valued(simple, None, "pager") {
                command(program, &pager, ctx, cwd, out, depth, facts);
            }
            for file in valued(simple, None, "init-command") {
                codes.push(file);
            }
        }
        _ => sqlite_args(simple, &mut codes, &mut files),
    }
    let from_line = !codes.is_empty() || !files.is_empty();
    for file in files {
        codes.extend(code_file(simple, &file, ctx, cwd, out, facts));
    }
    if !from_line {
        // Statements on standard input: a here-document or here-string is read; a
        // redirected file is a script whose body is not read.
        match stdin_code(simple) {
            Stdin::Code(text) => codes.push(Word {
                text,
                ..Word::default()
            }),
            Stdin::Dynamic => codes.push(Word {
                text: "here-string".into(),
                dynamic: true,
                ..Word::default()
            }),
            Stdin::File(file) => opaque_file(&file, ctx, cwd, out),
            Stdin::Other => {}
        }
    }
    for code in codes {
        statements(program, &code, ctx, cwd, out, depth, facts);
    }
}

/// `sqlite3 [options] DB [SQL …]`: `-cmd` and the words after the database are run,
/// `-init` names a file of them.
fn sqlite_args(simple: &Simple, codes: &mut Vec<Word>, files: &mut Vec<Word>) {
    let args = &simple.argv;
    let mut i = 1;
    let mut database = false;
    while let Some(word) = args.get(i) {
        let t = word.text.trim_start_matches('-');
        if word.text.starts_with('-') && word.text.len() > 1 {
            match t {
                "cmd" => codes.extend(args.get(i + 1).cloned()),
                "init" => files.extend(args.get(i + 1).cloned()),
                _ => {}
            }
            let valued = matches!(
                t,
                "cmd" | "init" | "separator" | "newline" | "nullvalue" | "maxsize" | "lookaside" | "pagecache" | "vfs"
            );
            i += if valued { 2 } else { 1 };
            continue;
        }
        if database {
            codes.push(word.clone());
        }
        database = true;
        i += 1;
    }
}
