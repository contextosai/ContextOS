//! A reader of `sed` scripts for the commands that reach outside the stream: `e`
//! and the `s///e` flag run commands, `w`, `W` and `s///w` write files, `r` and `R`
//! read them.

use std::path::Path;

use super::{reads, with_text};
use crate::analyze::{Analysis, Context, write_target};
use crate::shell::Word;

/// Reads one script, running `run` on each command it starts.
pub(super) fn script(
    code: &Word,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    run: &mut impl FnMut(&Word, &mut Analysis),
) {
    let chars: Vec<char> = code.text.chars().collect();
    let mut i = 0;
    let rest_of_line = |i: &mut usize| -> String {
        let start = *i;
        while *i < chars.len() && chars[*i] != '\n' {
            *i += 1;
        }
        chars[start..*i].iter().collect::<String>().trim().to_string()
    };
    let dynamic = |text: &str| Word {
        dynamic: true,
        ..with_text(code, text)
    };
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() || matches!(c, ';' | '{' | '}' | '!') {
            i += 1;
            continue;
        }
        // Addresses: line numbers, `$`, `/re/`, `\cREc`, ranges and steps.
        if c.is_ascii_digit() || matches!(c, '$' | ',' | '~' | '+') {
            i += 1;
            continue;
        }
        if c == '/' || c == '\\' {
            let delim = if c == '\\' {
                i += 1;
                chars.get(i).copied().unwrap_or('/')
            } else {
                '/'
            };
            i = skip_delimited(&chars, i + 1, delim);
            while matches!(chars.get(i), Some('I' | 'M')) {
                i += 1;
            }
            continue;
        }
        i += 1;
        match c {
            's' => {
                let Some(&delim) = chars.get(i) else { break };
                i = skip_delimited(&chars, i + 1, delim);
                i = skip_delimited(&chars, i, delim);
                let mut flags = String::new();
                while i < chars.len() && !matches!(chars[i], ';' | '\n' | '}' | 'w') {
                    flags.push(chars[i]);
                    i += 1;
                }
                if flags.contains('e') {
                    run(&dynamic("sed s///e"), out);
                }
                if chars.get(i) == Some(&'w') {
                    i += 1;
                    let file = rest_of_line(&mut i);
                    write_target(&with_text(code, &file), ctx, cwd, out);
                }
            }
            'y' => {
                let Some(&delim) = chars.get(i) else { break };
                i = skip_delimited(&chars, i + 1, delim);
                i = skip_delimited(&chars, i, delim);
            }
            'e' => {
                let command = rest_of_line(&mut i);
                if command.is_empty() {
                    // Runs the pattern space: text from the input.
                    run(&dynamic("sed e"), out);
                } else {
                    run(&with_text(code, &command), out);
                }
            }
            'w' | 'W' => {
                let file = rest_of_line(&mut i);
                write_target(&with_text(code, &file), ctx, cwd, out);
            }
            'r' | 'R' => {
                let file = rest_of_line(&mut i);
                reads(&with_text(code, &file), ctx, cwd, out);
            }
            // Text to the end of the line.
            'a' | 'i' | 'c' => {
                rest_of_line(&mut i);
            }
            // Labels and branches to the end of the command.
            _ => {
                while i < chars.len() && !matches!(chars[i], ';' | '\n' | '}') {
                    i += 1;
                }
            }
        }
    }
}

/// The index after the next unescaped `delim` from `i`.
fn skip_delimited(chars: &[char], mut i: usize, delim: char) -> usize {
    while i < chars.len() {
        if chars[i] == '\\' {
            i += 2;
            continue;
        }
        if chars[i] == delim {
            return i + 1;
        }
        i += 1;
    }
    i
}
