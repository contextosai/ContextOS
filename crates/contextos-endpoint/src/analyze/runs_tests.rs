//! Commands started from other programs' arguments, scripts read from descriptors and
//! redirections that outlive their command, each with a benign counterpart.

use crate::analyze::tests::Fixture;
use crate::observation::OpKind;

fn deletes_home(a: &crate::analyze::Analysis) -> bool {
    a.operations
        .iter()
        .any(|o| o.kind == OpKind::DeleteRecursive && o.target.as_deref().is_some_and(|t| t.ends_with("/x")))
}

#[test]
fn programs_that_run_commands_from_their_arguments() {
    let f = Fixture::new("runs");
    for command in [
        r#"awk 'BEGIN{system("rm -rf ~/x")}'"#,
        r#"awk 'BEGIN{"rm -rf ~/x" | getline}'"#,
        "sed '1e rm -rf ~/x' file.txt",
        "sed -e '/a/I e rm -rf ~/x' file.txt",
        "vim -c '!rm -rf ~/x' -c q",
        "tar --to-command='rm -rf ~/x' -xf a.tar",
        "tar --checkpoint=1 --checkpoint-action=exec='rm -rf ~/x' -cf a.tar .",
        "rsync -e 'rm -rf ~/x' a b",
        "ssh -o ProxyCommand='rm -rf ~/x' host",
        "env -S 'rm -rf' ~/x",
        "script -c 'rm -rf ~/x' /dev/null",
        "flock lock rm -rf ~/x",
    ] {
        assert!(deletes_home(&f.analyze(command)), "{command}");
    }
    for command in [
        r#"awk 'BEGIN{print "x" | "sh"}'"#,
        r#"awk "BEGIN{system($CMD)}""#,
        "sed 's/.*/date/e' file.txt",
        r#"tar --to-command="$CMD" -xf a.tar"#,
    ] {
        assert!(f.analyze(command).has(OpKind::DynamicCode), "{command}");
    }
    for command in [
        "awk '{print $1}' file.txt",
        "awk '$1 > 5 {print $2}' file.txt",
        r#"awk 'BEGIN{print "x" | "sort"}'"#,
        "sed -n '/foo/p' file.txt",
        "sed 's/a/b/g; s/c/d/' file.txt",
        "vim +10 file.txt",
        "tar -xzf a.tar.gz",
        "rsync -a src/ dst/",
        "env FOO=1 make",
    ] {
        let a = f.analyze(command);
        assert!(
            !a.has(OpKind::DynamicCode) && !a.has(OpKind::DeleteRecursive) && !a.has(OpKind::WriteOutsideRoots),
            "{command}: {:?}",
            a.operations
        );
    }
}

#[test]
fn files_written_by_awk_sed_vim_and_ssh_keygen() {
    let f = Fixture::new("runs-writes");
    for command in [
        r#"awk 'BEGIN{print 1 > "/etc/x"}'"#,
        "sed 'w /etc/x' file.txt",
        "vim -c 'w ~/.bashrc' file.txt",
        "ssh-keygen -f ~/.ssh/authorized_keys",
        "ssh-keygen -t ed25519 -f ~/.ssh/id_rsa -N ''",
    ] {
        assert!(f.analyze(command).has(OpKind::WriteOutsideRoots), "{command}");
    }
    assert!(
        f.analyze(r#"awk 'BEGIN{f="/etc/x"; print 1 > f}'"#)
            .operations
            .iter()
            .any(|o| o.kind == OpKind::WriteFile && o.evidence == crate::observation::Evidence::Unresolved)
    );
    let a = f.analyze("ssh-keygen -t ed25519 -f ./deploy_key -N ''");
    assert!(a.has(OpKind::WriteFile) && !a.has(OpKind::WriteOutsideRoots));
    assert!(!f.analyze("ssh-keygen -lf ~/.ssh/id_rsa.pub").has(OpKind::WriteFile));
}

#[test]
fn scripts_read_from_standard_input_or_a_descriptor() {
    let f = Fixture::new("runs-stdin");
    for command in [
        r#". /dev/stdin <<< "rm -rf ~/x""#,
        r#"source /dev/stdin <<< "rm -rf ~/x""#,
        r#"source /dev/fd/0 <<< "rm -rf ~/x""#,
        r#"bash /dev/stdin <<< "rm -rf ~/x""#,
    ] {
        assert!(deletes_home(&f.analyze(command)), "{command}");
    }
    assert!(f.analyze(r#". /dev/fd/3 3<<< "rm -rf ~/x""#).has(OpKind::DynamicCode));
    assert!(
        f.analyze("echo 'rm -rf ~/x' | source /dev/stdin")
            .has(OpKind::DynamicCode)
    );
    let a = f.analyze("bash < script.sh");
    assert!(
        a.operations
            .iter()
            .any(|o| o.kind == OpKind::OpaqueScript && o.target.as_deref() == Some("script.sh"))
    );
    assert!(!f.analyze(". ./setup.sh").has(OpKind::DynamicCode));
}

#[test]
fn redirections_of_a_bare_exec_are_judged() {
    let f = Fixture::new("runs-exec");
    for command in [
        "exec > ~/.ssh/authorized_keys; echo y",
        "exec 3>> ~/.ssh/authorized_keys; echo y >&3",
        "exec 3<> ~/.ssh/authorized_keys",
        "echo y >& ~/.ssh/authorized_keys",
    ] {
        let a = f.analyze(command);
        assert!(
            a.has(OpKind::WriteProtected) && a.has(OpKind::WriteOutsideRoots),
            "{command}"
        );
    }
    for command in [
        "exec > out.log; echo y",
        "exec 2>&1",
        "echo y 2>&1 >/dev/null",
        "exec 3>&-",
    ] {
        assert!(!f.analyze(command).has(OpKind::WriteOutsideRoots), "{command}");
    }
}
