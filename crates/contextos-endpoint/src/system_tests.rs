use std::os::unix::fs::PermissionsExt;

use super::*;

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("contextos-system-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    dir.canonicalize().unwrap()
}

fn pinned() -> System {
    System {
        schema: SYSTEM_SCHEMA.into(),
        state_dir: "/var/lib/contextos/endpoint".into(),
        socket: "/run/contextos/endpointd.sock".into(),
        service_uid: 990,
        service_user: "contextos-endpoint".into(),
        executable: "/usr/local/libexec/contextos/current/ctx".into(),
        package_keys: Vec::new(),
    }
}

fn write(path: &Path, text: &str, mode: u32) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn me() -> Vec<u32> {
    vec![0, rustix::process::geteuid().as_raw()]
}

#[test]
fn a_pin_is_read_only_from_a_file_no_one_else_can_change() {
    let d = dir("pin");
    let path = d.join("endpoint.json");
    write(&path, &serde_json::to_string(&pinned()).unwrap(), 0o644);
    assert_eq!(load(&path, &me()), Pin::Pinned(pinned()));

    // Owned by someone not trusted (here: only root is).
    if rustix::process::geteuid().as_raw() != 0 {
        assert!(matches!(load(&path, &[0]), Pin::Broken(why) if why.contains("belongs to user")));
    }

    // Writable by its group or others.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
    assert!(matches!(load(&path, &me()), Pin::Broken(why) if why.contains("others could change it")));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

    // A directory on the way that others could write.
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert!(matches!(load(&path, &me()), Pin::Broken(_)));
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();

    // A second link to it, which someone could keep after it is replaced.
    std::fs::hard_link(&path, d.join("other.json")).unwrap();
    assert!(matches!(load(&path, &me()), Pin::Broken(why) if why.contains("links")));
    std::fs::remove_file(d.join("other.json")).unwrap();

    // A symbolic link.
    std::os::unix::fs::symlink(&path, d.join("link.json")).unwrap();
    assert!(matches!(load(&d.join("link.json"), &me()), Pin::Broken(why) if why.contains("regular file")));
}

#[test]
fn a_pin_that_cannot_be_read_refuses_rather_than_unpins() {
    let d = dir("broken");
    let path = d.join("endpoint.json");
    write(&path, "{not json", 0o644);
    assert!(matches!(load(&path, &me()), Pin::Broken(_)));

    let mut other = pinned();
    other.schema = "contextos.endpoint.system.v0".into();
    write(&path, &serde_json::to_string(&other).unwrap(), 0o644);
    assert!(matches!(load(&path, &me()), Pin::Broken(why) if why.contains("schema")));

    let mut relative = pinned();
    relative.state_dir = "state".into();
    write(&path, &serde_json::to_string(&relative).unwrap(), 0o644);
    assert!(matches!(load(&path, &me()), Pin::Broken(why) if why.contains("absolute")));

    // An unknown field is refused, not ignored.
    write(
        &path,
        &serde_json::to_string(&pinned())
            .unwrap()
            .replacen('{', "{\"extra\":1,", 1),
        0o644,
    );
    assert!(matches!(load(&path, &me()), Pin::Broken(_)));

    assert!(matches!(load(&d.join("missing.json"), &me()), Pin::Broken(_)));
    assert!(Pin::Broken(String::new()).system().is_none());
    assert!(!Pin::Broken(String::new()).unpinned());
    assert!(!Pin::Pinned(pinned()).unpinned());
}

#[test]
fn packages_install_only_unchanged_under_a_trusted_key() {
    let seed = [9u8; 32];
    let trusted = vec![TrustedKey {
        kid: "release".into(),
        public_key: crate::bundle::public_key(&seed),
    }];
    let bytes = b"\x7fELF a ctx build";
    let sig = PackageSignature::sign(bytes, "0.1.0-alpha.27", "release", &seed).unwrap();
    sig.verify(bytes, &trusted).unwrap();

    // Other bytes.
    assert!(
        sig.verify(b"\x7fELF another build", &trusted)
            .unwrap_err()
            .contains("digest")
    );
    // A version changed after signing.
    let mut renamed = sig.clone();
    renamed.version = "0.1.0-alpha.99".into();
    assert!(renamed.verify(bytes, &trusted).unwrap_err().contains("does not verify"));
    // An untrusted key.
    let other = PackageSignature::sign(bytes, "0.1.0-alpha.27", "intruder", &[3u8; 32]).unwrap();
    assert!(other.verify(bytes, &trusted).unwrap_err().contains("not trusted"));
    // A trusted kid, the wrong key.
    let mut forged = PackageSignature::sign(bytes, "0.1.0-alpha.27", "intruder", &[3u8; 32]).unwrap();
    forged.kid = "release".into();
    assert!(forged.verify(bytes, &trusted).is_err());
    // A version that is not a directory name.
    assert!(PackageSignature::sign(bytes, "../../bin", "release", &seed).is_err());
    assert!(valid_version(".hidden").is_err());
    assert!(valid_version("").is_err());
    assert!(valid_version("1.2.3+build_4").is_ok());
}
