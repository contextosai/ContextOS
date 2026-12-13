use contextosd::tls_server::TlsConfig;
use std::{path::Path, process::Command};

fn openssl(dir: &Path, args: &[&str]) -> bool {
    Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn ca(dir: &Path, name: &str) -> bool {
    openssl(
        dir,
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            &format!("{name}.key"),
            "-out",
            &format!("{name}.pem"),
            "-days",
            "2",
            "-subj",
            &format!("/CN={name}"),
        ],
    )
}

/// A certificate `issuer` signed, for 127.0.0.1 (server) or a SPIFFE id (client).
pub(crate) fn leaf(dir: &Path, name: &str, issuer: &str, san: &str) -> bool {
    std::fs::write(dir.join(format!("{name}.ext")), format!("subjectAltName={san}\n")).is_ok()
        && openssl(
            dir,
            &[
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                &format!("{name}.key"),
                "-out",
                &format!("{name}.csr"),
                "-subj",
                &format!("/CN={name}"),
            ],
        )
        && openssl(
            dir,
            &[
                "x509",
                "-req",
                "-in",
                &format!("{name}.csr"),
                "-CA",
                &format!("{issuer}.pem"),
                "-CAkey",
                &format!("{issuer}.key"),
                "-CAcreateserial",
                "-out",
                &format!("{name}.pem"),
                "-days",
                "2",
                "-extfile",
                &format!("{name}.ext"),
            ],
        )
}

pub(crate) fn certificates(dir: &Path) -> bool {
    ca(dir, "server-ca")
        && leaf(dir, "server", "server-ca", "IP:127.0.0.1")
        && leaf(dir, "server2", "server-ca", "IP:127.0.0.1")
        && ca(dir, "client-ca")
        && leaf(dir, "agent", "client-ca", "URI:spiffe://contextos.test/agent")
}

pub(crate) fn config(dir: &Path, mutual: bool) -> TlsConfig {
    TlsConfig {
        cert_path: dir.join("server.pem"),
        key_path: dir.join("server.key"),
        client_ca_path: mutual.then(|| dir.join("client-ca.pem")),
        reload_secs: 1,
        max_connections: 10_000,
        header_timeout_secs: 30,
        spiffe_agents: std::collections::BTreeMap::new(),
    }
}

pub(crate) fn client(dir: &Path, identity: Option<&str>) -> reqwest::Client {
    let ca = reqwest::Certificate::from_pem(&std::fs::read(dir.join("server-ca.pem")).unwrap()).unwrap();
    let mut builder = reqwest::Client::builder().add_root_certificate(ca).https_only(true);
    if let Some(name) = identity {
        let mut pem = std::fs::read(dir.join(format!("{name}.pem"))).unwrap();
        pem.extend(std::fs::read(dir.join(format!("{name}.key"))).unwrap());
        builder = builder.identity(reqwest::Identity::from_pem(&pem).unwrap());
    }
    builder.build().unwrap()
}
