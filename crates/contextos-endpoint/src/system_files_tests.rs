use serde_json::json;

use super::*;

fn linux() -> (Layout, System) {
    let layout = Layout::new(Platform::Linux, Path::new("/"));
    let system = layout.system(990, "contextos-endpoint", Vec::new());
    (layout, system)
}

#[test]
fn the_hook_command_pins_state_socket_and_service_user_inline() {
    let (_, system) = linux();
    let command = hook_command(&system, 21);
    assert_eq!(
        command,
        "CONTEXTOS_ENDPOINT_HOME=/var/lib/contextos/endpoint CONTEXTOS_ENDPOINT_SOCKET=/run/contextos/endpointd.sock \
         CONTEXTOS_ENDPOINT_SERVICE_UID=990 /usr/local/libexec/contextos/current/ctx endpoint hook claude-code --wait 21"
    );
    // Still recognised as ours, so reinstall replaces it and uninstall removes it.
    assert!(crate::hook::is_ours(&json!({"command": command})));
    // A path with a space is quoted (the macOS layout has one).
    let mac = Layout::new(Platform::Macos, Path::new("/")).system(501, "_contextos", Vec::new());
    assert!(hook_command(&mac, 5).contains("'/Library/Application Support/ContextOS/endpoint'"));
    assert_eq!(hook_wait(30), 21);
    assert_eq!(hook_wait(1), 1);
}

#[test]
fn managed_settings_keep_what_others_set_and_lose_only_ours() {
    let (_, system) = linux();
    let existing = json!({
        "permissions": {"deny": ["Read(./.env)"]},
        "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "/opt/other/audit"}]}]}
    });
    let installed = managed_settings(Some(existing.clone()), &system, 30).unwrap();
    assert_eq!(installed["permissions"], existing["permissions"]);
    assert_eq!(installed["allowManagedHooksOnly"], json!(true));
    let pre = installed["hooks"]["PreToolUse"].as_array().unwrap();
    let commands: Vec<&str> = pre
        .iter()
        .flat_map(|g| g["hooks"].as_array().unwrap())
        .filter_map(|h| h["command"].as_str())
        .collect();
    assert!(commands.contains(&"/opt/other/audit"));
    assert!(
        commands
            .iter()
            .any(|c| c.contains("CONTEXTOS_ENDPOINT_SERVICE_UID=990"))
    );
    // Installing twice leaves one copy.
    let again = managed_settings(Some(installed.clone()), &system, 30).unwrap();
    assert_eq!(again, installed);

    // Uninstall: other hooks and settings stay; the flag goes only if install set it.
    let removed = without_ours(installed.clone(), true);
    assert_eq!(removed, existing);
    let kept = without_ours(installed, false);
    assert_eq!(kept["allowManagedHooksOnly"], json!(true));
    // Nothing else left: no empty hooks object.
    let only_ours = managed_settings(None, &system, 30).unwrap();
    assert_eq!(without_ours(only_ours, true), json!({}));
}

#[test]
fn service_definitions_run_the_pinned_executable_as_the_service_user() {
    let (layout, system) = linux();
    let unit = unit(&system, &layout);
    for line in [
        "User=contextos-endpoint",
        "Group=contextos-agents",
        "Environment=CONTEXTOS_ENDPOINT_HOME=/var/lib/contextos/endpoint",
        "Environment=CONTEXTOS_ENDPOINT_SOCKET=/run/contextos/endpointd.sock",
        "ExecStart=/usr/local/libexec/contextos/current/ctx endpoint serve",
        "RuntimeDirectory=contextos",
        "RuntimeDirectoryMode=2750",
        "ReadWritePaths=/var/lib/contextos/endpoint",
        "WantedBy=multi-user.target",
    ] {
        assert!(unit.lines().any(|l| l == line), "{line} missing from\n{unit}");
    }

    let mac = Layout::new(Platform::Macos, Path::new("/"));
    let system = mac.system(260, "_contextos", Vec::new());
    let plist = super::unit(&system, &mac);
    assert!(plist.contains("<key>Label</key><string>com.contextos.endpoint</string>"));
    assert!(plist.contains("<string>/Library/Application Support/ContextOS/current/ctx</string>"));
    assert!(plist.contains("<key>UserName</key><string>_contextos</string>"));
    assert!(plist.contains("<string>/Library/Application Support/ContextOS/run/endpointd.sock</string>"));
    // Values are escaped for XML.
    let mut odd = system.clone();
    odd.service_user = "a<b&c".into();
    assert!(super::unit(&odd, &mac).contains("a&lt;b&amp;c"));
}

#[test]
fn a_staged_install_puts_every_path_under_its_root() {
    let layout = Layout::new(Platform::Linux, Path::new("/stage"));
    assert_eq!(
        layout.at(&layout.pin),
        PathBuf::from("/stage/etc/contextos/endpoint.json")
    );
    assert_eq!(
        layout.at(&layout.version_dir("1.0")),
        PathBuf::from("/stage/usr/local/libexec/contextos/versions/1.0")
    );
    // The pin names the paths as the running system sees them, not the stage.
    assert_eq!(
        layout.system(1, "s", Vec::new()).state_dir,
        PathBuf::from("/var/lib/contextos/endpoint")
    );
    let live = Layout::new(Platform::Linux, Path::new("/"));
    assert_eq!(live.at(&live.pin), live.pin);
}

#[test]
fn the_default_policy_is_managed_and_parses() {
    let text = default_policy(&[1001, 1002], &[0]);
    let policy = crate::policy::Policy::parse(&text).unwrap();
    assert_eq!(policy.profile, crate::policy::Profile::Managed);
    assert_eq!(policy.service.agent_uids, Some(vec![1001, 1002]));
    assert_eq!(policy.service.admin_uids, Some(vec![0]));
    assert_eq!(policy.service.socket_mode().unwrap(), 0o660);
}
