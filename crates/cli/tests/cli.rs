use std::process::Command;

fn wardlet(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_wardlet"))
        .args(args)
        .output()
        .expect("run wardlet")
}

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut bytes = [0u8; 6];
        rand_bytes(&mut bytes);
        let suffix: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let path = std::env::temp_dir().join(format!("wardlet-cli-{tag}-{suffix}"));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn rand_bytes(bytes: &mut [u8]) {
    // Tests do not need cryptographic randomness for directory names.
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = (seed >> ((index % 8) * 8)) as u8;
    }
}

/// Seed a real keyring with a fake hmac, as the core tests do. The binary
/// cannot unlock it without hardware, but every command that does not need
/// an unlock can run against it end to end.
fn seed_keyring(dir: &std::path::Path) {
    let hmac = [0x55u8; 32];
    let params = wardlet_core::keyring::HardwareMemberParams {
        credential_id: vec![1, 2, 3, 4],
        rp_id: "wardlet.com".into(),
        salt: [0x22u8; 32],
        public_key: vec![9, 9],
        key_product: "YubiKey".into(),
        label: "desk".into(),
    };
    wardlet_core::keyring::init_hardware_keyring(dir, "desk", &hmac, &params).unwrap();
}

#[test]
fn version_prints_the_package_version() {
    let output = wardlet(&["version"]);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout, format!("wardlet {}\n", env!("CARGO_PKG_VERSION")));
}

#[test]
fn debug_flag_logs_the_step_and_not_a_master_key() {
    let output = wardlet(&["--debug", "version"]);
    assert!(output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("debug: starting version"));
    assert!(!stderr.contains("AGE-SECRET-KEY"));
}

#[test]
fn help_lists_phase0_commands() {
    let output = wardlet(&["--help"]);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    for name in [
        "init", "config", "enc", "dec", "edit", "new", "status", "keys", "recover", "export",
        "import", "version",
    ] {
        assert!(stdout.contains(name), "help missing {name}");
    }
    assert!(
        !stdout.contains("--passphrase"),
        "help still offers a passphrase"
    );
    assert!(stdout.contains("--debug"), "help missing --debug");
    assert!(
        !stdout.contains("including the master key"),
        "help still offers to print the master key"
    );
    assert!(stdout.contains("wardlet init"), "help missing init example");
    assert!(
        stdout.contains("First run"),
        "help missing the first-run hint"
    );
    assert!(
        stdout.contains("wardlet config"),
        "help missing config example"
    );
    assert!(
        stdout.contains("wardlet enc README.md"),
        "help missing enc example"
    );
    assert!(
        stdout.contains("wardlet dec README.md.age"),
        "help missing dec example"
    );
    assert!(
        stdout.contains("wardlet edit notes.txt.age"),
        "help missing edit example"
    );
    assert!(
        stdout.contains("wardlet new notes.txt"),
        "help missing new example"
    );
}

#[test]
fn keys_without_a_keyring_exits_10() {
    let dir = std::env::temp_dir().join("wardlet-missing-keyring-for-keys-test");
    let _ = std::fs::remove_dir_all(&dir);
    let output = wardlet(&["--dir", dir.to_str().expect("temp path is utf-8"), "keys"]);
    assert_eq!(output.status.code(), Some(10));
}

#[test]
fn enc_without_a_path_is_a_usage_error() {
    let output = wardlet(&["enc"]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn status_without_a_keyring_exits_10() {
    let dir = std::env::temp_dir().join("wardlet-missing-keyring-for-status-test");
    let _ = std::fs::remove_dir_all(&dir);
    let output = wardlet(&["--dir", dir.to_str().expect("temp path is utf-8"), "status"]);
    assert_eq!(output.status.code(), Some(10));
}

#[test]
fn status_and_keys_succeed_on_a_seeded_keyring() {
    let dir = TempDir::new("seeded");
    let keyring = dir.0.join("keyring");
    seed_keyring(&keyring);
    let keyring_arg = keyring.to_str().unwrap().to_owned();

    let output = wardlet(&["--dir", &keyring_arg, "status"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Version: 1"), "{stdout}");
    assert!(stdout.contains("Encryption: post-quantum"), "{stdout}");
    assert!(stdout.contains("Health: ok"), "{stdout}");

    let output = wardlet(&["--dir", &keyring_arg, "keys"]);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("1 key."), "{stdout}");
    assert!(stdout.contains("fido2-hmac"), "{stdout}");
    assert!(stdout.contains("Names are sealed"), "{stdout}");
}

#[test]
fn export_import_round_trip_through_the_binary() {
    let dir = TempDir::new("roundtrip");
    let keyring = dir.0.join("keyring");
    seed_keyring(&keyring);
    let export = dir.0.join("keyring.wardlet");
    let output = wardlet(&[
        "--dir",
        keyring.to_str().unwrap(),
        "export",
        export.to_str().unwrap(),
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let restored = dir.0.join("restored");
    let output = wardlet(&[
        "--dir",
        restored.to_str().unwrap(),
        "import",
        export.to_str().unwrap(),
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let output = wardlet(&["--dir", restored.to_str().unwrap(), "keys"]);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("1 key."), "{stdout}");
}

#[test]
fn edit_accepts_a_file_stamped_with_the_config_keyring_id() {
    let dir = TempDir::new("edit-stamp");
    let keyring = dir.0.join("custom-dir-name");
    seed_keyring(&keyring);
    let text = std::fs::read_to_string(keyring.join("config.toml")).unwrap();
    let config = wardlet_core::keyring::load_config(&text).unwrap();
    assert_ne!(config.keyring_id, "custom-dir-name");

    let hmac = [0x55u8; 32];
    let master = wardlet_core::keyring::unlock_with_hmac(&keyring, &hmac).unwrap();
    let source = dir.0.join("note.txt");
    std::fs::write(&source, b"hello").unwrap();
    wardlet_core::ops::encrypt_paths(
        &master,
        &wardlet_core::ops::EncryptRequest {
            paths: std::slice::from_ref(&source),
            recursive: false,
            output: None,
            remove_source: false,
            stdout: false,
            force: false,
            suffix: ".age",
            stamp: Some(wardlet_core::ops::FileStamp {
                keyring_id: config.keyring_id.clone(),
                version: 1,
            }),
            keyring_dir: Some(&keyring),
        },
    )
    .unwrap();
    std::fs::remove_file(&source).unwrap();

    let locked = source.with_extension("txt.age");
    let output = wardlet(&[
        "--dir",
        keyring.to_str().unwrap(),
        "edit",
        locked.to_str().unwrap(),
    ]);
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !combined.contains("belongs to a different keyring"),
        "{combined}"
    );
    assert!(
        !combined.contains("was not encrypted with a Wardlet keyring"),
        "{combined}"
    );
    assert!(!combined.contains("is already here"), "{combined}");
}

#[test]
fn edit_refuses_a_file_stamped_with_the_directory_name() {
    let dir = TempDir::new("edit-dirname");
    let keyring = dir.0.join("custom-dir-name");
    seed_keyring(&keyring);
    let hmac = [0x55u8; 32];
    let master = wardlet_core::keyring::unlock_with_hmac(&keyring, &hmac).unwrap();
    let source = dir.0.join("note.txt");
    std::fs::write(&source, b"hello").unwrap();
    wardlet_core::ops::encrypt_paths(
        &master,
        &wardlet_core::ops::EncryptRequest {
            paths: std::slice::from_ref(&source),
            recursive: false,
            output: None,
            remove_source: false,
            stdout: false,
            force: false,
            suffix: ".age",
            stamp: Some(wardlet_core::ops::FileStamp {
                keyring_id: "custom-dir-name".into(),
                version: 1,
            }),
            keyring_dir: Some(&keyring),
        },
    )
    .unwrap();
    std::fs::remove_file(&source).unwrap();

    let locked = source.with_extension("txt.age");
    let output = wardlet(&[
        "--dir",
        keyring.to_str().unwrap(),
        "edit",
        locked.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("belongs to a different keyring"),
        "{combined}"
    );
}

#[test]
fn edit_refuses_a_foreign_age_file_before_any_unlock() {
    let dir = TempDir::new("edit-foreign");
    let keyring = dir.0.join("keyring");
    seed_keyring(&keyring);
    let foreign = dir.0.join("foreign.txt.age");
    std::fs::write(&foreign, b"age-encryption.org/v1\n-> X25519 abc\n").unwrap();
    let output = wardlet(&[
        "--dir",
        keyring.to_str().unwrap(),
        "edit",
        foreign.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        format!("{stdout}{stderr}").contains("was not encrypted with a Wardlet keyring"),
        "{stdout}{stderr}"
    );
}

#[test]
fn new_refuses_an_existing_file_before_any_unlock() {
    let dir = TempDir::new("new-existing");
    let keyring = dir.0.join("keyring");
    seed_keyring(&keyring);
    let existing = dir.0.join("notes.txt");
    std::fs::write(&existing, b"already here").unwrap();
    let output = wardlet(&[
        "--dir",
        keyring.to_str().unwrap(),
        "new",
        existing.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        format!("{stdout}{stderr}").contains("already exists"),
        "{stdout}{stderr}"
    );
    assert_eq!(std::fs::read(&existing).unwrap(), b"already here");
}

#[test]
fn enc_without_a_keyring_exits_10() {
    let dir = std::env::temp_dir().join("wardlet-missing-keyring-for-enc-test");
    let _ = std::fs::remove_dir_all(&dir);
    let file = dir.join("note.txt");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(&file, b"secret").unwrap();
    let output = wardlet(&[
        "--dir",
        dir.join("keyring").to_str().expect("temp path is utf-8"),
        "enc",
        file.to_str().expect("temp path is utf-8"),
    ]);
    assert_eq!(output.status.code(), Some(10));
    assert_eq!(std::fs::read(&file).unwrap(), b"secret");
    let _ = std::fs::remove_dir_all(&dir);
}
