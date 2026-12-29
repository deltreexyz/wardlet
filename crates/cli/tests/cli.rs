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

fn expected_app_version() -> String {
    option_env!("WARDLET_APP_VERSION")
        .unwrap_or(env!("CARGO_PKG_VERSION"))
        .to_string()
}

fn git_short_hash() -> Option<String> {
    let output = Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let hash = String::from_utf8(output.stdout).ok()?;
    let hash = hash.trim().to_string();
    if hash.is_empty() { None } else { Some(hash) }
}

#[test]
fn version_prints_the_package_version() {
    let expected = format!("wardlet {}\n", expected_app_version());
    for args in [&["version"][..], &["--version"][..]] {
        let output = wardlet(args);
        assert!(output.status.success(), "{args:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert_eq!(stdout, expected, "{args:?}");
        assert!(
            stdout.starts_with(&format!("wardlet {}", env!("CARGO_PKG_VERSION"))),
            "{stdout}"
        );
        if let Some(hash) = git_short_hash() {
            assert!(stdout.contains(&hash), "{stdout}");
        }
    }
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
        stdout.contains("wardlet dec README.md.wardlet"),
        "help missing dec example"
    );
    assert!(
        stdout.contains("wardlet edit notes.txt.wardlet"),
        "help missing edit example"
    );
    assert!(
        stdout.contains("wardlet new notes.txt"),
        "help missing new example"
    );
    assert!(
        stdout.contains("wardlet export keyring.wardlet-keyring"),
        "help missing export example"
    );
    assert!(
        stdout.contains("wardlet import keyring.wardlet-keyring"),
        "help missing import example"
    );
    assert!(
        !stdout.contains("wardlet export keyring.wardlet\n")
            && !stdout.contains("wardlet import keyring.wardlet\n"),
        "help still uses the locked-file suffix for keyring exports"
    );
    assert!(
        stdout.contains("Post-quantum file encryption unlocked by your FIDO2 hardware key"),
        "help missing post-quantum tagline"
    );
    assert!(
        stdout.contains("ML-KEM-768 + X25519"),
        "help missing hybrid post-quantum algorithms"
    );
    assert!(
        !stdout.to_lowercase().contains("quantum-proof"),
        "help overclaims quantum-proof"
    );
}

#[test]
fn no_args_prints_the_same_post_quantum_help() {
    let output = wardlet(&[]);
    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    let text = format!("{stdout}{stderr}");
    assert!(
        text.contains("Post-quantum file encryption unlocked by your FIDO2 hardware key"),
        "{text}"
    );
    assert!(text.contains("ML-KEM-768 + X25519"), "{text}");
    assert!(!text.to_lowercase().contains("quantum-proof"), "{text}");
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
    let export = dir.0.join("keyring.wardlet-keyring");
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
fn export_appends_the_keyring_suffix_when_the_name_has_none() {
    let dir = TempDir::new("export-suffix");
    let keyring = dir.0.join("keyring");
    seed_keyring(&keyring);
    let bare = dir.0.join("backup");
    let output = wardlet(&[
        "--dir",
        keyring.to_str().unwrap(),
        "export",
        bare.to_str().unwrap(),
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let written = dir.0.join("backup.wardlet-keyring");
    assert!(written.is_file(), "export should append .wardlet-keyring");
    assert!(!bare.exists());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("backup.wardlet-keyring"), "{stdout}");
}

#[test]
fn export_refuses_the_locked_file_suffix() {
    let dir = TempDir::new("export-wardlet");
    let keyring = dir.0.join("keyring");
    seed_keyring(&keyring);
    let export = dir.0.join("keyring.wardlet");
    let output = wardlet(&[
        "--dir",
        keyring.to_str().unwrap(),
        "export",
        export.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    assert!(!export.exists());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(combined.contains(".wardlet-keyring"), "{combined}");
    assert!(combined.contains(".wardlet"), "{combined}");
}

#[test]
fn export_warns_on_another_suffix_and_import_uses_the_marker() {
    let dir = TempDir::new("export-other");
    let keyring = dir.0.join("keyring");
    seed_keyring(&keyring);
    let export = dir.0.join("backup.bin");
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
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("warning:"), "{stderr}");
    assert!(stderr.contains(".wardlet-keyring"), "{stderr}");
    assert!(export.is_file());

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
}

#[test]
fn dec_refuses_a_keyring_export_before_unlock() {
    let dir = TempDir::new("dec-export");
    let keyring = dir.0.join("keyring");
    seed_keyring(&keyring);
    let export = dir.0.join("keyring.wardlet-keyring");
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

    let output = wardlet(&[
        "--dir",
        keyring.to_str().unwrap(),
        "dec",
        export.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(combined.contains("keyring export"), "{combined}");
    assert!(combined.contains("wardlet import"), "{combined}");
    assert!(
        !combined.contains("Unlock your keyring"),
        "export should fail before unlock: {combined}"
    );

    let renamed = dir.0.join("old-export.wardlet");
    std::fs::rename(&export, &renamed).unwrap();
    let output = wardlet(&[
        "--dir",
        keyring.to_str().unwrap(),
        "dec",
        renamed.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(combined.contains("keyring export"), "{combined}");
    assert!(
        !combined.contains("Unlock your keyring"),
        "marker should fail before unlock: {combined}"
    );
}

#[test]
fn default_dir_hints_when_the_keyring_is_still_in_the_parent() {
    let dir = TempDir::new("legacy-parent");
    let config_home = dir.0.join("config");
    let parent = config_home.join("wardlet");
    seed_keyring(&parent);
    let output = Command::new(env!("CARGO_BIN_EXE_wardlet"))
        .env("XDG_CONFIG_HOME", &config_home)
        .env("HOME", &dir.0)
        .args(["status"])
        .output()
        .expect("run wardlet");
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    let expected_new = parent.join("keyring");
    assert!(stderr.contains(&parent.display().to_string()), "{stderr}");
    assert!(
        stderr.contains(&expected_new.display().to_string()),
        "{stderr}"
    );
    assert!(stderr.contains("Move it into"), "{stderr}");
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
            suffix: ".wardlet",
            stamp: Some(wardlet_core::ops::FileStamp {
                keyring_id: config.keyring_id.clone(),
                version: 1,
            }),
            keyring_dir: Some(&keyring),
        },
    )
    .unwrap();
    std::fs::remove_file(&source).unwrap();

    let locked = source.with_extension("txt.wardlet");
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
            suffix: ".wardlet",
            stamp: Some(wardlet_core::ops::FileStamp {
                keyring_id: "custom-dir-name".into(),
                version: 1,
            }),
            keyring_dir: Some(&keyring),
        },
    )
    .unwrap();
    std::fs::remove_file(&source).unwrap();

    let locked = source.with_extension("txt.wardlet");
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
    let foreign = dir.0.join("foreign.txt.wardlet");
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

#[test]
fn enc_and_dec_name_the_action_before_unlock() {
    let dir = TempDir::new("action-header");
    let keyring = dir.0.join("keyring");
    seed_keyring(&keyring);
    let plain = dir.0.join("note.txt");
    std::fs::write(&plain, b"secret").unwrap();

    let output = wardlet(&[
        "--dir",
        keyring.to_str().unwrap(),
        "enc",
        plain.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("Encrypting "), "{stderr}");
    assert!(
        stderr.contains("Unlock your keyring with a FIDO2 key to encrypt."),
        "{stderr}"
    );
    assert!(plain.is_file(), "original must stay when unlock fails");

    std::fs::remove_file(&plain).unwrap();
    let locked = dir.0.join("note.txt.wardlet");
    std::fs::write(&locked, b"age-encryption.org/v1\n").unwrap();
    let output = wardlet(&[
        "--dir",
        keyring.to_str().unwrap(),
        "dec",
        locked.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("Decrypting "), "{stderr}");
    assert!(
        stderr.contains("Unlock your keyring with a FIDO2 key to decrypt."),
        "{stderr}"
    );
}

#[test]
fn dec_refuses_a_legacy_age_name() {
    let dir = TempDir::new("legacy-age");
    let keyring = dir.0.join("keyring");
    seed_keyring(&keyring);
    let legacy = dir.0.join("note.txt.age");
    std::fs::write(&legacy, b"age-encryption.org/v1\n").unwrap();
    let output = wardlet(&[
        "--dir",
        keyring.to_str().unwrap(),
        "dec",
        legacy.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(combined.contains(".wardlet"), "{combined}");
    assert!(
        !combined.contains("Unlock your keyring"),
        "legacy name should fail before unlock: {combined}"
    );
}

#[test]
fn new_keyring_config_uses_the_wardlet_suffix() {
    let dir = TempDir::new("suffix");
    let keyring = dir.0.join("keyring");
    seed_keyring(&keyring);
    let text = std::fs::read_to_string(keyring.join("config.toml")).unwrap();
    assert!(
        text.contains("encryption_output_suffix = \".wardlet\""),
        "{text}"
    );
    assert!(
        !text.contains("encryption_output_suffix = \".age\""),
        "{text}"
    );
}

fn store_legacy_age_suffix(keyring: &std::path::Path) {
    let path = keyring.join("config.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    let patched = text.replace(
        "encryption_output_suffix = \".wardlet\"",
        "encryption_output_suffix = \".age\"",
    );
    assert!(
        patched.contains("encryption_output_suffix = \".age\""),
        "{patched}"
    );
    std::fs::write(&path, patched).unwrap();
}

fn lock_and_open_with_seeded_hmac(keyring: &std::path::Path, dir: &std::path::Path) {
    let hmac = [0x55u8; 32];
    let master = wardlet_core::keyring::unlock_with_hmac(keyring, &hmac).unwrap();
    let text = std::fs::read_to_string(keyring.join("config.toml")).unwrap();
    let config = wardlet_core::keyring::load_config(&text).unwrap();
    assert_eq!(
        config.settings.encryption_output_suffix,
        wardlet_core::ops::DEFAULT_SUFFIX
    );

    let source = dir.join("legacy-note.txt");
    std::fs::write(&source, b"keep this").unwrap();
    wardlet_core::ops::encrypt_paths(
        &master,
        &wardlet_core::ops::EncryptRequest {
            paths: std::slice::from_ref(&source),
            recursive: false,
            output: None,
            remove_source: false,
            stdout: false,
            force: false,
            suffix: wardlet_core::ops::DEFAULT_SUFFIX,
            stamp: Some(wardlet_core::ops::FileStamp {
                keyring_id: config.keyring_id.clone(),
                version: 1,
            }),
            keyring_dir: Some(keyring),
        },
    )
    .unwrap();
    let locked = dir.join("legacy-note.txt.wardlet");
    assert!(locked.is_file(), "enc should write .wardlet");
    assert!(
        !dir.join("legacy-note.txt.age").exists(),
        "enc must not write .age"
    );

    let output = dir.join("opened");
    wardlet_core::ops::decrypt_paths(
        &master,
        &wardlet_core::ops::DecryptRequest {
            paths: std::slice::from_ref(&locked),
            recursive: false,
            output: Some(&output),
            force: false,
            suffix: wardlet_core::ops::DEFAULT_SUFFIX,
        },
    )
    .unwrap();
    assert_eq!(
        std::fs::read(output.join("legacy-note.txt")).unwrap(),
        b"keep this"
    );
}

#[test]
fn legacy_age_config_enc_writes_wardlet_and_dec_round_trips() {
    let dir = TempDir::new("legacy-suffix");
    let keyring = dir.0.join("keyring");
    seed_keyring(&keyring);
    store_legacy_age_suffix(&keyring);

    let plain = dir.0.join("plain.txt");
    std::fs::write(&plain, b"secret").unwrap();
    let output = wardlet(&[
        "--dir",
        keyring.to_str().unwrap(),
        "enc",
        plain.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    assert!(plain.is_file(), "original must stay when unlock fails");
    assert!(
        !dir.0.join("plain.txt.age").exists(),
        "legacy .age config must not make enc write .age"
    );

    let legacy = dir.0.join("note.txt.age");
    std::fs::write(&legacy, b"age-encryption.org/v1\n").unwrap();
    let output = wardlet(&[
        "--dir",
        keyring.to_str().unwrap(),
        "dec",
        legacy.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(combined.contains(".wardlet"), "{combined}");
    assert!(
        !combined.contains("Unlock your keyring"),
        "legacy .age config must still refuse .age names before unlock: {combined}"
    );

    lock_and_open_with_seeded_hmac(&keyring, &dir.0);
}

#[test]
fn export_import_of_a_legacy_age_suffix_still_locks_to_wardlet() {
    let dir = TempDir::new("legacy-export");
    let keyring = dir.0.join("keyring");
    seed_keyring(&keyring);
    store_legacy_age_suffix(&keyring);

    let export = dir.0.join("keyring.wardlet-keyring");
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

    let imported = std::fs::read_to_string(restored.join("config.toml")).unwrap();
    assert!(
        imported.contains("encryption_output_suffix = \".age\""),
        "import copies the stored config until the next save: {imported}"
    );
    let loaded = wardlet_core::keyring::load_config(&imported).unwrap();
    assert_eq!(
        loaded.settings.encryption_output_suffix,
        wardlet_core::ops::DEFAULT_SUFFIX
    );

    let output = wardlet(&["--dir", restored.to_str().unwrap(), "keys"]);
    assert!(output.status.success());

    lock_and_open_with_seeded_hmac(&restored, &dir.0);
}
