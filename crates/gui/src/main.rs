//! Wardlet desktop front-end. Links `wardlet-core` (same keyring and files as the CLI).

mod fido;
mod pin;
mod status_bus;

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use eframe::egui;
use pin::PinBridge;
use status_bus::StatusBus;
use wardlet_core::Error;
use wardlet_core::keyring::{self, masters_covering};
use wardlet_core::ops::{DecryptRequest, EncryptRequest, decrypt_keyring, encrypt_paths};
use zeroize::Zeroize;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([520.0, 420.0])
            .with_min_inner_size([420.0, 320.0])
            .with_title("Wardlet"),
        ..Default::default()
    };
    eframe::run_native(
        "Wardlet",
        options,
        Box::new(|cc| Ok(Box::new(WardletApp::new(cc)))),
    )
}

enum Job {
    Init { label: String },
    Encrypt { path: PathBuf },
    Decrypt { path: PathBuf },
}

enum Event {
    Done(String),
    Failed(String),
    RecoveryCode(String),
}

struct WardletApp {
    keyring_dir: PathBuf,
    status: StatusBus,
    pin: PinBridge,
    pin_draft: String,
    key_label: String,
    summary: String,
    recovery_once: Option<String>,
    busy: bool,
    jobs: Sender<Job>,
    events: Receiver<Event>,
}

impl WardletApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        apply_dark_theme(&cc.egui_ctx);
        let keyring_dir = keyring::default_dir().unwrap_or_else(|_| PathBuf::from("keyring"));
        let status = StatusBus::default();
        let pin = PinBridge::new();
        let (job_tx, job_rx) = mpsc::channel();
        let (event_tx, event_rx) = mpsc::channel();
        let worker_status = status.clone();
        let worker_pin = pin.clone();
        let worker_dir = keyring_dir.clone();
        thread::spawn(move || worker_loop(worker_dir, worker_pin, worker_status, job_rx, event_tx));
        let mut app = Self {
            keyring_dir,
            status,
            pin,
            pin_draft: String::new(),
            key_label: "key".into(),
            summary: String::new(),
            recovery_once: None,
            busy: false,
            jobs: job_tx,
            events: event_rx,
        };
        app.refresh_summary();
        app
    }

    fn refresh_summary(&mut self) {
        self.summary = match read_keyring_summary(&self.keyring_dir) {
            Ok(text) => text,
            Err(Error::KeyringNotFound) => {
                let mut text = format!(
                    "No keyring yet.\nPath: {}\nSet up with your keys to begin.",
                    self.keyring_dir.display()
                );
                if let Some(hint) = keyring::legacy_keyring_hint(&self.keyring_dir) {
                    text.push('\n');
                    text.push_str(&hint);
                }
                text
            }
            Err(err) => format!("Keyring error: {err}"),
        };
    }

    fn start(&mut self, job: Job) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.status.set("Working…");
        let _ = self.jobs.send(job);
    }
}

impl eframe::App for WardletApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        while let Ok(event) = self.events.try_recv() {
            self.busy = false;
            match event {
                Event::Done(message) => {
                    self.status.set(message);
                    self.refresh_summary();
                }
                Event::Failed(message) => {
                    self.status.set(message);
                    self.refresh_summary();
                }
                Event::RecoveryCode(code) => {
                    self.recovery_once = Some(code);
                    self.status
                        .set("Keyring created. Store the recovery code, then dismiss.");
                    self.refresh_summary();
                }
            }
        }

        if self.pin.pending_prompt().is_some() || self.busy {
            ctx.request_repaint();
        }

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("Your key is the lock.");
            ui.label(
                egui::RichText::new(
                    "Post-quantum file encryption unlocked by your FIDO2 hardware key",
                )
                .color(egui::Color32::from_rgb(125, 206, 168)),
            );
            ui.label(
                "Files use hybrid post-quantum encryption (ML-KEM-768 + X25519).",
            );
            ui.label(
                egui::RichText::new(format!("Wardlet {}", env!("WARDLET_APP_VERSION"))).weak(),
            );
            ui.add_space(8.0);
            ui.monospace(self.summary.clone());
            ui.add_space(12.0);

            ui.horizontal(|ui| {
                ui.label("Key label");
                ui.text_edit_singleline(&mut self.key_label);
            });

            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!self.busy, egui::Button::new("Set up keyring"))
                    .clicked()
                {
                    let label = self.key_label.trim().to_owned();
                    if label.is_empty() {
                        self.status.set("Enter a label for the first key.");
                    } else {
                        self.start(Job::Init { label });
                    }
                }
                if ui
                    .add_enabled(!self.busy, egui::Button::new("Lock file"))
                    .clicked()
                    && let Some(path) = rfd::FileDialog::new().pick_file()
                {
                    self.start(Job::Encrypt { path });
                }
                if ui
                    .add_enabled(!self.busy, egui::Button::new("Open locked file"))
                    .clicked()
                    && let Some(path) = rfd::FileDialog::new()
                        .add_filter("Wardlet file", &["wardlet"])
                        .pick_file()
                {
                    self.start(Job::Decrypt { path });
                }
                if ui.button("Refresh").clicked() {
                    self.refresh_summary();
                }
            });

            ui.add_space(10.0);
            ui.label(egui::RichText::new(self.status.get()).weak());

            if let Some(prompt) = self.pin.pending_prompt() {
                egui::Window::new("Security key PIN")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .show(ctx, |ui| {
                        ui.label(prompt);
                        ui.add(
                            egui::TextEdit::singleline(&mut self.pin_draft)
                                .password(true)
                                .desired_width(220.0),
                        );
                        ui.horizontal(|ui| {
                            if ui.button("Unlock").clicked() {
                                let pin = std::mem::take(&mut self.pin_draft);
                                self.pin.submit(Some(pin));
                            }
                            if ui.button("Cancel").clicked() {
                                self.pin_draft.clear();
                                self.pin.cancel();
                            }
                        });
                    });
            }

            if let Some(code) = self.recovery_once.clone() {
                egui::Window::new("Recovery code — shown once")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 40.0])
                    .show(ctx, |ui| {
                        ui.label(
                            "Store this in a password manager. Wardlet keeps no copy. Changing keys later shows a new code.",
                        );
                        ui.add_space(6.0);
                        ui.monospace(&code);
                        ui.add_space(8.0);
                        if ui.button("I saved it").clicked() {
                            self.recovery_once = None;
                            self.status.set("Keyring ready.");
                        }
                    });
            }
        });
    }
}

fn worker_loop(
    keyring_dir: PathBuf,
    pin: PinBridge,
    status: StatusBus,
    jobs: Receiver<Job>,
    events: Sender<Event>,
) {
    while let Ok(job) = jobs.recv() {
        let result = match job {
            Job::Init { label } => run_init(&keyring_dir, &label, &pin, &status),
            Job::Encrypt { path } => run_encrypt(&keyring_dir, path, &pin, &status),
            Job::Decrypt { path } => run_decrypt(&keyring_dir, path, &pin, &status),
        };
        let _ = events.send(match result {
            Ok(WorkerOk::Message(message)) => Event::Done(message),
            Ok(WorkerOk::Recovery(code)) => Event::RecoveryCode(code),
            Err(err) => Event::Failed(err.to_string()),
        });
    }
}

enum WorkerOk {
    Message(String),
    Recovery(String),
}

fn run_init(
    dir: &Path,
    label: &str,
    pin: &PinBridge,
    status: &StatusBus,
) -> Result<WorkerOk, Error> {
    if dir.exists() {
        return Err(Error::KeyringExists);
    }
    let mut enrolled = fido::enroll_hardware_member(label, pin, status)?;
    let created = keyring::init_hardware_keyring(dir, label, &enrolled.hmac, &enrolled.params);
    enrolled.hmac.zeroize();
    let mut created = created?;
    let code = std::mem::take(&mut created.recovery_code);
    Ok(WorkerOk::Recovery(code))
}

fn run_encrypt(
    dir: &Path,
    path: PathBuf,
    pin: &PinBridge,
    status: &StatusBus,
) -> Result<WorkerOk, Error> {
    status.set(format!("Encrypting {}", path.display()));
    let master = fido::unlock_keyring_with_hardware(dir, pin, status, "encrypt")?;
    if !keyring::is_latest_master(dir, &master)? {
        return Err(Error::Other(
            "this key opens an older keyring copy. Import the latest keyring.".into(),
        ));
    }
    let stamp = file_stamp(dir)?;
    let version = stamp.version;
    let stamp = Some(stamp);
    let request = EncryptRequest {
        paths: std::slice::from_ref(&path),
        recursive: false,
        output: None,
        remove_source: false,
        stdout: false,
        force: false,
        suffix: wardlet_core::ops::DEFAULT_SUFFIX,
        stamp,
        keyring_dir: Some(dir),
    };
    wardlet_core::ops::preflight_encrypt(&request)?;
    let actions = encrypt_paths(&master, &request)?;
    if let Some(wardlet_core::ops::FileAction::Wrote { destination, .. }) = actions.first()
        && let Err(err) = keyring::upsert(dir, &master, destination, version)
    {
        eprintln!("wardlet-gui: warning: could not update the file index: {err}");
    }
    wardlet_core::ops::delete_sources(&actions)?;
    let message = match actions.first() {
        Some(wardlet_core::ops::FileAction::Wrote { destination, .. }) => {
            format!("Locked {}", destination.display())
        }
        _ => "Locked.".into(),
    };
    Ok(WorkerOk::Message(message))
}

fn run_decrypt(
    dir: &Path,
    path: PathBuf,
    pin: &PinBridge,
    status: &StatusBus,
) -> Result<WorkerOk, Error> {
    if keyring::looks_like_keyring_export(&path) {
        return Err(Error::Other(format!(
            "{} is a keyring export; use wardlet import",
            path.display()
        )));
    }
    status.set(format!("Decrypting {}", path.display()));
    let request = DecryptRequest {
        paths: std::slice::from_ref(&path),
        recursive: false,
        output: None,
        force: false,
        suffix: wardlet_core::ops::DEFAULT_SUFFIX,
    };
    wardlet_core::ops::preflight_decrypt(&request)?;
    let master = fido::unlock_keyring_with_hardware(dir, pin, status, "decrypt")?;
    let chain = masters_covering(dir, master)?;
    let text = std::fs::read_to_string(dir.join("config.toml")).map_err(Error::io)?;
    let config = keyring::load_config(&text)?;
    let version = keyring::keyring_version(&config);
    decrypt_keyring(&chain, &config.keyring_id, version, &request)?;
    Ok(WorkerOk::Message(format!(
        "Opened beside the locked file: {}",
        path.display()
    )))
}

/// Stamp locked files with the keyring id from config, not the directory name.
fn file_stamp(dir: &Path) -> Result<wardlet_core::ops::FileStamp, Error> {
    let text = std::fs::read_to_string(dir.join("config.toml")).map_err(Error::io)?;
    let config = keyring::load_config(&text)?;
    Ok(wardlet_core::ops::FileStamp {
        version: keyring::keyring_version(&config),
        keyring_id: config.keyring_id,
    })
}

fn read_keyring_summary(dir: &Path) -> Result<String, Error> {
    let text = match std::fs::read_to_string(dir.join("config.toml")) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::KeyringNotFound);
        }
        Err(err) => return Err(Error::io(err)),
    };
    let config = keyring::load_config(&text)?;
    let keys = keyring::list_members(dir)?.len();
    let version = keyring::keyring_version(&config);
    let noun = if keys == 1 { "key" } else { "keys" };
    Ok(format!(
        "Keyring: {}\nVersion: {version}\nEncryption: post-quantum\nKeys: {keys} {noun}",
        dir.display()
    ))
}

fn apply_dark_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = egui::Color32::from_rgb(16, 17, 15);
    visuals.window_fill = egui::Color32::from_rgb(24, 26, 23);
    visuals.override_text_color = Some(egui::Color32::from_rgb(244, 241, 234));
    ctx.set_visuals(visuals);
}

#[cfg(test)]
mod tests {
    use super::file_stamp;
    use std::fs;
    use wardlet_core::keyring::members::HardwareMemberParams;
    use wardlet_core::ops::{EncryptRequest, encrypt_paths};

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> Self {
            let mut bytes = [0u8; 8];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
            let name: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            let path = std::env::temp_dir().join(format!("wardlet-gui-stamp-{name}"));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn gui_stamp_uses_the_config_keyring_id_not_the_directory_name() {
        let dir = TempDir::new();
        let keyring = dir.0.join("not-the-keyring-id");
        let hmac = [0x55u8; 32];
        let params = HardwareMemberParams {
            credential_id: vec![1, 2, 3, 4],
            rp_id: "wardlet.com".into(),
            salt: [0x22u8; 32],
            public_key: vec![9, 9],
            key_product: "YubiKey".into(),
            label: "desk".into(),
        };
        let created =
            wardlet_core::keyring::init_hardware_keyring(&keyring, "desk", &hmac, &params).unwrap();
        let text = fs::read_to_string(keyring.join("config.toml")).unwrap();
        let config = wardlet_core::keyring::load_config(&text).unwrap();
        assert_ne!(
            config.keyring_id,
            keyring.file_name().unwrap().to_str().unwrap()
        );

        let stamp = file_stamp(&keyring).unwrap();
        assert_eq!(stamp.keyring_id, config.keyring_id);
        assert_eq!(stamp.version, 1);

        let source = dir.0.join("note.txt");
        fs::write(&source, b"hello").unwrap();
        encrypt_paths(
            &created.master,
            &EncryptRequest {
                paths: std::slice::from_ref(&source),
                recursive: false,
                output: None,
                remove_source: false,
                stdout: false,
                force: false,
                suffix: ".wardlet",
                stamp: Some(stamp),
                keyring_dir: Some(&keyring),
            },
        )
        .unwrap();
        let written = wardlet_core::ops::file_stamp(&source.with_extension("txt.wardlet"))
            .unwrap()
            .unwrap();
        assert_eq!(written.keyring_id, config.keyring_id);
    }

    #[test]
    fn gui_lock_writes_wardlet_when_config_still_stores_age() {
        let dir = TempDir::new();
        let keyring = dir.0.join("keyring");
        let hmac = [0x55u8; 32];
        let params = HardwareMemberParams {
            credential_id: vec![1, 2, 3, 4],
            rp_id: "wardlet.com".into(),
            salt: [0x22u8; 32],
            public_key: vec![9, 9],
            key_product: "YubiKey".into(),
            label: "desk".into(),
        };
        let created =
            wardlet_core::keyring::init_hardware_keyring(&keyring, "desk", &hmac, &params).unwrap();
        let config_path = keyring.join("config.toml");
        let text = fs::read_to_string(&config_path).unwrap().replace(
            "encryption_output_suffix = \".wardlet\"",
            "encryption_output_suffix = \".age\"",
        );
        fs::write(&config_path, text).unwrap();
        let loaded =
            wardlet_core::keyring::load_config(&fs::read_to_string(&config_path).unwrap()).unwrap();
        assert_eq!(
            loaded.settings.encryption_output_suffix,
            wardlet_core::ops::DEFAULT_SUFFIX
        );

        let source = dir.0.join("note.txt");
        fs::write(&source, b"hello").unwrap();
        encrypt_paths(
            &created.master,
            &EncryptRequest {
                paths: std::slice::from_ref(&source),
                recursive: false,
                output: None,
                remove_source: false,
                stdout: false,
                force: false,
                suffix: wardlet_core::ops::DEFAULT_SUFFIX,
                stamp: Some(file_stamp(&keyring).unwrap()),
                keyring_dir: Some(&keyring),
            },
        )
        .unwrap();
        assert!(dir.0.join("note.txt.wardlet").is_file());
        assert!(!dir.0.join("note.txt.age").exists());
    }
}
