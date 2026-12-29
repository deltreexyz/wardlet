//! The key directory: `config.toml` and one wrapper per member.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use rand::RngCore;

use crate::Error;
use crate::master::Master;

pub mod bundle;
pub mod epochs;
pub mod format;
pub mod index;
pub mod keys;
pub mod members;
pub(crate) mod names;

pub use bundle::{
    EXPORT_SUFFIX, copy_keyring, export_keyring, import_keyring, looks_like_keyring_export,
};
pub use epochs::{is_latest_master, masters_covering, rotate_keyring};
pub use format::{Config, FORMAT_VERSION, keyring_version, load_config};
pub use index::{IndexEntry, load as load_index, prune as prune_index, upsert, upsert_many};
pub use members::{
    DEFAULT_RP_ID, FIDO2_MECHANISM, HardwareMemberParams, MemberInfo, RECOVERY_MECHANISM,
    add_hardware_member_unlocked, commit_recovery_wrapper, has_hardware_member,
    list_hardware_params, list_members, list_members_unlocked, recovery_replacement_due,
    remove_member_unlocked, stage_recovery_wrapper, unlock_with_hmac, unlock_with_recovery_code,
};

#[derive(Debug)]
pub struct CreatedKeyring {
    pub dir: PathBuf,
    pub recipient: String,
    /// Live master for this command. Not written to disk.
    pub master: Master,
    /// Shown once at keyring creation.
    pub recovery_code: String,
}

pub fn default_dir() -> Result<PathBuf, Error> {
    default_dir_from(
        std::env::var_os("XDG_CONFIG_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
        std::env::var_os("APPDATA").as_deref(),
    )
}

/// `$XDG_CONFIG_HOME/wardlet/keyring`, or the platform config directory plus
/// `wardlet/keyring`. `~/.wardlet` is not used.
pub fn default_dir_from(
    xdg_config_home: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
    appdata: Option<&std::ffi::OsStr>,
) -> Result<PathBuf, Error> {
    Ok(config_root(xdg_config_home, home, appdata)?
        .join("wardlet")
        .join("keyring"))
}

fn config_root(
    xdg_config_home: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
    appdata: Option<&std::ffi::OsStr>,
) -> Result<PathBuf, Error> {
    #[cfg(windows)]
    {
        let _ = xdg_config_home;
        if let Some(appdata) = appdata.filter(|value| !value.is_empty()) {
            return Ok(PathBuf::from(appdata));
        }
        let home = home
            .filter(|home| !home.is_empty())
            .ok_or_else(|| Error::Other("APPDATA is not set".into()))?;
        return Ok(PathBuf::from(home).join("AppData").join("Roaming"));
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (xdg_config_home, appdata);
        let home = home
            .filter(|home| !home.is_empty())
            .ok_or_else(|| Error::Other("HOME is not set".into()))?;
        return Ok(PathBuf::from(home)
            .join("Library")
            .join("Application Support"));
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = appdata;
        if let Some(xdg) = xdg_config_home.filter(|value| !value.is_empty()) {
            return Ok(PathBuf::from(xdg));
        }
        let home = home
            .filter(|home| !home.is_empty())
            .ok_or_else(|| Error::Other("HOME is not set".into()))?;
        Ok(PathBuf::from(home).join(".config"))
    }
}

/// One-line hint when the default is empty and a keyring is still sitting in
/// the parent config directory (from a build that used `<config>/wardlet`) or
/// in `~/.wardlet`.
pub fn legacy_keyring_hint(new_dir: &Path) -> Option<String> {
    let home = std::env::var_os("HOME").filter(|home| !home.is_empty());
    legacy_keyring_hint_from(new_dir, home.as_deref())
}

fn legacy_keyring_hint_from(new_dir: &Path, home: Option<&std::ffi::OsStr>) -> Option<String> {
    if new_dir.join("config.toml").is_file() {
        return None;
    }
    let mut candidates = Vec::new();
    if let Some(parent) = new_dir.parent().filter(|path| !path.as_os_str().is_empty()) {
        candidates.push(parent.to_path_buf());
    }
    if let Some(home) = home.filter(|home| !home.is_empty()) {
        candidates.push(PathBuf::from(home).join(".wardlet"));
    }
    for old in candidates {
        if old == new_dir {
            continue;
        }
        if old.join("config.toml").is_file() {
            return Some(format!(
                "Found a keyring at {}. Move it into {}.",
                old.display(),
                new_dir.display()
            ));
        }
    }
    None
}

pub fn init_hardware_keyring(
    dir: &Path,
    label: &str,
    hmac: &[u8; 32],
    params: &HardwareMemberParams,
) -> Result<CreatedKeyring, Error> {
    if dir.exists() {
        return Err(Error::KeyringExists);
    }
    let parent = dir.parent().filter(|path| !path.as_os_str().is_empty());
    let parent = parent.unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(Error::io)?;

    let tmp = parent.join(temporary_name(dir));
    let (recipient, master, recovery_code) = match write_hardware_keyring(&tmp, label, hmac, params)
    {
        Ok(result) => result,
        Err(err) => {
            let _ = fs::remove_dir_all(&tmp);
            return Err(err);
        }
    };

    fs::rename(&tmp, dir).map_err(|err| {
        let _ = fs::remove_dir_all(&tmp);
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            Error::KeyringExists
        } else {
            Error::io(err)
        }
    })?;
    sync_dir(parent)?;

    Ok(CreatedKeyring {
        dir: dir.to_path_buf(),
        recipient,
        master,
        recovery_code,
    })
}

fn write_hardware_keyring(
    dir: &Path,
    label: &str,
    hmac: &[u8; 32],
    params: &HardwareMemberParams,
) -> Result<(String, Master, String), Error> {
    let (recipient, member, master, recovery, recovery_code) =
        members::write_first_hardware_member(dir, label, hmac, params)?;
    let mut config = format::Config::new(&recipient);
    config.auth_mode = FIDO2_MECHANISM.into();
    config.keys.push(member);
    config.keys.push(recovery);
    let text = config.to_toml()?;
    write_atomic(&dir.join("config.toml"), text.as_bytes())?;
    sync_dir(dir)?;
    Ok((recipient, master, recovery_code))
}

fn temporary_name(dir: &Path) -> String {
    let leaf = dir
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("keyring");
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let suffix: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(".{leaf}-{suffix}.tmp")
}

pub(crate) fn create_private_dir(path: &Path) -> Result<(), Error> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).map_err(Error::io)
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let write_result = (|| {
        let mut file = create_private_file(&tmp)?;
        file.write_all(bytes).map_err(Error::io)?;
        file.sync_all().map_err(Error::io)?;
        Ok(())
    })();
    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    fs::rename(&tmp, path).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        Error::io(err)
    })
}

fn create_private_file(path: &Path) -> Result<File, Error> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(Error::io)
}

pub(crate) fn sync_dir(path: &Path) -> Result<(), Error> {
    File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(Error::io)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use rand::RngCore;

    use super::{default_dir_from, init_hardware_keyring, legacy_keyring_hint_from};
    use crate::Error;
    use crate::keyring::members::HardwareMemberParams;

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> Self {
            let mut bytes = [0u8; 8];
            rand::rngs::OsRng.fill_bytes(&mut bytes);
            let name: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            let path = std::env::temp_dir().join(format!("wardlet-init-{name}"));
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn init_hardware_keyring_does_not_persist_secrets() {
        let dir = TempDir::new();
        let hmac = [0x7Eu8; 32];
        let params = HardwareMemberParams {
            credential_id: vec![9, 8, 7],
            rp_id: "wardlet.com".into(),
            salt: [0x10u8; 32],
            public_key: vec![1, 2, 3, 4],
            key_product: "TREZOR".into(),
            label: "card".into(),
        };
        let created = init_hardware_keyring(&dir.0, "card", &hmac, &params).unwrap();
        let config_text = fs::read_to_string(dir.0.join("config.toml")).unwrap();
        assert!(!config_text.contains("AGE-SECRET-KEY"));
        assert!(!config_text.contains(created.master.expose_secret()));
        let hmac_hex: String = hmac.iter().map(|b| format!("{b:02x}")).collect();
        assert!(!config_text.contains(&hmac_hex));
        assert!(matches!(
            init_hardware_keyring(&dir.0, "card", &hmac, &params).unwrap_err(),
            Error::KeyringExists
        ));
    }

    #[test]
    fn default_dir_is_the_platform_config_wardlet_keyring_directory() {
        let dir = default_dir_from(
            Some(std::ffi::OsStr::new("/tmp/xdg-config")),
            Some(std::ffi::OsStr::new("/tmp/home")),
            Some(std::ffi::OsStr::new("/tmp/appdata")),
        )
        .unwrap();
        #[cfg(windows)]
        assert_eq!(
            dir,
            PathBuf::from("/tmp/appdata")
                .join("wardlet")
                .join("keyring")
        );
        #[cfg(target_os = "macos")]
        assert_eq!(
            dir,
            PathBuf::from("/tmp/home")
                .join("Library")
                .join("Application Support")
                .join("wardlet")
                .join("keyring")
        );
        #[cfg(not(any(windows, target_os = "macos")))]
        assert_eq!(
            dir,
            PathBuf::from("/tmp/xdg-config")
                .join("wardlet")
                .join("keyring")
        );
        assert!(dir.ends_with("keyring"));
        assert_ne!(
            dir.file_name().and_then(|name| name.to_str()),
            Some(".wardlet")
        );
    }

    #[test]
    fn hint_when_a_keyring_sits_in_the_parent_config_directory() {
        let dir = TempDir::new();
        let parent = dir.0.join("wardlet");
        let keyring = parent.join("keyring");
        fs::create_dir_all(&parent).unwrap();
        fs::write(parent.join("config.toml"), b"format_version = 1\n").unwrap();
        let hint = legacy_keyring_hint_from(&keyring, None).unwrap();
        assert!(hint.contains(&parent.display().to_string()), "{hint}");
        assert!(hint.contains(&keyring.display().to_string()), "{hint}");
        assert!(hint.contains("Move it into"), "{hint}");
        fs::create_dir_all(&keyring).unwrap();
        fs::write(keyring.join("config.toml"), b"format_version = 1\n").unwrap();
        assert!(legacy_keyring_hint_from(&keyring, None).is_none());
    }
}
