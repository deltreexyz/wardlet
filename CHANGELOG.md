# Changelog

## Unreleased

## 0.3.0 — 2026-12-29

- `wardlet --version` and `wardlet version` print the short git commit when
  the build can read it, for example `wardlet 0.3.0 (1bd56ef)`, and add
  `-dirty` when the tree has uncommitted changes. A build without git or
  `.git` prints the package version alone.
- Keyrings created before the `.wardlet` suffix still stored `.age` in
  `config.toml`. `enc` now always writes `.wardlet`, including those
  keyrings and copies imported from an older export. Nothing in the CLI or
  GUI set a custom suffix, so the stored value is ignored. The next keyring
  save writes `.wardlet`.
- README install steps work with both the rustup.rs script and distro
  rustup packages, which do not create `~/.cargo/env` or put `~/.cargo/bin`
  on `PATH`.
- Linux builds no longer need `libudev-dev` or `pkg-config`. `ctap-fido2` is
  patched to hidapi's pure-Rust `linux-native-basic-udev` backend so
  `cargo build --release` works with rustup/cargo and a C linker.
- README install steps start with rustup and use `cargo install --path`,
  which puts `wardlet` on `PATH` in `~/.cargo/bin`.

Format break: this version writes only hybrid post-quantum age recipients.
Classical X25519 keyrings and locked files from earlier builds are not opened.
There is no migration command.

- Master identities, hardware-key wrappers, epoch links, locked files,
  `index.age`, and `names.age` use age 0.13 hybrid ML-KEM-768 + X25519
  recipients (`age1pq…`). Recovery codes still wrap the master with scrypt.
- `wardlet status` reports that the keyring is post-quantum.
- `wardlet config` keeps the local file index and reseals it to the new master.
- The GUI stamps locked files with `config.keyring_id`, so `wardlet edit`
  accepts them.
- Locked user files now end with `.wardlet` instead of `.age`. `enc` writes
  `.wardlet`, and `dec` / `edit` expect that suffix. A `.wardlet` file is still
  a standard age-format file; plain `age` cannot open it without the Wardlet
  keyring. Internal keyring files (`index.age`, `names.age`, `keys/*.age`,
  `epochs/*.age`, `recovery.age`) keep the `.age` suffix.
- `wardlet`, `wardlet --help`, and the GUI intro name the hybrid post-quantum
  encryption (ML-KEM-768 + X25519).
- Encrypt, decrypt, and other unlock commands say what they are doing before
  asking for a FIDO2 key.
- The default keyring directory stays `$XDG_CONFIG_HOME/wardlet/keyring` (or
  `~/.config/wardlet/keyring` on Linux). macOS uses
  `~/Library/Application Support/wardlet/keyring`; Windows uses
  `%APPDATA%\wardlet\keyring`. `--dir` still overrides it. The earlier
  unreleased move to `<config>/wardlet` was a mistake and is reverted. If a
  keyring is still sitting directly in `<config>/wardlet` (from that build) or
  in `~/.wardlet`, and the default `…/wardlet/keyring` is empty, Wardlet prints
  a one-line hint to move it into `…/wardlet/keyring`.
- Keyring exports use `.wardlet-keyring`, so they are not mixed with `.wardlet`
  locked files. `wardlet export` appends that suffix when the name has none,
  refuses a `.wardlet` name, and warns on any other suffix. `wardlet import`
  still identifies an export by the `WARDLET-KEYRING` marker. `wardlet dec`
  refuses a keyring export before unlock and points at `wardlet import`.

## 0.2.0

First public release.

- Renamed the product concept from “vault” to **keyring** (keys + recovery
  that unlock files in place). Default path is `~/.config/wardlet/keyring`,
  config field `keyring_id`, export marker `WARDLET-KEYRING`. Pre-release
  test installs under `…/vault` are not migrated—delete and run `init` again.
- `wardlet enc` replaces the original after the ciphertext verifies. Pass
  `--keep` to leave the plaintext. GUI lock does the same.
- Sealed local file index (`index.age`): `wardlet index` / `--prune` lists
  paths recorded after lock. Skipped on export/import.
- Early Linux GUI (`wardlet-gui`) links the same core library as the CLI:
  set up a keyring, lock a file, open a locked file.
- Encrypt and decrypt files where they are (`wardlet enc`, `wardlet dec`),
  unlocked by a FIDO2 hardware key. No key file on disk.
- `wardlet init` creates a keyring and shows one recovery code, once.
- `wardlet config` adds and removes keys in one visit; the keyring is saved
  once when you quit, and older files keep opening with the keys that remain.
- `wardlet edit` and `wardlet new` open a file in your editor and encrypt it
  again when you quit.
- `wardlet export` / `wardlet import` move the keyring between computers as a
  single file. The recovery code is never inside the export.
- `wardlet status` and `wardlet keys` report keyring health without unlocking.
- Safety pass: corrupt wrappers and label files no longer block unlock,
  recovery codes are typed without echo, deletions and recovery-code
  confirmations default to No, and large files are streamed instead of
  loaded into memory.
