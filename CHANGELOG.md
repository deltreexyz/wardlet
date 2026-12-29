# Changelog

## Unreleased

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
