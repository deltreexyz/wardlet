# Wardlet

<p align="center">
  <img src="docs/assets/wardlet-wordmark-dark.svg" alt="Wardlet" width="420">
</p>

Your key is the lock.

Post-quantum file encryption unlocked by your FIDO2 hardware key.

Wardlet locks files with the security keys you already own. Files are encrypted with hybrid post-quantum encryption (ML-KEM-768 + X25519) so they stay safe even against future quantum computers. A locked file replaces the original in place. A hardware key or the recovery code opens it. No account, no upload.

A `.wardlet` file is a standard age-format file that needs your Wardlet keyring and hardware key (or recovery code) to open. The keyring itself lives in `$XDG_CONFIG_HOME/wardlet/keyring` (or `~/.config/wardlet/keyring`). A keyring export is a separate file ending in `.wardlet-keyring`, so a search for `*.wardlet` finds locked files.

Free and open source. A command-line tool for Linux today, with a desktop app later that opens the same files.

## Quick start

Linux only for now. Build from source; packaged releases are next.

Install Rust 1.95 or newer with the [rustup](https://rustup.rs) script, or with a distro package such as `sudo apt install rustup` on Ubuntu:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

If `~/.cargo/env` exists, load Cargo into the current shell with `. "$HOME/.cargo/env"`. Distro rustup packages put `cargo` and `rustc` in `/usr/bin` and do not create that file.

Rust needs a C linker. If `cc` is missing, install a C compiler: `build-essential` on Debian/Ubuntu, `gcc` on Fedora, `base-devel` on Arch.

From the Wardlet source directory:

```bash
cargo install --path crates/cli --locked
command -v wardlet
wardlet --version
```

`cargo install` puts `wardlet` in `~/.cargo/bin`. If `command -v wardlet` prints nothing, add that directory to `PATH` and reload the shell:

```bash
echo 'export PATH="$HOME/.cargo/bin:$PATH"' >> ~/.bashrc
. ~/.bashrc
```

Use `~/.profile` instead of `~/.bashrc` when that is the file your login shell reads. If `wardlet --version` does not show the version you just built, run `type -a wardlet`. An older copy earlier in `PATH` (for example `~/.local/bin/wardlet` from a previous manual install) wins; remove it.

Optional desktop app:

```bash
cargo install --path crates/gui --locked
```

Running the GUI still needs a normal desktop session (X11 libraries loaded at runtime). Talking to a FIDO2 key needs permission to open the hidraw device; see the udev rule below.

If your security key already works for website login (FIDO2), try Wardlet next — no extra setup on most desktops.

If the key is not found or permission is denied, install the bundled udev rule (or your distro’s `libfido2` / FIDO udev package), then re-plug the key:

```bash
sudo install -m 644 packaging/udev/99-wardlet-fido2.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
```

Then:

```bash
wardlet init               # register your keys, get a one-time recovery code
wardlet enc taxes.pdf         # locks in place as taxes.pdf.wardlet
wardlet dec taxes.pdf.wardlet # tap a key to open
```

Linux x86_64 with glibc 2.34 or newer is needed. Rust 1.95 or newer is needed to build.

When a release is published, you can also download the binary and udev rule
from [GitHub Releases](https://github.com/deltreexyz/wardlet/releases) and
check the SHA256 checksum instead of building.

Keys that work are listed at [wardlet.com/#devices](https://wardlet.com/#devices).

Good for: SSH keys, `.env` files, tax documents, password-manager exports, scans, and private notes.

## How it works

1. **Set up with your keys.** `wardlet init` adds your first security key and shows a recovery code once. Save it. Add more keys later so a lost key is not the end.
2. **enc — lock a file.** `wardlet enc taxes.pdf` replaces it with `taxes.pdf.wardlet` in the same folder.
3. **dec — tap to open.** `wardlet dec taxes.pdf.wardlet` — plug in a key and tap it. Without a key, the file can't be read.

> **Changing keys creates a new recovery code.** Adding or removing a key shows a new recovery code once. Store it before you close the terminal. The old recovery code can still open files locked before the change. The new code opens files locked after it, and can open earlier files through the current keyring.

## Why it's different

- **Your keys, not a password.** Nothing to invent, type or forget. Works with YubiKey, Trezor and similar FIDO2 keys. Add more than one.
- **Files stay where they are.** A locked file replaces the original in place. No mounted drive, no container, no sync conflicts.
- **Several keys, one lock.** Any key you add opens the files. Adding a key doesn't rewrite them.
- **A recovery code, shown once.** The way back in if every key is lost. Wardlet keeps no copy.
- **Nothing leaves your machine.** No account, no cloud, no upload.
- **Post-quantum by default.** Files use hybrid post-quantum encryption (ML-KEM-768 + X25519).
- **Open format, open source.** Files use the age format with hybrid post-quantum recipients. The source is public, so you can audit the lock yourself.

## Commands

`wardlet new notes.txt` creates a locked file in your editor, and `wardlet edit notes.txt.wardlet` opens one and locks it again when you quit. The editor is `$EDITOR` if set, otherwise nano, falling back to vi.

Locked files end with `.wardlet`. A `.wardlet` file is a standard age-format file that needs your Wardlet keyring and hardware key (or recovery code) to open.

`wardlet config` adds or removes keys, then saves the keyring once when you quit and shows a new recovery code. After a change, export the keyring (`wardlet export keyring.wardlet-keyring`) and import it on every other computer (`wardlet import keyring.wardlet-keyring`). If the export name has no extension, Wardlet appends `.wardlet-keyring`. A `.wardlet` name is refused, because that suffix is for locked files. Another suffix is allowed and prints a warning. Import reads the `WARDLET-KEYRING` marker, so a renamed export still imports. `wardlet dec` refuses a keyring export and points at `wardlet import`. An older copy cannot open files locked after the change. The recovery code is not inside the export.

`wardlet status` prints the keyring version and that the keyring is post-quantum, without unlocking. Version 1 means your key settings haven't changed since setup.

This version writes hybrid ML-KEM-768 + X25519 age recipients (`age1pq…`). Keyrings and locked files from the earlier classical X25519 scheme are not opened. There is no upgrade or re-encrypt command.

An existing locked file is not overwritten unless you pass `--force`.

`wardlet index` lists locked files this machine has recorded (newest first). `wardlet index --prune` drops paths whose files are gone. The index is local to the computer and is not included in keyring exports.

## FAQ

**How is this different from age plus a FIDO plugin?**
Underneath, Wardlet uses the age format with hybrid post-quantum recipients, plus FIDO2 hmac-secret. The difference is the product around them: Wardlet enrolls several keys and a recovery code in one keyring, locks files in place, and lets you add a key without rewriting existing locked files. If you already live in the `age` CLI and manage recipients yourself, a plugin may be enough. Wardlet is for people who want that workflow packaged.

**Where did I put that locked file?**
`wardlet index` prints paths this machine recorded when you locked a file. It needs a key tap. Paths are host-specific; another computer keeps its own list.

**What are the limits?**
- You need compatible FIDO2 keys. Older keys (YubiKey 4, Trezor One, and similar) are not supported. See [wardlet.com/#devices](https://wardlet.com/#devices).
- Removing a key does not rewrite files already locked. See the next question.
- Wardlet does not protect against malware running as you while a file is decrypted or open in an editor.
- Linux CLI today. Packaged downloads and other platforms come later.

**If I remove a key, is it revoked from old files?**
No. Removing a key updates the keyring so that key cannot open files locked *after* the change. Files locked before the change are still tied to an older copy of your key settings. Anyone with that key and an older keyring copy can still open them. To cut a key off: remove it, re-encrypt the files you care about, then delete the old locked copies and any old keyring export.

**What if I lose every key?**
Use the recovery code shown once at setup (and again after you change keys in `wardlet config`). Store it in a password manager. Wardlet keeps no copy. Lose every key and the code, and the locked files cannot be opened.

**Is this an encrypted container?**
No. There's no mounted drive or container file. Each file is locked on its own, in the age format with a hybrid post-quantum recipient, and stays where it is.

## Desktop app (Linux)

An early GUI shares the same keyring and files as the CLI:

```bash
cargo run -p wardlet-gui
```

See [crates/gui/README.md](crates/gui/README.md).

## Development

```bash
cargo test --workspace
```

Bump the workspace version in `Cargo.toml` for every user-visible change.
See [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md) for releases, [SECURITY.md](SECURITY.md)
for the threat model and how to report a problem, and
[docs/manual-hardware-checklist.md](docs/manual-hardware-checklist.md) for
the hardware checks run before a release.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
