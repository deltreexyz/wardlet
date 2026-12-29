# wardlet-gui

Linux desktop front-end for Wardlet. Links `wardlet-core` directly (same keyring
directory and `.wardlet` files as the CLI). It does not shell out to `wardlet`.

Post-quantum file encryption unlocked by your FIDO2 hardware key. A `.wardlet`
file is a standard age-format file that needs your Wardlet keyring and hardware
key (or recovery code) to open.

Built with egui so it compiles without system GTK development headers. The
product architecture matches the planned GTK app: FIDO/PIN in the GUI, crypto
and keyring logic in core.

Compile with rustup/cargo and a C linker. Running the window still needs a
desktop session with the usual X11 libraries.

```bash
cargo run -p wardlet-gui
# or
cargo build --release -p wardlet-gui
install -m 755 target/release/wardlet-gui ~/.local/bin/wardlet-gui
```

MVP: set up a keyring, lock a file, open a locked file. Key management beyond
first enrollment still uses `wardlet config` on the CLI.
