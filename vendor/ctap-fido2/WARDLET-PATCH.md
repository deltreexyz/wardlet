# Vendored `ctap-fido2` 0.1.3

This directory is the crates.io `ctap-fido2` 0.1.3 sources, used through
`[patch.crates-io]` in the workspace `Cargo.toml`.

The published crate depends on `hidapi` with default features. On Linux those
defaults enable `linux-static-hidraw`, which compiles C hidapi and requires
`libudev` plus `pkg-config`. A fresh machine that only has rustup/cargo then
fails with:

```
Unable to find libudev: pkg-config exited with status code 1
```

The only Wardlet change is the `hidapi` dependency:

- Linux: `default-features = false`, feature `linux-native-basic-udev`
  (pure Rust hidraw + basic-udev; no libudev, no pkg-config, no C hidapi)
- Other platforms: `default-features = false`, which keeps the existing
  macOS and Windows C backends

Crate source, CTAP framing, PIN protocol, and hmac-secret handling are
unchanged.

`ctap-fido2` is maintained at https://github.com/amaanq/ctap-fido2, not by
the Wardlet repository owner. Versions 0.1.4 and 0.2.0 on crates.io, and
the upstream tree at 0.3.0, still pull hidapi with default features. The
ideal end state is an upstream release that disables those defaults (or
exposes a hidapi backend feature), after which Wardlet can drop this
vendor directory and bump the crates.io dependency.
