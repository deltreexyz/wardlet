# Security

## Reporting a problem

Email security@wardlet.com with what you found. You can also use
[GitHub Security Advisories](https://github.com/deltreexyz/wardlet/security/advisories/new).
Please do not open a public issue for a vulnerability until we have had a
chance to fix it. We will reply within a few days.

## Threat model, in one paragraph

Wardlet encrypts files with age using hybrid ML-KEM-768 + X25519 recipients
(`age1pq…`). Locked user files end with `.wardlet`. A `.wardlet` file is a
standard age-format file that needs your Wardlet keyring and hardware key (or
recovery code) to open. The keyring directory defaults to
`$XDG_CONFIG_HOME/wardlet/keyring` (`~/.config/wardlet/keyring` when that
variable is unset). A keyring export is a separate file ending in
`.wardlet-keyring`; it is not a locked user file.
The master identity is never written to disk in the clear; each
hardware key holds one wrapped copy, derived from the key's FIDO2 hmac-secret,
so a copied disk without a hardware key cannot open the files. The recovery
code is a separate scrypt wrapper: a high-entropy secret shown once at setup,
and anyone who has it can open the keyring until the keys are next changed in
`wardlet config`. Protect it like a password you cannot reset. Symmetric
pieces (hmac-secret, HKDF-SHA256, scrypt, ChaCha20-Poly1305) are not a
substitute for the hybrid recipient; this version uses that hybrid recipient
for the master, hardware wrappers, epoch links, locked files, the local
index, and sealed key labels. It does not open classical X25519 Wardlet
files or keyrings. FIDO2 PIN and hmac-secret traffic between the computer
and the key still uses the authenticator's CTAP PIN protocol, which is a
separate local channel from the stored files. A security key left plugged in
with no PIN can unlock the keyring while it is present; set a PIN on the key
and unplug it when you are done. Wardlet does not protect against malware
running as your user while a file is decrypted or being edited, and deleted
plaintext originals are removed with the normal filesystem delete, not
shredded.
