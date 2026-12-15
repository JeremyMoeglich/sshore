<p align="center"><img src="crates/sshore/assets/app/sshore-128.png" width="80" alt=""></p>

# sshore

A native SSH launcher and editor for your existing OpenSSH config. Type part of a host alias and press **Enter** to connect in your terminal. Use **↑** and **↓** to choose another match.

- Edit hosts in place, including jump hosts, private key paths and authentication settings. See which file and line supplied an inherited value.
- Generate an Ed25519, ECDSA P-256 or hybrid ML-DSA-44 + Ed25519 key locally, or choose an existing key. Upload the public key to a Unix host in one login, or copy it for a managed service. [How key upload works](docs/design-context.md#public-key-upload)
- Keep comments, formatting and unfamiliar directives when editing. Review changes that affect other hosts before saving.
- Optionally link a KeePass database to look up and save passwords, or sync a config with a shared file while keeping a local copy for offline use.

sshore runs your system's `ssh`. It doesn't ship an SSH client or require a background service.

## Install

Download an archive or installer from [GitHub Releases](https://github.com/JeremyMoeglich/sshore/releases). Install the OpenSSH client if `ssh -V` isn't available.

- **Linux** · Extract the x64 or ARM64 tarball. Run `./sshore` directly or run `./install.sh` for a per-user desktop entry, icon and binary in `~/.local/bin`. Requires glibc, D-Bus, an X11 or Wayland desktop and a terminal emulator.
- **Windows x64** · Choose the per-user installer or extract the portable ZIP and run `sshore.exe`. The builds are unsigned. Windows may show an unknown-publisher warning or block them.
- **macOS** · Extract the universal ZIP and drag `sshore.app` to Applications. It is ad hoc signed without an Apple developer identity or notarization. Gatekeeper may block downloaded builds. For GUI connections, install kitty, WezTerm, Ghostty or Alacritty in Applications, or configure a terminal command in Settings. You can also use the CLI directly from Terminal.app.

For the macOS CLI, add `/Applications/sshore.app/Contents/MacOS` to your shell's `PATH`. All platforms support [alias completion](docs/completions.md).

## Command line

```sh
sshore                    # Open the window or bring it forward
sshore --wait             # Stay in the foreground until this window closes
sshore list               # List configured aliases, including those from Include files
sshore connect bastion    # Connect in the current terminal
```

## Data and trust

sshore reads and edits your SSH files. Only sync configs from trusted locations. OpenSSH directives can run local commands when you connect. Config backups and sync state contain plaintext config data. KeePass integration is optional. Unlocking grants access to the full database even when a group limits which entries sshore uses.

See [settings, backups and sync](docs/design-context.md#settings-and-recovery-copies), [KeePass writes and recovery](docs/kdbx-writes.md) and [SSH config support](docs/ssh-config-reference.md). Windows and macOS have had less interactive testing than Linux.

## Build

Install [Rust with rustup](https://rustup.rs/) and the platform build tools. On Debian or Ubuntu install `build-essential pkg-config libdbus-1-dev`. The workspace pins its Rust version.

```sh
cargo build --locked --release
cargo test --locked --workspace
```

The executable is in `target/release`. To try the GUI from the checkout, use `cargo run --locked --release`.

## Releases

A manual run of the [Release workflow](https://github.com/JeremyMoeglich/sshore/actions/workflows/release.yml) packages and tests all platforms without publishing. Pushing a tag matching the workspace version, such as `v0.1.0`, publishes the five downloads and `SHA256SUMS` after verification. No signing accounts are required.

## License

sshore is licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. [Vendored libraries](vendor/README.md), [Adwaita Sans](crates/sshore/assets/AdwaitaSans-LICENSE.txt), [Hack](crates/sshore/assets/Hack-LICENSE.txt) and [Lucide icons](crates/sshore/assets/icons/LICENSE) retain their own licenses.
