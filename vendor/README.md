# Vendored crates

## keepass

- Source: https://github.com/sseemayer/keepass-rs, tag `v0.18.7`
  (commit `65e77b5513b79acba60b4fce3a2d3095e7b776b4`), MIT licensed (`keepass/LICENSE`).
- Copied: `src/`, `tests/`, `examples/`, `Cargo.toml` (placeholder version set to `0.18.7`), `LICENSE`, `README.md`.
- Local changes, marked `sshore:` in the code:
  - `src/db/save.rs`, `src/format/kdbx4/dump.rs`, `src/format/xml_db/{entry,meta}.rs` preserve
    KDBX 4.0 and 4.1 on save. The writer omits default quality checks and absent icon names
    and rejects 4.1-only metadata in a 4.0 file before writing any bytes.
  - `Database::parse_for_update` and `UpdateKey` in `src/format/kdbx4/` let sshore reuse the
    authenticated KDF result for edits to one unlocked file. Ordinary saves rotate the salt.
    See [the decision and its security tradeoffs](../docs/kdbx-writes.md).
  - `src/key/mod.rs`: `DatabaseKey::key_elements` and `DatabaseKey::from_key_elements`, so the
    hashed key can be kept (in the kernel keyring) instead of the password.
  - `src/format/xml_db/meta.rs`, `src/db/types/meta.rs`: keep `MasterKeyChangeForceOnce`, which
    the crate dropped on save (sshore writes shared databases; KeePass's "change the master key
    at the next open" must survive that).

## egui_software_backend

- Source: https://github.com/DGriffin91/egui_software_backend, version `0.0.3`
  (commit `0df1a177abe795b5973d89db2b5901fc2c672dae`), MIT OR Apache-2.0
  (`egui_software_backend/LICENSE-MIT`, `egui_software_backend/LICENSE-APACHE`).
- Copied: `src/` (without the `test_render` module), `LICENSE-MIT`, `LICENSE-APACHE`, `README.md`;
  `Cargo.toml` rewritten (no dev-dependencies, benches or examples).
- Local changes, marked `sshore:` in the code:
  - Ported from egui 0.34 to 0.38 (several deltas per texture, `Primitive::Clear` skipped,
    new viewport fields and commands).
  - `src/winit.rs`: repaints egui asks for with a delay are drawn when due instead of at once;
    a focused text field (blinking cursor) used a full CPU core.
  - `src/winit.rs` also prepares the first frame in parallel with window setup. The app and
    its factory must be `Send`. The window and clipboard stay on the main thread. On local X11,
    `x11rb` reads the display DPI so we can prepare a scaled frame before the window opens.
  - `run_app_with_software_backend` calls the launcher once the first frame is presented.
    Its activation callback posts a native event, including while the window is minimized.
  - `Cargo.toml`: egui-winit's `clipboard` feature, so copy and paste work.
