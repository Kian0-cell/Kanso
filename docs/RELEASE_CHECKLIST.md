# Kanso × Xo v1.0 Release Checklist

- [ ] `cargo clippy --workspace --all-targets -- -D warnings` exits `0`
- [ ] `cargo check --workspace --features ios-low-mem` exits `0`
- [ ] `cargo test --workspace` exits `0`
- [ ] `cargo tree -p xo-ffi --features ios-low-mem -e normal` contains zero `ring`, `boringtun`, `rusqlite`, `serde-saphyr`, `xo-module`, `xo-sync`, `xo-diag`, `reqwest`, `argon2`, `zip`
- [ ] `flutter analyze` and `flutter test` exit `0`
- [ ] `docs/THIRD_PARTY_NOTICES.md` reviewed (especially `gotatun` MPL-2.0 & `wintun.dll`)
- [ ] macOS `xcode-27` runner: `scripts/build_ios_xcframework.sh`, `KansoTunnel`, `KansoWidgets` (`ControlWidgetToggle`), TestFlight upload & physical iPhone `50 MiB` Jetsam / `0xdead10cc` soak test
- [ ] Windows `windows-2025` runner: Azure Artifact Signing with mandatory RFC 3161 timestamp (`http://timestamp.acs.microsoft.com/`), install/upgrade/uninstall `XoHelperService` clean rollback test
- [ ] 48h real-world dogfooding (Wi-Fi/5G switch, sleep/wake, video calls, gaming bypass)
