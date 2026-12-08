<h1 align="center">
  <img src="./src-tauri/icons/icon.png" alt="Clash Verge Xray" width="128" />
  <br>
  Clash Verge Xray
  <br>
</h1>

<h3 align="center">
A Clash Verge fork based on <a href="https://github.com/tauri-apps/tauri">Tauri</a>, using
<a href="https://github.com/XTLS/Xray-core">Xray-core</a> as the runtime core.
</h3>

## Introduction

Clash Verge Xray keeps the Clash Verge desktop experience and the Clash YAML
profile format, but replaces the mihomo runtime with Xray. Profiles,
subscriptions, proxy groups, rules and provider files are translated into an
Xray configuration at runtime.

This is an independent fork:

- Product name: `Clash Verge Xray`
- Identifier: `io.github.clash-verge-rev.clash-verge-rev-xray`
- Executable: `clash-verge-xray.exe`
- App data: `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev-xray`

It does not read or write the original Clash Verge configuration directory and
does not install, start, stop or remove the upstream Windows service.

## Preview

| Dark                             | Light                             |
| -------------------------------- | --------------------------------- |
| ![预览](./docs/preview_dark.png) | ![预览](./docs/preview_light.png) |

## Features

- Rust + Tauri 2 desktop UI with themes, tray icons and CSS injection.
- Xray runtime managed in the app data directory, with in-app core upgrade.
- Clash YAML subscriptions and profiles, including Merge and Script enhancement.
- Proxy groups: select, url-test, fallback, load-balance and relay.
- Clash rules and rule providers translated to Xray routing.
- System proxy, TUN mode, traffic statistics and log streaming.
- Visual node, proxy group and rule editing.
- WebDAV and local backup.

## Limitations

- TUN mode requires starting Clash Verge Xray as administrator. The upstream
  Windows service is not used, and service mode is unavailable.
- Xray-native protocols are supported: VLESS, VMess, Trojan, Shadowsocks,
  SOCKS, HTTP, WireGuard and Hysteria2. TUIC, SSH, Snell and `mrs`
  rule-provider files are not supported and are skipped with a warning.
  MASQUE profiles are skipped because their Clash key material is not accepted
  by Xray's WARP MASQUE transport.
- The removed HTTP, H2 and QUIC transports are skipped with a warning;
  WebSocket, gRPC, XHTTP, HTTPUpgrade and mKCP are translated.
- Xray no longer supports `allowInsecure`, so nodes that rely on
  `skip-cert-verify` need a valid certificate.
- Xray does not expose a Clash-compatible live connection list, so the
  connections page is empty. Traffic and logs remain available.
- The application update endpoint is disabled. Core updates use the official
  XTLS/Xray-core releases.

## Build

Prerequisites for Tauri, Rust and pnpm are required.

```shell
pnpm install
pnpm prebuild
pnpm dev
```

Build a Windows installer:

```shell
pnpm build
```

The generated installer is placed under `release/` when the release directory
is used as the output location, for example:
`release/Clash Verge Xray_0.1.0_x64-setup.exe`.

## Release

Push a `v*.*.*` tag from `xray` to build and publish a GitHub release. The tag
version must match `package.json`, `src-tauri/tauri.conf.json`,
`src-tauri/Cargo.toml`, and `Cargo.lock`.

## Acknowledgement

- [clash-verge-rev/clash-verge-rev](https://github.com/clash-verge-rev/clash-verge-rev):
  the desktop application this fork is based on.
- [XTLS/Xray-core](https://github.com/XTLS/Xray-core): the runtime core.
- [tauri-apps/tauri](https://github.com/tauri-apps/tauri): the desktop framework.
- [vitejs/vite](https://github.com/vitejs/vite): frontend tooling.

Third-party runtime licenses are listed in
[THIRD-PARTY-NOTICES.md](./THIRD-PARTY-NOTICES.md).

## Privacy

Clash Verge Xray does not collect user data. Configuration and logs stay on the
local device. See the [Privacy Policy](./PRIVACY.md) for details.

## License

GPL-3.0. See [LICENSE](./LICENSE) for details.
