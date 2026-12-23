<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
  <img src="assets/logo.svg" width="96" alt="Unfence logo">
</picture>

# Unfence

Windows app that gets past DNS and DPI blocking in Turkey and blocks ads and trackers in every application. Formerly SplitHello.

**[Download (Windows 10/11, x64)](https://github.com/icguner/Unfence/releases/latest/download/Unfence-Setup.exe)** · [Türkçe](README.md)

<img src="docs/images/panel.png" width="640" alt="The Unfence panel, overview page">

## What it does

- **DPI blocking:** notices on the first connection that a site is blocked and hides its name from the provider's inspection box on the next ones. What worked is remembered per network and site. Sites that are not blocked are left alone.
- **DNS blocking:** encrypts lookups and sends them to Cloudflare, Google, AdGuard or DNS.SB. If one does not answer, the next is asked.
- **Ads and trackers:** blocks the hosts on the [HaGeZi](https://github.com/hagezi/dns-blocklists) and [AdGuard](https://github.com/AdguardTeam/AdGuardSDNSFilter) lists in browsers, games and other applications. Lists are updated daily.

## Install

Run the installer; nothing else needs setting up. Administrator rights are asked for only then. Double-click the tray icon for the panel (in Turkish).

Releases are not signed yet. If SmartScreen warns, choose **More info → Run anyway**.

## Limits

- Ads that come from the same host as the content cannot be told apart: YouTube, Twitch, Spotify, Instagram. In a browser these need an extension such as uBlock Origin.
- Sites blocked by IP address do not open.
- The first visit to a blocked site may fail once. Reload the page.

## Troubleshooting

- **A site blocked by mistake:** choose **İzin ver** beside it on the panel's **Özet** page. If it is not listed, add its address to the allow list on the **Reklam Engelleme** page.
- **An application that misbehaves:** exclude it on the panel's **Uygulamalar** page. Ad blocking still applies to excluded applications; allow the address it needs.
- **Antivirus warning:** Unfence captures packets with the [WinDivert](https://github.com/basil00/WinDivert) driver, which some antivirus products flag.
- **Blue screen:** WinDivert can clash with other network drivers. Crashes have been reported with AdGuard for Windows and some Kaspersky versions. After two blue screens within a week Unfence no longer starts by itself; choose **Başlat** in the tray menu to start it.
- **Every DNS provider is blocked:** the **DNS** page can deploy a fallback Worker to your own free Cloudflare account. Needs [Node.js](https://nodejs.org) 20+.

## How it works

Only the packets that matter are taken from the kernel: the start of a TLS handshake and the server's first answer on TCP/443, and DNS queries. Everything else, games and voice included, is never touched, and connections are not relayed.

A site counts as blocked when its unmodified ClientHello is reset or swallowed while other servers still answer. Its next connections get one of six packet profiles, such as a decoy hello whose TTL expires before the server, until one gets a ServerHello. `unfence.exe --list-strategies` lists them.

If the engine fails, its filter is removed and traffic takes its normal path.

## Privacy

Unfence has no server and collects nothing. Lookups go to the DNS provider you chose. Settings and learned sites stay in `C:\ProgramData\SplitHello`.

## Build

Needs Rust and the Windows SDK, and [Inno Setup 6](https://jrsoftware.org/isinfo.php) for the installer.

```
cargo build --release
installer\fetch-windivert.ps1
installer\build.ps1
```

Command-line options: `unfence.exe --help`

## License

MIT. WinDivert is distributed under LGPLv3/GPLv2. The HaGeZi and AdGuard lists are GPL-3.0 and are downloaded at run time.
