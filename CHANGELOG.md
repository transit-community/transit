# Changelog

All notable changes to Transit Community Edition are documented in this
file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Versions map 1:1 to git tags (`vX.Y.Z`) and GitHub Releases. When a tag
is pushed, `release.yml` runs `scripts/extract-changelog.mjs X.Y.Z` to
pull the matching `## [X.Y.Z]` section into the release body; a missing
or empty section fails the release. `scripts/bump-version.mjs X.Y.Z`
bumps the version files in lockstep.

## [Unreleased]

### Security
- **`russh` 0.65.4** (from 0.65.1). Three of upstream's fixes are in the
  SSH client Transit uses. GHSA-66vf-xq4p-pg7q: the client accepted a host
  key and signature of an algorithm other than the one negotiated, so a
  server could present a key type outside Transit's host-key algorithm
  list; the key still went through TOFU and the changed-key check.
  GHSA-ppq4-8rhp-9xrq: a malicious server could grow the client's memory
  without bound before authentication. GHSA-7qgr-cjxw-6vjf: the client
  accepted channel-open confirmations and failures for channels that were
  not waiting for one. The remaining advisories in these releases are in
  `russh-config` (not in Transit's tree) and russh's SSH agent and server
  code, which Transit does not run.
- **`rsa` 0.10.0** (from 0.10.0-rc.18, through `russh`) is the first
  release patched for the Marvin timing attack, RUSTSEC-2023-0071. The
  `cargo deny` ignore for that advisory is removed.
- **`p521` 0.14.1 and `ecdsa` 0.17.1** (RUSTSEC-2026-0662; the previous
  releases were yanked): a P-521 private key could be recovered from
  deterministic signatures over prehashes of 66 bytes or more. SSH P-521
  signatures are made over a 64-byte SHA-512 digest, which the advisory
  lists as unaffected, so it does not call for rotating keys used with
  Transit.
- **`serde_json` 1.0.157**: RUSTSEC-2026-0650 (stack overflow when parsing
  a `Value` from untrusted input), RUSTSEC-2026-0649 and RUSTSEC-2026-0659.
- **`etherparse` 0.21.1** (RUSTSEC-2026-0596): out-of-bounds read when
  iterating the IPv6 extension headers of a laxly parsed packet. The PCaps
  dissector uses the lax parser but does not iterate extension headers.
- **`url` 2.5.9** (RUSTSEC-2026-0592): stack overflow in `Url::origin()`
  on nested `blob:` URLs.
- **`curve25519-dalek`** (RUSTSEC-2026-0620, wrong results from the
  AVX-512 backend): 5.0.0 moves to 5.1.0, and 4.1.3, which has no patched
  4.x release, leaves the tree with the `age` update below. Transit's
  builds never enabled that backend.
- **`cookie` 0.18.3** (RUSTSEC-2026-0594): nonce reuse in private cookies
  after `fork()`. It reaches the tree through Tauri; Transit uses no
  private cookie jar.
- **`glib` 0.22.11** (from 0.18.5, with the Tauri 2.13 update below; Linux
  builds only): RUSTSEC-2024-0429, undefined behaviour in the iterators of
  `glib::VariantStrIter`.
- Replaced yanked releases: `serde`, `serde_core` and `serde_derive`
  1.0.230, `pin-project-lite` 0.2.19.
- **Build tooling only:** `cross-spawn` 7.1.2 (GHSA-ghv9-86vm-4v8m,
  GHSA-m6qr-m48x-3xhh, GHSA-w3gc-668g-rf8f), `ws` 8.23.3
  (GHSA-37g9-w4hg-h9qr), `semver` 7.8.6 (GHSA-rfgr-cjwv-66j6), `minimatch`
  11.0.13 (GHSA-3924-r96c-gp9w), and `tar` 8.1.9, pinned through npm
  `overrides` because no 7.x release fixes the open node-tar advisories.
  They sit under the linter, the test DOM and the licence checker and are
  not part of the shipped app.

### Changed
- **`age` 0.13** (from 0.11) for passphrase-encrypted session export. The
  file format is unchanged: an export still decrypts with `age -d`. The
  move drops twenty crates of the previous RustCrypto generation from the
  tree, and with them the `cargo deny` ignore for `proc-macro-error2`.
- Routine dependency updates: `@hookform/resolvers` 7.0.9,
  `@testing-library/jest-dom` 8.0.0, the monthly npm group (minor and
  patch updates, including Vite 8.4.0, ESLint 10.16.0 and TanStack Query
  5.108.4), the monthly cargo group (`zeroize`, `anyhow`, `regex`,
  `bytes`, `uuid`, `rand`, `trybuild`), and the CI `install-action` pin.
- **Tauri 2.13** (from 2.12), crates and npm packages in one step: `tauri`
  2.13.1 with `wry` 0.58 and `tao` 0.38, `@tauri-apps/api` 2.13.0 and
  `@tauri-apps/cli` 2.13.1. The dialog plugin moves to 2.9.0 on both
  sides, because 2.8 does not resolve beside Tauri 2.13. On Linux the
  webview crates are now `gtk` 0.19 and `webkit2gtk` 3. They still bind
  GTK 3 and WebKitGTK 4.1, so the system packages needed to build and to
  run Transit, and the dependencies the `.deb` and `.rpm` declare, are the
  same as before.
- **The `.deb` and `.rpm` carry one new file.** Tauri's bundler now adds a
  prebuilt GStreamer plugin, `libgsttauriasset.so`, to both. It lets
  audio and video elements play files served by Tauri's asset protocol.
  Transit does not enable that protocol, so the app never loads the
  plugin. `docs/security/licenses.md` has the details.
- **Building from source needs Rust 1.94** (was 1.88): Tauri 2.13 asks for
  1.92 and its dialog plugin for 1.94. The toolchain the project builds
  with stays pinned at 1.98.0.
- Eleven `cargo deny` ignores are removed: the ten gtk3-rs "unmaintained"
  notices, which RustSec withdrew, and `proc-macro-error`, which is no
  longer in the tree.
- CI now fails a pull request that leaves a Tauri crate and its npm
  package on different minor versions, which `tauri build` refuses at
  release time. Dependabot holds `@tauri-apps/api` and `@tauri-apps/cli`
  below 2.14 until the crates move with them.

## [6.5.12] - 2026-11-14

Dependabot updates and security patches.

### Security
- **`russh` 0.65.1** (from 0.64.1). Upstream's release fixes three
  advisories. GHSA-9264-jvgf-6w2f: the client `kex_done` callback could
  run before the server host key was verified. Transit does not implement
  that callback, so host-key trust (TOFU and the changed-key prompt) was
  not affected; the fix is taken as defence in depth. GHSA-736f-c93q-9fwx
  and GHSA-9wfm-jcj8-jfv9 are in russh's SSH agent *server*, which Transit
  does not run (agent forwarding pumps bytes to your own local agent).
- **`async-executor` 1.14.1** replaces a yanked 1.14.0 (no advisory; it
  reaches the tree through `zbus` on Linux).
- **`pageant` 0.2.5** (GHSA-662x-8wvj-2276, low): unbounded buffering in
  the Windows Pageant client that `russh` pulls in. Transit never calls
  that client, so the app was not exposed; the bump clears the advisory.
- **Build tooling only:** `minimatch` 11.0.8 (GHSA-g3hv-75wg-m249) and
  `glob` 14.0.6 (GHSA-3g3m-2fjr-6pw4), pinned through npm `overrides`.
  Both sit under the linter and the licence checker and are not part of
  the shipped app.

### Fixed
- **SSH handshakes that failed against some servers** (inherited from
  `russh` 0.65.1): devices that pad ECDSA P-521 signature values with
  leading zero bytes (upstream names the Huawei S6720) now complete key
  exchange, and valid packets are no longer rejected when an
  encrypt-then-MAC algorithm is negotiated.

### Changed
- Routine dependency updates: `tauri-plugin-dialog` 2.8.4,
  `tauri-plugin-opener` 2.7.3, `tauri-plugin-log` 2.10.2, `webpki-roots`
  1.0.12, the monthly npm group (minor and patch updates, including Vite
  8.3.8, Vitest 5.1.0 and zustand 5.1.0), and the CI `install-action` and
  `action-gh-release` pins.

## [6.5.11] - 2026-10-27

### Security
- **Constant-time arithmetic in the SSH crypto stack.** `crypto-bigint`
  0.7.10 fixes RUSTSEC-2026-0387 (secret-dependent branches in
  subtraction, division, Montgomery multiplication, and limb equality) and
  `ctutils` 0.4.6 fixes RUSTSEC-2026-0385 (branching mask generation and
  `u128` comparisons). Both sit under `russh` and the RustCrypto curves,
  so they cover host-key verification, key exchange, and key-based
  authentication. Exploitation would need an attacker able to observe
  timing or microarchitectural side channels on your machine during a
  handshake; no exploit is known. `clipboard-win` 5.4.3 replaces a yanked
  release (no advisory).
- **Dev-toolchain advisories cleared** (`npm audit` is a release gate, so
  these block a build even though none ships in the app): `happy-dom`
  21.0.4 (GHSA-834v-8h66-3h79, test runner DOM only), `undici` 6.29.1
  (GHSA-4qv8-2p9j-2685, GHSA-xjj6-f33q-929c), `ip-address` 10.7.5
  (GHSA-rxp7-6hxx-x8q5), `fast-uri` 3.1.9 (four URI-parsing advisories).
  All reach the tree through the license checker, the form resolver, or
  the test runner; none is bundled into the desktop binary.

### Fixed
- **Sign in with ChatGPT failed after a successful browser login** with
  "Sign-in did not complete" and `400 Bad Request invalid_grant` in the
  log. The authorize request carried OpenAI's `resource` indicator
  (`https://api.openai.com/v1`) but the authorization-code exchange and
  the refresh grant did not, and OpenAI binds the grant to it. Both token
  requests now repeat the same `resource`, as OpenAI's Sign in with
  ChatGPT documentation specifies for each grant. Reported with a precise
  diagnosis in [#18](https://github.com/transit-community/transit/issues/18);
  pinned by `exchange_request_repeats_resource_and_redirect_uri` and the
  extended refresh-shape test. No new hosts, permissions, or storage.
- **`sha256sum -c SHA256SUMS.txt` found none of the downloads.** The
  checksum file named each asset the way the build wrote it, with spaces
  (`Transit Community Edition_6.5.10_x64.dmg`), but GitHub replaces each
  space with a dot when it stores a release asset, so the file you
  download is `Transit.Community.Edition_6.5.10_x64.dmg`. The hashes were
  always right; only the names differed. The release job now renames the
  files to the names GitHub serves before checksumming them, and refuses
  to publish unless `SHA256SUMS.txt` lists exactly the files it uploads,
  under names GitHub keeps unchanged, and passes `sha256sum --check`
  against them. README → *Install* shows the check, with a one-liner for
  6.5.10 and earlier. The one-line installers already accepted both forms.

## [6.5.10] - 2026-10-21

### Security
- **Certificate verification could accept distrusted intermediates.**
  `rustls-webpki` 0.103.16 fixes RUSTSEC-2026-0382, where verification could
  accept a chain through an intermediate that should no longer be trusted.
- **The bundled root store still trusted distrusted emSign intermediates.**
  `webpki-roots` and `webpki-root-certs` 1.0.10 fix RUSTSEC-2026-0381 and
  RUSTSEC-2026-0383.

Both sit under `transit_tls`, so they cover every HTTPS connection the app
makes: the direct calls to model providers that carry your API key, and the
REST device transport. Exploiting either would take a network attacker
holding a certificate from a distrusted authority; nothing suggests that has
happened, but certificate validation is not something to leave behind.
Dependency-only release: no source changes.

## [6.5.9] - 2026-10-19

The first Community Edition release: the proprietary Transit desktop
client at 6.5.9, open-sourced under Apache-2.0, plus everything below.

### Changed
- **October dependency train (post-fork).** Tauri 2.12.4 with its plugins
  on both sides, React 19.3.1, Vite 8.3.4, Vitest 5.0.5, the Radix
  primitives, TanStack Query/Virtual, zod, and the in-range Rust crates;
  `russh-sftp` 3.0 (two new SFTP client tunables, left at the library
  defaults) and `dirs` 7; `sha2` 0.11. Held deliberately: `age` 0.12
  (pulls a pre-release `kem` that does not compile) and
  `react-resizable-panels` v4 (API rewrite, separate migration); both
  carry Dependabot ignores with the reason. The four GitHub Actions are
  re-pinned to their new commit SHAs.

### Fixed
- **Cancelling a transfer waited on in-flight reads.** With russh-sftp 3.0
  pipelining up to sixteen reads, the cancel path's awaited handle close
  could outlast the session's two-second drain and the worker was aborted
  before the transfer reported Cancelled. The cancel path now drops the
  handle (3.0 closes it server-side without waiting); completed transfers
  still await the close status. A transfer is also
  deregistered from the active set before its terminal event is emitted, so
  the quit guard cannot see a transfer the UI has just been told is over.
- **Tab rename lost the draft on a click inside the field.** Radix tabs
  1.2 focuses the tab button on mousedown, so a click to place the caret
  in the inline rename input bubbled up, blurred the input and committed
  the draft early. Mousedown now stays inside the input.

### Security
- Updated **russh** to 0.64.1 (GHSA-4wc5-f2rc-q74m: unbounded allocation
  in the agent-protocol server; GHSA-j7h2-66j4-ghjf: a server accepting a
  publickey signature in an algorithm other than the negotiated one).
  Neither code path ships in this client (Transit never serves the agent
  protocol, and russh's server exists here only in test harnesses), but
  the first public release should not carry a dependency with a known
  advisory. 0.64 also enforces rekey byte/time limits on long sessions and
  fixes the `auth-agent-req@openssh.com` reply handling that agent
  forwarding relies on.
- Updated the SSH transport, **russh**, from 0.62 to 0.63.3: channel-scoped
  event handlers no longer fire for channel ids the client never opened
  (GHSA-47hw-gvq5-r2gm), the hybrid ML-KEM key exchange rejects an all-zero
  X25519 value (GHSA-w3jg-pjxf-73p4), and a server can no longer steer the
  session into a MAC-requiring cipher with no MAC (GHSA-p8qx-h547-fjw9).
- **SSH host certificates are refused.** russh 0.63 adds host-certificate
  support, which replaces the host-key check rather than adding to it.
  The trust model is the pinned host key you approved on first connect and
  there is no certificate-authority store, so certificate algorithms are
  never offered and a certificate presented anyway is refused with a clear
  error — no prompt, no pin. Servers holding a certificate still offer
  their plain host key, so nothing changes for them.
- Updated **pageant** to 0.2.3 (GHSA-g4mp-vgx3-xrvm) and **rustls** to
  0.23.45 (RUSTSEC-2026-0285); refreshed the yanked `der` and `wnaf` crates.
- Pinned the build-time-only npm transitives **ip-address** (10.7.2),
  **undici** (6.29.0) and **brace-expansion** (5.0.12) past their
  advisories via `overrides`. None ships in the Tauri bundle.
- Pinned three further build-time-only npm transitives past advisories
  published after that train: **http-cache-semantics** 4.3.0
  (GHSA-ch52-4w7c-c8xp), **postcss-selector-parser** 7.1.6
  (GHSA-rj75-hqrm-r3gf) and **smol-toml** 1.9.0 (GHSA-r4xh-jqrq-34v2).
  `overrides` entries do not self-heal through Dependabot, so each is a
  deliberate bump.

### Changed
- Updated **Tauri** from 2.11 to 2.12 with its plugins (clipboard, dialog,
  opener) in lockstep on both sides; React 19.3, TanStack Query 5.104,
  Vite 8.3, zod 4.6, Vitest 5. `build.windows.staticVCRuntime` is pinned
  `false` so the Windows binary keeps dynamic CRT linkage (Tauri 2.12
  flipped the default). `happy-dom` is held at 20.12.0 (see
  `.github/dependabot.yml`).

### Added
- **One-line installers.** `install.sh` for macOS and Linux (dmg; deb,
  rpm, or a pacman package built from the deb; AppImage elsewhere) and
  `install.ps1` for Windows. Both resolve the newest GitHub release, verify
  the published SHA-256 before anything runs, print their plan and ask
  first, and never run as root (the package-manager step alone uses sudo;
  Windows installs per-user). A weekly workflow dry-runs them on every OS.
- **First-launch import from the Transit app.** When this edition has no
  inventory yet and the proprietary client's folder holds one, `transit.toml`
  and `known_hosts.toml` are copied across once (never overwritten, never
  removed from the source). Device passwords need no import: both editions
  use the same keychain entries.
- **Linux AppImage**, x86_64 and aarch64, beside the `.deb` and `.rpm` —
  the install path for Arch and other distributions without one of those
  package formats.
- **Contribution process.** `CONTRIBUTING.md` (issue before PR, PR must
  reference the issue, DCO sign-off, the review checklist), issue
  templates for bugs and feature requests with a private-reporting link
  for security bugs, and a PR template that asks for the tests performed.
  README gained *Contributing* and an expanded *License* section.
- **Live model lists.** The chat picker is no longer a hard-coded
  registry: with a key enrolled, the app lists the provider's own
  `/v1/models` (Anthropic's with real display names and context sizes;
  OpenAI's filtered to chat models), caches the result for offline use,
  and refreshes every 24 h or on demand from Settings → AI providers. A
  model released after this build simply appears. *Additional model
  ids* remains as the escape hatch for anything the filter hides.
- **Sign in with ChatGPT (preview).** The OpenAI side can run on a
  ChatGPT Plus/Pro plan instead of an API key, via OpenAI's
  open-source-app sign-in (PKCE in your browser, one-shot loopback
  callback). One method at a time per the radio on the OpenAI card. The
  refresh token lives in the OS keychain, the hourly access token in
  memory, neither ever reaches the UI; plan-specific errors (weekly cap
  reached, re-sign-in needed) are explained in the chat with a shortcut
  to Settings; Sign out revokes the grant at OpenAI before forgetting it
  locally. Threat model T55. Personal Plus/Pro accounts only: workspace
  tenants (Business/Enterprise/Edu) block open-source apps at the consent
  page and cannot allow-list them, so the Settings copy says so and
  points at the API key. Anthropic plans are not supported: Anthropic's
  terms prohibit consumer-plan OAuth in third-party apps.
- **Community Edition.** Forked from the proprietary Transit desktop
  client at 6.5.9. The AI assistant runs on **your own Anthropic or
  OpenAI API key**, sent directly to that provider (Settings → API keys),
  or on **your own hardware** (Ollama / OpenAI-compatible endpoints,
  Settings → Local models). Both are free and need no account.
- **No phone-home.** The binary makes no network connection except to
  the devices, endpoints and providers you configure. Verified on every
  release by `scripts/no-phone-home-scan.sh`.
- **Additional model ids.** Newer provider models can be added by API id
  in Settings → API keys and appear under "Other" in the model picker.

### Removed
- Accounts, sign-in, subscriptions, billing, trials, usage budgets and
  spend limits, in-app notices, and the in-app updater. Updates are
  GitHub Releases.
- The cloud proxy path for AI traffic and every reference to hosted
  infrastructure.

### Changed
- Product identity: **Transit Community Edition**, bundle id
  `app.transit.community`, config directory `TransitCommunity`, keychain
  services `transit-ce-*` — so it installs side by side with any other
  Transit build without sharing state.
- Strict TLS (Settings → Network) now governs the direct provider
  connection and applies to the next AI message, no restart needed.
- License: Apache-2.0.
