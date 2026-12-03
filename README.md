# Soha App

Independent Wails 3 desktop client for connecting to a Soha Server. The App owns its React/Vite frontend, exposes native desktop and software-management endpoints under `/app/v1`, and forwards only `/api/v1` requests to the configured server.

## Prerequisites

- Go 1.27.4

- Node.js 22.12+ (or a supported 24/26 release) and npm 10+
- Wails CLI pinned to `v3.0.0-beta.16`
- macOS 13 Ventura or newer for macOS builds and installations (required by Go 1.27)

The Go SDK module is `github.com/opensoha/soha/contracts`, sourced from the
main `opensoha/soha` repository under `contracts/`. The exact dependency is pinned
in this repository's `go.mod`. App Task and CI entries use `GOWORK=off` so an
outer development workspace cannot silently replace that declared dependency.
Source integration and public proxy/release qualification are separate checks;
record the actual version and inputs instead of assuming a local workspace
proves distribution availability. Explicit isolated proxy qualification may use
per-command `GOPROXY` and a module-scoped `GONOSUMDB` exception without a local
module replacement. Other dependencies retain normal public proxy and checksum
verification. The server Docker builder accepts the same optional `GOPROXY` and
`GONOSUMDB` build arguments; neither setting is exported into the runtime stage.

```sh
go install github.com/wailsapp/wails/v3/cmd/wails3@v3.0.0-beta.16
npm ci --prefix frontend
```

## Development

Start a local Soha server on `127.0.0.1:8080`, then run:

```sh
wails3 task dev
```

The Vite development proxy and packaged App default to `http://127.0.0.1:8080`. Set `VITE_API_PROXY_TARGET` for frontend-only development. `SOHA_SERVER_URL` is an optional read-only host override; otherwise the server can be changed in App settings.

For isolated desktop acceptance, set `SOHA_APP_PROFILE=task115-test` when launching the built App. A named profile has its own config, device ID, logs, companion position, software downloads, system credential namespace and single-instance ID. Names must start with a lowercase letter and contain at most 48 lowercase letters, digits or hyphens. No default-profile credentials are read or migrated. On macOS, use a separate `.app` bundle with `CFBundleIdentifier=com.opensoha.app.profile.task115-test`; a mismatch is rejected before reading saved state, because WebKit also owns persistent renderer data. On Windows, the profile explicitly sets a separate WebView2 data directory. Named profiles are not yet supported on Linux/mobile/server builds. Launching without a profile preserves the existing paths and instance identity.

Set `SOHA_APP_NATIVE_NETWORK=disabled` on the acceptance process to disable all native network runtime endpoints, including automatic VPN recovery and Mihomo operations. Requests return `network_control_disabled` without contacting the shared network service or inspecting local links. This setting does not modify the service or existing connections. It does not disable ordinary authenticated HTTP requests to the selected Soha server. Other nonempty values are rejected at startup. Use this with a named profile when another App instance owns the current VPN connection.

```sh
SOHA_SERVER_URL=https://soha.example.com wails3 build
```

The production build compiles `frontend/` and embeds `frontend/dist`. The console source is in the main `opensoha/soha` repository under `web/`; App builds do not read or build that component.

App remains an independent repository and frontend. Shared contract source lives
in `soha/contracts`; Core and Web development skills live in the main repository's
`.agents/skills/`. This repository's [AGENTS.md](AGENTS.md) and build entries own
App development; referring to the main repository does not require merging it or
adding a second frontend source tree.

## Desktop UI conventions

- Utility pages keep their route heading accessible but do not repeat a visible title and description when the sidebar and primary control already establish context.
- Mutually exclusive connection modes use a prominent centered segmented control; the primary connection action is one large centered circular button, with its dependent selector directly below.
- IP, gateway, and DNS are shown only from native link readback. Missing values use `-`; a saved preference never implies a successful connection.

## Verification

```sh
npm --prefix frontend run typecheck
npm --prefix frontend run lint
npm --prefix frontend test
npm --prefix frontend run build
GOWORK=off go test ./...
GOWORK=off go vet ./...
GOWORK=off golangci-lint run ./...
wails3 build
```

The Desktop PR jobs run the configured Go lint checks against the merge candidate's
PR diff on Linux, Windows and macOS. Build the frontend before running Go lint locally.

## CI Artifacts

The CI workflow is configured to build a Linux `.deb`, a Windows machine-wide NSIS installer, and a macOS `.app`/`.dmg`. The Windows package includes the privileged `SohaNetworkService`; an unconfigured service is registered as manual and stopped. Each uploaded artifact includes a platform `SHA256SUMS-*.txt` manifest generated and verified before upload. These short-lived artifacts are unsigned (macOS uses ad-hoc signing) and are engineering evidence only. Distribution still requires platform signing, notarization where applicable, and real-device installation smoke tests.

## Updates

On AppArmor-enabled Linux systems, the package loads `/etc/apparmor.d/soha-app` for `/usr/local/bin/soha-app`, allowing WebKitGTK to create its sandbox user namespaces. The profile is unloaded when the package is removed.

Ordinary development builds use update mode `disabled`. Signed release builds inject the runtime version, update mode, and Ed25519 public key with linker flags. A configured build checks 30 seconds after launch and every six hours; checks only update status and never download, install, or restart automatically. A user must click the update action.

- Windows amd64 opens the signed installer release so the App and machine service update as one unit.
- macOS arm64 replaces the complete signed and notarized `.app` from the release ZIP.
- Linux amd64 only opens the fixed GitHub Release page and never replaces the installed package.

The signed manifest is always named `update-manifest-v1.json`, with its base64 Ed25519 signature in `update-manifest-v1.json.sig`. Production builds only use `opensoha/soha-app` GitHub Release assets. Test builds may override `SOHA_APP_UPDATE_MANIFEST_URL`, but only with HTTPS or loopback HTTP.

The release workflow creates a draft, signs platform binaries and the Windows service, signs the manifest, uploads all fixed-name assets, downloads them again, and publishes only after checksum, Authenticode, code-signing, and notarization checks pass. A stable tag must match the version in the Wails, package, and frontend metadata. Production publishing requires these GitHub Actions secrets:

- `SOHA_UPDATE_ED25519_PRIVATE_KEY_BASE64` and `SOHA_UPDATE_ED25519_PUBLIC_KEY_BASE64`
- `SOHA_WINDOWS_CERTIFICATE_PFX_BASE64` and `SOHA_WINDOWS_CERTIFICATE_PASSWORD`
- `SOHA_MACOS_CERTIFICATE_P12_BASE64`, `SOHA_MACOS_CERTIFICATE_PASSWORD`, and `SOHA_MACOS_SIGNING_IDENTITY`
- `SOHA_MACOS_NOTARY_KEY_P8_BASE64`, `SOHA_MACOS_NOTARY_KEY_ID`, and `SOHA_MACOS_NOTARY_ISSUER_ID`

The Ed25519 values are base64 encodings of a raw 32-byte public key and a raw 32-byte seed or 64-byte private key. The private key is decoded only into the runner temporary directory and is never uploaded.

For an internal update-feed smoke, configure the separate `SOHA_TEST_UPDATE_ED25519_PRIVATE_KEY_BASE64` and `SOHA_TEST_UPDATE_ED25519_PUBLIC_KEY_BASE64` secrets and run `app-release` manually. The run produces a private Actions `release-bundle`; it does not create or publish a GitHub Release. Serve that bundle locally and launch the installed test build with:

```sh
SOHA_APP_UPDATE_MANIFEST_URL=http://127.0.0.1:8088/update-manifest-v1.json /path/to/soha-app
```

Windows test builds report the installer release as an external update; they never replace only the desktop executable.

## Linux Native Admission Service

For managed desktop enrollment on systemd with NetworkManager, an administrator can enable the
service for one local desktop account after installing the `.deb` or `.rpm`:

```sh
sudo /usr/bin/python3 /usr/share/soha-app/network-service/manage.py install --bootstrap-uid "$(id -u)"
```

Run this from the intended desktop user's session. The package-installed executable and socket
peer UID must match. Sign in to Soha to enroll. The service keeps the managed identity and
hosted short-code allocation in its root-only state directory. After a package upgrade, rerun
the same command for the same UID to update the installed helper. Use `manage.py uninstall`
before decommissioning the service. The hosted short code remains available for reinstallation.
Linux supports the existing native NetworkManager admission features.

Linux `.deb`, `.rpm` and Arch packages include a same-version service binary, systemd unit,
password-free configuration example, administrator management script and checksum manifest
under `/usr/share/soha-app/network-service`. The normal Linux build also produces
`bin/soha-app-network-service-linux-<arch>.tar.gz`; this companion is mandatory when distributing
an AppImage. **The AppImage itself does not contain the service.** Build staging rejects a
service/App version mismatch, and CI/release artifact collection verifies and includes the companion.
The compile Tasks bind each binary hash to its package/linker version in a build receipt
(Go trimpath builds omit linker flags from `go version -m`). Staging checks these receipts;
the privileged installer additionally checks the target service's actual `version` output.
Linux Docker cross-builds forward the actual release linker flags. Rebuild the cross-image
from the current Dockerfile first: the Linux Task rejects older cached images lacking this
capability instead of assigning them a mismatched version receipt. Real cross-image/GUI
acceptance remains a separate gate when that build environment is available.
An optional Linux-only image avoids downloading Zig and the macOS SDK:
`wails3 task linux:setup:docker`, followed by
`wails3 task build GOOS=linux CROSS_IMAGE=wails-cross-linux`.
The default `wails-cross` build still contains the full cross-platform toolchain;
Linux-only images explicitly reject Windows/macOS builds.
The package and ordinary App launch never install, enable or elevate the privileged service.

Native admission requires systemd and an already active NetworkManager service (1.42 or newer
with the required supplicant EAP methods). Without them, native admission is unsupported;
the ordinary App remains available. Ask the administrator to provision a supported network stack;
this installer does not replace another network manager or start NetworkManager automatically.

An administrator must provision `/var/lib/opensoha/network-service/service.json` and its referenced
mTLS files first, using the bundled `service.example.json`. All files must be root-owned, mode
`0600`, directly inside that state directory; its mode is `0700` and its parents must not be
symlinks or writable by other users. Set the enrolled desktop user's exact positive `allowedUserUid`.
The example contains no enrollment token, password or private key. Keep Linux VPN, mihomo and
trusted-UI-presence options unset; this service slice manages native admission only.

Explicitly install or upgrade the packaged helper after reviewing its configuration:

```sh
sudo /usr/bin/python3 /usr/share/soha-app/network-service/manage.py install
```

For an AppImage companion, first verify the published archive checksum, then extract it as root
into a new root-owned protected directory, for example `/opt/soha-network-service-<version>`.
Run that directory's `network-service/manage.py install` with administrator authorization.
Do not run the privileged installer from a user-writable download or extraction directory.

The active helper is `/usr/libexec/opensoha/soha-app-service`; its unit is
`/etc/systemd/system/soha-app-network.service`. A root-only installation receipt records the exact
binary/unit hashes and configuration hash. Installation and upgrade reject foreign units, drop-ins,
foreign service processes, changed managed files or configuration drift. Routine package updates
replace only staged assets; an explicit helper upgrade stops the verified unit, preserves EAP
profiles and credentials, replaces its owned files, and checks the root IPC peer before reporting
service readiness. A systemd `active` state is not NAS authorization. Inspect failures with
`systemctl status soha-app-network.service` and `journalctl -u soha-app-network.service`.

The unit runs as root for protected state and NetworkManager's system D-Bus authorization,
with only `CAP_CHOWN` retained for the enrolled user's socket ownership. It has no native route
or TUN permission, uses a read-only system view and writes only its state/runtime directories.
The socket `/run/opensoha/network-service.sock` accepts the configured desktop UID or root;
the App verifies the server's root credentials. Passwords remain in the one-shot connection flow.

Explicit service removal (also used by package removal, not package upgrade):

```sh
sudo /usr/bin/python3 /usr/share/soha-app/network-service/manage.py uninstall
```

Removal disables the exact owned unit and runs its verified root helper's local cleanup. The helper
uses protected ownership records to remove Soha admission profiles and keys even when the service is
stopped or its enrollment credentials have expired. Managed enrollment and network keys are removed
locally after their admission cleanup, and the machine alias and administrator provisioning are
preserved. If cleanup fails, the helper, unit and recovery records remain available for the administrator
to resolve the reported issue and retry. If the installed helper predates `cleanup-local`, update it
from the verified package first. If `install-pending.json` remains after an interrupted installation or upgrade,
rerun `manage.py install` from the same verified package before uninstalling. This root-only journal
records the exact old and new file hashes and the configuration hash. The installer resumes only from
those identities and commits its final receipt after the service passes the IPC readiness check.
Unexpected file or configuration changes and incomplete legacy installations without a journal
require administrator recovery. Signing, publication and real systemd/NAS acceptance
remain separate release gates.

## Windows Endpoint Network Service

Hosted Windows packages can set `SOHA_HOSTED_ALLOCATOR_URL` during the release build. The App opens its login screen while the service resolves the eight-character device alias. The LocalSystem service keeps the allocation credential and assigned alias in DPAPI-protected machine state under `%ProgramData%\OpenSohaHostedAlias`. The App receives the alias over a machine-local pipe and checks that the pipe belongs to the installed service. A different Windows user and an App upgrade reuse the same assignment. An enterprise server preset or user override takes precedence.


The machine-wide installer includes `soha-app-service.exe`, WireGuard's Go runtime with Wintun, and mihomo. The service owns the endpoint private key, split routes, DNS, lease renewal, and cleanup. On a new installation it starts in `awaiting_enrollment` and accepts status requests over `\\.\pipe\OpenSoha.Soha.NetworkService`. After provisioning, the pipe grants access to LocalSystem, Administrators, and the configured user SID. Enrollment tokens, TLS keys, WireGuard keys, and managed mihomo subscription URLs never cross that IPC boundary, and the service replaces inherited ACLs on secret files with a LocalSystem/Administrators-only DACL before reading them. For ZTNA connections, the signed-in renderer requests a five-minute one-time access grant and passes it once through the protected pipe; the token is never persisted, logged, or returned in endpoint status.

Provision `%ProgramData%\OpenSoha\Soha\service.json`, its CA/client certificate files, and the one-time enrollment token as administrator or through MDM. Protect the configuration file and its parent directories so only administrators and LocalSystem can modify them. [`configs/windows-network-service.example.json`](configs/windows-network-service.example.json) documents the strict configuration shape. The control certificate URI SAN must be `spiffe://opensoha.local/network-control/endpoint/<runtimeId>`; ingest uses a separate certificate with `spiffe://opensoha.local/network-ingest/endpoint/<runtimeId>`.

The service can use the packaged mihomo and generate its controller credential in the protected state directory. To keep using an administrator-managed external mihomo, set its loopback controller URL and matching secret file in `service.json`. Soha applies a proxy-only configuration: mihomo does not own TUN, the default route, system DNS, or WireGuard routes. `app_subscription` remains user-selected and observable; Soha does not treat it as an authorization boundary.

After provisioning, run the executable registered for `SohaNetworkService` with the `install` argument as administrator. The command validates the configuration and restarts a waiting service in enrolled mode. Endpoint private keys remain DPAPI-bound to LocalSystem. Endpoint routes provide reachability only: the gateway's deny-first firewall remains the authorization boundary and a broad `NetworkLease` cannot override `ProtectedSet`. Removing the App unregisters the service but intentionally preserves `%ProgramData%\OpenSoha\Soha` for administrator-controlled recovery or removal.

## macOS Endpoint Network Service

On macOS 13 or later, install the Developer ID-signed bundle as `/Applications/soha-app.app`.
Choose **Enable network service** in Soha and approve the background item in System Settings.
The service binds the initial console desktop and stays assigned to that UID. Sign in to enroll.
Use **Disable network service** in Soha before removing the bundle. The signed App asks the running
helper to clean up its owned admission profiles locally before macOS unregisters the service.
The helper remains registered if cleanup needs recovery. Keep the app at the same path when upgrading
so the daemon can continue using the protected machine state.

The bundle includes `Contents/Library/Helpers/soha-app-service`. It uses the existing WireGuard Go
runtime with a native utun interface, IPv4 split routes, and temporary SystemConfiguration DNS
settings. Existing administrator-provisioned launchd installations use the provisioning path below.

Build with `wails3 task darwin:package` on macOS. Provision `service.json` and its TLS files under `/var/db/opensoha/network-service`, using `allowedUserUid` instead of the Windows SID and leaving `wireGuardExecutable` empty. Config and credential files must be root-owned, with no writable or symlink parents. The service uses separate control/ingest mTLS identities as described above. Private keys remain in the root-only state directory; they are not Keychain-encrypted.

The bundled installer accepts an optional administrator-issued provisioning directory containing `service.json`, `control-ca.pem`, `control-cert.pem`, `control-key.pem`, optional corresponding `ingest-*` files, and `enrollment-token`. In a local installation named `Soha.app`:

```sh
sudo /bin/sh /Applications/Soha.app/Contents/Resources/install-network-service.sh /absolute/path/to/provisioning
# Later helper updates preserve the installed identity:
sudo /bin/sh /Applications/Soha.app/Contents/Resources/install-network-service.sh
```

The root daemon authenticates Unix-socket peers by their OS UID; only the configured desktop user or root can issue requests. The App authenticates the server as root. A managed VPN intent contains the user's short-lived server authorization; local IPC cannot choose arbitrary routes or resources. Connection success requires a fresh WireGuard handshake and system readback. Closing the owned utun descriptor removes its routes; temporary DNS keys belong to the service's SystemConfiguration session. Route conflicts or incomplete cleanup block reconnection.

Updating the `.app` includes the new helper but does not silently replace the privileged installed copy: run the installer above with administrator authorization. The macOS proxy page remains unavailable in this build. The core repository provides [`deploy/network-test/vpn-lab.md`](https://github.com/opensoha/soha/blob/main/deploy/network-test/vpn-lab.md) for isolated Docker gateway and resource validation.

## Trusted App Presence

Service health and native App presence are separate. Without administrator provisioning, UI presence remains `unknown`. To enable it, add both `uiExecutable` and `uiCodeIdentity` to the protected service configuration. On macOS, use the installed `.app` path and `cdhash:<CDHash>` from `/usr/bin/codesign -d --verbose=4 /Applications/Soha.app`. The daemon verifies the actual Unix-socket peer PID/UID and its running code with Security.framework against that pinned CodeDirectory hash. On Windows, use the absolute installed `soha-app.exe` path under Program Files and `sha256:<lowercase SHA256>` from `Get-FileHash`; the daemon verifies the pipe peer PID, active desktop SID/session, protected path ACLs, and binary identity. Another program under the same user cannot refresh presence.

The native host renews presence every 10 seconds; a missing renewal expires after 30 seconds. Hiding the main window in the tray keeps the App running; quitting or terminating the process stops renewals. Renderer requests cannot submit an online boolean or an observation timestamp. A changed UI build requires administrator verification and a new pin before service restart; routine enrollment does not silently trust new code. This signal identifies the approved native program and its liveness, not proof that an endpoint is tamper-proof.

## Software Library

The app reads approved packages uploaded from the Soha internal workbench. Catalog and download requests use the current in-memory login token, and the native runtime verifies the package before opening the system installer.

For local development, a JSON catalog can override the server catalog. Copy `configs/software-catalog.example.json`, replace the sample metadata, and point the app to the resulting file:

```sh
SOHA_APP_SOFTWARE_CATALOG=/etc/soha/software-catalog.json wails3 dev
```

Catalog entries may contain multiple `artifacts`; the app only returns the artifact matching the current Go `platform` and `arch`. Each artifact requires an HTTPS URL, exact byte size, SHA-256 digest, and safe file name. The browser receives only display metadata and a software ID. After confirmation, the native runtime downloads and verifies the package, then opens it with the operating system installer. It does not run a silent privileged installation.

`softwareCatalog` remains the catalog boundary; the server catalog is the default and the JSON adapter is only an explicit override.

## Mobile Preview

Mobile support remains experimental and is outside the desktop foundation release. The generated tasks are smoke-test entry points only:

```sh
wails3 task android:run
wails3 task ios:run
```

Android requires API 35, build-tools 35, NDK 26.3, and a JDK. iOS requires macOS and full Xcode. Mobile VPN, enrollment, secure native token storage, and store packaging remain outside this first slice.
