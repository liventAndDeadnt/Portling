<p align="center">
  <img src="assets/logo.png" width="104" alt="Portling logo" />
</p>

<h1 align="center">Portling</h1>

<p align="center">
  Native Windows local port and development process manager built in pure Rust with Win32, Direct2D, DirectWrite, and DWM.
</p>

Portling sits in the Windows system tray and opens a fast flyout or an expandable split-view desktop window to inspect listening TCP ports, supervise local services with Windows Job Objects and ConPTY live logs, orchestrate declarative `portling.toml` team workspaces behind a mandatory SHA-256 trust gate, diagnose WinNAT excluded port reservations, safely terminate process trees, and expose a companion CLI and local MCP server without Electron or WebView2 overhead.

<p align="center">
  <img src="assets/demo.gif" width="840" alt="Portling desktop demo showing compact flyout, search filter, expanded split-view, SHA-256 workspace trust gate, and live ConPTY logs" />
</p>

## Why Portling?

Measured on Windows 11 x64 (`v1.0.0` release build with LTO and strip):

| Metric | Measured Value |
| :--- | :--- |
| Release binary size (`portling.exe` with embedded icon, logo, and metadata) | `755 KB` (`0.74 MB`) |
| Companion CLI and MCP server (`portling-cli.exe`) | `553 KB` (`0.54 MB`) |
| Idle private memory in system tray (`PrivateMemorySize64`) | `1.91 MB` |
| Idle working set in system tray (`WorkingSet64`, including shared OS DLLs) | `11.6 MB` |
| Steady-state idle CPU in system tray (10-second observation) | `0.0%` (`0.00 ms` delta) |

## Features

- **IPv4 and IPv6 TCP Port Radar:** Queries listening sockets via `GetExtendedTcpTable` and groups dual-stack listeners by `(port, PID)` to avoid duplicate rows.
- **Allowlist Dev Filter:** Shows known developer runtimes and databases, local project build binaries (`target\debug`, `target\release`, `bin\Debug`), common dev ports, and WSL2 / Docker bridges in `Dev` mode, with a one-click `All` toggle.
- **Project Root, Framework, and Lineage Detection:** Reads process `CWD` and `CommandLine` from the Windows PEB with graceful `ACCESS_DENIED` fallback, walks up project markers (`package.json`, `Cargo.toml`, `pyproject.toml`, `go.mod`, `.git`) with monorepo labeling, fingerprints frameworks (`Next.js`, `Vite`, `Astro`, `FastAPI`, `Axum`, etc.), attributes launching hosts (`VS Code`, `Cursor`, `Windows Terminal`, `AI Agent`), and flags `Orphaned` dev servers.
- **Live Resource Metrics and Port Pinning:** Tracks per-process RAM, CPU %, and uptime in the Detail Inspector, and lets you pin favorite ports (`Ctrl+P`) to stay anchored at the top with an `Offline` status when stopped.
- **Zero-Config Kill and Relaunch:** Remembers the last 20 terminated dev servers (`CWD` and command line) so you can relaunch them in Windows Terminal or PowerShell without writing a config file.
- **On-Demand Localhost HTTP Peek:** Runs a strictly loopback-only (`127.0.0.1` / `::1`) `GET /` probe with a `150 ms` timeout and `16 KB` cap to show HTTP status and HTML `<title>`.
- **WSL2 Unmasking (Read-Only):** Inspects the default WSL2 distro (cached) to reveal the real Linux process name, Linux PID, and working directory behind `wslrelay.exe`.
- **WinNAT Excluded Port Diagnostics:** When searching a port with no listener, checks Windows Hyper-V / WinNAT excluded TCP ranges, suggests the nearest free port, and provides a one-click copy of `net stop winnat && net start winnat`.
- **Safe Process-Tree Termination:** Verifies `(PID, creation_time)` immediately before `TerminateProcess`, terminates descendant processes bottom-up, protects Windows system processes and WSL2 / Docker bridges, and uses an inline 3-second `Confirm?` button.
- **Expandable Split-View Window and Managed Service Runner:** Press `Ctrl+E` to expand from the compact tray flyout into a resizable Mica desktop window with Windows Job Object supervision (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), live ConPTY output streaming, ANSI stripping, virtualized log search, and crash ring buffers persisted to `%APPDATA%\Portling\crashes\<id>.log`.
- **Safe Bridge Stop (Docker and WSL2):** Refuses destructive termination of `wslrelay.exe` or `com.docker.backend.exe`, and offers targeted container stop or WSL2 Linux PID stop from the Detail Inspector.
- **Declarative `portling.toml` Team Workspaces with SHA-256 Trust Gate:** Load project stacks via the native Windows file picker (`Workspace` tab), inspect topological `depends_on` startup order, detect pre-flight port or WinNAT conflicts with one-click resolution, and launch or tear down full stacks in dependency order. Portling never executes commands from a new or modified `portling.toml` until you explicitly review and approve its SHA-256 hash in `%APPDATA%\Portling\trusted_workspaces.json`.
- **Companion CLI and Local MCP Server (`portling-cli`):** Provides `ls`, `inspect`, `check`, `kill`, `workspace inspect/trust/revoke`, and `--mcp` JSON-RPC stdio tools (`list_ports`, `inspect_port`, `check_port_availability`, `kill_port`, `inspect_workspace`) for AI coding agents on Windows.

## Declarative `portling.toml` Schema

```toml
[workspace]
name = "my-saas-app"

[services.db]
cmd = "docker compose up postgres"
port = 5432
ready_check = "tcp"

[services.api]
cwd = "./apps/api"
cmd = "cargo run"
port = 8080
depends_on = ["db"]
ready_check = "http://localhost:8080/health"

[services.web]
cwd = "./apps/web"
cmd = "pnpm dev"
port = 3000
depends_on = ["api"]
```

`ready_check` supports `"tcp"` or strictly loopback HTTP URLs (`http://localhost:<port>/...` or `http://127.0.0.1:<port>/...`). Non-loopback URLs and dependency cycles are rejected on load.

## Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `Alt+Shift+P` | Toggle Portling popover globally (customizable in Settings) |
| `Ctrl+E` | Toggle between compact tray flyout and expanded desktop window |
| Type any text | Filter ports, process names, projects, frameworks, or `orphaned` |
| `Up` / `Down` | Move row selection |
| `Space` / Double-click | Open Detail Inspector (RAM, CPU, Uptime, CWD, WSL2, HTTP Peek) |
| `Enter` | Open selected HTTP port in browser or copy `localhost:<port>` |
| `Ctrl+C` | Copy URL or address for the selected row |
| `Ctrl+P` | Pin or unpin the selected port |
| `Ctrl+H` | Open Recent Stopped Servers (Relaunch in terminal) |
| `Delete` | Enter inline `Confirm?` state; press `Delete` again within 3 seconds to stop process tree |
| `Ctrl+R` | Force immediate port, WSL2, and WinNAT rescan |
| `Esc` | Close overlay, clear active filter, or hide the popover |

## CLI and MCP Usage

```powershell
portling-cli ls [--all] [--json]
portling-cli inspect 3000 --peek [--json]
portling-cli check 3000 [--json]
portling-cli kill 3000 [--json]
portling-cli workspace inspect .\portling.toml [--json]
portling-cli workspace trust .\portling.toml
portling-cli workspace revoke .\portling.toml
portling-cli --mcp
```

## Download & Build

### Download Binary

Prebuilt Windows binaries (`portling.exe`, `portling-cli.exe`, and `SHA256SUMS.txt`) are published on [GitHub Releases](https://github.com/liventAndDeadnt/Portling/releases).

### Build from Source

```powershell
cargo build --release --locked
```

Standalone executables are generated at `target\release\portling.exe` and `target\release\portling-cli.exe`.

### Local User Installation (No Admin Required)

```powershell
.\scripts\install.ps1 -Build -AddToPath
```

Optional flags: `-NoDesktop`, `-AddToPath`.

### Uninstall

```powershell
.\scripts\uninstall.ps1
```

User settings in `%APPDATA%\Portling` are preserved by default. Pass `-PurgeData` to remove them or `-KeepData` to skip the prompt.

## License

MIT. See [LICENSE](LICENSE).
