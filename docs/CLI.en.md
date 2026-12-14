# Tachyon Desync CLI — Command-Line Reference

This reference covers the command-line interface of `tachyon-desync-cli` and `tachyon-desync` for headless operation on Windows, Linux, and macOS, network path diagnostics, `AdaptiveBrain` profile management, and system service integration.

---

## 1. Overview

### 1.1. Binaries: `tachyon-desync-cli` vs `tachyon-desync`

| Property | `tachyon-desync-cli` | `tachyon-desync` |
| --- | --- | --- |
| Purpose | Standalone headless binary for servers, scripts, and background services | Full desktop client (GUI + CLI) |
| GUI dependencies | None (built with `--no-default-features`, no X11 / Wayland / OpenGL) | `eframe` / `egui`, OS graphics subsystem |
| Windows subsystem | Native `console` subsystem — reliable `stdout`/`stderr` piping and exit codes | Graphical (`windows`), attaches to parent console when invoked with CLI subcommands |
| Running without arguments | Prints `help` and exits with code `0` | Launches the graphical user interface |
| GUI-only flags | Not supported | `--minimized` / `--tray`, `--no-autostart` |

Both binaries share the same CLI parser and support the exact same set of CLI commands.

### 1.2. Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Command succeeded |
| `1` | Runtime error (Control-IPC failure, I/O error, invalid checkpoint, network failure) |
| `2` | Argument parsing error (unknown flag, missing value, value out of range) |

### 1.3. Configuration Directories, State Files, and Environment Variables

The default data directory is platform-specific and can be overridden with `--config <dir>`:

- **Windows**: `%LOCALAPPDATA%\TachyonDesync` (fallback: `%APPDATA%\TachyonDesync`)
- **Linux and macOS**: `~/.config/tachyon-desync`

Files stored in the data directory:

- `state.json` — application configuration (schema `v4`: capture mode, local proxy port, DNS settings `UDP`/`DoT`/`DoH`, network stack options `BBR`/`MTU`/`IPv6`, domain/subnet lists, process rules).
- `adaptive_cache.json` — persistent `AdaptiveBrain` state (`L1` domains, `L2` `/24` subnets, `L3` recipe rankings, pinned recipes, exclusion masks, and QUIC fallback state).
- `.control.json` — ephemeral loopback TCP port and authentication token for local Control-IPC. Created while the engine is running and removed on graceful shutdown.

Environment variables:

- `TACHYON_ADAPTIVE_CHECKPOINT_PATHS` — platform-separated list of `AdaptiveBrain` checkpoint file paths (`;` on Windows, `:` on Linux/macOS) scanned for automatic checkpoint restore at startup.

---

## 2. Platform CLI Release Archives

Prebuilt CLI release archives include the headless binary, ready-to-use helper scripts, service definitions, and copies of this documentation (`CLI.md`, `CLI.en.md`).

### 2.1. Windows (`tachyon-desync-cli-windows-amd64.zip`)

Scripts are located in the archive root (in the repository: `scripts/cli/windows/`), use UTF-8 (`chcp 65001`), and handle spaces in paths safely via `"%~dp0"`.

| File | Description |
| --- | --- |
| `tachyon-desync-cli.exe` | Headless console binary without GUI |
| `start-tun.bat` | Checks Administrator privileges (`net session`), self-elevates via UAC if needed, and runs `run --mode tun %*` |
| `start-proxy.bat` | Runs `run --mode system-proxy --port 7897 %*` without Administrator privileges |
| `start-local-proxy.bat` | Runs `run --mode local-proxy --port 7897 %*` without modifying OS proxy settings |
| `status.bat` | Prints `status`, `flows`, and `domains` |
| `diagnose-domain.bat` | Accepts a domain via `%~1` or interactive prompt, runs `diagnose` and `probe --sweep --192k --ttl` |
| `dns-bench.bat` | Runs DNS benchmark and applies the recommended profile (`dns bench --apply`) |
| `checkpoint-backup.bat` | Exports a SHA-256 checkpoint to `adaptive_checkpoint.json` next to the script and prints `checkpoint status` |
| `stop.bat` | Gracefully terminates the running engine (`stop --exit`) |
| `README.txt` | Quick reference for included scripts and flags |

### 2.2. Linux (`tachyon-desync-cli-linux-{amd64,arm64}.tar.gz`)

Scripts are located in the archive root (in the repository: `scripts/cli/linux/`) and use `#!/usr/bin/env bash` with `set -euo pipefail`.

| File | Description |
| --- | --- |
| `tachyon-desync-cli` | Headless binary without GUI/X11/Wayland/OpenGL dependencies |
| `start-tun.sh` | Verifies `uid == 0` or `CAP_NET_ADMIN` in `/proc/self/status`; prints `setcap`/`sudo` instructions if missing, otherwise runs `run --mode tun "$@"` |
| `start-proxy.sh` | Runs `run --mode system-proxy --port 7897 "$@"` |
| `start-local-proxy.sh` | Runs `run --mode local-proxy --port 7897 "$@"` |
| `status.sh` | Prints `status`, `flows`, and `domains` |
| `diagnose-domain.sh` | Runs `diagnose` and `probe --sweep --192k --ttl` for the target domain |
| `dns-bench.sh` | Runs `dns bench --apply` |
| `checkpoint-backup.sh` | Exports a SHA-256 checkpoint to `adaptive_checkpoint.json` and prints `checkpoint status` |
| `stop.sh` | Gracefully terminates the running engine (`stop --exit`) |
| `tachyon-desync-cli.service` | Ready-to-use `systemd` unit with `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW` and `Restart=on-failure` |
| `install-systemd.sh` | Installs the binary to `/usr/local/bin/tachyon-desync-cli`, applies `setcap`, installs the unit into `/etc/systemd/system/`, and reloads `systemd` |
| `README.txt` | Quick installation and usage guide |

### 2.3. macOS (`tachyon-desync-cli-macos-{arm64,amd64}.tar.gz`)

Scripts are located in the archive root (in the repository: `scripts/cli/macos/`).

| File | Description |
| --- | --- |
| `tachyon-desync-cli` | Headless binary without GUI dependencies |
| `start-tun.sh` | Re-executes via `exec sudo` when not root and runs `run --mode tun "$@"` |
| `start-proxy.sh` | Runs `run --mode system-proxy --port 7897 "$@"` |
| `start-local-proxy.sh` | Runs `run --mode local-proxy --port 7897 "$@"` |
| `status.sh` | Prints `status`, `flows`, and `domains` |
| `diagnose-domain.sh` | Runs `diagnose` and `probe --sweep --192k --ttl` for the target domain |
| `dns-bench.sh` | Runs `dns bench --apply` |
| `checkpoint-backup.sh` | Exports a SHA-256 checkpoint to `adaptive_checkpoint.json` and prints `checkpoint status` |
| `stop.sh` | Gracefully terminates the running engine (`stop --exit`) |
| `io.tachyon.desync.cli.plist` | `launchd` property list template (for `~/Library/LaunchAgents` or `/Library/LaunchDaemons`) |
| `README.txt` | Quick usage and `launchd` guide |

---

## 3. Command and Flag Reference

All value-taking flags accept both `--flag value` and `--flag=value`. Structured output is controlled via `--json` or `-f <text|json>` / `--format <text|json>` (`txt` is accepted as an alias for `text`).

### 3.1. Running the Background Engine

```bash
tachyon-desync-cli run [options]
```

Aliases: `--headless`, `--cli`, `--run-core`.

| Flag | Value / Range | Description |
| --- | --- | --- |
| `--mode <mode>` | `tun`, `system-proxy`, `local-proxy` | Override traffic capture mode. Aliases: `system_proxy`, `proxy`, `system` -> `system-proxy`; `local_proxy`, `local` -> `local-proxy` |
| `-p`, `--port <N>` | `1..65535` | Override local SOCKS5/HTTP proxy port (defaults to value in `state.json`, typically `7897`) |
| `--allow-lan` | flag | Bind local proxy to `0.0.0.0` instead of `127.0.0.1` |
| `--config <dir>` | directory path | Use a custom directory for `state.json`, `adaptive_cache.json`, and `.control.json` |
| `--checkpoint <path>` | file path | Import a SHA-256 `AdaptiveBrain` checkpoint before starting traffic capture |
| `--checkpoint-if-empty` | flag | Apply `--checkpoint` only when the local `AdaptiveBrain` cache is empty |
| `--parent-pid <pid>` | integer (`u32`) | Exit automatically when the parent process with the specified PID terminates |
| `--no-autostart` | flag | Start the process and Control-IPC server without enabling traffic capture automatically |
| `-q`, `--quiet` | flag | Suppress informational console output (errors are still printed to `stderr`) |

Examples:

```bash
# System-wide TUN capture in quiet mode
tachyon-desync-cli run --mode tun --quiet

# Local proxy exposed to LAN on port 10808 with conditional checkpoint preload
tachyon-desync-cli run --mode local-proxy --port 10808 --allow-lan \
  --checkpoint ./adaptive_checkpoint.json --checkpoint-if-empty
```

When using the GUI binary (`tachyon-desync`), two GUI-only startup flags are also available:

- `--minimized`, `--tray` — start minimized to the system tray;
- `--no-autostart` — open the GUI without starting traffic capture automatically.

---

### 3.2. Diagnostics and Probes

#### `probe <domain[:port]>`

Tests adaptive packet desynchronization recipes against a target host (supports TLS 1.3, post-quantum ClientHello, TLS 1.2, and QUIC Initial). `<domain[:port]>` automatically strips `https://` / `http://` prefixes and supports bracketed IPv6 (`[addr]:port`).

| Flag | Value / Range | Default | Description |
| --- | --- | --- | --- |
| `--ip <addr>` | IPv4 / IPv6 | DNS resolve | Override destination IP address while keeping the target SNI/Host |
| `-p`, `--port <N>` | `1..65535` | `443` | Destination port (overrides inline `domain:port`) |
| `--sweep` | flag | off | Probe top adaptive candidate recipes |
| `--all` | flag | off | Probe all 42 core adaptive recipes |
| `--max-recipes <N>` | `1..42` | `12` | Limit number of recipes tested in `--sweep` (implicitly enables `--sweep`) |
| `--recipe <id>` | `0..41` | none | Probe a single specific recipe by ID |
| `--192k`, `--stream-192k` | flag | off | Verify sustained post-handshake transfer exceeding 192 KiB |
| `--verify-bytes <N>` | `4096..524288` | standard threshold | Custom post-handshake verification threshold in bytes |
| `--pq-hello` | flag | off | Send a 2-packet post-quantum TLS 1.3 ClientHello |
| `--tls12` | flag | off | Run a TLS 1.2 handshake probe |
| `--quic` | flag | off | Run a QUIC Initial probe over UDP |
| `--path <uri>` | string | `/` | Custom HTTP request URI inside the TLS probe |
| `--method <verb>` | string | `GET` | Custom HTTP method (`GET`, `HEAD`, etc.) |
| `--ttl` | flag | off | Run binary TTL auto-calibration alongside the probe |
| `--timeout-ms <ms>` | milliseconds | `2500` | Per-probe timeout |
| `--json`, `-f <text\|json>` | `text` \| `json` | `text` | Output format |

Examples:

```bash
# Candidate sweep with >192 KiB stream verification and TTL calibration
tachyon-desync-cli probe example.com --sweep --192k --ttl

# Single recipe #35 with post-quantum ClientHello and JSON output
tachyon-desync-cli probe example.com --recipe 35 --pq-hello --verify-bytes 65536 --json

# Full 42-recipe scan on a custom port with explicit IP override
tachyon-desync-cli probe example.com:8443 --ip 93.184.216.34 --all --timeout-ms 3000

# UDP QUIC probe
tachyon-desync-cli probe example.com --quic
```

#### `diagnose <domain[:port]>`

Runs a comprehensive route diagnostic: checks TCP connectivity, direct TLS 1.3 and TLS 1.2 handshakes, control SNI, no-SNI behavior, QUIC UDP, classifies the intermediate network filter archetype, estimates the TTL boundary, detects injected TCP RST packets, and lists recommended recipes.

| Flag | Value / Range | Default | Description |
| --- | --- | --- | --- |
| `--ip <addr>` | IPv4 / IPv6 | DNS resolve | Override destination IP address |
| `-p`, `--port <N>` | `1..65535` | `443` | Destination port |
| `--timeout-ms <ms>` | milliseconds | `3500` | Diagnostic step timeout |
| `--json`, `-f <text\|json>` | `text` \| `json` | `text` | Output format |

```bash
tachyon-desync-cli diagnose example.com --timeout-ms 5000 --json
```

#### `ttl <domain[:port]>`

Calibrates the effective TTL distance to intermediate network nodes.

| Flag | Value / Range | Default | Description |
| --- | --- | --- | --- |
| `--ip <addr>` | IPv4 / IPv6 | DNS resolve | Override destination IP address |
| `-p`, `--port <N>` | `1..65535` | `443` | Destination port |
| `--binary` | flag | off | Use binary search instead of linear probing |
| `--timeout-ms <ms>` | milliseconds | `2200` | Per-hop probe timeout |
| `--json`, `-f <text\|json>` | `text` \| `json` | `text` | Output format |

```bash
tachyon-desync-cli ttl example.com --binary
```

#### `recipes` (alias: `--check-upstream`)

Lists all 42 synchronized adaptive recipes built into the core (ID, internal code, description).

- Flags: `--json`, `-f <text|json>`.

```bash
tachyon-desync-cli recipes --json
```

#### `doctor`

Generates an environment diagnostic report covering version, privileges, TUN/driver status, DNS configuration, lists, `AdaptiveBrain` state, and Control-IPC. Queries the live process via Control-IPC when running, or falls back to an offline local check.

- Flags: `--json`, `-f <text|json>`, `--config <dir>`.

```bash
tachyon-desync-cli doctor
```

---

### 3.3. Managing `AdaptiveBrain` and Checkpoints

All commands in this section support **dual-mode execution**: when the background engine is running, updates are delivered over local Control-IPC and take effect immediately in memory; when the engine is stopped, the CLI automatically falls back to **offline mode** and updates `adaptive_cache.json` directly on disk.

Common flags for all commands below (except `checkpoint export`, which only accepts `--config`):
- `--json`, `-f <text|json>` — machine-readable output;
- `--config <dir>` — custom data directory.

| Command | Description |
| --- | --- |
| `domains` | Show learned domains in `AdaptiveBrain` (host, recipe ID, 32 KiB verification, failures, exclusions, tier, recipe title) |
| `pin <domain> <0..41>` | Pin a specific recipe (`0..41`) for a domain |
| `unpin <domain>` | Remove a pinned recipe and return the domain to adaptive selection |
| `unban <domain>` | Clear the recipe exclusion mask for a domain |
| `relearn <domain>` | Remove a domain entry from `AdaptiveBrain` to trigger fresh learning |
| `reset-brain` | Clear the entire `AdaptiveBrain` cache (`adaptive_cache.json`) |
| `quic-reset [domain]` | Reset QUIC failure/fallback state for a specific domain, or for all domains when omitted |
| `checkpoint export <path>` | Export current `AdaptiveBrain` memory to a JSON file signed with a SHA-256 digest |
| `checkpoint import <path> [--if-empty]` | Verify the SHA-256 digest and import a checkpoint. With `--if-empty`, imports only if the local cache is empty |
| `checkpoint status` | Display checkpoint schema version, `AdaptiveBrain` revision, and last auto-restore status |

Examples:

```bash
tachyon-desync-cli domains
tachyon-desync-cli pin example.com 35
tachyon-desync-cli unpin example.com
tachyon-desync-cli unban example.com
tachyon-desync-cli relearn example.com
tachyon-desync-cli quic-reset example.com
tachyon-desync-cli reset-brain

tachyon-desync-cli checkpoint export ./backup_cp.json
tachyon-desync-cli checkpoint import ./backup_cp.json --if-empty --json
tachyon-desync-cli checkpoint status
```

---

### 3.4. Process Control, Lists, DNS, and Configuration

#### Live Process Control (requires a running engine and Control-IPC)

Common flags: `--json`, `-f <text|json>`, `--config <dir>`.

| Command | Extra Flags | Description |
| --- | --- | --- |
| `status` | — | Engine status: running state, capture mode and port, uptime, connection counters, TX/RX traffic, active DNS, learned domain count |
| `flows` | — | Table of active and recent network flows (ID, protocol, app, host, destination, action, TX/RX, state) |
| `logs` | `--limit <N>` (default `50`) | Show the last `N` event log entries |
| `start` | — | Enable traffic capture on a running engine |
| `toggle` | — | Toggle traffic capture on/off |
| `stop` | `--exit` | Stop traffic capture; with `--exit`, gracefully shut down the background process |
| `reload` | — | Reload domain lists and rebuild desynchronization rules without restarting the process |

#### Domain Lists (Control-IPC + offline fallback)

| Command | Flags | Description |
| --- | --- | --- |
| `lists` | `--json`, `-f <text\|json>`, `--config <dir>` | Display configured domain groups, enabled state, assigned strategy, and entry counts |
| `lists sync` | `--json`, `-f <text\|json>`, `--config <dir>` | Synchronize `.trs` domain lists from configured sources |

#### DNS Subsystem

| Command | Flags | Description |
| --- | --- | --- |
| `dns bench` | `--apply`, `--json` | Benchmark available DNS servers (`UDP` / `DoT` / `DoH`) measuring latency and packet loss. With `--apply`, applies the recommended configuration (via Control-IPC or directly to `state.json`) |
| `dns speed [domains...]` | `--json` | Multi-domain latency test against currently configured DNS servers (`min` / `median` / `avg` / `max`). Passing domain names overrides the default test list |
| `dns flush` | — | Flush the local DNS cache (and notify a running engine via Control-IPC) |

#### Configuration Export and Import (`state.json`)

| Command | Flags | Description |
| --- | --- | --- |
| `config export <path>` | `--config <dir>` | Export current `state.json` to the specified path |
| `config import <path>` | `--config <dir>` | Validate JSON schema and import the file into `state.json` |

#### Utility Commands

| Command | Aliases | Flags | Description |
| --- | --- | --- | --- |
| `version` | `-V`, `--version` | `--json`, `-f <text\|json>` | Print binary name, version, GUI feature status, and recipe count |
| `help` | `-h`, `--help` | — | Print built-in usage summary |

---

## 4. Practical Workflows and Automation

### 4.1. Windows: `.bat` Scripts and Task Scheduler

For interactive use, extract `tachyon-desync-cli-windows-amd64.zip` (for example, to `C:\Tools\TachyonDesync`) and run `start-tun.bat` (requests UAC) or `start-proxy.bat` (no Administrator privileges required).

Registering a background task that starts at system boot via `schtasks` (run from an elevated PowerShell or CMD prompt):

```powershell
schtasks /Create `
  /TN "TachyonDesyncCLI" `
  /TR "`"C:\Tools\TachyonDesync\tachyon-desync-cli.exe`" run --mode tun --quiet --config `"C:\ProgramData\TachyonDesync`"" `
  /SC ONSTART `
  /RU SYSTEM `
  /RL HIGHEST `
  /F
```

Inspecting status and stopping the background service cleanly:

```powershell
C:\Tools\TachyonDesync\tachyon-desync-cli.exe status --config C:\ProgramData\TachyonDesync
C:\Tools\TachyonDesync\tachyon-desync-cli.exe stop --exit --config C:\ProgramData\TachyonDesync
```

### 4.2. Linux: `.sh` Scripts, `setcap`, and `systemd`

Unpack the archive and run with minimal Linux capabilities (without staying `root`):

```bash
tar -xzf tachyon-desync-cli-linux-amd64.tar.gz -C /opt/tachyon-desync
sudo setcap cap_net_admin,cap_net_raw+eip /opt/tachyon-desync/tachyon-desync-cli
/opt/tachyon-desync/start-tun.sh --quiet
```

Installing as a `systemd` service using the bundled installer:

```bash
cd /opt/tachyon-desync
sudo ./install-systemd.sh
sudo systemctl enable --now tachyon-desync-cli.service
sudo systemctl status tachyon-desync-cli.service
```

The `tachyon-desync-cli.service` unit executes `/usr/local/bin/tachyon-desync-cli run --mode tun --quiet` with `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW`, performs graceful shutdown via `stop --exit`, and restarts automatically on failure (`Restart=on-failure`).

### 4.3. macOS: `.sh` Scripts and `launchd`

Unpack and run manually:

```bash
tar -xzf tachyon-desync-cli-macos-arm64.tar.gz -C ~/tachyon-desync
cd ~/tachyon-desync
./start-local-proxy.sh --port 7897
# or system-wide utun:
./start-tun.sh --quiet
```

Installing a `launchd` user agent for local proxy mode:

```bash
sudo install -m 0755 ./tachyon-desync-cli /usr/local/bin/tachyon-desync-cli
cp ./io.tachyon.desync.cli.plist ~/Library/LaunchAgents/io.tachyon.desync.cli.plist
launchctl load -w ~/Library/LaunchAgents/io.tachyon.desync.cli.plist
```

For system-wide `tun` mode, copy `io.tachyon.desync.cli.plist` to `/Library/LaunchDaemons/`, set `--mode tun` in `ProgramArguments`, and load it with `sudo launchctl load -w /Library/LaunchDaemons/io.tachyon.desync.cli.plist`.

### 4.4. Automation with `--json` (PowerShell and `jq`)

**PowerShell (`ConvertFrom-Json`)**:

```powershell
# Query engine status summary
$st = .\tachyon-desync-cli.exe status --json | ConvertFrom-Json
"Running=$($st.running) Mode=$($st.active_mode) Active=$($st.active_connections)"

# Probe a domain and pin the best passing recipe
$probe = .\tachyon-desync-cli.exe probe example.com --sweep --192k --json | ConvertFrom-Json
$best = $probe.best_recipe_id
if ($null -ne $best) {
    .\tachyon-desync-cli.exe pin example.com $best
}
```

**Bash + `jq`**:

```bash
# List domains with verified 32 KiB recipes
tachyon-desync-cli domains --json | jq -r '.domains[] | select(.verified == true) | "\(.host)\t#\(.recipe_id)\t\(.recipe_title)"'

# Extract route diagnostics summary
tachyon-desync-cli diagnose example.com --json | jq '{domain, resolved_ip, block_type, dpi_hops, recommended_recipes}'

# List active flows with > 1 MiB received
tachyon-desync-cli flows --json | jq '.[] | select(.active == true and .rx_bytes > 1048576) | {host, proto, action, rx_bytes}'
```

### 4.5. Transferring Learned Profiles via SHA-256 Checkpoints

Checkpoints store the serialized `AdaptiveBrain` database together with a SHA-256 integrity digest for safe transfer across hosts.

On the source machine:

```bash
tachyon-desync-cli checkpoint export ./office_profile_cp.json
tachyon-desync-cli checkpoint status
```

On the target machine (one-time import without overwriting an existing cache):

```bash
tachyon-desync-cli checkpoint import ./office_profile_cp.json --if-empty
```

Automatic preload on engine startup:

```bash
tachyon-desync-cli run --mode tun --checkpoint /etc/tachyon-desync/office_profile_cp.json --checkpoint-if-empty
```

Or via the `TACHYON_ADAPTIVE_CHECKPOINT_PATHS` environment variable:

```bash
export TACHYON_ADAPTIVE_CHECKPOINT_PATHS="/etc/tachyon-desync/office_profile_cp.json"
tachyon-desync-cli run --mode tun --quiet
```

---

## 5. Quick Reference: 42 Adaptive Recipe Groups

The core ships 42 predefined packet desynchronization recipes (`#00`–`#41`). Run `tachyon-desync-cli recipes` at any time to print the complete list with internal codes.

| Range / ID | Group | Technical Summary |
| --- | --- | --- |
| `#00–#27` | Core adaptive recipe set | Standard combinations of `FakeSplit`, `FakeDisorder`, `MultiSplit`, `MultiDisorder`, `HostFakeSplit`, `TlsRec`, `AutoTTL`, `OOB Urgent` (`#16–#17`), pure segment overlap `SeqOvl=210` (`#18`), `IPv6 HopByHop2`/`DestOpt2` (`#05`, `#27`), `IPFrag` (`#24`), and decoy invalidation methods (`MD5`, `BadSeq`, `BadAck`, `BadSum`, `PadEncap`, `SYNData`, `DataNoAck`) |
| `#28–#30` | `NoFake` (pure segmentation) | Desynchronization without decoy packet injection: `NoFake MultiDisorder` (`#28`), 7-point `MultiDisorder + DataPhase` (`#29`), and 7-point `MultiSplit + SeqOvl=5` overlapping the TLS record header (`#30`) |
| `#31–#32`, `#41` | `BadSum@2` | Invalid-checksum decoy segments injected at offset `pos=2` (`x4` and `x2`) combined with 7-point `MultiDisorder + DataPhase` (`#31–#32`) and `IPFrag + FakeDisorder + DataPhase` (`#41`) |
| `#33`, `#40` | `wsize=1:scale=6` | TCP receive window throttling (`wsize=1:scale=6`) to fragment server responses: `NoFake MultiDisorder` (`#33`) and TLS 1.2 `FakeDisorder + TlsRec + SeqOvl=64` (`#40`) |
| `#34` | `SendEcho` | Duplicate initial segments (`SendEcho x2` at `seq=0`) layered on `NoFake MultiDisorder` |
| `#35–#36` | `FakedSplit` / `FakedDisorder` | Deep segment overlap (`SeqOvl=384` with `TlsRec` and `MD5` in `#35`; `SeqOvl=512` with `Md5BadAck + DataPhase` in `#36`) |
| `#37` | `FirstByte` | First byte sent without `PSH` (`1B PSH=0`) + SNI split + `DataPhase`; operates in userspace without raw sockets |
| `#38` | `TcbTeardown` | Transit-node TCB state teardown combined with 7-point `MultiDisorder + DataPhase` |
| `#39` | `PastSeq` | `FakeSplit` with dual backward-shifted sequence number decoys (`PastSeq x2` at the SNI boundary) |
