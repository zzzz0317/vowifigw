# VoWiFiGW (`vowifigw`)

[简体中文](README.zh-CN.md)

VoWiFiGW is a self-hosted, multi-SIM **VoWiFi (Voice & SMS over Wi-Fi) → SIP** gateway. It bridges one or more USB smart-card readers and SIM cards to local SIP clients and provides a browser-based management console. The project is developed with reference to [pagecat/vowifi_gateway](https://github.com/pagecat/vowifi_gateway), but is a clean-room rewrite in Go.

![VoWiFiGW web management console overview](screenshots/main.png)

## Features

- **Multi-SIM VoWiFi**: Attach several SIM cards concurrently, with independent start/stop/reconnect and per-line status.
- **Pure userspace smart-card access**: Built-in USB CCID driver over libusb, with optional PC/SC compatibility. No host `pcscd` or vendor driver patches are required.
- **Pure userspace IPsec**: SWu ePDG (IKEv2/EAP-AKA) and IMS `sec-agree` IPsec run in userspace, so no `/dev/net/tun`, `CAP_NET_ADMIN`, or kernel XFRM setup is needed.
- **SMS**: Send and receive SMS from the WebUI or the Bearer-authenticated HTTP API ([API & Webhook Reference](docs/api-and-webhook.md)), with GSM-7/UCS-2 support, concatenated long-SMS handling, and SQLite WAL persistence.
- **Voice**: AMR-NB ↔ G.711 PCMU media bridge, an integrated browser softphone, and local SIP access.
- **SIP access**: Unified port routing by SIP account, per-line port blocks, or both; UDP, TCP, and TLS transports with Digest authentication.
- **Web management console**: Live line overview, SMS center, softphone, streaming logs, configuration, and English/Simplified-Chinese UI.
- **Notifications & Feeds**: Webhook HTTP POST callbacks ([API & Webhook Reference](docs/api-and-webhook.md)), Telegram and SMTP email notifications (incoming SMS/calls, disconnect/recovery alerts, independent proxy settings, and per-line target overrides), and a token-authenticated RSS feed for line status, SMS, and calls.
- **eSIM management**: Local `lpac` integration and ESTKme Max/Plus+ profile switching (see the status note below).

## Why VoWiFiGW

Compared with the original container-per-SIM design, VoWiFiGW ships as a **single Go binary with an embedded web UI**, so one deployment can serve many SIM cards without starting a separate container or Asterisk instance for each line. Card access, IPsec, IMS, SMS, and media processing are all handled in-process, and the gateway does not require host `pcscd`, TUN devices, or root privileges. Reader and SIM binding follows the card identity and USB topology, which reduces slot confusion and prevents the wrong SIM from being activated or PIN-verified. Everything is managed from one console with persistent local storage.

## Project status

- **SIM-card functionality has been tested with giffgaff.** Other carriers, countries, and ePDG/IMS variants have not been exhaustively tested and may behave differently.
- **eSIM functionality has not been tested.** The eSIM pages and `lpac` integration are provided experimentally; use them at your own risk.

## Quick start

### Prerequisites

- Ubuntu 26.04 LTS is the primary supported target.
- Docker and Docker Compose for the recommended container deployment (or Go 1.27+ and Node.js 22+ for local builds).
- A USB CCID smart-card reader and a SIM card with VoWiFi service enabled by the carrier.

### Option 1: Docker Compose (recommended)

From the repository root:

```bash
docker compose -f deploy/docker/compose.yml up -d --build
```

The Compose file bind-mounts the live host USB bus (`/dev/bus/usb`), so readers plugged in after the container starts are detected without restarting it. It uses host networking and stores data in `./data`. The container does not require host `pcscd`, `/dev/net/tun`, or the Docker socket. To set an administrator password, uncomment or add `VOWIFIGW_ADMIN_PASSWORD` under `environment` in the Compose file before starting. Check the initial password or logs with:

```bash
docker logs vowifigw
```

Then open `https://<host-ip>:8443`.

The Docker image does not bundle `lpac`. To enable local `lpac` integration in Docker, download a Linux release of [`lpac`](https://github.com/estkme-group/lpac/releases) matching your host architecture and place the executable at `./data/lpac/lpac` (`chmod +x ./data/lpac/lpac`); since `./data` is mounted to `/data`, the container detects `/data/lpac/lpac` automatically.

### Option 2: Local installation

Install build and runtime dependencies (no `pcscd` needed):

```bash
sudo apt-get update && sudo apt-get install -y \
  git golang-go npm sqlite3 pkg-config gcc make \
  libusb-1.0-0-dev libpcsclite-dev libopencore-amrnb-dev
```

Clone the repository and install the frontend dependencies:

```bash
git clone https://github.com/zzzz0317/vowifigw.git
cd vowifigw
cd web && npm install && cd ..
```

#### Install as a systemd service

This command builds the web UI and binary, installs the binary, configuration, udev rule, and unit file, and creates and enables the `vowifigw` service:

```bash
sudo make install-systemd
```

The service runs as the `vowifigw` user and accesses USB readers through the installed udev rule, so your current user does not need to be added to the `plugdev` group. After installation, open `https://<host-ip>:8443`; if no administrator password is supplied, the random password printed at first startup can be found in the service log:

```bash
sudo journalctl -u vowifigw -n 50
```

To enable local [`lpac`](https://github.com/estkme-group/lpac/releases) integration under systemd, make sure `curl` (`libcurl.so.4`) is installed (`sudo apt-get install -y curl`) and install `lpac` to one of the auto-detected locations (no service restart required):

- **System `PATH` (recommended)**: `sudo install -m 0755 ./lpac /usr/local/bin/lpac` (or `/usr/bin/lpac` via the upstream `.deb` package), read-only protected by `ProtectSystem=strict`.
- **Service data directory** (takes precedence over `PATH`): `sudo install -D -m 0755 -o vowifigw -g plugdev ./lpac /var/lib/vowifigw/lpac/lpac`.

Do not place `lpac` under `/home` or `/root` (even via `hal.esim.lpac_bin` in `/etc/vowifigw/config.yaml`), as `vowifigw.service` runs as the `vowifigw` user with `ProtectHome=yes`.

#### Run manually

If you prefer not to use systemd, build the project yourself and grant your current user access to the USB readers:

```bash
make all
sudo cp deploy/udev/90-vowifigw-ccid.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules && sudo udevadm trigger --action=add --subsystem-match=usb
[ ! -d /etc/polkit-1/rules.d ] || sudo install -m 0644 deploy/polkit/50-vowifigw-pcsc.rules /etc/polkit-1/rules.d/50-vowifigw-pcsc.rules
sudo usermod -aG plugdev "$USER"   # log out and back in for this to take effect
```

After logging back in, start the gateway (a default configuration is generated on first start if none exists):

```bash
./bin/vowifigw -config ./data/config.yaml
```

Open `https://<host-ip>:8443`. A self-signed TLS certificate is generated automatically when no certificate is configured. If no administrator password is supplied, a random one is printed once in the startup log.

To enable local `lpac` integration when running manually, install `lpac` in `PATH` (such as `/usr/local/bin/lpac`) or place it at `./data/lpac/lpac` (`chmod +x ./data/lpac/lpac`), and ensure `curl` is installed.

## Building

```bash
make all            # Build web UI + Go binary → bin/vowifigw
make web            # Build only the React web UI
make backend        # Build only the Go binary (assumes UI is built)
make test           # Run Go tests with the race detector
make docker-build   # Build the Docker image
make clean          # Remove build artifacts
```

`make backend` uses CGO for the userspace reader and AMR codec dependencies. For a complete build from a clean checkout, use `make all` after installing the frontend and system dependencies.

## API & Webhook

For external integration details—including `POST /api/sms/send` (Bearer token authentication) and Webhook HTTP POST event payloads with `HMAC-SHA256` signature verification—see [docs/api-and-webhook.md](docs/api-and-webhook.md) ([简体中文](docs/api-and-webhook.zh-CN.md)).

## Diagnostics

The binary includes built-in diagnostic commands for checking the reader, the SWu tunnel, and the IMS registration path:

```bash
# List USB readers and SIM identity information without pcscd
./bin/vowifigw readers --driver ccid

# Print raw APDU exchanges if needed
./bin/vowifigw readers --driver ccid --apdu-trace

# Test the ePDG IKEv2 / EAP-AKA tunnel for a single SIM
./bin/vowifigw tunnel-test --duration 15s

# Test the full ePDG → IMS IPsec → IMS-AKA REGISTER path
./bin/vowifigw ims-test --duration 30s

# Optionally send a test SMS after registration
./bin/vowifigw ims-test --duration 30s --send-sms-to +447700900000
```

Use `-h` after a subcommand to see all available flags, such as `--driver`, `--pin`, `--imei`, `--epdg`, `--socks5`, and `--reader`. Runtime logs are also available in the WebUI, on stdout/journald, or through `docker logs`. Set `VOWIFIGW_LOG_LEVEL=debug` for verbose logging, and use `VOWIFIGW_APDU_TRACE` or `VOWIFIGW_IKE_TRACE` only when deep protocol debugging is required.

## Environment variables

Environment variables override values in `config.yaml`. Configuration fields not listed below are available in [configs/config.example.yaml](configs/config.example.yaml).

| Variable | Description |
| :--- | :--- |
| `VOWIFIGW_LISTEN` | Management/WebUI listen address, e.g. `0.0.0.0:8443`. |
| `VOWIFIGW_DATA_DIR` | Data directory for SQLite, certificates, and generated files. |
| `VOWIFIGW_ADVERTISE_ADDR` | LAN address advertised to external SIP clients; auto-detected when empty. |
| `VOWIFIGW_HAL_DRIVER` | Smart-card backend: `auto` (default; prefers userspace `ccid` and falls back per-reader to `pcsc` when claimed by `pcscd`), `ccid`, or `pcsc`. |
| `VOWIFIGW_LANGUAGE` | WebUI language: `en` (default) or `zh-CN`. |
| `VOWIFIGW_LOG_LEVEL` | Log level: `debug`, `info`, `warn`, or `error`. |
| `VOWIFIGW_APDU_TRACE` | Set to `true`/`1` to print SIM APDU traces. |
| `VOWIFIGW_IKE_TRACE` | Set to `true`/`1` to print IKEv2 packet details. |
| `VOWIFIGW_TLS_ENABLED` | Set to `true`/`1` to enable TLS for the management console. |
| `VOWIFIGW_ADMIN_USERNAME` | Administrator username override. |
| `VOWIFIGW_ADMIN_PASSWORD` | Administrator password override (minimum 12 characters). |
| `VOWIFIGW_ADMIN_PASSWORD_HASH` | Precomputed PBKDF2 password hash; takes precedence over `VOWIFIGW_ADMIN_PASSWORD`. |
| `VOWIFIGW_SESSION_TTL` | Management session lifetime, e.g. `12h`. |
| `VOWIFIGW_DEFAULT_USER_AGENT` | Fallback IMS SIP User-Agent for lines without their own value. |
| `VOWIFIGW_SOCKS5_ENABLED` | Set to `true`/`1` to route ePDG traffic through the global SOCKS5 proxy. |
| `VOWIFIGW_SOCKS5_ADDR` | Global SOCKS5 proxy address. |
| `VOWIFIGW_SOCKS5_USER` | Global SOCKS5 username. |
| `VOWIFIGW_SOCKS5_PASS` | Global SOCKS5 password. |
| `VOWIFIGW_SOCKS5_REMOTE_DNS` | DNS server used over SOCKS5 TCP for remote resolution. |
| `VOWIFIGW_SOCKS5_IP_FAMILY` | Proxy address family: `prefer_ipv4`, `prefer_ipv6`, `ipv4_only`, or `ipv6_only`. |

`VOWIFIGW_ADMIN_PASSWORD` and `VOWIFIGW_ADMIN_PASSWORD_HASH` are read once at startup and are not inherited by child processes. Since credentials supplied through environment variables are not managed by the WebUI, change the variable and restart the service to update them.

## Development

Initial development and ongoing maintenance have been assisted by **Antigravity** and **DeepSeek Harness**. The project is based on ideas and behavior from [pagecat/vowifi_gateway](https://github.com/pagecat/vowifi_gateway); see that project for the original implementation and background.

## Disclaimer

- This project is an open-source local protocol bridging tool intended solely for **technical research, protocol learning, and self-hosted experimentation**; it is published as source code only and **provides no ready-to-use deliverables, prebuilt artifacts, or centralized service**. Users must resolve any environment, network, or other issues encountered during building on their own; any runnable software is independently built and deployed by the user, and the authors and contributors cannot know, monitor, or control how third parties build or use it. **This software is not designed for any unlawful or non-compliant scenario**, and the authors and contributors **explicitly oppose** its use in telecommunications fraud, unauthorized network access, intercepting communications, bulk spam or unsolicited messaging, or any other act that violates applicable laws, regulations, or agreements with carriers or service providers; all legal consequences and liabilities arising from independently building, deploying, or using it are **borne solely by the responsible party under applicable law**.
- Use only SIM cards and phone numbers you **lawfully own or are authorized to use**, along with your own valid identities and device identifiers (such as IMEI); any risks from misconfiguring or spoofing identities or device identifiers are solely yours.
- Built-in SOCKS5 proxy support is intended for intranet environments that can only connect to the internet through a proxy server. Accessing carrier networks with non-certified client software or through a proxy **may violate carrier terms of service or local telecom regulations**; verify compliance before use.
- The authors and contributors are not liable for any damages arising from the use, deployment, or misuse of this software, including but not limited to **account suspension, service termination, SIM card PIN/PUK lockout, eSIM profile corruption or loss, hardware damage, unexpected carrier charges, toll fraud or information leakage from exposed ports, commercial deployment failures, data loss, or legal liability**.
- This software is provided "as is" without warranty of any kind, express or implied, and has not been validated for commercial-grade reliability, security, or regulatory compliance (see the [MIT License](LICENSE) for full terms); **commercial use is not prohibited, but anyone deploying it in production or commercial environments assumes all operational failure and legal risks**.
- **This disclaimer does not modify or restrict the [MIT License](LICENSE)**, nor does it affect any rights granted under the MIT License; the **authors and contributors assume no liability** for any consequences resulting from a user's failure to comply with applicable legal obligations.

## License

This project is licensed under the [MIT License](LICENSE).
