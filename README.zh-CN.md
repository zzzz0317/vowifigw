# VoWiFiGW (`vowifigw`)

[English](README.md)

VoWiFiGW 是一个可自托管的多 SIM 卡 **VoWiFi（Voice & SMS over Wi-Fi）→ SIP** 网关。它将一个或多个 USB 智能卡读卡器及 SIM 卡接入本地 SIP 客户端，并提供浏览器管理控制台。本项目参考 [pagecat/vowifi_gateway](https://github.com/pagecat/vowifi_gateway) 开发，使用 Go 重新实现。

![VoWiFiGW 管理控制台主界面](screenshots/main-zh.png)

## 功能简介

- **多卡 VoWiFi**：支持多张 SIM 卡并发上线，每张卡可独立启停、重连并查看状态。
- **纯用户态读卡**：内置基于 libusb 的 USB CCID 驱动，也可选用 PC/SC 兼容后端，无需宿主机运行 `pcscd`，也无需为特殊读卡器打驱动补丁。
- **纯用户态 IPsec**：SWu ePDG（IKEv2 / EAP-AKA）和 IMS `sec-agree` IPsec 均在用户态完成，不依赖 `/dev/net/tun`、`CAP_NET_ADMIN` 或内核 XFRM。
- **短信**：可在 WebUI 或 Bearer Token 鉴权的 HTTP API（[API 与 Webhook 接口文档](docs/api-and-webhook.zh-CN.md)）中收发短信，支持 GSM-7/UCS-2、长短信拼接，并使用 SQLite WAL 持久化。
- **语音**：提供 AMR-NB ↔ G.711 PCMU 媒体桥、内置浏览器软电话和本地 SIP 接入。
- **SIP 接入**：支持按 SIP 账号在统一端口路由、每卡独立端口段，或同时启用两种方式；支持 UDP、TCP、TLS 和 Digest 认证。
- **Web 管理控制台**：提供线路总览、短信中心、软电话、实时日志、全局配置以及英文/简体中文界面。
- **通知与订阅**：Webhook HTTP POST 回调（[API 与 Webhook 接口文档](docs/api-and-webhook.zh-CN.md)）、Telegram 与 SMTP 邮件通知与断线/恢复告警（支持独立代理与单卡独立目标），以及带 Token 鉴权的 RSS 订阅（当前状态、短信、通话）。
- **eSIM 管理**：支持本地 `lpac` 以及 ESTKme Max/Plus+ 配置切换（见下方测试状态说明）。

## 本项目的优势

与早期「每张 SIM 卡一个容器」的方案相比，本项目以**单个 Go 二进制文件内嵌 WebUI** 交付，一个实例即可承载多张 SIM 卡，无需为每张卡启动容器和 Asterisk。读卡、IPsec、IMS、短信和媒体处理均在进程内完成，不要求宿主机安装 `pcscd`、创建 TUN 设备或赋予 root 权限。读卡器和 SIM 卡会结合卡身份与 USB 拓扑路径进行绑定，减少换槽后串卡或误操作 PIN 的风险。所有线路、短信和配置集中在一个控制台中管理，数据保存在本地。

## 项目状态

- **SIM 卡功能已使用 giffgaff 完成测试。** 其他运营商、国家和地区的 ePDG/IMS 实现可能不同，尚未逐一验证。
- **eSIM 功能尚未测试。** eSIM 页面和 `lpac` 集成属于实验性功能，请自行评估风险后使用。

## 快速开始

### 运行要求

- 主要支持 Ubuntu 26.04 LTS。
- 推荐安装方式需要 Docker 和 Docker Compose（本地编译需要 Go 1.27+ 和 Node.js 22+）。
- 需要 USB CCID 读卡器，以及一张已由运营商开通 VoWiFi 服务的 SIM 卡。

### 方式一：Docker Compose 安装（推荐）

在仓库根目录执行：

```bash
docker compose -f deploy/docker/compose.yml up -d --build
```

Compose 配置会直接挂载宿主机的 `/dev/bus/usb`，因此容器启动后新插入的读卡器也能被立即识别，无需重启容器。它使用 host 网络，并将数据保存在 `./data`。容器不依赖宿主机 `pcscd`、`/dev/net/tun` 或 Docker socket。如需设置管理员密码，请在启动前取消注释或添加 Compose 文件中的 `VOWIFIGW_ADMIN_PASSWORD` 环境变量。查看首次启动密码或日志：

```bash
docker logs vowifigw
```

然后打开 `https://<服务器IP>:8443`。

Docker 镜像默认未内置 `lpac`。如需在容器中使用 `lpac`，请自行下载与宿主机架构匹配的 Linux 版 [`lpac`](https://github.com/estkme-group/lpac/releases)，将可执行文件放到 `./data/lpac/lpac`（并赋予执行权限：`chmod +x ./data/lpac/lpac`）；由于 `./data` 已挂载到容器 `/data`，程序会自动识别 `/data/lpac/lpac`。

### 方式二：本地安装

安装编译和运行依赖（无需安装 `pcscd`）：

```bash
sudo apt-get update && sudo apt-get install -y \
  git golang-go npm sqlite3 pkg-config gcc make \
  libusb-1.0-0-dev libpcsclite-dev libopencore-amrnb-dev
```

克隆仓库并安装前端依赖：

```bash
git clone https://github.com/zzzz0317/vowifigw.git
cd vowifigw
cd web && npm install && cd ..
```

#### 安装为 systemd 服务

该命令会自动编译前端和程序，安装可执行文件、配置、udev 规则和 systemd 单元，并创建、启用 `vowifigw` 服务：

```bash
sudo make install-systemd
```

服务以 `vowifigw` 用户运行，并通过已安装的 udev 规则访问 USB 读卡器，因此当前登录用户无需加入 `plugdev` 组。安装完成后访问 `https://<服务器IP>:8443`；未提供管理员密码时，可在首次启动日志中查看随机生成的密码：

```bash
sudo journalctl -u vowifigw -n 50
```

如需在 systemd 服务中使用 [`lpac`](https://github.com/estkme-group/lpac/releases)，请先确保系统已安装 `curl` 以提供 `libcurl.so.4`（`sudo apt-get install -y curl`），再将 `lpac` 放到以下任一自动识别位置（无需重启服务）：

- **系统 `PATH` 目录（推荐）**：执行 `sudo install -m 0755 ./lpac /usr/local/bin/lpac`（或安装官方 `.deb` 包至 `/usr/bin/lpac`），受 `ProtectSystem=strict` 只读保护。
- **服务数据目录**（优先级高于 `PATH`）：执行 `sudo install -D -m 0755 -o vowifigw -g plugdev ./lpac /var/lib/vowifigw/lpac/lpac`。

请勿将 `lpac` 放在 `/home` 或 `/root` 下（即使在 `/etc/vowifigw/config.yaml` 中配置 `hal.esim.lpac_bin` 也无法访问），因为 `vowifigw.service` 以 `vowifigw` 用户运行并启用了 `ProtectHome=yes`。

#### 手动运行

如果不想使用 systemd，可以自行编译并配置当前用户的读卡器权限：

```bash
make all
sudo cp deploy/udev/90-vowifigw-ccid.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules && sudo udevadm trigger --action=add --subsystem-match=usb
[ ! -d /etc/polkit-1/rules.d ] || sudo install -m 0644 deploy/polkit/50-vowifigw-pcsc.rules /etc/polkit-1/rules.d/50-vowifigw-pcsc.rules
sudo usermod -aG plugdev "$USER"   # 重新登录后生效
```

重新登录后启动网关（配置文件不存在时会自动生成默认配置）：

```bash
./bin/vowifigw -config ./data/config.yaml
```

浏览器访问 `https://<服务器IP>:8443`。未配置证书时会自动生成自签名 TLS 证书。未提供管理员密码时，程序会在首次启动时随机生成一次并打印在启动日志中。

手动运行时如需使用 `lpac`，请确保已安装 `curl`，并将 `lpac` 安装到系统 `PATH`（如 `/usr/local/bin/lpac`）或放到 `./data/lpac/lpac`（`chmod +x ./data/lpac/lpac`）。

## 编译方式

```bash
make all            # 编译前端和 Go 程序，输出 bin/vowifigw
make web            # 仅编译 React 前端
make backend        # 仅编译 Go 程序（需已编译前端）
make test           # 运行带竞态检测的 Go 测试
make docker-build   # 构建 Docker 镜像
make clean          # 清理编译产物
```

`make backend` 会通过 CGO 使用读卡器与 AMR 编解码相关的系统库。在全新检出中，安装前端和系统依赖后直接执行 `make all` 即可完成完整编译。

## API 与 Webhook 文档

外部集成接口说明（包含 `POST /api/sms/send` 短信发送接口与 Webhook HTTP POST 回调格式及 `HMAC-SHA256` 签名校验示例）请参考 [docs/api-and-webhook.zh-CN.md](docs/api-and-webhook.zh-CN.md)（[English](docs/api-and-webhook.md)）。

## 诊断方式

程序内置读卡器、SWu 隧道和 IMS 注册链路的诊断命令：

```bash
# 无需 pcscd，列出 USB 读卡器及 SIM 卡身份信息
./bin/vowifigw readers --driver ccid

# 需要时打印原始 APDU 交互
./bin/vowifigw readers --driver ccid --apdu-trace

# 测试单卡 ePDG IKEv2 / EAP-AKA 隧道
./bin/vowifigw tunnel-test --duration 15s

# 测试完整的 ePDG → IMS IPsec → IMS-AKA REGISTER 流程
./bin/vowifigw ims-test --duration 30s

# 注册成功后可选发送一条测试短信
./bin/vowifigw ims-test --duration 30s --send-sms-to +447700900000
```

在子命令后加 `-h` 可查看全部参数，例如 `--driver`、`--pin`、`--imei`、`--epdg`、`--socks5`、`--reader`。运行日志也可在 WebUI、标准输出/journald 或 `docker logs` 中查看。需要更详细的日志时设置 `VOWIFIGW_LOG_LEVEL=debug`；仅在排查 APDU 或 IKEv2 问题时开启 `VOWIFIGW_APDU_TRACE`、`VOWIFIGW_IKE_TRACE`。

## 环境变量

环境变量会覆盖 `config.yaml` 中的对应配置。下方未列出的配置项请参考 [configs/config.example.yaml](configs/config.example.yaml)。

| 变量 | 说明 |
| :--- | :--- |
| `VOWIFIGW_LISTEN` | 管理控制台/WebUI 监听地址，例如 `0.0.0.0:8443`。 |
| `VOWIFIGW_DATA_DIR` | 数据目录，用于存放 SQLite 数据库、证书和生成文件。 |
| `VOWIFIGW_ADVERTISE_ADDR` | 向外部 SIP 客户端公布的局域网地址；留空时自动探测。 |
| `VOWIFIGW_HAL_DRIVER` | 读卡后端：`auto`（默认，优先使用用户态 `ccid`，被 `pcscd` 占用时按单读卡器自动回退至 `pcsc`）、`ccid` 或 `pcsc`。 |
| `VOWIFIGW_LANGUAGE` | WebUI 语言：`en`（默认）或 `zh-CN`。 |
| `VOWIFIGW_LOG_LEVEL` | 日志级别：`debug`、`info`、`warn` 或 `error`。 |
| `VOWIFIGW_APDU_TRACE` | 设为 `true`/`1` 时打印 SIM APDU 调试信息。 |
| `VOWIFIGW_IKE_TRACE` | 设为 `true`/`1` 时打印 IKEv2 数据包调试信息。 |
| `VOWIFIGW_TLS_ENABLED` | 设为 `true`/`1` 时开启管理控制台 TLS。 |
| `VOWIFIGW_ADMIN_USERNAME` | 覆盖管理员用户名。 |
| `VOWIFIGW_ADMIN_PASSWORD` | 覆盖管理员密码（至少 12 个字符）。 |
| `VOWIFIGW_ADMIN_PASSWORD_HASH` | 预计算的 PBKDF2 密码哈希，优先级高于 `VOWIFIGW_ADMIN_PASSWORD`。 |
| `VOWIFIGW_SESSION_TTL` | 管理会话有效期，例如 `12h`。 |
| `VOWIFIGW_DEFAULT_USER_AGENT` | 未单独配置时的默认 IMS SIP User-Agent。 |
| `VOWIFIGW_SOCKS5_ENABLED` | 设为 `true`/`1` 时通过全局 SOCKS5 代理发起 ePDG 连接。 |
| `VOWIFIGW_SOCKS5_ADDR` | 全局 SOCKS5 代理地址。 |
| `VOWIFIGW_SOCKS5_USER` | 全局 SOCKS5 用户名。 |
| `VOWIFIGW_SOCKS5_PASS` | 全局 SOCKS5 密码。 |
| `VOWIFIGW_SOCKS5_REMOTE_DNS` | 通过 SOCKS5 TCP 进行远程解析时使用的 DNS 服务器。 |
| `VOWIFIGW_SOCKS5_IP_FAMILY` | 代理使用的地址族：`prefer_ipv4`、`prefer_ipv6`、`ipv4_only` 或 `ipv6_only`。 |

`VOWIFIGW_ADMIN_PASSWORD` 和 `VOWIFIGW_ADMIN_PASSWORD_HASH` 仅在启动时读取一次，不会传递给子进程。通过环境变量提供的管理员凭据无法在 WebUI 中修改，请修改变量后重启服务。

## 开发说明

本项目的初始开发与后续维护由 **Antigravity** 和 **DeepSeek Harness** 协助完成。项目参考了 [pagecat/vowifi_gateway](https://github.com/pagecat/vowifi_gateway) 的设计与行为，原始实现和背景请参考该项目。

## 免责声明

- 本项目作为开源本地协议桥接工具，仅供**技术研究、协议学习与自托管实验**，仅以源代码形式发布，**不提供任何可直接运行的成品、编译产物或中心化服务**。使用者应自行解决编译过程中的环境与网络等问题，任何可执行程序均由使用者独立构建与部署，作者及贡献者无法获知或控制第三方的构建与实际用途。**本项目并非为任何违法违规场景设计**，作者及贡献者**明确反对**将其用于电信网络诈骗、未经授权的网络接入、窃听或拦截通信、批量发送骚扰或垃圾信息，及其他违反所在国家或地区法律法规或运营商/服务提供商协议条款的行为；凡经由自行构建、部署或使用产生的一切法律后果与责任，均由**实际行为人依法独立承担**。
- 请仅使用**合法持有或获授权**的 SIM 卡与号码，并使用本人合法有效的身份及设备标识（如 IMEI）；不当配置或伪造身份与设备标识的风险自担。
- 内置 SOCKS5 代理适用于仅能通过代理服务器连接互联网的内网环境。使用非运营商认证终端或代理接入**可能违反运营商服务条款或当地电信法规**，请自行确认合规。
- 作者和贡献者不对使用、部署或滥用本软件造成的任何损失负责，包括但不限于**账号封禁、服务终止、SIM 卡 PIN/PUK 锁死、eSIM Profile 损坏或丢失、硬件损坏、意外通信资费账单、端口暴露导致的盗打或信息泄露、商业部署故障、数据丢失及法律责任**。
- 本软件按「现状」提供且未针对商业生产环境做可靠性、安全性或合规性验证，不附带任何明示或暗示的担保（详见 [MIT License](LICENSE)）；**协议不禁止商用，但生产或商业部署的故障与法律风险均由使用者自担**。
- **本声明不构成对 [MIT License](LICENSE) 的任何修改或限制**，也不影响使用者根据 MIT License 享有的权利；因未履行相关法律义务引发的任何后果，**作者及贡献者不承担任何责任**。

## 许可证

本项目采用 [MIT License](LICENSE) 开源许可。
