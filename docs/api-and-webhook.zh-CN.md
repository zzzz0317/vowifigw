# VoWiFiGW API 与 Webhook 接口文档

[English](api-and-webhook.md)

本文档介绍 VoWiFiGW 的两个外部 HTTP 集成接口：

1. **[短信发送 API（`POST /api/sms/send`）](#1-短信发送-api)**：通过外部 HTTP 请求指定 `IMSI` 发送 VoWiFi 短信。
2. **[Webhook 事件推送（HTTP POST）](#2-webhook-事件推送)**：接收新短信与来电振铃的实时 JSON 回调，并支持 `HMAC-SHA256` 签名校验。

---

## 1. 短信发送 API

### 1.1 前置准备

1. 在 WebUI **「全局配置 → 启用 API 发送短信」**（位于 Webhook 下方、RSS 上方）勾选启用，填写或随机生成 **「API Token」**，并点击 **「保存全局设置」**。
   也可以直接在 `config.yaml` 中配置：

   ```yaml
   notifications:
     sms_api:
       enabled: true
       token: "your-secret-api-token"
   ```

   > Token 规则：不可为空、不能包含空白或控制字符、长度不超过 256 字节。

2. 确保目标 `IMSI` 对应的 SIM 线路已添加，处于 **`OK`（IMS 已注册）** 状态，且已配置短信中心号码 **`SMSC`**。

### 1.2 接口定义

- **方法与路径**：`POST /api/sms/send`
- **认证方式**：仅接受请求头 `Authorization: Bearer <API_TOKEN>`（不接受 URL 查询参数 `?token=...`，也无需 WebUI 登录 Cookie 或 CSRF Token）
- **请求头**：

| 请求头 | 必填 | 说明 |
| :--- | :---: | :--- |
| `Authorization` | 是 | 格式为 `Bearer <API_TOKEN>`（`Bearer` 不区分大小写） |
| `Content-Type` | 是 | `application/json` |

### 1.3 请求参数（JSON）

请求体上限为 64 KB，**不允许包含未定义字段或多余的尾部数据**。

| 字段 | 类型 | 必填 | 说明 |
| :--- | :--- | :---: | :--- |
| `imsi` | string | 是 | 用于发送短信的 SIM 卡 IMSI（6–16 位纯数字） |
| `to` | string | 是 | 目标号码（可选前导 `+`，后跟 1–20 位纯数字；推荐使用 E.164 格式如 `+447700900123`，也支持短号如 `10086`） |
| `body` | string | 是 | UTF-8 短信正文，不可全为空白字符，最多 2000 字符（支持 GSM-7 / UCS-2 编码与 3GPP UDH 长短信自动分片） |

请求示例：

```json
{
  "imsi": "234101234567890",
  "to": "+447700900123",
  "body": "Hello from VoWiFiGW API!"
}
```

### 1.4 响应说明（JSON）

#### 成功响应（`200 OK`）

```json
{
  "ok": true,
  "line_id": "1",
  "imsi": "234101234567890",
  "message": {
    "id": 42,
    "line_id": "1",
    "imsi": "234101234567890",
    "direction": "out",
    "peer": "+447700900123",
    "body": "Hello from VoWiFiGW API!",
    "status": "sent",
    "sip_call_id": "sms-a1b2c3d4e5f6-42-1@ims.mnc010.mcc234.3gppnetwork.org",
    "rp_msg_ref": 9,
    "parts_total": 1,
    "created_at": "2026-12-30T04:00:00Z",
    "updated_at": "2026-12-30T04:00:01Z"
  }
}
```

字段说明：

| 字段 | 说明 |
| :--- | :--- |
| `ok` | 是否提交成功（`true` / `false`） |
| `line_id` | 匹配到的网关内部线路 ID |
| `imsi` | 发送线路的 SIM 卡 IMSI |
| `message.id` | SQLite 中持久化的短信记录 ID |
| `message.status` | `sent` 表示运营商 IMS 核心网已受理（SIP `200`/`202`）；后续收到短信中心 `RP-ACK` 回执后，数据库与 WebUI 会自动更新为 `delivered`（若拒收则更新为 `failed`） |
| `message.parts_total` | 自动分片数量（短短信为 `1`，长短信为实际分片数） |

#### 错误响应

```json
{
  "ok": false,
  "error": "invalid or missing Authorization Bearer token"
}
```

当短信已写入记录但被运营商拒绝或发送超时时（`502`），响应还会附带 `line_id`、`imsi` 和 `message`（其中 `message.status` 为 `"failed"`，`message.error` 为失败详情）。

#### HTTP 状态码

| 状态码 | 含义 | 常见原因 |
| :---: | :--- | :--- |
| `200` | 成功 | 运营商 IMS 已受理全部短信分片（`status: "sent"`） |
| `400` | 请求参数错误 | JSON 格式错误、含未知字段/尾部多余数据、`imsi`/`to`/`body` 校验未通过 |
| `401` | 鉴权失败 | 缺少或错误的 `Authorization: Bearer <token>`（响应头含 `WWW-Authenticate: Bearer`） |
| `404` | 未启用或未找到线路 | 未启用 API 发送短信、未设置 Token，或未找到匹配 `imsi` 的线路 |
| `405` | 方法不支持 | 使用了非 `POST` 方法请求（响应头含 `Allow: POST`） |
| `409` | 线路状态冲突 | 目标线路未注册到 IMS，或未配置 `SMSC` |
| `413` | 请求体过大 | JSON 请求体超过 64 KB |
| `502` | 运营商发送失败 | IMS `MESSAGE` 发送超时或被核心网拒绝 |
| `503` | 服务不可用 | 网关 IMS 协调器或配置服务尚未就绪 |

> [!NOTE]
> 启用 Telegram 机器人推送及 **「断线和恢复告警」**（`disconnect_alert`）后，只要请求携带正确的 `API Token`，发送失败（含参数校验失败、未找到或未注册线路、IMS 发送失败以及异步短信中心 `RP-ERROR` 拒收）都会推送 Telegram 告警；缺失或错误的 Token（`401`）不会触发提醒。

### 1.5 调用示例

#### curl

> 若网关使用默认自签名 HTTPS 证书，请添加 `-k`（生产环境建议使用正式证书）。

```bash
curl -k -X POST "https://127.0.0.1:8443/api/sms/send" \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "imsi": "234101234567890",
    "to": "+447700900123",
    "body": "Hello from VoWiFiGW!"
  }'
```

#### Python (`requests`)

```python
import requests

resp = requests.post(
    "https://127.0.0.1:8443/api/sms/send",
    headers={"Authorization": "Bearer YOUR_API_TOKEN"},
    json={
        "imsi": "234101234567890",
        "to": "+447700900123",
        "body": "验证码：123456",
    },
    verify=False,  # 自签名证书时使用；正式证书请设为 True
    timeout=20,
)
print(resp.status_code, resp.json())
```

#### Node.js (`fetch`)

```javascript
const res = await fetch("https://127.0.0.1:8443/api/sms/send", {
  method: "POST",
  headers: {
    "Authorization": "Bearer YOUR_API_TOKEN",
    "Content-Type": "application/json",
  },
  body: JSON.stringify({
    imsi: "234101234567890",
    to: "+447700900123",
    body: "Hello from Node.js!",
  }),
});
console.log(res.status, await res.json());
```

#### Go

```go
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

func main() {
	payload, _ := json.Marshal(map[string]string{
		"imsi": "234101234567890",
		"to":   "+447700900123",
		"body": "Hello from Go!",
	})
	req, _ := http.NewRequest(http.MethodPost, "https://127.0.0.1:8443/api/sms/send", bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer YOUR_API_TOKEN")
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // 正式证书请移除
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Println(resp.StatusCode, string(body))
}
```

---

## 2. Webhook 事件推送

当网关收到新的入站短信或来电振铃时，可向你配置的 HTTP(S) 地址异步推送 JSON 事件。

### 2.1 配置方式

在 WebUI **「全局配置 → 启用 Webhook HTTP POST 推送」** 中启用，填写目标 **URL** 及可选的 **Webhook Secret**，并点击 **「保存全局设置」**。
也可以直接在 `config.yaml` 中配置：

```yaml
notifications:
  webhook:
    enabled: true
    url: "https://example.com/webhook"
    secret: "your-webhook-secret"  # 可选；非空时计算 HMAC-SHA256 签名请求头
    incoming_sms: true             # 是否推送新短信事件
    incoming_call: true            # 是否推送来电事件
```

> 说明：
> - WebUI 默认保留并复用 `incoming_sms` 与 `incoming_call` 开关；如需单独禁用某一类事件，请在 `config.yaml` 中修改对应字段。
> - 在 WebUI 中，**Webhook Secret** 失去焦点时以星号遮罩显示，获得焦点时显示明文（支持随机生成与复制），已认证的设置接口会返回该值以便刷新页面后查看和复制。

### 2.2 投递机制与请求头

- **请求方法**：`HTTP POST`（异步非阻塞协程发送，不会阻塞 IMS / 短信协议处理）
- **超时时间**：8 秒
- **失败处理**：网络错误会记录 `webhook push failed` 警告日志，当前版本不自动重试，请确保接收端尽快返回 `2xx`。
- **请求头**：

| 请求头 | 必填 | 说明 |
| :--- | :---: | :--- |
| `Content-Type` | 是 | `application/json` |
| `X-VoWiFi-Signature` | 仅在配置 `secret` 时发送 | 格式为 `sha256=<hex>`，使用 **HMAC-SHA256** 对**原始 JSON 请求体字节**签名后转为小写十六进制字符串 |

### 2.3 事件载荷（JSON）

#### 新短信事件（`incoming_sms`）

在入站短信接收完成（长短信已完成 3GPP UDH 分片拼接）且记录状态为 `received` 时触发。

```json
{
  "event": "incoming_sms",
  "line_id": "1",
  "name": "SIM 234-10",
  "imsi": "234101234567890",
  "msisdn": "+447700900123",
  "from": "+441234567890",
  "body": "Your verification code is 123456",
  "ts": "2026-12-30T04:05:12.345678901Z"
}
```

#### 来电事件（`incoming_call`）

在入站呼叫开始振铃（`status == "ringing"`）时触发。

```json
{
  "event": "incoming_call",
  "line_id": "1",
  "name": "SIM 234-10",
  "imsi": "234101234567890",
  "msisdn": "+447700900123",
  "from": "+449999999999",
  "ts": "2026-12-30T04:06:00.123456789Z"
}
```

#### 字段说明

| 字段 | 类型 | 出现事件 | 说明 |
| :--- | :--- | :--- | :--- |
| `event` | string | 全部 | 事件类型：`"incoming_sms"` 或 `"incoming_call"` |
| `line_id` | string | 全部 | 网关内部线路 ID |
| `name` | string | 全部 | 线路名称 |
| `imsi` | string | 全部 | 接收事件的 SIM 卡 IMSI |
| `msisdn` | string | 全部 | 线路手机号（未学习到或未设置时可能为空字符串） |
| `from` | string | 全部 | 发件人号码（短信）或主叫号码（来电） |
| `body` | string | 仅 `incoming_sms` | 完整 UTF-8 短信正文 |
| `ts` | string | 全部 | UTC 事件时间（RFC 3339 / ISO 8601 格式） |

### 2.4 签名校验示例

校验时必须使用**未经过重新序列化/格式化的原始请求体字节**，并使用恒定时间比较函数防止时序攻击。

#### Python

```python
import hashlib
import hmac

def verify_webhook(raw_body: bytes, signature_header: str, secret: str) -> bool:
    if not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, signature_header)
```

#### Node.js

```javascript
import crypto from "node:crypto";

export function verifyWebhook(rawBody, signatureHeader, secret) {
  if (typeof signatureHeader !== "string" || !signatureHeader.startsWith("sha256=")) {
    return false;
  }
  const expected =
    "sha256=" + crypto.createHmac("sha256", secret).update(rawBody).digest("hex");
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(signatureHeader, "utf8");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
```

#### Go

```go
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

func verifyWebhook(rawBody []byte, sigHeader, secret string) bool {
	if !strings.HasPrefix(sigHeader, "sha256=") {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(rawBody)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(sigHeader))
}
```
