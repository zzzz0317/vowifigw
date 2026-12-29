# VoWiFiGW API & Webhook Reference

[简体中文](api-and-webhook.zh-CN.md)

This document covers the two external HTTP integration interfaces exposed by VoWiFiGW:

1. **[HTTP SMS Send API (`POST /api/sms/send`)](#1-http-sms-send-api)**: Send VoWiFi SMS messages by specifying the target SIM's `IMSI`.
2. **[Webhook Event Push (HTTP POST)](#2-webhook-event-push)**: Receive real-time JSON callbacks for incoming SMS and incoming calls with optional `HMAC-SHA256` signature verification.

---

## 1. HTTP SMS Send API

### 1.1 Prerequisites

1. Open the WebUI **Settings → Enable HTTP SMS Send API** (located below Webhook and above RSS), enable it, enter or generate an **API Token**, and click **Save global settings**.
   Alternatively, configure it directly in `config.yaml`:

   ```yaml
   notifications:
     sms_api:
       enabled: true
       token: "your-secret-api-token"
   ```

   > Token rules: must be non-empty when enabled, must not contain whitespace or control characters, and must be at most 256 bytes.

2. Ensure the configured line matching the target `IMSI` is in the **`OK` (IMS registered)** state and has a valid **`SMSC`** configured.

### 1.2 Endpoint & Authentication

- **Method & Path**: `POST /api/sms/send`
- **Authentication**: Only accepts the `Authorization: Bearer <API_TOKEN>` header (URL query parameter `?token=...` is rejected; WebUI login cookies and CSRF tokens are not required).
- **Headers**:

| Header | Required | Description |
| :--- | :---: | :--- |
| `Authorization` | Yes | Format: `Bearer <API_TOKEN>` (scheme prefix `Bearer` is case-insensitive) |
| `Content-Type` | Yes | `application/json` |

### 1.3 Request Body (JSON)

The maximum request body size is 64 KB. **Unknown fields and trailing data after the JSON object are rejected.**

| Field | Type | Required | Description |
| :--- | :--- | :---: | :--- |
| `imsi` | string | Yes | IMSI of the SIM line to send from (6–16 ASCII digits) |
| `to` | string | Yes | Destination number (optional leading `+`, followed by 1–20 ASCII digits; E.164 such as `+447700900123` is recommended; short codes such as `10086` are also supported) |
| `body` | string | Yes | UTF-8 SMS text, must not be blank/whitespace-only, maximum 2000 characters (supports GSM-7 / UCS-2 encoding and automatic 3GPP UDH multipart splitting) |

Example request:

```json
{
  "imsi": "234101234567890",
  "to": "+447700900123",
  "body": "Hello from VoWiFiGW API!"
}
```

### 1.4 Responses (JSON)

#### Success (`200 OK`)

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

Response fields:

| Field | Description |
| :--- | :--- |
| `ok` | Whether the SMS was accepted for delivery (`true` / `false`) |
| `line_id` | Internal gateway ID of the matched line |
| `imsi` | IMSI of the matched SIM line |
| `message.id` | Persisted SQLite message record ID |
| `message.status` | `sent` means the carrier IMS core accepted the request (SIP `200`/`202`). When an asynchronous SMSC `RP-ACK` arrives, the database and WebUI update it to `delivered` (or `failed` on rejection). |
| `message.parts_total` | Number of SMS parts transmitted (`1` for single-part SMS) |

#### Error Response

```json
{
  "ok": false,
  "error": "invalid or missing Authorization Bearer token"
}
```

When the message was persisted but rejected or timed out by the carrier (`502`), the response also includes `line_id`, `imsi`, and `message` (with `message.status: "failed"` and `message.error` set to the failure reason).

#### HTTP Status Codes

| Status | Meaning | Common Cause |
| :---: | :--- | :--- |
| `200` | Success | All SMS parts were accepted by carrier IMS (`status: "sent"`) |
| `400` | Bad Request | Malformed JSON, unknown fields, trailing data, or invalid `imsi` / `to` / `body` |
| `401` | Unauthorized | Missing or invalid `Authorization: Bearer <token>` (includes `WWW-Authenticate: Bearer`) |
| `404` | Not Found | SMS Send API is disabled, token is empty, or no configured line matches `imsi` |
| `405` | Method Not Allowed | Request method is not `POST` (includes `Allow: POST`) |
| `409` | Conflict | Matched line is not registered to IMS or lacks an `SMSC` |
| `413` | Payload Too Large | JSON request body exceeds 64 KB |
| `502` | Bad Gateway | IMS `MESSAGE` timed out or was rejected by the carrier |
| `503` | Service Unavailable | Gateway IMS coordinator or config service is not ready |

> [!NOTE]
> When Telegram Bot Push and **Disconnect & recovery alerts** (`disconnect_alert`) are enabled, any failed SMS API request authenticated with the valid `API Token` (including asynchronous carrier SMSC `RP-ERROR` rejections) sends a failure alert to Telegram. Unauthenticated or wrong-token requests (`401`) do not trigger alerts.

### 1.5 Examples

#### curl

> Add `-k` when using the default self-signed TLS certificate. Use a trusted certificate in production.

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
        "body": "Verification code: 123456",
    },
    verify=False,  # Self-signed certificate only; set True with a valid certificate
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
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // Remove when using a valid certificate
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

## 2. Webhook Event Push

When VoWiFiGW receives an inbound SMS or an incoming call begins ringing, it asynchronously pushes a JSON event to your configured HTTP(S) endpoint.

### 2.1 Configuration

Open **Settings → Enable Webhook HTTP POST push** in the WebUI, enter the target **URL** and optional **Webhook secret**, and click **Save global settings**.
Alternatively, configure it directly in `config.yaml`:

```yaml
notifications:
  webhook:
    enabled: true
    url: "https://example.com/webhook"
    secret: "your-webhook-secret"  # Optional; enables HMAC-SHA256 signature header when non-empty
    incoming_sms: true             # Push incoming SMS events
    incoming_call: true            # Push incoming call events
```

> Notes:
> - Saving from the WebUI preserves the existing `incoming_sms` and `incoming_call` flags. Edit `config.yaml` to disable either event type individually.
> - In the WebUI, **Webhook Secret** is masked with asterisks when unfocused and revealed when focused (with Generate and Copy buttons), and the authenticated settings API returns it so it can be copied and edited across reloads.

### 2.2 Delivery Behavior & Headers

- **Method**: `HTTP POST` (dispatched asynchronously in a background goroutine so IMS and SMS processing are never blocked).
- **Timeout**: 8 seconds.
- **Error handling**: Network failures are logged as `webhook push failed` warnings. Automatic retries are not currently performed, so receivers should acknowledge quickly with a `2xx` status.
- **Headers**:

| Header | Required | Description |
| :--- | :---: | :--- |
| `Content-Type` | Yes | `application/json` |
| `X-VoWiFi-Signature` | Only when `secret` is configured | Format: `sha256=<hex>`, lowercase hex-encoded **HMAC-SHA256** of the **raw JSON request body bytes** |

### 2.3 Event Payloads (JSON)

#### Incoming SMS (`incoming_sms`)

Triggered when an inbound SMS is stored with `status == "received"` (after 3GPP UDH multipart reassembly completes).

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

#### Incoming Call (`incoming_call`)

Triggered when an inbound call starts ringing (`status == "ringing"`).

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

#### Payload Fields

| Field | Type | Events | Description |
| :--- | :--- | :--- | :--- |
| `event` | string | All | Event name: `"incoming_sms"` or `"incoming_call"` |
| `line_id` | string | All | Internal gateway line ID |
| `name` | string | All | Configured line display name |
| `imsi` | string | All | IMSI of the receiving SIM card |
| `msisdn` | string | All | Line phone number (may be empty if not yet learned or configured) |
| `from` | string | All | Sender number (SMS) or caller number (call) |
| `body` | string | `incoming_sms` only | Full UTF-8 SMS text |
| `ts` | string | All | UTC event timestamp (RFC 3339 / ISO 8601) |

### 2.4 Signature Verification Examples

Always verify the signature against the **raw, unmodified request body bytes** using a constant-time comparison function.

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
