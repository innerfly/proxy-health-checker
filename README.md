# Proxy Checker

A lightweight Go tool to check the health and latency of HTTP, HTTPS, SOCKS5, MTProto, VLESS, and Telegram WEB proxies.

## Features

- Supports HTTP, HTTPS, SOCKS5, MTProto, VLESS, and Telegram WEB proxies
- Concurrent proxy testing
- Configurable test URL
- Authentication support (username/password)
- Latency measurement

## Usage

1. Copy `.env.example` to `.env`:
   ```bash
   cp .env.example .env
   ```

2. Configure your proxies and test URL in `.env`:
   ```dotenv
   PROXY_LIST=
   http://username:password@proxy.example.com:80
   https://proxy.example.com:443
   socks5://proxy.example.com:1080
   tg://proxy?server=tg.example.com&port=443&secret=eed598b8895c9b2b43d67d931cd5fed7ab79616e6465782e7275
   https://t.me/webproxy?server=webproxy.example.com&secret=ddd598b8895c9b2b43d67d931cd5fed7ab
   vless://07842c30-a056-4f60-a624-6a0d7ad5a4f2@vpn.example.com:443?type=tcp&encryption=none&security=reality&pbk=9OoQlQq62iGD33uJ9Q4_FY4chLxK1tQp43bGKDDFHlM&fp=chrome&sni=dzen.ru&sid=c8c8022a&spx=%2F#vless

   TEST_URL=google.com
   ```

3. Run the checker:
   ```bash
   go run main.go
   ```

## Configuration

- `PROXY_LIST`: List of proxies to check (one per line after the first)
- `TEST_URL`: URL to test proxy connectivity (default: google.com)

### MTProto format

Use Telegram MTProto proxy links in this format:

```text
tg://proxy?server=tg.example.com&port=443&secret=eed598b8895c9b2b43d67d931cd5fed7ab79616e6465782e7275
```

Required query parameters:
- `server`: MTProto proxy hostname
- `secret`: hex-encoded MTProto secret

Optional query parameters:
- `port`: MTProto proxy port, defaults to `443`

### WEB proxy format

Use Telegram WEB proxy links in one of these formats:

```text
https://t.me/webproxy?server=<host>&secret=<secret>
tg://webproxy?server=<host>&secret=<secret>
```

Required query parameters:
- `server`: WEB proxy hostname (HTTPS on port `443` is implied)
- `secret`: proxy secret as plain hex (16 bytes, or 17 bytes with the `dd` prefix)

A deployment can serve the relay under a base path. In that case `server` contains
`host/path` (percent-encoded as `%2F` in the link) and `secret` is the marked
base64url form of the secret (byte `0x70` followed by the secret).

The check derives the bridge capability from the host and secret, requests the
hidden bridge page over HTTPS, and reports the proxy as healthy only if the relay
returns it instead of the public website. This also verifies the secret.

### VLESS format

Use VLESS proxy links in this format:

```text
vless://<uuid>@<host>:<port>?type=<type>&encryption=<encryption>&security=<security>&pbk=<public_key>&fp=<fingerprint>&sni=<sni>&sid=<short_id>&spx=<spoofed_host>#<name>
```

Required components:
- `uuid`: VLESS user ID (UUID format)
- `host`: VLESS proxy hostname
- `port`: VLESS proxy port (defaults to 443 if not specified)

Optional query parameters:
- `type`: Transport type (tcp, ws, grpc, etc.)
- `encryption`: Encryption method (none, etc.)
- `security`: Security layer (none, tls, reality)
- `pbk`: Public key for TLS/Reality
- `fp`: Fingerprint for TLS
- `sni`: Server name indication for TLS
- `sid`: Short ID for Reality
- `spx`: Spoofed host header
- `#name`: Optional name/remark for the proxy

## Output

The tool displays each proxy's status with either:
- ✓ HEALTHY - Latency: [time]
- ✗ FAILED - Error: [error message]
