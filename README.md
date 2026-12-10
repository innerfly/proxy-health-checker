# Proxy Checker

A lightweight Go tool to check the health and latency of HTTP, HTTPS, SOCKS5, MTProto, VLESS, and Telegram WEB proxies.

## Features

- Supports HTTP, HTTPS, SOCKS5, MTProto, VLESS, and Telegram WEB proxies
- Accepts both `tg://` and `https://t.me/...` Telegram share links
- Concurrent proxy testing with a configurable limit
- Configurable test URL
- Authentication support (username/password)
- Latency measurement

All Telegram links are parsed locally. The checker never contacts `t.me`; it
connects to the `server` from the link, so an ISP that blocks `t.me` does not
affect the checks.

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
   https://t.me/proxy?server=tg.example.com&port=443&secret=eed598b8895c9b2b43d67d931cd5fed7ab79616e6465782e7275
   https://t.me/socks?server=socks.example.com&port=1080&user=username&pass=password
   https://t.me/webproxy?server=webproxy.example.com&secret=ddd598b8895c9b2b43d67d931cd5fed7ab
   vless://07842c30-a056-4f60-a624-6a0d7ad5a4f2@vpn.example.com:443?type=tcp&encryption=none&security=reality&pbk=9OoQlQq62iGD33uJ9Q4_FY4chLxK1tQp43bGKDDFHlM&fp=chrome&sni=dzen.ru&sid=c8c8022a&spx=%2F#vless

   TEST_URL=google.com
   MAX_CONCURRENCY=10
   ```

3. Run the checker:
   ```bash
   go run main.go
   ```

## Configuration

- `PROXY_LIST`: List of proxies to check (one per line after the first)
- `TEST_URL`: URL to test proxy connectivity (default: google.com)
- `MAX_CONCURRENCY`: Maximum number of proxies checked at the same time
  (default: 10)

Variables already present in the process environment take precedence over the
values in `.env`, so `PROXY_LIST=... go run .` overrides the file.

Only `http`, `https`, `socks5`, `socks`, `socks5h`, `vless`, `tg`, and
`mtproto` URLs are accepted; any other scheme is reported as unsupported.

### MTProto format

Use Telegram MTProto proxy links in one of these formats:

```text
tg://proxy?server=tg.example.com&port=443&secret=<secret>
https://t.me/proxy?server=tg.example.com&port=443&secret=<secret>
https://telegram.me/proxy?server=tg.example.com&port=443&secret=<secret>
```

Required query parameters:
- `server`: MTProto proxy hostname
- `secret`: hex-encoded MTProto secret

Optional query parameters:
- `port`: MTProto proxy port, defaults to `443`

Accepted secrets follow Telegram Desktop's rules: 16 raw bytes (32 hex
characters), 17 bytes starting with `dd` (34 hex characters), or 21+ bytes
starting with `ee` (TLS emulation with an embedded domain). The base64url form
of the same secret is also accepted. A missing or malformed secret fails the
check before any connection is made.

The check verifies that the proxy port accepts TCP connections. It does not
speak the MTProto protocol, so a non-MTProto service listening on the port is
reported as healthy.

A direct `mtproto://host:port` URL is also accepted (port defaults to `443`),
although it is not a Telegram share link.

### SOCKS5 format

Use either a direct SOCKS5 URL or a Telegram share link:

```text
socks5://proxy.example.com:1080
socks5://username:password@proxy.example.com:1080
https://t.me/socks?server=proxy.example.com&port=1080&user=username&pass=password
tg://socks?server=proxy.example.com&port=1080
```

The check performs the SOCKS5 handshake, authenticates if credentials are
given, and requests a connection to `TEST_URL`.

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

The `server` value is validated like Telegram Desktop validates it:

- the host must be a fully qualified lowercase hostname (or an IP literal, which
  is accepted for local testing);
- an optional `https://` prefix is stripped; any other scheme is rejected;
- the optional base path must be one or more `/`-separated segments matching
  `[A-Za-z0-9][A-Za-z0-9_-]*`, at most 128 characters in total.

A `host:port` suffix is accepted for local testing even though real Telegram
links always imply port `443`.

The check derives the bridge capability from the host and secret, requests the
hidden bridge page over HTTPS, and reports the proxy as healthy only if the relay
returns it instead of the public website. This also verifies the secret. The
request goes directly to the relay and ignores `HTTP_PROXY` / `HTTPS_PROXY`.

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

Link validation checks the UUID format and, for `security=reality`, that `pbk`
is a 32-byte base64url key and `sid` is up to 8 bytes of hex.

The check then opens a TCP connection and, for `tls` and `reality`, performs a
TLS handshake for the configured SNI. Certificates are not verified. For
REALITY this is only a reachability check: the checker does not implement the
REALITY authentication exchange, so `pbk`/`sid` are not verified against the
server. A successful fallback TLS handshake does not prove that the VLESS
credentials work.

## Output

The tool displays each proxy's status with either:
- ✓ HEALTHY - Latency: [time]
- ✗ FAILED - Error: [error message]
