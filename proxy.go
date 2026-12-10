package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type ProxyResult struct {
	Proxy   string
	Healthy bool
	Error   string
	Latency time.Duration
}

func checkHTTPProxy(proxyURL string, testURL string, timeout time.Duration) ProxyResult {
	start := time.Now()
	result := ProxyResult{Proxy: proxyURL}

	parsedProxy, err := url.Parse(proxyURL)
	if err != nil {
		result.Error = fmt.Sprintf("parse error: %v", err)
		return result
	}

	transport := &http.Transport{
		Proxy:               http.ProxyURL(parsedProxy),
		DialContext:         (&net.Dialer{Timeout: timeout}).DialContext,
		TLSHandshakeTimeout: timeout,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}

	resp, err := client.Get(testURL)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer resp.Body.Close()

	result.Latency = time.Since(start)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		result.Error = fmt.Sprintf("status code: %d", resp.StatusCode)
		return result
	}

	result.Healthy = true
	return result
}

func checkSOCKS5Proxy(proxyURL string, testURL string, timeout time.Duration) ProxyResult {
	start := time.Now()
	result := ProxyResult{Proxy: proxyURL}

	parsedProxy, err := url.Parse(proxyURL)
	if err != nil {
		result.Error = fmt.Sprintf("parse error: %v", err)
		return result
	}

	host := parsedProxy.Host
	if parsedProxy.Port() == "" {
		host = net.JoinHostPort(parsedProxy.Hostname(), "1080")
	}

	conn, err := net.DialTimeout("tcp", host, timeout)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(timeout))

	// SOCKS5 handshake
	var auth byte = 0x00
	username := parsedProxy.User.Username()
	password, _ := parsedProxy.User.Password()

	if username != "" {
		auth = 0x02
	}

	// Send greeting
	if _, err := conn.Write([]byte{0x05, 0x01, auth}); err != nil {
		result.Error = fmt.Sprintf("handshake error: %v", err)
		return result
	}

	// Read response
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		result.Error = fmt.Sprintf("handshake response error: %v", err)
		return result
	}

	if buf[0] != 0x05 {
		result.Error = "invalid SOCKS version"
		return result
	}

	// Username/password authentication
	if buf[1] == 0x02 {
		authReq := []byte{0x01}
		authReq = append(authReq, byte(len(username)))
		authReq = append(authReq, []byte(username)...)
		authReq = append(authReq, byte(len(password)))
		authReq = append(authReq, []byte(password)...)

		if _, err := conn.Write(authReq); err != nil {
			result.Error = fmt.Sprintf("auth error: %v", err)
			return result
		}

		authResp := make([]byte, 2)
		if _, err := io.ReadFull(conn, authResp); err != nil {
			result.Error = fmt.Sprintf("auth response error: %v", err)
			return result
		}

		if authResp[1] != 0x00 {
			result.Error = "authentication failed"
			return result
		}
	} else if buf[1] != 0x00 {
		result.Error = "unsupported authentication method"
		return result
	}

	// Connect to test destination
	connectReq := []byte{0x05, 0x01, 0x00, 0x03}
	// Parse domain from test URL
	parsedTestURL, err := url.Parse(testURL)
	if err != nil {
		result.Error = fmt.Sprintf("test URL parse error: %v", err)
		return result
	}
	domain := parsedTestURL.Hostname()
	port := parsedTestURL.Port()
	if port == "" {
		if parsedTestURL.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	connectReq = append(connectReq, byte(len(domain)))
	connectReq = append(connectReq, []byte(domain)...)
	// Convert port string to bytes
	var portBytes [2]byte
	portNum := 80
	if _, err := fmt.Sscanf(port, "%d", &portNum); err != nil {
		result.Error = fmt.Sprintf("invalid port: %v", err)
		return result
	}
	portBytes[0] = byte(portNum >> 8)
	portBytes[1] = byte(portNum & 0xFF)
	connectReq = append(connectReq, portBytes[:]...)

	if _, err := conn.Write(connectReq); err != nil {
		result.Error = fmt.Sprintf("connect error: %v", err)
		return result
	}

	connectResp := make([]byte, 4)
	if _, err := io.ReadFull(conn, connectResp); err != nil {
		result.Error = fmt.Sprintf("connect response error: %v", err)
		return result
	}

	if connectResp[1] != 0x00 {
		result.Error = fmt.Sprintf("connection failed, code: %d", connectResp[1])
		return result
	}

	result.Healthy = true
	result.Latency = time.Since(start)
	return result
}

// telegramLinkKind classifies Telegram share links. Both tg:// and
// https://t.me/... forms are supported. The t.me host is only parsed, never
// contacted: the checker always dials the server from the link parameters, so
// an ISP that blocks t.me does not affect the checks.
type telegramLinkKind int

const (
	telegramLinkNone telegramLinkKind = iota
	telegramLinkMTProto
	telegramLinkSOCKS
	telegramLinkWEB
)

func isTelegramHost(host string) bool {
	switch strings.ToLower(host) {
	case "t.me", "www.t.me",
		"telegram.me", "www.telegram.me",
		"telegram.dog", "www.telegram.dog":
		return true
	}
	return false
}

func classifyTelegramLink(parsed *url.URL) telegramLinkKind {
	if parsed == nil {
		return telegramLinkNone
	}
	switch strings.ToLower(parsed.Scheme) {
	case "tg":
		switch strings.ToLower(parsed.Host) {
		case "proxy":
			return telegramLinkMTProto
		case "socks":
			return telegramLinkSOCKS
		case "webproxy":
			return telegramLinkWEB
		}
	case "http", "https":
		if !isTelegramHost(parsed.Hostname()) {
			return telegramLinkNone
		}
		switch strings.TrimSuffix(parsed.Path, "/") {
		case "/proxy":
			return telegramLinkMTProto
		case "/socks":
			return telegramLinkSOCKS
		case "/webproxy":
			return telegramLinkWEB
		}
	}
	return telegramLinkNone
}

func validPort(port string) error {
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return fmt.Errorf("invalid port %q", port)
	}
	return nil
}

// dialAddress joins a host and port for dialing, adding IPv6 brackets and
// tolerating an already bracketed literal.
func dialAddress(host, port string) string {
	host = strings.TrimSpace(host)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	return net.JoinHostPort(host, port)
}

func isHexString(value string) bool {
	if value == "" {
		return false
	}
	for _, ch := range value {
		if !((ch >= '0' && ch <= '9') ||
			(ch >= 'a' && ch <= 'f') ||
			(ch >= 'A' && ch <= 'F')) {
			return false
		}
	}
	return true
}

func decodeBase64URL(value string) ([]byte, error) {
	value = strings.TrimRight(strings.TrimSpace(value), "=")
	return base64.RawURLEncoding.DecodeString(value)
}

// validateMTProtoSecret mirrors Telegram Desktop's MTProxy password rules:
// 16 raw bytes, 17 bytes starting with 0xdd, or 21+ bytes starting with 0xee
// (TLS emulation with an embedded domain). The secret may be hex or base64url.
func validateMTProtoSecret(secret string) error {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return errors.New("missing secret in MTProto proxy URL")
	}

	var decoded []byte
	if isHexString(secret) {
		value, err := hex.DecodeString(secret)
		if err != nil {
			return errors.New("invalid MTProto secret: malformed hex")
		}
		decoded = value
	} else {
		value, err := decodeBase64URL(secret)
		if err != nil {
			return errors.New("invalid MTProto secret: expected hex or base64url")
		}
		decoded = value
	}

	switch {
	case len(decoded) == 16:
		return nil
	case len(decoded) == 17 && decoded[0] == 0xdd:
		return nil
	case len(decoded) >= 21 && decoded[0] == 0xee:
		return nil
	case len(decoded) < 16:
		return fmt.Errorf("invalid MTProto secret length: %d bytes", len(decoded))
	default:
		return errors.New("unsupported MTProto secret type")
	}
}

func checkMTProtoProxy(proxyURL string, timeout time.Duration) ProxyResult {
	start := time.Now()
	result := ProxyResult{Proxy: proxyURL}

	parsedProxy, err := url.Parse(proxyURL)
	if err != nil {
		result.Error = fmt.Sprintf("parse error: %v", err)
		return result
	}

	var host, port, secret string
	switch strings.ToLower(parsedProxy.Scheme) {
	case "tg", "http", "https":
		query := parsedProxy.Query()
		host = strings.TrimSpace(query.Get("server"))
		port = strings.TrimSpace(query.Get("port"))
		secret = strings.TrimSpace(query.Get("secret"))
		if secret == "" {
			result.Error = "missing secret in MTProto proxy URL"
			return result
		}
		if err := validateMTProtoSecret(secret); err != nil {
			result.Error = err.Error()
			return result
		}
	case "mtproto":
		host = parsedProxy.Hostname()
		port = parsedProxy.Port()
		if secret = strings.TrimSpace(parsedProxy.Query().Get("secret")); secret != "" {
			if err := validateMTProtoSecret(secret); err != nil {
				result.Error = err.Error()
				return result
			}
		}
	default:
		result.Error = "unsupported MTProto URL format"
		return result
	}

	address, err := mtprotoAddress(host, port)
	if err != nil {
		result.Error = err.Error()
		return result
	}

	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	conn.Close()

	result.Healthy = true
	result.Latency = time.Since(start)
	return result
}

func mtprotoAddress(host, port string) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", errors.New("missing server in MTProto proxy URL")
	}
	if strings.ContainsAny(host, "/?#@ \t\r\n") {
		return "", fmt.Errorf("invalid server in MTProto proxy URL: %q", host)
	}
	if embeddedHost, embeddedPort, err := net.SplitHostPort(host); err == nil {
		if port == "" {
			port = embeddedPort
		}
		host = embeddedHost
	}
	if port == "" {
		port = "443"
	}
	if err := validPort(port); err != nil {
		return "", err
	}
	return dialAddress(host, port), nil
}

// checkTelegramSOCKSProxy handles Telegram's https://t.me/socks and
// tg://socks links, which carry the endpoint in query parameters.
func checkTelegramSOCKSProxy(proxyURL string, testURL string, timeout time.Duration) ProxyResult {
	parsedProxy, err := url.Parse(proxyURL)
	if err != nil {
		return ProxyResult{Proxy: proxyURL, Error: fmt.Sprintf("parse error: %v", err)}
	}

	query := parsedProxy.Query()
	host := strings.TrimSpace(query.Get("server"))
	port := strings.TrimSpace(query.Get("port"))
	if host == "" {
		return ProxyResult{Proxy: proxyURL, Error: "missing server in SOCKS proxy URL"}
	}
	if port == "" {
		return ProxyResult{Proxy: proxyURL, Error: "missing port in SOCKS proxy URL"}
	}
	if err := validPort(port); err != nil {
		return ProxyResult{Proxy: proxyURL, Error: err.Error()}
	}

	target := &url.URL{
		Scheme: "socks5",
		Host:   dialAddress(host, port),
	}
	username := query.Get("user")
	password := query.Get("pass")
	if username != "" {
		target.User = url.UserPassword(username, password)
	}

	result := checkSOCKS5Proxy(target.String(), testURL, timeout)
	result.Proxy = proxyURL
	return result
}

var vlessUUIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// validateVLESSLink validates the parts of a VLESS link that the checker can
// verify without speaking the VLESS protocol.
func validateVLESSLink(uuid string, query url.Values) error {
	if !vlessUUIDPattern.MatchString(uuid) {
		return fmt.Errorf("invalid UUID in VLESS URL: %q", uuid)
	}

	switch security := strings.ToLower(strings.TrimSpace(query.Get("security"))); security {
	case "", "none", "tls":
		return nil
	case "reality":
		pbk := strings.TrimSpace(query.Get("pbk"))
		if pbk == "" {
			return errors.New("missing pbk in REALITY VLESS URL")
		}
		key, err := decodeBase64URL(pbk)
		if err != nil || len(key) != 32 {
			return errors.New("invalid pbk in REALITY VLESS URL: expected 32-byte base64url key")
		}
		if sid := strings.TrimSpace(query.Get("sid")); sid != "" {
			if len(sid) > 16 || len(sid)%2 != 0 || !isHexString(sid) {
				return errors.New("invalid sid in REALITY VLESS URL: expected up to 8 bytes of hex")
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported security type in VLESS URL: %q", security)
	}
}

func checkVLESSProxy(proxyURL string, timeout time.Duration) ProxyResult {
	start := time.Now()
	result := ProxyResult{Proxy: proxyURL}

	parsedProxy, err := url.Parse(proxyURL)
	if err != nil {
		result.Error = fmt.Sprintf("parse error: %v", err)
		return result
	}

	uuid := parsedProxy.User.Username()
	if uuid == "" {
		result.Error = "missing UUID in VLESS URL"
		return result
	}

	if err := validateVLESSLink(uuid, parsedProxy.Query()); err != nil {
		result.Error = err.Error()
		return result
	}

	host := parsedProxy.Hostname()
	if host == "" {
		result.Error = "missing host in VLESS URL"
		return result
	}

	port := parsedProxy.Port()
	if port == "" {
		port = "443"
	}

	address := net.JoinHostPort(host, port)
	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer conn.Close()

	security := strings.ToLower(strings.TrimSpace(parsedProxy.Query().Get("security")))
	if security == "tls" || security == "reality" {
		sni := parsedProxy.Query().Get("sni")
		if sni == "" {
			sni = host
		}

		// Certificate verification is deliberately disabled. For TLS it would
		// reject self-signed deployments, and for REALITY it is meaningless:
		// without the REALITY exchange (uTLS + X25519 auth) the server falls
		// back to the spoofed site and presents that site's certificate. The
		// checker therefore only proves that the endpoint accepts a TLS
		// handshake for the configured SNI; it does not validate pbk/sid
		// against the server.
		tlsConfig := &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
		}

		tlsConn := tls.Client(conn, tlsConfig)
		tlsConn.SetDeadline(time.Now().Add(timeout))
		if err := tlsConn.Handshake(); err != nil {
			result.Error = fmt.Sprintf("TLS handshake error: %v", err)
			return result
		}
		tlsConn.Close()
	}

	result.Healthy = true
	result.Latency = time.Since(start)
	return result
}

// isWEBProxyURL reports whether the link is a Telegram WEB proxy link,
// for example https://t.me/webproxy?server=host&secret=... or tg://webproxy?...
func isWEBProxyURL(proxyURL string) bool {
	parsedProxy, err := url.Parse(proxyURL)
	if err != nil {
		return false
	}
	return classifyTelegramLink(parsedProxy) == telegramLinkWEB
}

// parseWEBServer splits the "server" parameter of a WEB proxy link into the
// bridge hostname, the dial address and an optional base path. The host is
// validated like Telegram Desktop does: a canonical lowercase hostname (or an
// IP literal, accepted for local testing), with an optional base path whose
// segments match [A-Za-z0-9][A-Za-z0-9_-]*. A "host:port" suffix is accepted
// for local testing even though Telegram links imply port 443.
func parseWEBServer(server string) (host string, address string, basePath string, err error) {
	server = strings.TrimSpace(server)
	if server == "" {
		return "", "", "", fmt.Errorf("missing server in WEB proxy URL")
	}

	if index := strings.Index(server, "://"); index >= 0 {
		if !strings.EqualFold(server[:index], "https") {
			return "", "", "", fmt.Errorf("invalid server in WEB proxy URL: only https is supported")
		}
		server = server[index+3:]
	}
	if server == "" {
		return "", "", "", fmt.Errorf("invalid server in WEB proxy URL")
	}

	hostPort, path, _ := strings.Cut(server, "/")
	hostPort = strings.TrimSpace(hostPort)

	path = strings.TrimPrefix(path, "/")
	path = strings.TrimSuffix(path, "/")
	if err := validateWEBBasePath(path); err != nil {
		return "", "", "", err
	}

	port := ""
	if splitHost, splitPort, splitErr := net.SplitHostPort(hostPort); splitErr == nil {
		hostPort = splitHost
		port = splitPort
		if err := validPort(port); err != nil {
			return "", "", "", err
		}
	}

	hostPort = strings.TrimPrefix(hostPort, "[")
	hostPort = strings.TrimSuffix(hostPort, "]")
	host, err = normalizeWEBHost(hostPort)
	if err != nil {
		return "", "", "", err
	}

	switch {
	case port != "":
		address = dialAddress(host, port)
	case strings.Contains(host, ":"):
		address = "[" + host + "]"
	default:
		address = host
	}

	return host, address, path, nil
}

func validateWEBBasePath(path string) error {
	if path == "" {
		return nil
	}
	if len(path) > 128 {
		return fmt.Errorf("invalid WEB proxy base path: more than 128 characters")
	}

	segmentStart := true
	for _, character := range path {
		switch {
		case character == '/':
			if segmentStart {
				return fmt.Errorf("invalid WEB proxy base path %q: empty segment", path)
			}
			segmentStart = true
		case (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9'):
			segmentStart = false
		case character == '-' || character == '_':
			if segmentStart {
				return fmt.Errorf("invalid WEB proxy base path %q: segment starts with %q", path, character)
			}
			segmentStart = false
		default:
			return fmt.Errorf("invalid WEB proxy base path %q: unexpected character %q", path, character)
		}
	}
	if segmentStart {
		return fmt.Errorf("invalid WEB proxy base path %q", path)
	}
	return nil
}

func normalizeWEBHost(value string) (string, error) {
	host := strings.TrimSpace(value)
	if host == "" {
		return "", fmt.Errorf("invalid server in WEB proxy URL")
	}
	if strings.ContainsAny(host, "/?#@ \t\r\n") {
		return "", fmt.Errorf("invalid server in WEB proxy URL: %q", value)
	}

	host = strings.ToLower(host)
	if strings.HasSuffix(host, ".") {
		return "", fmt.Errorf("invalid server in WEB proxy URL: trailing dot")
	}

	// IP literals are not produced by Telegram links, but accept them so that
	// a relay can be checked locally. This also covers IPv6 literals whose
	// colons would otherwise be rejected below.
	if net.ParseIP(host) != nil {
		return host, nil
	}

	if len(host) > 253 || !strings.Contains(host, ".") {
		return "", fmt.Errorf("invalid server in WEB proxy URL: %q is not a fully qualified hostname", value)
	}

	labels := strings.Split(host, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("invalid server in WEB proxy URL: bad label in %q", value)
		}
		for index, character := range label {
			letter := (character >= 'a' && character <= 'z') ||
				(character >= 'A' && character <= 'Z')
			digit := character >= '0' && character <= '9'
			if !letter && !digit && character != '-' {
				return "", fmt.Errorf("invalid server in WEB proxy URL: unexpected character %q", character)
			}
			if character == '-' && (index == 0 || index == len(label)-1) {
				return "", fmt.Errorf("invalid server in WEB proxy URL: label starts or ends with '-'")
			}
		}
	}

	if isNumericLabel(labels[len(labels)-1]) {
		return "", fmt.Errorf("invalid server in WEB proxy URL: %q is an IP address", value)
	}

	return host, nil
}

func isNumericLabel(label string) bool {
	if label == "" {
		return false
	}
	hex := strings.HasPrefix(label, "0x") || strings.HasPrefix(label, "0X")
	digits := label
	if hex {
		if len(label) == 2 {
			return false
		}
		digits = label[2:]
	}
	for _, character := range digits {
		decimal := character >= '0' && character <= '9'
		alpha := (character >= 'a' && character <= 'f') ||
			(character >= 'A' && character <= 'F')
		if !decimal && !(hex && alpha) {
			return false
		}
	}
	return true
}

// decodeWEBSecret decodes the secret from a WEB proxy link. Root deployments
// carry plain hex (16 bytes, or 17 with the dd padding prefix). Base-path
// deployments carry base64url of the byte 0x70 followed by the secret.
func decodeWEBSecret(secret string, hasBasePath bool) ([]byte, error) {
	secret = strings.TrimSpace(secret)

	if len(secret) == 32 || len(secret) == 34 {
		if decoded, err := hex.DecodeString(secret); err == nil {
			if hasBasePath {
				return nil, fmt.Errorf("invalid WEB proxy secret: base-path link must use a marked secret")
			}
			if len(decoded) == 16 || (len(decoded) == 17 && decoded[0] == 0xdd) {
				return decoded, nil
			}
			return nil, fmt.Errorf("invalid WEB proxy secret length: %d bytes", len(decoded))
		}
	}

	for _, encoding := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding} {
		decoded, err := encoding.DecodeString(secret)
		if err != nil {
			continue
		}

		if len(decoded) >= 17 && decoded[0] == 0x70 {
			decoded = decoded[1:]
		} else if hasBasePath {
			return nil, fmt.Errorf("invalid WEB proxy secret: missing 0x70 marker")
		}

		if len(decoded) == 16 || (len(decoded) == 17 && decoded[0] == 0xdd) {
			return decoded, nil
		}
	}

	return nil, fmt.Errorf("invalid WEB proxy secret")
}

// deriveWEBBridge computes the bridge capability that selects the hidden
// bridge page instead of the public website.
func deriveWEBBridge(host string, basePath string, secret []byte) string {
	context := "tdesktop-web-proxy-bridge-v1\n" + host
	if basePath != "" {
		context = "tdesktop-web-proxy-bridge-v2\n" + host + "\n" + basePath
	}

	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(context))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func checkWEBProxy(proxyURL string, timeout time.Duration) ProxyResult {
	// Do not inherit HTTPS_PROXY / HTTP_PROXY from the environment: the relay
	// must be reached directly, like every other check in this tool.
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: timeout}).DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport, Timeout: timeout}
	return checkWEBProxyWithClient(proxyURL, timeout, client)
}

func checkWEBProxyWithClient(proxyURL string, timeout time.Duration, client *http.Client) ProxyResult {
	start := time.Now()
	result := ProxyResult{Proxy: proxyURL}

	parsedProxy, err := url.Parse(proxyURL)
	if err != nil {
		result.Error = fmt.Sprintf("parse error: %v", err)
		return result
	}

	query := parsedProxy.Query()
	server := query.Get("server")
	secret := query.Get("secret")

	if server == "" {
		result.Error = "missing server in WEB proxy URL"
		return result
	}
	if secret == "" {
		result.Error = "missing secret in WEB proxy URL"
		return result
	}

	host, address, basePath, err := parseWEBServer(server)
	if err != nil {
		result.Error = err.Error()
		return result
	}

	secretBytes, err := decodeWEBSecret(secret, basePath != "")
	if err != nil {
		result.Error = err.Error()
		return result
	}

	bridge := deriveWEBBridge(host, basePath, secretBytes)
	bridgePath := "/"
	if basePath != "" {
		bridgePath = "/" + basePath + "/"
	}
	bridgeURL := "https://" + address + bridgePath + "?bridge=" + url.QueryEscape(bridge)

	resp, err := client.Get(bridgeURL)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		result.Error = fmt.Sprintf("status code: %d", resp.StatusCode)
		return result
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		result.Error = fmt.Sprintf("read error: %v", err)
		return result
	}

	// An invalid secret is not an error on the relay: it silently serves the
	// public website. The bridge page always talks to the carrier endpoint.
	if !bytes.Contains(body, []byte("/api/v1/session")) {
		result.Error = "bridge page not found (invalid secret?)"
		return result
	}

	result.Healthy = true
	result.Latency = time.Since(start)
	return result
}

func checkProxy(proxyURL string, testURL string, timeout time.Duration) ProxyResult {
	trimmed := strings.TrimSpace(proxyURL)
	if trimmed == "" {
		return ProxyResult{Proxy: proxyURL, Error: "empty proxy URL"}
	}

	parsedProxy, err := url.Parse(trimmed)
	if err != nil {
		return ProxyResult{Proxy: proxyURL, Error: fmt.Sprintf("parse error: %v", err)}
	}

	switch classifyTelegramLink(parsedProxy) {
	case telegramLinkWEB:
		return checkWEBProxy(trimmed, timeout)
	case telegramLinkMTProto:
		return checkMTProtoProxy(trimmed, timeout)
	case telegramLinkSOCKS:
		return checkTelegramSOCKSProxy(trimmed, testURL, timeout)
	}

	switch strings.ToLower(parsedProxy.Scheme) {
	case "socks5", "socks5h", "socks":
		return checkSOCKS5Proxy(trimmed, testURL, timeout)
	case "vless":
		return checkVLESSProxy(trimmed, timeout)
	case "mtproto":
		return checkMTProtoProxy(trimmed, timeout)
	case "http", "https":
		return checkHTTPProxy(trimmed, testURL, timeout)
	default:
		return ProxyResult{Proxy: proxyURL, Error: fmt.Sprintf("unsupported proxy scheme: %q", parsedProxy.Scheme)}
	}
}
