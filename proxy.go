package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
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
		Proxy: http.ProxyURL(parsedProxy),
		DialContext: (&net.Dialer{
			Timeout: timeout,
		}).DialContext,
	}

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

	result.Healthy = resp.StatusCode == 200
	result.Latency = time.Since(start)
	if !result.Healthy {
		result.Error = fmt.Sprintf("status code: %d", resp.StatusCode)
	}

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

func checkMTProtoProxy(proxyURL string, timeout time.Duration) ProxyResult {
	start := time.Now()
	result := ProxyResult{Proxy: proxyURL}

	parsedProxy, err := url.Parse(proxyURL)
	if err != nil {
		result.Error = fmt.Sprintf("parse error: %v", err)
		return result
	}

	var host string
	port := "443"

	switch {
	case strings.HasPrefix(proxyURL, "tg://proxy"):
		query := parsedProxy.Query()
		host = query.Get("server")
		if host == "" {
			result.Error = "missing server in tg://proxy URL"
			return result
		}

		if queryPort := query.Get("port"); queryPort != "" {
			if _, err := strconv.Atoi(queryPort); err != nil {
				result.Error = "invalid port in tg://proxy URL"
				return result
			}
			port = queryPort
		}
	case strings.HasPrefix(proxyURL, "mtproto://"):
		host = parsedProxy.Hostname()
		port = parsedProxy.Port()
		if port == "" {
			port = "8443"
		}
	default:
		result.Error = "unsupported MTProto URL format"
		return result
	}

	address := net.JoinHostPort(host, port)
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

	security := parsedProxy.Query().Get("security")
	if security == "tls" || security == "reality" {
		sni := parsedProxy.Query().Get("sni")
		if sni == "" {
			sni = host
		}

		tlsConfig := &tls.Config{
			ServerName: sni,
		}

		if security == "reality" {
			tlsConfig.InsecureSkipVerify = false
		} else {
			tlsConfig.InsecureSkipVerify = true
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

	switch strings.ToLower(parsedProxy.Scheme) {
	case "tg":
		return strings.EqualFold(parsedProxy.Host, "webproxy")
	case "http", "https":
		switch strings.ToLower(parsedProxy.Hostname()) {
		case "t.me", "www.t.me", "telegram.me", "www.telegram.me":
			return strings.TrimSuffix(parsedProxy.Path, "/") == "/webproxy"
		}
	}

	return false
}

// parseWEBServer splits the "server" parameter of a WEB proxy link into the
// bridge hostname, the dial address and an optional base path.
func parseWEBServer(server string) (host string, address string, basePath string, err error) {
	server = strings.TrimSpace(server)
	if server == "" {
		return "", "", "", fmt.Errorf("missing server in WEB proxy URL")
	}

	hostPort, path, _ := strings.Cut(server, "/")
	hostPort = strings.TrimSpace(hostPort)
	if hostPort == "" {
		return "", "", "", fmt.Errorf("invalid server in WEB proxy URL")
	}

	if parsedHost, port, splitErr := net.SplitHostPort(hostPort); splitErr == nil {
		host = strings.ToLower(parsedHost)
		address = net.JoinHostPort(host, port)
	} else {
		host = strings.ToLower(hostPort)
		address = host
	}

	if host == "" {
		return "", "", "", fmt.Errorf("invalid server in WEB proxy URL")
	}

	return host, address, strings.Trim(path, "/"), nil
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
	return checkWEBProxyWithClient(proxyURL, timeout, &http.Client{Timeout: timeout})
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

	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		result.Error = fmt.Sprintf("read error: %v", err)
		return result
	}

	if resp.StatusCode != http.StatusOK {
		result.Error = fmt.Sprintf("status code: %d", resp.StatusCode)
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
	if isWEBProxyURL(proxyURL) {
		return checkWEBProxy(proxyURL, timeout)
	}
	if strings.HasPrefix(proxyURL, "socks5://") {
		return checkSOCKS5Proxy(proxyURL, testURL, timeout)
	} else if strings.HasPrefix(proxyURL, "vless://") {
		return checkVLESSProxy(proxyURL, timeout)
	} else if strings.HasPrefix(proxyURL, "mtproto://") || strings.HasPrefix(proxyURL, "tg://proxy") {
		return checkMTProtoProxy(proxyURL, timeout)
	}
	return checkHTTPProxy(proxyURL, testURL, timeout)
}
