package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLoadEnv(t *testing.T) {
	content := `TEST_URL=google.com
PROXY_LIST=
http://proxy1
http://proxy2
OTHER_KEY=value`

	tmpFile, err := os.CreateTemp("", ".env")
	if err != nil {
		t.Fatalf("Failed to create temp file: %v", err)
	}
	defer os.Remove(tmpFile.Name())

	if _, err := tmpFile.WriteString(content); err != nil {
		t.Fatalf("Failed to write to temp file: %v", err)
	}
	tmpFile.Close()

	// Clear relevant env vars
	os.Unsetenv("TEST_URL")
	os.Unsetenv("PROXY_LIST")
	os.Unsetenv("OTHER_KEY")

	if err := loadEnv(tmpFile.Name()); err != nil {
		t.Fatalf("loadEnv failed: %v", err)
	}

	if os.Getenv("TEST_URL") != "google.com" {
		t.Errorf("Expected TEST_URL=google.com, got %s", os.Getenv("TEST_URL"))
	}
	if os.Getenv("PROXY_LIST") != "http://proxy1,http://proxy2" {
		t.Errorf("Expected PROXY_LIST=http://proxy1,http://proxy2, got %s", os.Getenv("PROXY_LIST"))
	}
	if os.Getenv("OTHER_KEY") != "value" {
		t.Errorf("Expected OTHER_KEY=value, got %s", os.Getenv("OTHER_KEY"))
	}
}

func TestCheckHTTPProxy(t *testing.T) {
	// Mock proxy server
	proxyServer := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "CONNECT" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	})

	proxy := net.ListenConfig{}
	ln, err := proxy.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to listen: %v", err)
	}
	defer ln.Close()

	go http.Serve(ln, proxyServer)

	proxyURL := "http://" + ln.Addr().String()
	testURL := "http://example.com"
	timeout := 2 * time.Second

	result := checkHTTPProxy(proxyURL, testURL, timeout)
	if !result.Healthy {
		t.Errorf("Expected healthy proxy, got error: %s", result.Error)
	}
}

func TestCheckVLESSProxy(t *testing.T) {
	timeout := 2 * time.Second

	// Test 1: Non-TLS VLESS proxy (TCP only)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to start mock server: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	vlessURL := fmt.Sprintf("vless://07842c30-a056-4f60-a624-6a0d7ad5a4f2@%s?type=tcp&encryption=none#test", ln.Addr().String())
	result := checkVLESSProxy(vlessURL, timeout)
	if !result.Healthy {
		t.Errorf("Expected healthy VLESS proxy (TCP), got error: %s", result.Error)
	}

	// Test 2: TLS VLESS proxy with mock TLS server
	tlsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to start TLS mock server: %v", err)
	}
	defer tlsLn.Close()

	go func() {
		cert, err := generateTestCert()
		if err != nil {
			return
		}
		server := &http.Server{
			Addr:    tlsLn.Addr().String(),
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
			TLSConfig: &tls.Config{
				Certificates: []tls.Certificate{cert},
			},
		}
		server.ServeTLS(tlsLn, "", "")
	}()

	tlsURL := fmt.Sprintf("vless://07842c30-a056-4f60-a624-6a0d7ad5a4f2@%s?type=tcp&encryption=none&security=tls&sni=localhost#test", tlsLn.Addr().String())
	result = checkVLESSProxy(tlsURL, timeout)
	if !result.Healthy {
		t.Errorf("Expected healthy VLESS proxy (TLS), got error: %s", result.Error)
	}

	// Test 3: Missing UUID
	invalidURL := "vless://@127.0.0.1:443?type=tcp#test"
	result = checkVLESSProxy(invalidURL, timeout)
	if result.Healthy || !strings.Contains(result.Error, "missing UUID") {
		t.Errorf("Expected UUID error, got: %+v", result)
	}

	// Test 4: Unreachable host (connection refused)
	unreachableURL := "vless://07842c30-a056-4f60-a624-6a0d7ad5a4f2@127.0.0.1:1?type=tcp#test"
	result = checkVLESSProxy(unreachableURL, timeout)
	if result.Healthy {
		t.Error("Expected unreachable proxy to be unhealthy")
	}
}

func TestCheckMTProtoProxy(t *testing.T) {
	timeout := 2 * time.Second

	// Test 1: Valid MTProto proxy (TCP reachable)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to start mock server: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	mtprotoURL := fmt.Sprintf("tg://proxy?server=127.0.0.1&port=%d&secret=eed598b8895c9b2b43d67d931cd5fed7", ln.Addr().(*net.TCPAddr).Port)
	result := checkMTProtoProxy(mtprotoURL, timeout)
	if !result.Healthy {
		t.Errorf("Expected healthy MTProto proxy, got error: %s", result.Error)
	}

	// Test 2: Unreachable host
	unreachableURL := "tg://proxy?server=127.0.0.1&port=1&secret=eed598b8895c9b2b43d67d931cd5fed7"
	result = checkMTProtoProxy(unreachableURL, timeout)
	if result.Healthy {
		t.Error("Expected unreachable proxy to be unhealthy")
	}
}

func TestIsWEBProxyURL(t *testing.T) {
	valid := []string{
		"https://t.me/webproxy?server=proxy.example.com&secret=000102030405060708090a0b0c0d0e0f",
		"http://t.me/webproxy?server=proxy.example.com&secret=000102030405060708090a0b0c0d0e0f",
		"https://telegram.me/webproxy?server=proxy.example.com&secret=000102030405060708090a0b0c0d0e0f",
		"tg://webproxy?server=proxy.example.com&secret=000102030405060708090a0b0c0d0e0f",
	}
	for _, proxyURL := range valid {
		if !isWEBProxyURL(proxyURL) {
			t.Errorf("Expected %q to be detected as a WEB proxy URL", proxyURL)
		}
	}

	invalid := []string{
		"https://t.me/proxy?server=proxy.example.com&port=443&secret=000102030405060708090a0b0c0d0e0f",
		"tg://proxy?server=proxy.example.com&port=443&secret=000102030405060708090a0b0c0d0e0f",
		"https://example.com/webproxy?server=proxy.example.com&secret=000102030405060708090a0b0c0d0e0f",
		"http://proxy.example.com:8080",
	}
	for _, proxyURL := range invalid {
		if isWEBProxyURL(proxyURL) {
			t.Errorf("Expected %q not to be detected as a WEB proxy URL", proxyURL)
		}
	}
}

func TestDeriveWEBBridge(t *testing.T) {
	secret, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	if err != nil {
		t.Fatalf("Failed to decode secret: %v", err)
	}
	paddedSecret := append([]byte{0xdd}, secret...)

	tests := []struct {
		host     string
		basePath string
		secret   []byte
		want     string
	}{
		{
			host:   "proxy.example.com",
			secret: secret,
			want:   "MHLEY5PmW1GWqJkSrlmJpvJUiLhBH_QKy6yKg8a0JPk",
		},
		{
			host:   "proxy.example.com",
			secret: paddedSecret,
			want:   "IpJrt3e7sKtzPyoXy6w-Zj6GGEvsvclN66JzQEfPYLA",
		},
		{
			host:     "proxy.example.com",
			basePath: "dobry-cola-super-app",
			secret:   secret,
			want:     "hHz99Xs93EN1j91G9gpNepXwGNNt5YdAFkEVk_LlqdQ",
		},
		{
			host:     "proxy.example.com",
			basePath: "dobry-cola-super-app",
			secret:   paddedSecret,
			want:     "TGUkZaevsavLbHvlNWipnRoYxgzZ51ioWvbxgGT3wHo",
		},
		{
			host:   "w3.innerfly.ru",
			secret: mustDecodeHex(t, "ddd598b8895c9b2b43d67d931cd5fed7ab"),
			want:   "4yKClV-_xqAPXKy9B_9-YwbZ2FOD3OuzskDoRAX9lwY",
		},
	}

	for _, tt := range tests {
		got := deriveWEBBridge(tt.host, tt.basePath, tt.secret)
		if got != tt.want {
			t.Errorf("deriveWEBBridge(%q, %q) = %q, want %q", tt.host, tt.basePath, got, tt.want)
		}
	}
}

func mustDecodeHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("Failed to decode %q: %v", value, err)
	}
	return decoded
}

func TestCheckWEBProxy(t *testing.T) {
	secretHex := "000102030405060708090a0b0c0d0e0f"
	secret := mustDecodeHex(t, secretHex)

	var gotBridge string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		expected := deriveWEBBridge("127.0.0.1", "", secret)
		if r.URL.Path != "/" || r.URL.Query().Get("bridge") != expected {
			io.WriteString(w, "<html><title>Public site</title></html>")
			return
		}
		gotBridge = r.URL.Query().Get("bridge")
		io.WriteString(w, "<script>fetch('/api/v1/session')</script>")
	}))
	defer server.Close()

	client := server.Client()
	client.Timeout = 2 * time.Second
	serverAddr := strings.TrimPrefix(server.URL, "https://")

	webProxyURL := fmt.Sprintf("https://t.me/webproxy?server=%s&secret=%s", url.QueryEscape(serverAddr), secretHex)
	result := checkWEBProxyWithClient(webProxyURL, 2*time.Second, client)
	if !result.Healthy {
		t.Errorf("Expected healthy WEB proxy, got error: %s", result.Error)
	}
	if gotBridge == "" {
		t.Error("Expected the checker to request the derived bridge capability")
	}

	// The optional https:// prefix on the server parameter must be stripped.
	prefixedURL := fmt.Sprintf("https://t.me/webproxy?server=%s&secret=%s", url.QueryEscape("https://"+serverAddr), secretHex)
	result = checkWEBProxyWithClient(prefixedURL, 2*time.Second, client)
	if !result.Healthy {
		t.Errorf("Expected healthy WEB proxy with https:// prefix, got error: %s", result.Error)
	}

	// An invalid secret makes the relay serve its public website, which must
	// not be mistaken for a working bridge.
	wrongSecretURL := fmt.Sprintf("https://t.me/webproxy?server=%s&secret=%s", url.QueryEscape(serverAddr), "ffffffffffffffffffffffffffffffff")
	result = checkWEBProxyWithClient(wrongSecretURL, 2*time.Second, client)
	if result.Healthy {
		t.Error("Expected WEB proxy with a wrong secret to be unhealthy")
	}
	if !strings.Contains(result.Error, "bridge page not found") {
		t.Errorf("Expected bridge page error, got: %s", result.Error)
	}
}

func TestCheckWEBProxyBasePath(t *testing.T) {
	secret := mustDecodeHex(t, "000102030405060708090a0b0c0d0e0f")
	markedSecret := base64.RawURLEncoding.EncodeToString(append([]byte{0x70}, secret...))

	var gotPath string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		expected := deriveWEBBridge("127.0.0.1", "base/path", secret)
		if r.URL.Path != "/base/path/" || r.URL.Query().Get("bridge") != expected {
			io.WriteString(w, "<html><title>Public site</title></html>")
			return
		}
		gotPath = r.URL.Path
		io.WriteString(w, "<script>fetch('/api/v1/session')</script>")
	}))
	defer server.Close()

	client := server.Client()
	client.Timeout = 2 * time.Second
	serverAddr := strings.TrimPrefix(server.URL, "https://")

	webProxyURL := fmt.Sprintf("https://t.me/webproxy?server=%s&secret=%s", url.QueryEscape(serverAddr+"/base/path"), markedSecret)
	result := checkWEBProxyWithClient(webProxyURL, 2*time.Second, client)
	if !result.Healthy {
		t.Errorf("Expected healthy base-path WEB proxy, got error: %s", result.Error)
	}
	if gotPath != "/base/path/" {
		t.Errorf("Expected bridge path /base/path/, got %q", gotPath)
	}

	// A base-path link must carry the marked secret.
	unmarkedURL := fmt.Sprintf("https://t.me/webproxy?server=%s&secret=%s", url.QueryEscape(serverAddr+"/base/path"), "000102030405060708090a0b0c0d0e0f")
	result = checkWEBProxyWithClient(unmarkedURL, 2*time.Second, client)
	if result.Healthy {
		t.Error("Expected unmarked base-path secret to be unhealthy")
	}
}

func TestCheckWEBProxyInvalidLinks(t *testing.T) {
	timeout := 2 * time.Second

	tests := []struct {
		proxyURL   string
		wantErrSub string
	}{
		{
			proxyURL:   "https://t.me/webproxy?secret=000102030405060708090a0b0c0d0e0f",
			wantErrSub: "missing server",
		},
		{
			proxyURL:   "https://t.me/webproxy?server=proxy.example.com",
			wantErrSub: "missing secret",
		},
		{
			proxyURL:   "https://t.me/webproxy?server=proxy.example.com&secret=zzzz",
			wantErrSub: "invalid WEB proxy secret",
		},
		{
			proxyURL:   "https://t.me/webproxy?server=http://proxy.example.com&secret=000102030405060708090a0b0c0d0e0f",
			wantErrSub: "only https is supported",
		},
		{
			proxyURL:   "https://t.me/webproxy?server=proxy.example.com/a//b&secret=000102030405060708090a0b0c0d0e0f",
			wantErrSub: "empty segment",
		},
		{
			proxyURL:   "https://t.me/webproxy?server=proxy.example.com:70000&secret=000102030405060708090a0b0c0d0e0f",
			wantErrSub: "invalid port",
		},
		{
			proxyURL:   "https://t.me/webproxy?server=localhost&secret=000102030405060708090a0b0c0d0e0f",
			wantErrSub: "fully qualified hostname",
		},
	}

	for _, tt := range tests {
		result := checkWEBProxy(tt.proxyURL, timeout)
		if result.Healthy {
			t.Errorf("Expected %q to be unhealthy", tt.proxyURL)
		}
		if !strings.Contains(result.Error, tt.wantErrSub) {
			t.Errorf("Expected error containing %q for %q, got %q", tt.wantErrSub, tt.proxyURL, result.Error)
		}
	}
}

func TestLoadEnvDoesNotOverride(t *testing.T) {
	t.Setenv("PHC_TEST_KEEP", "from-env")
	t.Setenv("PHC_TEST_FILE_ONLY", "")

	tmpFile := t.TempDir() + "/.env"
	content := "PHC_TEST_KEEP=from-file\nPHC_TEST_FILE_ONLY=from-file\n"
	if err := os.WriteFile(tmpFile, []byte(content), 0o600); err != nil {
		t.Fatalf("Failed to write temp env: %v", err)
	}

	// An empty value is still "present" and must not be replaced.
	os.Setenv("PHC_TEST_FILE_ONLY", "")
	defer os.Unsetenv("PHC_TEST_FILE_ONLY")

	if err := loadEnv(tmpFile); err != nil {
		t.Fatalf("loadEnv failed: %v", err)
	}
	if got := os.Getenv("PHC_TEST_KEEP"); got != "from-env" {
		t.Errorf("Expected environment value to win, got %q", got)
	}
	if got := os.Getenv("PHC_TEST_FILE_ONLY"); got != "" {
		t.Errorf("Expected empty environment value to win, got %q", got)
	}
}

func TestClassifyTelegramLink(t *testing.T) {
	tests := []struct {
		link string
		want telegramLinkKind
	}{
		{"https://t.me/proxy?server=example.com&secret=000102030405060708090a0b0c0d0e0f", telegramLinkMTProto},
		{"https://t.me/proxy/?server=example.com&secret=000102030405060708090a0b0c0d0e0f", telegramLinkMTProto},
		{"http://t.me/proxy?server=example.com&secret=000102030405060708090a0b0c0d0e0f", telegramLinkMTProto},
		{"https://telegram.me/proxy?server=example.com&secret=000102030405060708090a0b0c0d0e0f", telegramLinkMTProto},
		{"https://telegram.dog/proxy?server=example.com&secret=000102030405060708090a0b0c0d0e0f", telegramLinkMTProto},
		{"tg://proxy?server=example.com&secret=000102030405060708090a0b0c0d0e0f", telegramLinkMTProto},
		{"https://t.me/socks?server=example.com&port=1080", telegramLinkSOCKS},
		{"tg://socks?server=example.com&port=1080", telegramLinkSOCKS},
		{"https://t.me/webproxy?server=example.com&secret=000102030405060708090a0b0c0d0e0f", telegramLinkWEB},
		{"tg://webproxy?server=example.com&secret=000102030405060708090a0b0c0d0e0f", telegramLinkWEB},
		{"https://t.me/", telegramLinkNone},
		{"https://t.me/proxyx?server=example.com", telegramLinkNone},
		{"https://example.com/proxy?server=example.com", telegramLinkNone},
		{"https://t.me/joinchat/abc", telegramLinkNone},
		{"socks5://127.0.0.1:1080", telegramLinkNone},
	}

	for _, tt := range tests {
		parsed, err := url.Parse(tt.link)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", tt.link, err)
		}
		if got := classifyTelegramLink(parsed); got != tt.want {
			t.Errorf("classifyTelegramLink(%q) = %v, want %v", tt.link, got, tt.want)
		}
	}
}

func TestValidateMTProtoSecret(t *testing.T) {
	emulated := append([]byte{0xee}, make([]byte, 20)...)

	valid := []string{
		"000102030405060708090a0b0c0d0e0f",
		"DD" + strings.Repeat("00", 16),
		hex.EncodeToString(emulated),
		base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef")),
		base64.RawURLEncoding.EncodeToString(append([]byte{0xdd}, []byte("0123456789abcdef")...)),
	}
	for _, secret := range valid {
		if err := validateMTProtoSecret(secret); err != nil {
			t.Errorf("Expected secret %q to be valid, got: %v", secret, err)
		}
	}

	invalid := []string{
		"",
		"zz",
		"abc",
		strings.Repeat("00", 15),
		"aa" + strings.Repeat("00", 16),
		"ee" + strings.Repeat("00", 16),
		strings.Repeat("aa", 20),
	}
	for _, secret := range invalid {
		if err := validateMTProtoSecret(secret); err == nil {
			t.Errorf("Expected secret %q to be rejected", secret)
		}
	}
}

func TestParseWEBServer(t *testing.T) {
	valid := []struct {
		server   string
		host     string
		address  string
		basePath string
	}{
		{"w3.innerfly.ru", "w3.innerfly.ru", "w3.innerfly.ru", ""},
		{"W3.InnerFly.RU", "w3.innerfly.ru", "w3.innerfly.ru", ""},
		{"w3.innerfly.ru/base/path", "w3.innerfly.ru", "w3.innerfly.ru", "base/path"},
		{"w3.innerfly.ru/Base_Path-1/", "w3.innerfly.ru", "w3.innerfly.ru", "Base_Path-1"},
		{"https://w3.innerfly.ru/", "w3.innerfly.ru", "w3.innerfly.ru", ""},
		{"127.0.0.1:8443", "127.0.0.1", "127.0.0.1:8443", ""},
		{"[::1]:8443", "::1", "[::1]:8443", ""},
		{"w3.innerfly.ru//path", "w3.innerfly.ru", "w3.innerfly.ru", "path"},
	}

	for _, tt := range valid {
		host, address, basePath, err := parseWEBServer(tt.server)
		if err != nil {
			t.Errorf("parseWEBServer(%q) failed: %v", tt.server, err)
			continue
		}
		if host != tt.host || address != tt.address || basePath != tt.basePath {
			t.Errorf("parseWEBServer(%q) = (%q, %q, %q), want (%q, %q, %q)",
				tt.server, host, address, basePath, tt.host, tt.address, tt.basePath)
		}
	}

	invalid := []struct {
		server     string
		wantErrSub string
	}{
		{"", "missing server"},
		{"http://w3.innerfly.ru", "only https"},
		{"w3.innerfly.ru:0", "invalid port"},
		{"w3.innerfly.ru:70000", "invalid port"},
		{"w3.innerfly.ru/a//b", "empty segment"},
		{"w3.innerfly.ru/-bad", "starts with"},
		{"w3.innerfly.ru/dot.ted", "unexpected character"},
		{"localhost", "fully qualified hostname"},
		{"w3.innerfly.ru.", "trailing dot"},
		{"1.2.3", "IP address"},
	}

	for _, tt := range invalid {
		_, _, _, err := parseWEBServer(tt.server)
		if err == nil {
			t.Errorf("Expected parseWEBServer(%q) to fail", tt.server)
			continue
		}
		if !strings.Contains(err.Error(), tt.wantErrSub) {
			t.Errorf("parseWEBServer(%q) error = %q, want substring %q", tt.server, err, tt.wantErrSub)
		}
	}
}

func startMTProtoMock(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to start mock server: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	return ln
}

func TestCheckTelegramMTProtoLinks(t *testing.T) {
	ln := startMTProtoMock(t)
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	secret := "dd000102030405060708090a0b0c0d0e0f"
	links := []string{
		fmt.Sprintf("https://t.me/proxy?server=%s&port=%s&secret=%s", host, port, secret),
		fmt.Sprintf("tg://proxy?server=%s&port=%s&secret=%s", host, port, secret),
		fmt.Sprintf("https://telegram.me/proxy?server=%s&port=%s&secret=%s", host, port, secret),
	}
	for _, link := range links {
		result := checkProxy(link, "http://example.com", 2*time.Second)
		if !result.Healthy {
			t.Errorf("Expected %q to be healthy, got: %s", link, result.Error)
		}
		if result.Proxy != link {
			t.Errorf("Expected proxy %q to be preserved, got %q", link, result.Proxy)
		}
	}

	// t.me is only parsed: an invalid secret must fail locally.
	badSecretURL := fmt.Sprintf("https://t.me/proxy?server=%s&port=%s&secret=xyz", host, port)
	result := checkProxy(badSecretURL, "http://example.com", 2*time.Second)
	if result.Healthy || !strings.Contains(result.Error, "invalid MTProto secret") {
		t.Errorf("Expected invalid secret error, got: %+v", result)
	}

	missingServerURL := fmt.Sprintf("https://t.me/proxy?port=%s&secret=%s", port, secret)
	result = checkProxy(missingServerURL, "http://example.com", 2*time.Second)
	if result.Healthy || !strings.Contains(result.Error, "missing server") {
		t.Errorf("Expected missing server error, got: %+v", result)
	}

	badPortURL := fmt.Sprintf("https://t.me/proxy?server=%s&port=70000&secret=%s", host, secret)
	result = checkProxy(badPortURL, "http://example.com", 2*time.Second)
	if result.Healthy || !strings.Contains(result.Error, "invalid port") {
		t.Errorf("Expected invalid port error, got: %+v", result)
	}
}

func startSOCKSMock(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to start SOCKS mock: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSOCKSMock(conn)
		}
	}()
	return ln
}

func serveSOCKSMock(conn net.Conn) {
	defer conn.Close()

	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil || header[0] != 0x05 {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	request := make([]byte, 4)
	if _, err := io.ReadFull(conn, request); err != nil {
		return
	}
	switch request[3] {
	case 0x01:
		if _, err := io.ReadFull(conn, make([]byte, 4+2)); err != nil {
			return
		}
	case 0x03:
		length := make([]byte, 1)
		if _, err := io.ReadFull(conn, length); err != nil {
			return
		}
		if _, err := io.ReadFull(conn, make([]byte, int(length[0])+2)); err != nil {
			return
		}
	case 0x04:
		if _, err := io.ReadFull(conn, make([]byte, 16+2)); err != nil {
			return
		}
	default:
		return
	}

	// Success, bound address 0.0.0.0:0.
	conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}

func TestCheckTelegramSOCKSLinks(t *testing.T) {
	ln := startSOCKSMock(t)
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	links := []string{
		fmt.Sprintf("https://t.me/socks?server=%s&port=%s", host, port),
		fmt.Sprintf("tg://socks?server=%s&port=%s", host, port),
	}
	for _, link := range links {
		result := checkProxy(link, "http://example.com", 2*time.Second)
		if !result.Healthy {
			t.Errorf("Expected %q to be healthy, got: %s", link, result.Error)
		}
		if result.Proxy != link {
			t.Errorf("Expected proxy %q to be preserved, got %q", link, result.Proxy)
		}
	}

	missingPortURL := fmt.Sprintf("https://t.me/socks?server=%s", host)
	result := checkProxy(missingPortURL, "http://example.com", 2*time.Second)
	if result.Healthy || !strings.Contains(result.Error, "missing port") {
		t.Errorf("Expected missing port error, got: %+v", result)
	}
}

func TestCheckVLESSRealityProxy(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()

	address := strings.TrimPrefix(server.URL, "https://")
	uuid := "07842c30-a056-4f60-a624-6a0d7ad5a4f2"
	pbk := base64.RawURLEncoding.EncodeToString(make([]byte, 32))

	link := fmt.Sprintf("vless://%s@%s?encryption=none&security=reality&sni=localhost&pbk=%s&sid=ab&type=tcp", uuid, address, pbk)
	result := checkVLESSProxy(link, 2*time.Second)
	if !result.Healthy {
		t.Errorf("Expected REALITY proxy with a self-signed certificate to be healthy, got: %s", result.Error)
	}

	// The link itself must still be validated: a malformed pbk is rejected.
	badKeyLink := fmt.Sprintf("vless://%s@%s?encryption=none&security=reality&sni=localhost&pbk=short", uuid, address)
	result = checkVLESSProxy(badKeyLink, 2*time.Second)
	if result.Healthy || !strings.Contains(result.Error, "invalid pbk") {
		t.Errorf("Expected invalid pbk error, got: %+v", result)
	}

	badUUIDLink := fmt.Sprintf("vless://not-a-uuid@%s?encryption=none", address)
	result = checkVLESSProxy(badUUIDLink, 2*time.Second)
	if result.Healthy || !strings.Contains(result.Error, "invalid UUID") {
		t.Errorf("Expected invalid UUID error, got: %+v", result)
	}
}

func generateTestCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}

	return tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  priv,
	}, nil
}
