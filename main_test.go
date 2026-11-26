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
