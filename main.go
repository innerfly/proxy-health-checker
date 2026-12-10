package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

func main() {
	if err := loadEnv(".env"); err != nil {
		fmt.Printf("Error loading .env file: %v\n", err)
		os.Exit(1)
	}

	proxyList := os.Getenv("PROXY_LIST")
	if proxyList == "" {
		fmt.Println("Error: PROXY_LIST environment variable is not set")
		os.Exit(1)
	}

	// Parse comma-separated proxy list
	proxies := []string{}
	for _, proxy := range strings.Split(proxyList, ",") {
		proxy = strings.TrimSpace(proxy)
		if proxy != "" {
			proxies = append(proxies, proxy)
		}
	}

	if len(proxies) == 0 {
		fmt.Println("Error: No proxies found in PROXY_LIST")
		os.Exit(1)
	}

	testURL := os.Getenv("TEST_URL")
	if testURL == "" {
		testURL = "http://www.google.com"
	}
	if !strings.HasPrefix(testURL, "http://") && !strings.HasPrefix(testURL, "https://") {
		testURL = "http://" + testURL
	}

	concurrency := 10
	if value := strings.TrimSpace(os.Getenv("MAX_CONCURRENCY")); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 {
			fmt.Printf("Warning: invalid MAX_CONCURRENCY %q, using %d\n", value, concurrency)
		} else {
			concurrency = parsed
		}
	}
	if concurrency > len(proxies) {
		concurrency = len(proxies)
	}

	timeout := 10 * time.Second

	fmt.Printf("Testing %d proxies against: %s (concurrency: %d)\n", len(proxies), testURL, concurrency)
	fmt.Println(strings.Repeat("-", 80))

	jobs := make(chan string)
	results := make(chan ProxyResult, len(proxies))

	var wg sync.WaitGroup
	wg.Add(concurrency)
	for i := 0; i < concurrency; i++ {
		go func() {
			defer wg.Done()
			for proxy := range jobs {
				results <- checkProxy(proxy, testURL, timeout)
			}
		}()
	}

	go func() {
		for _, proxy := range proxies {
			jobs <- proxy
		}
		close(jobs)
	}()

	go func() {
		wg.Wait()
		close(results)
	}()

	for result := range results {
		display := string([]rune(result.Proxy)[:min(180, len([]rune(result.Proxy)))])
		if result.Healthy {
			fmt.Printf("\033[32m✓\033[0m %s\n", display)
			fmt.Printf("  Latency: %v\n", result.Latency)
		} else {
			fmt.Printf("\033[31m✗\033[0m %s\n", display)
			fmt.Printf("  Error: %s\n", result.Error)
		}
	}
}
