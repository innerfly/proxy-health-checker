package main

import (
	"bufio"
	"os"
	"strings"
)

// loadEnv reads KEY=VALUE pairs from filename. Values already present in the
// process environment are kept, so `PROXY_LIST=... go run .` overrides .env.
// Continuation lines after `KEY=` are joined with commas.
func loadEnv(filename string) error {
	file, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	var currentKey string
	var currentValue strings.Builder

	setCurrent := func() {
		if currentKey == "" {
			return
		}
		if _, exists := os.LookupEnv(currentKey); !exists {
			os.Setenv(currentKey, currentValue.String())
		}
	}

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Check if line starts a new KEY=VALUE entry
		if key, value, ok := strings.Cut(line, "="); ok && !strings.ContainsAny(strings.TrimSpace(key), ":/?&") {
			// Save previous key-value if exists
			setCurrent()

			// Parse new key-value
			currentKey = strings.TrimSpace(key)
			currentValue.Reset()
			currentValue.WriteString(strings.TrimSpace(value))
		} else {
			// Continuation line
			if currentKey != "" {
				if currentValue.Len() > 0 {
					currentValue.WriteString(",")
				}
				currentValue.WriteString(line)
			}
		}
	}

	// Save last key-value
	setCurrent()

	return scanner.Err()
}
