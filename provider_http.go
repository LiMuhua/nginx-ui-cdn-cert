package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	// providerAPITimeout bounds one HTTP exchange with a CDN API.
	providerAPITimeout = 30 * time.Second
	// providerMaxResponseBytes bounds how much of a CDN API response is read.
	providerMaxResponseBytes = 4 << 20
	providerUserAgent        = "nginx-ui-cdn-cert/2.1.0"
)

var (
	errProviderResponseTooLarge = errors.New("CDN API response exceeded the size limit")
	errProviderUnreadable       = errors.New("CDN API returned an unreadable response")
)

// hexSHA256 returns the lowercase hex SHA-256 digest of data. Request signing
// hashes the exact bytes that are sent on the wire.
func hexSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// hmacSHA256 returns HMAC-SHA256(key, data) for the signing key schedules.
func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

// readAPIResponse reads a bounded CDN API response body. The caller keeps
// ownership of the response and never receives more than the size limit.
func readAPIResponse(resp *http.Response) ([]byte, error) {
	if resp == nil {
		return nil, errors.New("CDN API returned an empty HTTP response")
	}
	if resp.Body == nil {
		return nil, nil
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, providerMaxResponseBytes+1))
	if err != nil {
		return nil, errors.New("CDN API response could not be read")
	}
	if len(raw) > providerMaxResponseBytes {
		return nil, errProviderResponseTooLarge
	}
	return raw, nil
}

// safeRequestID keeps a server request id only when it has a short,
// identifier-safe shape. Request ids end up in logs and user messages, so a
// response that tries to smuggle a domain, credential or remote text through
// the id is replaced with an empty string. Only [A-Za-z0-9_-] is accepted; a
// dot or colon is rejected so the id can never look like a hostname or URL.
func safeRequestID(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 64 {
		return ""
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return ""
	}
	return value
}

// jsonScalarText renders a JSON string or number as text. Other shapes return
// an empty string so a remote object cannot add text to a message.
func jsonScalarText(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		return text
	}
	var number json.Number
	if err := json.Unmarshal(raw, &number); err == nil {
		return number.String()
	}
	return ""
}

// remoteFailureText builds the one-line, message-free text shared by the new
// providers for unclassified remote failures.
func remoteFailureText(label, code string, status int) string {
	var b strings.Builder
	b.WriteString(label)
	b.WriteString(" request failed")
	if safe := safeCode(code); safe != "" {
		b.WriteString(": " + safe)
	}
	if status != 0 {
		fmt.Fprintf(&b, " (HTTP %d)", status)
	}
	b.WriteString(". The remote message is omitted because it may contain sensitive values")
	return b.String()
}
