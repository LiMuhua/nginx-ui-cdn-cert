package provider

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	// APITimeout bounds one HTTP exchange with a CDN API.
	APITimeout = 30 * time.Second
	// MaxResponseBytes bounds how much of a CDN API response is read.
	MaxResponseBytes = 4 << 20
	// UserAgent is the shared HTTP user agent for CDN API calls.
	UserAgent = "nginx-ui-cdn-cert/1.1.5"

	connectTimeout   = 10 * time.Second
	idleConnTimeout  = 90 * time.Second
	idleConnsPerHost = 2
	totalIdleConns   = 4
)

var (
	// ErrResponseTooLarge reports a CDN API response above MaxResponseBytes.
	ErrResponseTooLarge = errors.New("CDN API response exceeded the size limit")
	// ErrUnreadable reports a CDN API response that could not be parsed.
	ErrUnreadable = errors.New("CDN API returned an unreadable response")
)

// HTTPDoer is the seam tests use to exercise provider clients without a
// network.
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// NewHTTPDoer builds the shared HTTP client for one deploy operation: an
// environment proxy, bounded idle connections, per-call contexts, and no
// redirect following so signed bodies cannot be replayed to another host.
func NewHTTPDoer() HTTPDoer {
	dialer := &net.Dialer{Timeout: connectTimeout, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		MaxIdleConns:          totalIdleConns,
		MaxIdleConnsPerHost:   idleConnsPerHost,
		IdleConnTimeout:       idleConnTimeout,
		TLSHandshakeTimeout:   connectTimeout,
		ResponseHeaderTimeout: APITimeout,
		ExpectContinueTimeout: time.Second,
	}
	return &http.Client{
		Transport: transport,
		// A redirect could move the signed form, including the private key,
		// to another host. Treat 3xx as a failed RPC instead of following it.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// HexSHA256 returns the lowercase hex SHA-256 digest of data. Request signing
// hashes the exact bytes that are sent on the wire.
func HexSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// HMACSHA256 returns HMAC-SHA256(key, data) for the signing key schedules.
func HMACSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

// ReadAPIResponse reads a bounded CDN API response body. The caller keeps
// ownership of the response and never receives more than the size limit.
func ReadAPIResponse(resp *http.Response) ([]byte, error) {
	if resp == nil {
		return nil, errors.New("CDN API returned an empty HTTP response")
	}
	if resp.Body == nil {
		return nil, nil
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return nil, errors.New("CDN API response could not be read")
	}
	if len(raw) > MaxResponseBytes {
		return nil, ErrResponseTooLarge
	}
	return raw, nil
}

// SafeRequestID keeps a server request id only when it has a short,
// identifier-safe shape. Request ids end up in logs and user messages, so a
// response that tries to smuggle a domain, credential or remote text through
// the id is replaced with an empty string. Only [A-Za-z0-9_-] is accepted; a
// dot or colon is rejected so the id can never look like a hostname or URL.
func SafeRequestID(value string) string {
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

// JSONScalarText renders a JSON string or number as text. Other shapes return
// an empty string so a remote object cannot add text to a message.
func JSONScalarText(raw json.RawMessage) string {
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

// RemoteFailureText builds the one-line, message-free text shared by providers
// for unclassified remote failures.
func RemoteFailureText(label, code string, status int) string {
	var b strings.Builder
	b.WriteString(label)
	b.WriteString(" request failed")
	if safe := SafeCode(code); safe != "" {
		b.WriteString(": " + safe)
	}
	if status != 0 {
		fmt.Fprintf(&b, " (HTTP %d)", status)
	}
	b.WriteString(". The remote message is omitted because it may contain sensitive values")
	return b.String()
}

// SafeCode keeps only identifier characters from a remote error code, so a
// server cannot inject control characters, newlines or message text into a log
// line or user message. The result is capped at 64 characters.
func SafeCode(code string) string {
	var b strings.Builder
	b.Grow(len(code))
	for i := 0; i < len(code); i++ {
		c := code[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	code = b.String()
	if len(code) > 64 {
		code = code[:64]
	}
	return code
}

// ContainsAny reports whether s contains any of the parts. Providers use it
// for safe error-code classification only.
func ContainsAny(s string, parts ...string) bool {
	for _, part := range parts {
		if strings.Contains(s, part) {
			return true
		}
	}
	return false
}
