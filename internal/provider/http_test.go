package provider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewHTTPDoerTransportSettings(t *testing.T) {
	client, ok := NewHTTPDoer().(*http.Client)
	if !ok {
		t.Fatalf("NewHTTPDoer returned %T, want *http.Client", NewHTTPDoer())
	}
	if client.Timeout != 0 {
		t.Fatalf("client has an overall timeout; per-call contexts must govern")
	}
	if client.CheckRedirect == nil {
		t.Fatalf("client follows redirects")
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport is %T, want *http.Transport", client.Transport)
	}
	if transport.Proxy == nil {
		t.Fatalf("transport does not use the environment proxy")
	}
	if transport.DialContext == nil {
		t.Fatalf("transport has no dial timeout")
	}
	if transport.TLSHandshakeTimeout != connectTimeout {
		t.Fatalf("TLS handshake timeout = %s, want %s", transport.TLSHandshakeTimeout, connectTimeout)
	}
	if transport.ResponseHeaderTimeout != APITimeout {
		t.Fatalf("response header timeout = %s, want %s", transport.ResponseHeaderTimeout, APITimeout)
	}
	if transport.MaxIdleConnsPerHost != idleConnsPerHost {
		t.Fatalf("MaxIdleConnsPerHost = %d", transport.MaxIdleConnsPerHost)
	}
	if APITimeout != 30*time.Second {
		t.Fatalf("per-request timeout = %s, want 30s", APITimeout)
	}
}

func TestHTTPDoerDoesNotFollowRedirects(t *testing.T) {
	var targetHits int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			atomic.AddInt32(&targetHits, 1)
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, "/target", http.StatusFound)
	}))
	defer server.Close()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL+"/start", nil)
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	resp, err := NewHTTPDoer().Do(req)
	if err != nil {
		t.Fatalf("Do returned %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want the unfollowed 302", resp.StatusCode)
	}
	if got := atomic.LoadInt32(&targetHits); got != 0 {
		t.Fatalf("redirect target was requested %d times", got)
	}
}

func TestSafeRequestIDRejectsHostAndURLShapes(t *testing.T) {
	cases := map[string]string{
		"abc-123_DEF":                          "abc-123_DEF",
		"123e4567-e89b-12d3-a456-426614174000": "123e4567-e89b-12d3-a456-426614174000",
		"cf-ray-8f2a1c3d4e5f-SIN":              "cf-ray-8f2a1c3d4e5f-SIN",
		"a.b:c":                                "",
		"cdn.example.com":                      "",
		"https://example.com":                  "",
		"a b":                                  "",
		"a\nb":                                 "",
		strings.Repeat("a", 64):                strings.Repeat("a", 64),
		strings.Repeat("a", 65):                "",
	}
	for value, want := range cases {
		if got := SafeRequestID(value); got != want {
			t.Errorf("SafeRequestID(%q) = %q, want %q", value, got, want)
		}
	}
}

func TestSafeCodeStripsControlCharactersAndMessageText(t *testing.T) {
	cases := map[string]string{
		" CDN.0020 ":              "CDN.0020",
		"Invalid\x00Domain.\n":    "InvalidDomain.",
		"reason: leaked text\r\n": "reasonleakedtext",
		"\x1b[31mE1001\x1b[0m":    "31mE10010m",
		strings.Repeat("A", 65):   strings.Repeat("A", 64),
	}
	for value, want := range cases {
		if got := SafeCode(value); got != want {
			t.Errorf("SafeCode(%q) = %q, want %q", value, got, want)
		}
	}
}
