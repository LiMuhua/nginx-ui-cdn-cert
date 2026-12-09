package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestRPCSignatureMatchesOfficialVector checks the stdlib signer against a
// deterministic vector produced by the official SDK's
// openapiutil.GetRPCSignature (darabonba-openapi/v2 v2.2.6, POST,
// AccessKeySecret "testsecret"). The official SDK was used only to generate
// this constant and is not a test dependency.
func TestRPCSignatureMatchesOfficialVector(t *testing.T) {
	params := map[string]string{
		"Action":           "SetCdnDomainSSLCertificate",
		"Format":           "JSON",
		"Version":          "2018-05-10",
		"Timestamp":        "2026-12-09T02:03:04Z",
		"SignatureNonce":   "0123456789abcdef0123456789abcdef",
		"AccessKeyId":      "testid",
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureVersion": "1.0",
		"DomainName":       "cdn.example.com",
		"CertType":         "upload",
		"SSLProtocol":      "on",
		"SSLPub":           "-----BEGIN CERTIFICATE-----\nQUJD+/==\n-----END CERTIFICATE-----\n",
		"SSLPri":           "dummy-pem-body\n",
	}
	const want = "j1iliBptCyg+w8SEJcr/HkwcXSc="

	if got := rpcSignature(http.MethodPost, params, "testsecret"); got != want {
		t.Fatalf("signature mismatch\n got: %s\nwant: %s", got, want)
	}
}

func TestPercentEncodeRFC3986(t *testing.T) {
	cases := map[string]string{
		"a b":      "a%20b",
		"*":        "%2A",
		"~":        "~",
		"/":        "%2F",
		"+=":       "%2B%3D",
		"中文":       "%E4%B8%AD%E6%96%87",
		"A-z_0.9~": "A-z_0.9~",
	}
	for input, want := range cases {
		if got := percentEncode(input); got != want {
			t.Errorf("percentEncode(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestAliyunClientCallUsesFormBodyAndCommonParams(t *testing.T) {
	fake := &fakeCDN{}
	// A non-empty cert region must select the endpoint without becoming an
	// RPC action parameter.
	client := newAliyunClient("testid", "testsecret", regionInternational, fake)

	if _, err := client.setCdnDomainSSLCertificate(context.Background(),
		"cdn.example.com", "certificate-chain", "private-key"); err != nil {
		t.Fatalf("setCdnDomainSSLCertificate returned %v", err)
	}
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.calls))
	}
	call := fake.calls[0]
	if call.method != http.MethodPost {
		t.Fatalf("method = %q, want POST", call.method)
	}
	if call.url.RawQuery != "" {
		t.Fatalf("request parameters were placed in the URL query")
	}
	if got := call.url.Path; got != "/" {
		t.Fatalf("path = %q, want /", got)
	}
	if got := call.header.Get("Content-Type"); got != "application/x-www-form-urlencoded" {
		t.Fatalf("Content-Type = %q", got)
	}
	for key, want := range map[string]string{
		"Action":           "SetCdnDomainSSLCertificate",
		"Version":          aliyunAPIVersion,
		"Format":           "JSON",
		"AccessKeyId":      "testid",
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureVersion": "1.0",
		"DomainName":       "cdn.example.com",
		"CertType":         "upload",
		"SSLProtocol":      "on",
		"SSLPub":           "certificate-chain",
		"SSLPri":           "private-key",
	} {
		if got := call.form.Get(key); got != want {
			t.Fatalf("%s was not the expected parameter", key)
		}
	}
	for _, key := range []string{"SignatureNonce", "Timestamp", "Signature"} {
		if call.form.Get(key) == "" {
			t.Fatalf("%s was missing", key)
		}
	}
	if _, ok := call.form["CertRegion"]; ok {
		t.Fatalf("CertRegion must never be sent as an action parameter")
	}
	if _, ok := call.form["CertName"]; ok {
		t.Fatalf("CertName must be omitted")
	}
	if call.url.Host != endpointInternational {
		t.Fatalf("endpoint = %q, want the international endpoint selected by cert_region", call.url.Host)
	}
	if !call.getBodyNil {
		t.Fatalf("POST GetBody must be nil so net/http cannot replay the signed form")
	}
}

func TestNewHTTPDoerTransportSettings(t *testing.T) {
	client, ok := newHTTPDoer().(*http.Client)
	if !ok {
		t.Fatalf("newHTTPDoer returned %T, want *http.Client", newHTTPDoer())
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
	if transport.TLSHandshakeTimeout != aliyunConnectTimeout {
		t.Fatalf("TLS handshake timeout = %s, want %s", transport.TLSHandshakeTimeout, aliyunConnectTimeout)
	}
	if transport.ResponseHeaderTimeout != aliyunAPITimeout {
		t.Fatalf("response header timeout = %s, want %s", transport.ResponseHeaderTimeout, aliyunAPITimeout)
	}
	if transport.MaxIdleConnsPerHost != aliyunIdleConnsPerHost {
		t.Fatalf("MaxIdleConnsPerHost = %d", transport.MaxIdleConnsPerHost)
	}
	if aliyunAPITimeout != 30*time.Second {
		t.Fatalf("per-request timeout = %s, want 30s", aliyunAPITimeout)
	}
}

func TestAliyunClientCapsResponseBody(t *testing.T) {
	body := strings.Repeat("x", aliyunMaxResponseBytes+1)
	fake := &fakeCDN{responses: []*http.Response{{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}}}
	client := newAliyunClient("testid", "testsecret", regionDefault, fake)

	_, err := client.setCdnDomainSSLCertificate(context.Background(),
		"cdn.example.com", "certificate-chain", "private-key")
	if !errors.Is(err, errAliyunResponseTooLarge) {
		t.Fatalf("error = %v, want the size-limit error", err)
	}
}

func TestAliyunClientRejectsUnreadableSuccessResponse(t *testing.T) {
	fake := &fakeCDN{responses: []*http.Response{{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader("not-json")),
	}}}
	client := newAliyunClient("testid", "testsecret", regionDefault, fake)

	_, err := client.setCdnDomainSSLCertificate(context.Background(),
		"cdn.example.com", "certificate-chain", "private-key")
	if !errors.Is(err, errAliyunUnreadable) {
		t.Fatalf("error = %v, want the unreadable-response error", err)
	}
}

func TestAliyunClientParsesErrorEnvelopeWithoutRetainingMessage(t *testing.T) {
	const remoteMessage = "the remote message with cdn.example.com must not be retained"
	fake := &fakeCDN{responses: []*http.Response{
		errorResponse(http.StatusNotFound, "InvalidDomain.NotFound", remoteMessage, "request-error"),
	}}
	client := newAliyunClient("testid", "testsecret", regionDefault, fake)

	_, err := client.setCdnDomainSSLCertificate(context.Background(),
		"cdn.example.com", "certificate-chain", "private-key")
	var apiErr *aliyunAPIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %T, want *aliyunAPIError", err)
	}
	if apiErr.Code != "InvalidDomain.NotFound" {
		t.Fatalf("Code = %q", apiErr.Code)
	}
	if apiErr.HTTPStatus != http.StatusNotFound {
		t.Fatalf("HTTPStatus = %d", apiErr.HTTPStatus)
	}
	if apiErr.RequestID != "request-error" {
		t.Fatalf("RequestID was not retained")
	}
	if strings.Contains(err.Error(), remoteMessage) || strings.Contains(err.Error(), "cdn.example.com") {
		t.Fatalf("API error text retained the remote message")
	}
}

func TestAliyunClientDoesNotCallTwiceOnError(t *testing.T) {
	fake := &fakeCDN{errAt: map[int]error{1: errors.New("transport failed")}}
	client := newAliyunClient("testid", "testsecret", regionDefault, fake)

	if _, err := client.setCdnDomainSSLCertificate(context.Background(),
		"cdn.example.com", "certificate-chain", "private-key"); err == nil {
		t.Fatalf("setCdnDomainSSLCertificate returned no error")
	}
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1: the client must not retry", len(fake.calls))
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
	resp, err := newHTTPDoer().Do(req)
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
		if got := safeRequestID(value); got != want {
			t.Errorf("safeRequestID(%q) = %q, want %q", value, got, want)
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
		if got := safeCode(value); got != want {
			t.Errorf("safeCode(%q) = %q, want %q", value, got, want)
		}
	}
}
