package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nginxui/plugin-sdk-go/protocol"
)

var (
	_ provider       = (*baiduProvider)(nil)
	_ providerConfig = baiduConfig{}
)

const (
	baiduTestAccessKeyID     = "testid"
	baiduTestSecretAccessKey = "testsecret"
)

func baiduValues() map[string]string {
	return map[string]string{
		fieldAccessKeyID:          baiduTestAccessKeyID,
		fieldBaiduSecretAccessKey: baiduTestSecretAccessKey,
		fieldCDNDomain:            "cdn.example.com",
	}
}

// baiduCertificateListResponse is the real GET /v2/{domain}/certificates
// shape: one CertificateDetail object at the top level, not a "certificates"
// array and not a "certificate" wrapper.
func baiduCertificateListResponse(requestID string, count int) *http.Response {
	body := map[string]any{"requestId": requestID}
	if count > 0 {
		body["certId"] = "remote-cert-id"
		body["certName"] = "remote-cert-name"
		body["status"] = "online"
	}
	return jsonResponse(http.StatusOK, body)
}

func baiduErrorResponse(status int, code, requestID string) *http.Response {
	return jsonResponse(status, map[string]any{
		"requestId": requestID,
		"code":      code,
		"message":   "remote-marker with testsecret for cdn.example.com that must never be returned",
	})
}

// TestBaiduBCESignatureMatchesFixedVector pins the BCE-HMAC-SHA256 signer to
// a fixed timestamp and path. The expected signature is a hard-coded
// constant for AccessKey ID "testid" and Secret Access Key "testsecret"; any
// change to canonicalization breaks this test.
func TestBaiduBCESignatureMatchesFixedVector(t *testing.T) {
	const timestamp = "2026-01-02T03:04:05Z"
	const path = "/v2/cdn.example.com/certificates"

	wantCanonical := "PUT\n/v2/cdn.example.com/certificates\n\n" +
		"content-type:application%2Fjson\n" +
		"host:cdn.baidubce.com\n" +
		"x-bce-date:2026-01-02T03%3A04%3A05Z\n"
	if got := baiduCanonicalRequest(http.MethodPut, path, timestamp); got != wantCanonical {
		t.Fatalf("canonical request mismatch\n got: %q\nwant: %q", got, wantCanonical)
	}

	const wantSignature = "6f93189c033c91cd9204a7a2697ce105d6aaeeba226211938dcc453b411c7547"
	want := "bce-auth-v1/" + baiduTestAccessKeyID + "/" + timestamp + "/1800/" +
		"content-type;host;x-bce-date/" + wantSignature
	if got := baiduAuthorization(baiduTestAccessKeyID, baiduTestSecretAccessKey, timestamp, http.MethodPut, path); got != want {
		t.Fatalf("authorization mismatch\n got: %s\nwant: %s", got, want)
	}
}

func TestBaiduDryRunListsCertificates(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := baiduValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		baiduCertificateListResponse("req-dry", 1),
	}}
	handler := handlerForProvider(&baiduProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(baiduTargetKind, values, cert, true))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.calls))
	}
	call := fake.calls[0]
	if call.method != http.MethodGet {
		t.Fatalf("method = %q, want GET", call.method)
	}
	if call.url.Path != "/v2/cdn.example.com/certificates" || call.url.RawQuery != "" {
		t.Fatalf("unexpected request URL path or query")
	}
	if call.host != baiduEndpointHost {
		t.Fatalf("Host = %q", call.host)
	}
	if got := call.header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}
	if _, err := parseBaiduTimestamp(call.header.Get("X-Bce-Date")); err != nil {
		t.Fatalf("X-Bce-Date does not use the ISO8601 UTC layout: %v", err)
	}
	if !strings.HasPrefix(call.header.Get("Authorization"), "bce-auth-v1/"+baiduTestAccessKeyID+"/") {
		t.Fatalf("Authorization does not use bce-auth-v1")
	}
	if len(call.body) != 0 {
		t.Fatalf("dry run sent a body")
	}

	for _, want := range []string{"Dry run", "Baidu AI Cloud CDN", "req-dry", "1 CDN domain",
		"certificate configured", "No changes were made",
		cert.leaf.NotAfter.UTC().Format("2006-01-02T15:04:05Z")} {
		if !strings.Contains(message, want) {
			t.Fatalf("dry run message does not contain the required token")
		}
	}
	if strings.Contains(message, values[fieldCDNDomain]) {
		t.Fatalf("dry run message contains the configured CDN domain")
	}
	assertNoSecrets(t, message,
		baiduTestAccessKeyID, baiduTestSecretAccessKey, values[fieldCDNDomain],
		"cdn.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

// TestBaiduDryRunNoCertificate404IsSuccess covers the first deploy on a fresh
// domain: Baidu returns 404 with a certificate-not-found code, which must not
// be mistaken for a missing CDN domain.
func TestBaiduDryRunNoCertificate404IsSuccess(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := baiduValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		baiduErrorResponse(http.StatusNotFound, "NoSuchCertificate", "req-nocert"),
	}}
	handler := handlerForProvider(&baiduProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(baiduTargetKind, values, cert, true))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.calls))
	}
	for _, want := range []string{"Dry run", "no certificate", "req-nocert", "No changes were made"} {
		if !strings.Contains(message, want) {
			t.Fatalf("dry run message does not contain the required token")
		}
	}
	if strings.Contains(message, "remote-marker") || strings.Contains(message, values[fieldCDNDomain]) {
		t.Fatalf("dry run message leaked remote text or the configured domain")
	}
	assertNoSecrets(t, message,
		baiduTestAccessKeyID, baiduTestSecretAccessKey, values[fieldCDNDomain],
		"cdn.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func parseBaiduTimestamp(value string) (string, error) {
	if value == "" {
		return "", errors.New("empty timestamp")
	}
	parsed, err := time.Parse(baiduDateLayout, value)
	if err != nil {
		return "", err
	}
	return parsed.UTC().Format(baiduDateLayout), nil
}

func TestBaiduPushUpsertsCertificate(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := baiduValues()
	response := jsonResponse(http.StatusOK, map[string]any{"certId": "cert-1"})
	response.Header.Set("X-Bce-Request-Id", "req-push-header")
	fake := &fakeJSONCDN{responses: []*http.Response{response}}
	handler := handlerForProvider(&baiduProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(baiduTargetKind, values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.calls))
	}
	call := fake.calls[0]
	if call.method != http.MethodPut {
		t.Fatalf("method = %q, want PUT", call.method)
	}
	if call.url.Path != "/v2/cdn.example.com/certificates" || call.url.RawQuery != "" {
		t.Fatalf("unexpected request URL path or query")
	}
	if call.host != baiduEndpointHost {
		t.Fatalf("Host = %q", call.host)
	}

	var body struct {
		HTTPSEnable string `json:"httpsEnable"`
		Certificate struct {
			CertName        string `json:"certName"`
			CertServerData  string `json:"certServerData"`
			CertPrivateData string `json:"certPrivateData"`
			CertLinkData    string `json:"certLinkData"`
		} `json:"certificate"`
	}
	if err := json.Unmarshal(call.body, &body); err != nil {
		t.Fatalf("upsert body is not valid JSON: %v", err)
	}
	if body.HTTPSEnable != "ON" {
		t.Fatalf("httpsEnable = %q, want ON", body.HTTPSEnable)
	}
	if body.Certificate.CertServerData != cert.certPEM {
		t.Fatalf("certServerData does not match the leaf certificate")
	}
	if body.Certificate.CertPrivateData != cert.keyPEM {
		t.Fatalf("certPrivateData does not match the private key")
	}
	if body.Certificate.CertLinkData != cert.chainPEM {
		t.Fatalf("certLinkData does not match the intermediate chain")
	}
	wantName := baiduCertName(cert.certPEM)
	if body.Certificate.CertName != wantName {
		t.Fatalf("certName is not deterministic from the leaf")
	}
	if len(wantName) > 64 || !strings.HasPrefix(wantName, "nginx-ui-") {
		t.Fatalf("certName is not a valid length-limited nginx-ui name")
	}
	if body.Certificate.CertName != baiduCertName(cert.certPEM) {
		t.Fatalf("certName is not stable across calls")
	}

	for _, want := range []string{"req-push-header", "1 CDN domain",
		cert.leaf.NotAfter.UTC().Format("2006-01-02T15:04:05Z")} {
		if !strings.Contains(message, want) {
			t.Fatalf("success message does not contain the required token")
		}
	}
	if strings.Contains(message, values[fieldCDNDomain]) {
		t.Fatalf("success message contains the configured CDN domain")
	}
	assertNoSecrets(t, message,
		baiduTestAccessKeyID, baiduTestSecretAccessKey, values[fieldCDNDomain],
		"cdn.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestBaiduDryRunMissingDomainIsEntryFailure(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := baiduValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	fake := &fakeJSONCDN{responses: []*http.Response{
		baiduErrorResponse(http.StatusNotFound, "NoSuchDomain", "req-missing"),
	}}
	handler := handlerForProvider(&baiduProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(baiduTargetKind, values, cert, true))
	assertInvalidConfigError(t, err, fieldCDNDomain)
	if !strings.Contains(err.Error(), "entry 1 of 3") {
		t.Fatalf("error does not identify the failing entry")
	}
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1 and no calls for later domains", len(fake.calls))
	}
	if strings.Contains(err.Error(), "remote-marker") || strings.Contains(err.Error(), "a.example.com") {
		t.Fatalf("error leaked remote text or a domain")
	}
	assertNoSecrets(t, err.Error(), "a.example.com", "b.example.com", "c.example.com",
		baiduTestAccessKeyID, baiduTestSecretAccessKey, cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestBaiduMapsErrors(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := baiduValues()

	cases := []struct {
		name      string
		status    int
		code      string
		wantCode  int
		wantField string
		annotated bool
	}{
		{name: "invalid access key", status: 400, code: "InvalidAccessKeyId", wantCode: protocol.CodeInvalidConfig, wantField: fieldAccessKeyID},
		{name: "signature mismatch", status: 403, code: "SignatureDoesNotMatch", wantCode: protocol.CodeInvalidConfig, wantField: fieldBaiduSecretAccessKey},
		{name: "access denied", status: 403, code: "AccessDenied", wantCode: protocol.CodeInvalidConfig, wantField: fieldAccessKeyID},
		{name: "domain not exist", status: 400, code: "DomainNotExist", wantCode: protocol.CodeInvalidConfig, wantField: fieldCDNDomain, annotated: true},
		{name: "no such domain", status: 404, code: "NoSuchDomain", wantCode: protocol.CodeInvalidConfig, wantField: fieldCDNDomain, annotated: true},
		{name: "invalid certificate", status: 400, code: "InvalidCertificate", wantCode: protocol.CodeInvalidParams},
		{name: "unauthorized without code", status: 401, wantCode: protocol.CodeInvalidConfig, wantField: fieldAccessKeyID},
		{name: "unknown 404 code", status: 404, code: "SomethingElse", wantCode: protocol.CodeInternalError},
		{name: "no-code 404", status: 404, wantCode: protocol.CodeInternalError},
		{name: "server error", status: 500, code: "InternalError", wantCode: protocol.CodeInternalError},
		{name: "unknown client", status: 422, code: "SomethingElse", wantCode: protocol.CodeInternalError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeJSONCDN{responses: []*http.Response{
				baiduErrorResponse(tc.status, tc.code, "req-error"),
			}}
			handler := handlerForProvider(&baiduProvider{newDoer: func() httpDoer { return fake }})
			_, err := handler.Push(context.Background(), deployRequestForKind(baiduTargetKind, values, cert, false))
			if tc.wantCode == protocol.CodeInvalidConfig {
				assertInvalidConfigError(t, err, tc.wantField)
			} else {
				assertRPCErrorCode(t, err, tc.wantCode)
			}
			if strings.Contains(err.Error(), "entry ") != tc.annotated {
				t.Fatalf("domain entry annotation = %t, want %t", !tc.annotated, tc.annotated)
			}
			if strings.Contains(err.Error(), "remote-marker") || strings.Contains(err.Error(), values[fieldCDNDomain]) {
				t.Fatalf("error leaked remote text or the domain")
			}
			assertNoSecrets(t, err.Error(), baiduTestAccessKeyID, baiduTestSecretAccessKey,
				values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
		})
	}
}

func TestBaiduTransportErrorIsInternalAndRedacted(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := baiduValues()
	fake := &fakeJSONCDN{errAt: map[int]error{
		1: errors.New("dial tcp for cdn.example.com with " + baiduTestSecretAccessKey + " failed"),
	}}
	handler := handlerForProvider(&baiduProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(baiduTargetKind, values, cert, false))
	assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if strings.Contains(err.Error(), "dial tcp") || strings.Contains(err.Error(), values[fieldCDNDomain]) {
		t.Fatalf("internal error leaked transport details")
	}
	assertNoSecrets(t, err.Error(), baiduTestAccessKeyID, baiduTestSecretAccessKey,
		values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestBaiduResponseTooLargeIsInternal(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := baiduValues()
	body := strings.Repeat("x", providerMaxResponseBytes+1)
	fake := &fakeJSONCDN{responses: []*http.Response{{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}}}
	handler := handlerForProvider(&baiduProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(baiduTargetKind, values, cert, false))
	rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
	assertNoSecrets(t, rpcErr.Message, baiduTestAccessKeyID, baiduTestSecretAccessKey,
		values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestBaiduConfigValidation(t *testing.T) {
	cases := []struct {
		name   string
		values map[string]string
		field  string
	}{
		{
			name: "missing access key id",
			values: map[string]string{
				fieldBaiduSecretAccessKey: baiduTestSecretAccessKey,
				fieldCDNDomain:            "cdn.example.com",
			},
			field: fieldAccessKeyID,
		},
		{
			name: "missing secret access key",
			values: map[string]string{
				fieldAccessKeyID: baiduTestAccessKeyID,
				fieldCDNDomain:   "cdn.example.com",
			},
			field: fieldBaiduSecretAccessKey,
		},
		{
			name: "missing domain",
			values: map[string]string{
				fieldAccessKeyID:          baiduTestAccessKeyID,
				fieldBaiduSecretAccessKey: baiduTestSecretAccessKey,
			},
			field: fieldCDNDomain,
		},
		{
			name: "invalid domain",
			values: map[string]string{
				fieldAccessKeyID:          baiduTestAccessKeyID,
				fieldBaiduSecretAccessKey: baiduTestSecretAccessKey,
				fieldCDNDomain:            "https://cdn.example.com",
			},
			field: fieldCDNDomain,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeJSONCDN{}
			handler := handlerForProvider(&baiduProvider{newDoer: func() httpDoer { return fake }})
			if err := handler.Validate(context.Background(), baiduTargetKind, tc.values); err != nil {
				assertInvalidConfigError(t, err, tc.field)
			} else {
				t.Fatalf("Validate accepted invalid config")
			}
			if len(fake.calls) != 0 {
				t.Fatalf("Validate contacted the provider")
			}
		})
	}
}
