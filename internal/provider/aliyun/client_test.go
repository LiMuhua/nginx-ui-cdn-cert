package aliyun

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/limuhua/aliyun-cdn-cert/internal/providertest"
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
	fake := &providertest.FakeCDN{}
	// A non-empty cert region must select the endpoint without becoming an
	// RPC action parameter.
	client := newAliyunClient("testid", "testsecret", regionInternational, fake)

	if _, err := client.setCdnDomainSSLCertificate(context.Background(),
		"cdn.example.com", "certificate-chain", "private-key"); err != nil {
		t.Fatalf("setCdnDomainSSLCertificate returned %v", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
	call := fake.Calls[0]
	if call.Method != http.MethodPost {
		t.Fatalf("method = %q, want POST", call.Method)
	}
	if call.URL.RawQuery != "" {
		t.Fatalf("request parameters were placed in the URL query")
	}
	if got := call.URL.Path; got != "/" {
		t.Fatalf("path = %q, want /", got)
	}
	if got := call.Header.Get("Content-Type"); got != "application/x-www-form-urlencoded" {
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
		if got := call.Form.Get(key); got != want {
			t.Fatalf("%s was not the expected parameter", key)
		}
	}
	for _, key := range []string{"SignatureNonce", "Timestamp", "Signature"} {
		if call.Form.Get(key) == "" {
			t.Fatalf("%s was missing", key)
		}
	}
	if _, ok := call.Form["CertRegion"]; ok {
		t.Fatalf("CertRegion must never be sent as an action parameter")
	}
	if _, ok := call.Form["CertName"]; ok {
		t.Fatalf("CertName must be omitted")
	}
	if call.URL.Host != endpointInternational {
		t.Fatalf("endpoint = %q, want the international endpoint selected by cert_region", call.URL.Host)
	}
	if !call.GetBodyNil {
		t.Fatalf("POST GetBody must be nil so net/http cannot replay the signed form")
	}
}

func TestAliyunClientCapsResponseBody(t *testing.T) {
	body := strings.Repeat("x", aliyunMaxResponseBytes+1)
	fake := &providertest.FakeCDN{Responses: []*http.Response{{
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
	fake := &providertest.FakeCDN{Responses: []*http.Response{{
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
	fake := &providertest.FakeCDN{Responses: []*http.Response{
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
	fake := &providertest.FakeCDN{ErrAt: map[int]error{1: errors.New("transport failed")}}
	client := newAliyunClient("testid", "testsecret", regionDefault, fake)

	if _, err := client.setCdnDomainSSLCertificate(context.Background(),
		"cdn.example.com", "certificate-chain", "private-key"); err == nil {
		t.Fatalf("setCdnDomainSSLCertificate returned no error")
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1: the client must not retry", len(fake.Calls))
	}
}

func TestAliyunClientHonorsCanceledContext(t *testing.T) {
	fake := &providertest.FakeCDN{}
	client := newAliyunClient("test-id", "test-secret", regionDefault, fake)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := client.describeCdnDomainDetail(ctx, "cdn.example.com"); err == nil {
		t.Fatalf("describeCdnDomainDetail returned no error for a canceled context")
	}
	if _, err := client.setCdnDomainSSLCertificate(ctx, "cdn.example.com", "certificate", "private-key"); err == nil {
		t.Fatalf("setCdnDomainSSLCertificate returned no error for a canceled context")
	}
	if len(fake.Calls) != 0 {
		t.Fatalf("the fake transport received %d requests for a canceled context", len(fake.Calls))
	}
}
