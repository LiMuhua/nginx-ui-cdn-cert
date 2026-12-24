package tencent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/providertest"
	"github.com/limuhua/cdn-cert/internal/target"
)

var (
	_ provider.Provider       = (*tencentProvider)(nil)
	_ provider.ConfigExpander = (*tencentProvider)(nil)
	_ provider.Config         = tencentConfig{}
)

const (
	tencentTestSecretID  = "testid"
	tencentTestSecretKey = "testsecret"
)

func tencentValues() map[string]string {
	return map[string]string{
		fieldTencentSecretID:  tencentTestSecretID,
		fieldTencentSecretKey: tencentTestSecretKey,
		target.FieldCDNDomain: "cdn.example.com",
	}
}

func withFakeJSON(fake *providertest.FakeJSONCDN) *tencentProvider {
	return &tencentProvider{newDoer: func() provider.HTTPDoer { return fake }}
}

func mustTencentConfig(t *testing.T, values map[string]string) tencentConfig {
	t.Helper()
	cfg, err := parseTencentConfig(values)
	if err != nil {
		t.Fatalf("parseTencentConfig returned %v", err)
	}
	return cfg
}

func tencentDescribeResponseFor(domain string, status int, requestID string, https map[string]any, errCode string) *http.Response {
	response := map[string]any{"RequestId": requestID}
	if errCode != "" {
		response["Error"] = map[string]any{
			"Code":    errCode,
			"Message": "remote-marker with testsecret for cdn.example.com that must never be returned",
		}
		response["Domains"] = []any{}
	} else {
		domains := []any{}
		if https != nil {
			domains = append(domains, map[string]any{
				"Domain": domain,
				"Https":  https,
			})
		}
		response["Domains"] = domains
	}
	return providertest.JSONResponse(status, map[string]any{"Response": response})
}

func tencentDescribeResponse(status int, requestID string, https map[string]any, errCode string) *http.Response {
	return tencentDescribeResponseFor("cdn.example.com", status, requestID, https, errCode)
}

func tencentUpdateResponse(status int, requestID string, errCode string) *http.Response {
	response := map[string]any{"RequestId": requestID}
	if errCode != "" {
		response["Error"] = map[string]any{
			"Code":    errCode,
			"Message": "remote-marker with testsecret for cdn.example.com that must never be returned",
		}
	}
	return providertest.JSONResponse(status, map[string]any{"Response": response})
}

func tencentErrorEnvelopeResponse(status int, requestID, code string) *http.Response {
	return providertest.JSONResponse(status, map[string]any{
		"Response": map[string]any{
			"RequestId": requestID,
			"Error": map[string]any{
				"Code":    code,
				"Message": "remote-marker with testsecret for cdn.example.com that must never be returned",
			},
		},
	})
}

func tencentDomainEntry(domain, status string) map[string]any {
	return map[string]any{"Domain": domain, "Status": status}
}

func tencentDomainsPageResponse(requestID string, total int, items ...map[string]any) *http.Response {
	if items == nil {
		items = []map[string]any{}
	}
	return providertest.JSONResponse(http.StatusOK, map[string]any{
		"Response": map[string]any{
			"RequestId":   requestID,
			"TotalNumber": total,
			"Domains":     items,
		},
	})
}

func tencentDomainsResponse(requestID string, items ...map[string]any) *http.Response {
	return tencentDomainsPageResponse(requestID, len(items), items...)
}

// TestTencentTC3AuthorizationMatchesFixedVector pins the signer to a fixed
// timestamp and body. The expected signature is a hard-coded constant for
// SecretId "testid", SecretKey "testsecret" and the DescribeDomainsConfig
// payload; any change to canonicalization breaks this test.
func TestTencentTC3AuthorizationMatchesFixedVector(t *testing.T) {
	body := `{"Offset":0,"Limit":100,"Filters":[{"Name":"domain","Value":["cdn.example.com"],"Fuzzy":false}]}`
	hashed := provider.HexSHA256([]byte(body))
	const timestamp = 1551113065

	wantCanonical := "POST\n/\n\ncontent-type:application/json\nhost:" + tencentEndpointHost +
		"\n\ncontent-type;host\n" + hashed
	if got := tencentCanonicalRequest(hashed); got != wantCanonical {
		t.Fatalf("canonical request mismatch\n got: %q\nwant: %q", got, wantCanonical)
	}

	const wantSignature = "d2a9fb93ba7dc60af2683f76e011a3399c527e18aba3b2da74d76cebd17a614e"
	want := "TC3-HMAC-SHA256 Credential=" + tencentTestSecretID +
		"/2019-02-25/cdn/tc3_request, SignedHeaders=content-type;host, Signature=" + wantSignature
	if got := tencentTC3Authorization(tencentTestSecretID, tencentTestSecretKey, timestamp, hashed); got != want {
		t.Fatalf("authorization mismatch\n got: %s\nwant: %s", got, want)
	}
}

func TestTencentDryRunUsesDescribeAndResult(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDescribeResponse(http.StatusOK, "req-dry", map[string]any{
			"Switch":    "off",
			"SslStatus": "off",
		}, ""),
	}}
	p := withFakeJSON(fake)

	result, err := p.DryRun(context.Background(), mustTencentConfig(t, values))
	if err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
	call := fake.Calls[0]
	if call.Method != http.MethodPost {
		t.Fatalf("method = %q, want POST", call.Method)
	}
	if call.URL.Path != "/" || call.URL.RawQuery != "" {
		t.Fatalf("unexpected request URL path or query")
	}
	if call.Host != tencentEndpointHost {
		t.Fatalf("Host = %q", call.Host)
	}
	if got := call.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := call.Header.Get("X-TC-Action"); got != "DescribeDomainsConfig" {
		t.Fatalf("X-TC-Action = %q", got)
	}
	if got := call.Header.Get("X-TC-Version"); got != tencentAPIVersion {
		t.Fatalf("X-TC-Version = %q", got)
	}
	if call.Header.Get("X-TC-Timestamp") == "" {
		t.Fatalf("X-TC-Timestamp is empty")
	}
	if !strings.HasPrefix(call.Header.Get("Authorization"), "TC3-HMAC-SHA256 Credential="+tencentTestSecretID+"/") {
		t.Fatalf("Authorization does not use TC3-HMAC-SHA256")
	}
	wantBody := `{"Offset":0,"Limit":100,"Filters":[{"Name":"domain","Value":["cdn.example.com"],"Fuzzy":false}]}`
	if string(call.Body) != wantBody {
		t.Fatalf("Describe body differs from the documented shape")
	}
	if result.RequestID != "req-dry" || result.SSLStatus != "off" || result.DomainStatus != "" {
		t.Fatalf("dry run result = %+v", result)
	}
	providertest.AssertNoSecrets(t, result.RequestID,
		tencentTestSecretID, tencentTestSecretKey, values[target.FieldCDNDomain],
		cert.KeyPEM, cert.CertPEM, cert.ChainPEM,
	)
}

func TestTencentPushReadsThenUpdatesHTTPS(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDescribeResponse(http.StatusOK, "req-read", map[string]any{
			"Switch":            "off",
			"Http2":             "on",
			"SslStatus":         "off",
			"ServerCertificate": "server-cert",
			"CertInfo": map[string]any{
				"CertId":      "old-cert-id",
				"Certificate": "old-certificate",
				"SslStatus":   "on",
			},
			"ClientCertInfo": map[string]any{
				"Certificate": "client-certificate",
				"PrivateKey":  "client-private-key",
				"ExpireTime":  "2026-01-01T00:00:00Z",
				"DeployTime":  "2025-01-01T00:00:00Z",
				"Message":     "remote-marker",
				"From":        "manual",
			},
		}, ""),
		tencentUpdateResponse(http.StatusOK, "req-update", ""),
	}}
	p := withFakeJSON(fake)

	result, err := p.Push(context.Background(), mustTencentConfig(t, values), cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
	if got := fake.Calls[0].Header.Get("X-TC-Action"); got != "DescribeDomainsConfig" {
		t.Fatalf("first action = %q", got)
	}
	if got := fake.Calls[1].Header.Get("X-TC-Action"); got != "UpdateDomainConfig" {
		t.Fatalf("second action = %q", got)
	}

	domain, https := tencentDecodeUpdateBody(t, fake.Calls[1].Body)
	if domain != "cdn.example.com" {
		t.Fatalf("Domain was not the configured value")
	}
	// ServerCertificate is not part of the UpdateDomainConfig schema, and
	// ClientCertInfo is only sent when VerifyClient is "on".
	tencentAssertKeys(t, https, "Switch", "Http2", "CertInfo")
	if https["Switch"] != "on" {
		t.Fatalf("Switch = %v, want on", https["Switch"])
	}
	if https["Http2"] != "on" {
		t.Fatalf("existing Http2 attribute was not preserved")
	}
	certInfo, ok := https["CertInfo"].(map[string]any)
	if !ok {
		t.Fatalf("CertInfo is not an object")
	}
	tencentAssertKeys(t, certInfo, "Certificate", "PrivateKey")
	wantChain := cert.CertPEM
	if !strings.HasSuffix(wantChain, "\n") {
		wantChain += "\n"
	}
	wantChain += cert.ChainPEM
	if !strings.HasSuffix(wantChain, "\n") {
		wantChain += "\n"
	}
	if certInfo["Certificate"] != wantChain {
		t.Fatalf("CertInfo.Certificate does not match the full chain")
	}
	if certInfo["PrivateKey"] != cert.KeyPEM {
		t.Fatalf("CertInfo.PrivateKey does not match the private key")
	}
	for _, banned := range []string{
		"old-cert-id", "old-certificate", "server-cert", "client-certificate", "client-private-key",
		"remote-marker", "SslStatus", "ServerCertificate", "ClientCertInfo",
	} {
		if strings.Contains(string(fake.Calls[1].Body), banned) {
			t.Fatalf("UpdateDomainConfig request body leaked %q", banned)
		}
	}
	if result.RequestID != "req-update" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
}

func TestTencentDryRunEmptyDomainsIsEntryFailure(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := tencentValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDescribeResponseFor("a.example.com", http.StatusOK, "req-first", map[string]any{"Switch": "on", "SslStatus": "on"}, ""),
		tencentDescribeResponseFor("b.example.com", http.StatusOK, "req-second", nil, ""),
	}}
	p := withFakeJSON(fake)

	_, err := p.DryRun(context.Background(), mustTencentConfig(t, values))
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure")
	}
	if failure.Entry != 2 {
		t.Fatalf("entry = %d, want 2", failure.Entry)
	}
	providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2 and no third domain", len(fake.Calls))
	}
	providertest.AssertNoSecrets(t, err.Error(), "a.example.com", "b.example.com", "c.example.com",
		tencentTestSecretID, tencentTestSecretKey, cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
}

func TestTencentPushStopsAtFailingDomain(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := tencentValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDescribeResponseFor("a.example.com", http.StatusOK, "req-read-a", map[string]any{"Switch": "off"}, ""),
		tencentUpdateResponse(http.StatusOK, "req-a", ""),
		tencentDescribeResponseFor("b.example.com", http.StatusOK, "req-read-b", map[string]any{"Switch": "off"}, ""),
		tencentUpdateResponse(http.StatusOK, "req-b", "ResourceNotFound.CdnHostNotExists"),
	}}
	p := withFakeJSON(fake)

	_, err := p.Push(context.Background(), mustTencentConfig(t, values), cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure")
	}
	if failure.Entry != 2 {
		t.Fatalf("entry = %d, want 2", failure.Entry)
	}
	if len(fake.Calls) != 4 {
		t.Fatalf("API calls = %d, want 4 and no calls for the third domain", len(fake.Calls))
	}
	if strings.Contains(err.Error(), "b.example.com") || strings.Contains(err.Error(), "remote-marker") {
		t.Fatalf("error leaked the domain or remote message")
	}
	providertest.AssertNoSecrets(t, err.Error(), "a.example.com", "b.example.com", "c.example.com",
		tencentTestSecretID, tencentTestSecretKey, cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
}

func TestTencentCredentialErrorsAreNotDomainFailures(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := tencentValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com,c.example.com"

	cases := []struct {
		name      string
		code      string
		wantField string
	}{
		{name: "secret id not found", code: "AuthFailure.SecretIdNotFound", wantField: fieldTencentSecretID},
		{name: "signature failure", code: "AuthFailure.SignatureFailure", wantField: fieldTencentSecretKey},
		{name: "signature expired", code: "AuthFailure.SignatureExpire", wantField: fieldTencentSecretKey},
		{name: "token failure", code: "AuthFailure.TokenFailure", wantField: fieldTencentSecretKey},
		{name: "unauthorized operation", code: "UnauthorizedOperation.AccountNotAuthorized", wantField: fieldTencentSecretID},
		{name: "cdn cam unauthorized", code: "CdnCamUnauthorized", wantField: fieldTencentSecretID},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
				tencentDescribeResponseFor("a.example.com", http.StatusOK, "req-read", map[string]any{"Switch": "off"}, ""),
				tencentUpdateResponse(http.StatusOK, "req-error", tc.code),
			}}
			p := withFakeJSON(fake)

			_, err := p.Push(context.Background(), mustTencentConfig(t, values), cert.DeployCertificate())
			providertest.AssertInvalidConfigError(t, err, tc.wantField)
			var failure *provider.DomainFailure
			if errors.As(err, &failure) {
				t.Fatalf("credential error was wrapped as a domain failure")
			}
			if strings.Contains(err.Error(), "remote-marker") || strings.Contains(err.Error(), "b.example.com") {
				t.Fatalf("credential error leaked remote text or a domain")
			}
			providertest.AssertNoSecrets(t, err.Error(), "a.example.com", "b.example.com", "c.example.com",
				tencentTestSecretID, tencentTestSecretKey, cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
		})
	}
}

func TestTencentMapsErrors(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()

	cases := []struct {
		name      string
		status    int
		code      string
		wantCode  int
		wantField string
		annotated bool
	}{
		{name: "domain not found", status: 200, code: "ResourceNotFound.CdnHostNotExists", wantCode: protocol.CodeInvalidConfig, wantField: target.FieldCDNDomain, annotated: true},
		{name: "bare invalid parameter", status: 200, code: "InvalidParameter", wantCode: protocol.CodeInvalidParams},
		{name: "bare invalid parameter value", status: 200, code: "InvalidParameterValue", wantCode: protocol.CodeInvalidParams},
		{name: "invalid parameter value subcode", status: 200, code: "InvalidParameterValue.Https", wantCode: protocol.CodeInvalidParams},
		{name: "invalid parameter cert", status: 200, code: "InvalidParameter.SslCertError", wantCode: protocol.CodeInvalidParams},
		{name: "ssl cert not found", status: 200, code: "FailedOperation.SslCertNotFound", wantCode: protocol.CodeInvalidParams},
		{name: "operation in progress", status: 200, code: "CdnOpInProgress", wantCode: protocol.CodeInternalError},
		{name: "unauthorized", status: 401, wantCode: protocol.CodeInvalidConfig, wantField: fieldTencentSecretID},
		{name: "forbidden", status: 403, wantCode: protocol.CodeInvalidConfig, wantField: fieldTencentSecretID},
		{name: "server error", status: 500, code: "InternalError", wantCode: protocol.CodeInternalError},
		{name: "unknown client", status: 422, code: "Unknown.Thing", wantCode: protocol.CodeInternalError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
				tencentDescribeResponse(http.StatusOK, "req-read", map[string]any{"Switch": "off"}, ""),
				tencentUpdateResponse(tc.status, "req-error", tc.code),
			}}
			p := withFakeJSON(fake)
			_, err := p.Push(context.Background(), mustTencentConfig(t, values), cert.DeployCertificate())
			if len(fake.Calls) != 2 {
				t.Fatalf("API calls = %d, want 2", len(fake.Calls))
			}
			var failure *provider.DomainFailure
			annotated := errors.As(err, &failure)
			targetErr := err
			if annotated {
				targetErr = failure.Err
			}
			if annotated != tc.annotated {
				t.Fatalf("domain entry annotation = %t, want %t", annotated, tc.annotated)
			}
			if tc.wantCode == protocol.CodeInvalidConfig {
				providertest.AssertInvalidConfigError(t, targetErr, tc.wantField)
			} else {
				providertest.AssertRPCErrorCode(t, targetErr, tc.wantCode)
			}
			if strings.Contains(targetErr.Error(), "remote-marker") || strings.Contains(targetErr.Error(), values[target.FieldCDNDomain]) {
				t.Fatalf("error leaked remote text or the domain")
			}
			if safeCode := provider.SafeCode(tc.code); safeCode != "" && !strings.Contains(targetErr.Error(), safeCode) {
				t.Fatalf("error message does not include the sanitized provider code %q", safeCode)
			}
			providertest.AssertNoSecrets(t, targetErr.Error(), tencentTestSecretID, tencentTestSecretKey,
				values[target.FieldCDNDomain], cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
		})
	}
}

func TestTencentTransportErrorIsInternalAndRedacted(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()
	fake := &providertest.FakeJSONCDN{ErrAt: map[int]error{
		1: errors.New("dial tcp for cdn.example.com with " + tencentTestSecretKey + " failed"),
	}}
	p := withFakeJSON(fake)

	_, err := p.Push(context.Background(), mustTencentConfig(t, values), cert.DeployCertificate())
	providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	if strings.Contains(err.Error(), "dial tcp") || strings.Contains(err.Error(), values[target.FieldCDNDomain]) {
		t.Fatalf("internal error leaked transport details")
	}
	providertest.AssertNoSecrets(t, err.Error(), tencentTestSecretID, tencentTestSecretKey,
		values[target.FieldCDNDomain], cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
}

func TestTencentResponseTooLargeIsInternal(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()
	body := strings.Repeat("x", provider.MaxResponseBytes+1)
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}}}
	p := withFakeJSON(fake)

	_, err := p.Push(context.Background(), mustTencentConfig(t, values), cert.DeployCertificate())
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	providertest.AssertNoSecrets(t, rpcErr.Message, tencentTestSecretID, tencentTestSecretKey,
		values[target.FieldCDNDomain], cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
}

func TestTencentConfigValidation(t *testing.T) {
	cases := []struct {
		name   string
		values map[string]string
		field  string
	}{
		{
			name: "missing secret id",
			values: map[string]string{
				fieldTencentSecretKey: tencentTestSecretKey,
				target.FieldCDNDomain: "cdn.example.com",
			},
			field: fieldTencentSecretID,
		},
		{
			name: "missing secret key",
			values: map[string]string{
				fieldTencentSecretID:  tencentTestSecretID,
				target.FieldCDNDomain: "cdn.example.com",
			},
			field: fieldTencentSecretKey,
		},
		{
			name: "missing domain",
			values: map[string]string{
				fieldTencentSecretID:  tencentTestSecretID,
				fieldTencentSecretKey: tencentTestSecretKey,
			},
			field: target.FieldCDNDomain,
		},
		{
			name: "invalid domain",
			values: map[string]string{
				fieldTencentSecretID:  tencentTestSecretID,
				fieldTencentSecretKey: tencentTestSecretKey,
				target.FieldCDNDomain: "https://cdn.example.com",
			},
			field: target.FieldCDNDomain,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseTencentConfig(tc.values)
			providertest.AssertInvalidConfigError(t, err, tc.field)
		})
	}
}

func TestTencentConfigAcceptsWildcardsAndNormalizesEntries(t *testing.T) {
	values := tencentValues()
	values[target.FieldCDNDomain] = "*.Example.COM., *.example.com, CDN.example.com."
	cfg := mustTencentConfig(t, values)
	want := []string{"*.example.com", "cdn.example.com"}
	if len(cfg.CDNDomains) != len(want) {
		t.Fatalf("CDNDomains = %v, want %v", cfg.CDNDomains, want)
	}
	for i := range want {
		if cfg.CDNDomains[i] != want[i] {
			t.Fatalf("CDNDomains[%d] = %q, want %q", i, cfg.CDNDomains[i], want[i])
		}
	}
}

func TestTencentConfigRejectsMalformedWildcards(t *testing.T) {
	for _, domain := range []string{"*", "a*.example.com", "*.*.example.com", "*.com"} {
		t.Run(domain, func(t *testing.T) {
			values := tencentValues()
			values[target.FieldCDNDomain] = domain
			_, err := parseTencentConfig(values)
			providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
			if !strings.Contains(err.Error(), "wildcard CDN domain") {
				t.Fatalf("error does not describe a malformed wildcard: %v", err)
			}
		})
	}
}

func TestTencentExpandConfigWithoutWildcardDoesNotListDomains(t *testing.T) {
	values := tencentValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com"
	fake := &providertest.FakeJSONCDN{}
	p := withFakeJSON(fake)
	cfg := mustTencentConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 0 {
		t.Fatalf("ExpandConfig made %d API calls for a config without wildcards", len(fake.Calls))
	}
	got, ok := expanded.(tencentConfig)
	if !ok {
		t.Fatalf("expanded config type = %T, want tencentConfig", expanded)
	}
	if got.SecretID != cfg.SecretID || got.SecretKey != cfg.SecretKey {
		t.Fatalf("expanded config did not preserve the original credentials")
	}
	want := []string{"a.example.com", "b.example.com"}
	if len(got.CDNDomains) != len(want) {
		t.Fatalf("CDNDomains = %v, want %v", got.CDNDomains, want)
	}
	for i := range want {
		if got.CDNDomains[i] != want[i] {
			t.Fatalf("CDNDomains[%d] = %q, want %q", i, got.CDNDomains[i], want[i])
		}
	}
}

func TestTencentExpandConfigWildcardExpandsOnlineDomains(t *testing.T) {
	values := tencentValues()
	values[target.FieldCDNDomain] = "*.Example.COM."
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDomainsPageResponse("req-list", 7,
			tencentDomainEntry("b.example.com", "online"),
			tencentDomainEntry("A.EXAMPLE.COM.", "online"),
			tencentDomainEntry("offline.example.com", "offline"),
			tencentDomainEntry("processing.example.com", "processing"),
			tencentDomainEntry("rejected.example.com", "rejected"),
			tencentDomainEntry("closing.example.com", "closing"),
			tencentDomainEntry("unknown.example.com", "other"),
		),
	}}
	p := withFakeJSON(fake)
	cfg := mustTencentConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want one list call", len(fake.Calls))
	}
	call := fake.Calls[0]
	if call.Method != http.MethodPost || call.URL.Path != "/" || call.URL.RawQuery != "" {
		t.Fatalf("DescribeDomains was not a POST to the root path")
	}
	if call.Host != tencentEndpointHost {
		t.Fatalf("Host = %q", call.Host)
	}
	if got := call.Header.Get("X-TC-Action"); got != "DescribeDomains" {
		t.Fatalf("X-TC-Action = %q", got)
	}
	if got := call.Header.Get("X-TC-Version"); got != tencentAPIVersion {
		t.Fatalf("X-TC-Version = %q", got)
	}
	if !strings.HasPrefix(call.Header.Get("Authorization"), "TC3-HMAC-SHA256 Credential="+tencentTestSecretID+"/") {
		t.Fatalf("DescribeDomains Authorization does not use TC3-HMAC-SHA256")
	}
	if got := string(call.Body); got != `{"Offset":0,"Limit":100}` {
		t.Fatalf("DescribeDomains body = %s, want offset/limit only", got)
	}
	got := expanded.(tencentConfig)
	want := []string{"a.example.com", "b.example.com"}
	if len(got.CDNDomains) != len(want) {
		t.Fatalf("expanded %d domains, want %d", len(got.CDNDomains), len(want))
	}
	for i := range want {
		if got.CDNDomains[i] != want[i] {
			t.Fatalf("expanded domain order differs at index %d", i)
		}
	}
	if got.originTotal != 1 || len(got.origins) != 2 {
		t.Fatalf("origin metadata = total %d, origins %d", got.originTotal, len(got.origins))
	}
	for i, origin := range got.origins {
		if origin.entry != 1 || !origin.wildcard {
			t.Fatalf("origins[%d] = %+v, want wildcard entry 1", i, origin)
		}
	}
}

func TestTencentExpandConfigMixesWildcardsAndExactEntries(t *testing.T) {
	values := tencentValues()
	values[target.FieldCDNDomain] = "*.wild.example.com, exact.example.com, *.other.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDomainsResponse("req-list",
			tencentDomainEntry("B.wild.example.com", "online"),
			tencentDomainEntry("a.wild.example.com", "online"),
			tencentDomainEntry("a.deep.wild.example.com", "online"),
			tencentDomainEntry("wild.example.com", "online"),
			tencentDomainEntry("EXACT.EXAMPLE.COM.", "online"),
			tencentDomainEntry("b1.other.example.com", "online"),
			tencentDomainEntry("a1.other.example.com", "online"),
			tencentDomainEntry("offline.wild.example.com", "offline"),
		),
	}}
	p := withFakeJSON(fake)
	cfg := mustTencentConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	got := expanded.(tencentConfig)
	want := []string{"a.wild.example.com", "b.wild.example.com", "exact.example.com", "a1.other.example.com", "b1.other.example.com"}
	if len(got.CDNDomains) != len(want) {
		t.Fatalf("expanded %d domains, want %d", len(got.CDNDomains), len(want))
	}
	for i := range want {
		if got.CDNDomains[i] != want[i] {
			t.Fatalf("expanded domain order differs at index %d", i)
		}
	}
	wantOrigins := []domainOrigin{
		{entry: 1, wildcard: true},
		{entry: 1, wildcard: true},
		{entry: 2},
		{entry: 3, wildcard: true},
		{entry: 3, wildcard: true},
	}
	for i, origin := range wantOrigins {
		if got.origins[i] != origin {
			t.Fatalf("origins[%d] = %+v, want %+v", i, got.origins[i], origin)
		}
	}
	if got.originTotal != 3 {
		t.Fatalf("originTotal = %d, want 3", got.originTotal)
	}
}

func TestTencentExpandConfigDeduplicatesInFirstSeenOrder(t *testing.T) {
	values := tencentValues()
	values[target.FieldCDNDomain] = "*.wild.example.com, B.wild.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDomainsResponse("req-list",
			tencentDomainEntry("b.wild.example.com", "online"),
			tencentDomainEntry("a.wild.example.com", "online"),
		),
	}}
	p := withFakeJSON(fake)
	cfg := mustTencentConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	got := expanded.(tencentConfig)
	want := []string{"a.wild.example.com", "b.wild.example.com"}
	if len(got.CDNDomains) != len(want) {
		t.Fatalf("expanded %d domains, want %d", len(got.CDNDomains), len(want))
	}
	for i := range want {
		if got.CDNDomains[i] != want[i] {
			t.Fatalf("expanded domain order differs at index %d", i)
		}
	}
}

func TestTencentExpandConfigZeroMatchIsInvalidConfig(t *testing.T) {
	values := tencentValues()
	values[target.FieldCDNDomain] = "*.nomatch.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDomainsResponse("req-list",
			tencentDomainEntry("a.other.example.com", "online"),
			tencentDomainEntry("x.nomatch.example.com", "offline"),
		),
	}}
	p := withFakeJSON(fake)
	cfg := mustTencentConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	for _, want := range []string{
		"wildcard entry 1 of 1",
		"only online CDN domains participate in matching",
		"Tencent Cloud CDN console",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("zero-match error does not contain %q: %v", want, err)
		}
	}
	for _, leaked := range []string{
		"nomatch", "other.example.com", values[target.FieldCDNDomain],
		tencentTestSecretID, tencentTestSecretKey,
	} {
		if strings.Contains(err.Error(), leaked) {
			t.Fatalf("zero-match error leaked %q", leaked)
		}
	}
}

func TestTencentExpandConfigEnforcesExpandedLimit(t *testing.T) {
	values := tencentValues()
	values[target.FieldCDNDomain] = "*.many.example.com"
	names := make([]map[string]any, target.MaxCDNDomains+5)
	for i := range names {
		names[i] = tencentDomainEntry(fmt.Sprintf("d%d.many.example.com", i), "online")
	}
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDomainsResponse("req-list", names...),
	}}
	p := withFakeJSON(fake)
	cfg := mustTencentConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if !strings.Contains(err.Error(), fmt.Sprintf("produced %d CDN domains", len(names))) {
		t.Fatalf("expanded-limit error does not report the actual match count: %v", err)
	}
	if !strings.Contains(err.Error(), fmt.Sprintf("at most %d", target.MaxCDNDomains)) {
		t.Fatalf("expanded-limit error does not state the limit: %v", err)
	}
	for _, leaked := range []string{"many.example.com", tencentTestSecretID, tencentTestSecretKey} {
		if strings.Contains(err.Error(), leaked) {
			t.Fatalf("expanded-limit error leaked %q", leaked)
		}
	}
}

func TestTencentExpandConfigCountsExactEntriesTowardLimit(t *testing.T) {
	values := tencentValues()
	exact := make([]string, target.MaxCDNDomains-1)
	for i := range exact {
		exact[i] = fmt.Sprintf("exact%d.example.com", i)
	}
	values[target.FieldCDNDomain] = strings.Join(exact, ",") + ", *.many.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDomainsResponse("req-list",
			tencentDomainEntry("d0.many.example.com", "online"),
			tencentDomainEntry("d1.many.example.com", "online"),
		),
	}}
	p := withFakeJSON(fake)
	cfg := mustTencentConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if !strings.Contains(err.Error(), fmt.Sprintf("produced %d CDN domains", target.MaxCDNDomains+1)) {
		t.Fatalf("expanded-limit error does not count exact entries: %v", err)
	}
}

func TestTencentExpandConfigSkipsInvalidRemoteDomains(t *testing.T) {
	values := tencentValues()
	values[target.FieldCDNDomain] = "*.example.com"
	overlong := strings.Repeat("a", 260) + ".example.com"
	cases := []string{"*.evil.example.com", "203.0.113.10", "cdn.例子.example.com", overlong, "a*b.example.com"}
	for _, remote := range cases {
		t.Run(remote, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
				tencentDomainsResponse("req-list", tencentDomainEntry(remote, "online")),
			}}
			p := withFakeJSON(fake)
			cfg := mustTencentConfig(t, values)

			_, err := p.ExpandConfig(context.Background(), cfg)
			providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
			if !strings.Contains(err.Error(), "matched no CDN domains") {
				t.Fatalf("unexpected zero-match message: %v", err)
			}
			providertest.AssertNoSecrets(t, err.Error(),
				remote, "evil", "例子", tencentTestSecretID, tencentTestSecretKey,
			)
		})
	}
}

func TestTencentExpandConfigMapsListSentinelsToClearInternalErrors(t *testing.T) {
	cases := []struct {
		name    string
		err     error
		message string
		reason  string
	}{
		{name: "pagination limit", err: errTencentPaginationLimit, message: "pagination limit", reason: "pagination_limit"},
		{name: "repeated page", err: errTencentPaginationRepeat, message: "repeated page", reason: "pagination_repeat"},
		{name: "incomplete list", err: errTencentPaginationIncomplete, message: "ended before all domains", reason: "pagination_incomplete"},
		{name: "inconsistent total", err: errTencentTotalNumberInvalid, message: "inconsistent total count", reason: "total_count_invalid"},
		{name: "response too large", err: errTencentResponseTooLarge, message: "size limit", reason: "response_too_large"},
		{name: "unreadable response", err: errTencentUnreadable, message: "unreadable", reason: "unreadable_response"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buffer bytes.Buffer
			previous := sdk.Logger
			sdk.Logger = sdk.NewLogger(&buffer)
			defer func() {
				sdk.Logger = previous
			}()

			mapped := describeDomainsFailure(tc.err)
			rpcErr := providertest.AssertRPCErrorCode(t, mapped, protocol.CodeInternalError)
			if !strings.Contains(rpcErr.Message, tc.message) {
				t.Fatalf("message does not describe the failure: %s", rpcErr.Message)
			}
			providertest.AssertNoSecrets(t, rpcErr.Message,
				tencentTestSecretID, tencentTestSecretKey, "cdn.example.com", "a.example.com",
			)
			logText := buffer.String()
			if strings.Contains(logText, "code= status=0") {
				t.Fatalf("log line has a misleading empty code and status: %s", logText)
			}
			if !strings.Contains(logText, "reason="+tc.reason) {
				t.Fatalf("log line does not carry a clear sentinel reason: %s", logText)
			}
		})
	}
}

func TestTencentExpandConfigListPermissionFailureIncludesHint(t *testing.T) {
	values := tencentValues()
	values[target.FieldCDNDomain] = "*.example.com"
	cases := []struct {
		name       string
		code       string
		wantField  string
		sentenceAt string
	}{
		{
			name:       "missing cdn DescribeDomains permission",
			code:       "UnauthorizedOperation.CdnCamUnauthorized",
			wantField:  fieldTencentSecretID,
			sentenceAt: "certificates. Expanding wildcard CDN domains",
		},
		{
			name:       "secret id not found",
			code:       "AuthFailure.SecretIdNotFound",
			wantField:  fieldTencentSecretID,
			sentenceAt: "certificates. Expanding wildcard CDN domains",
		},
		{
			name:       "signature failure",
			code:       "AuthFailure.SignatureFailure",
			wantField:  fieldTencentSecretKey,
			sentenceAt: "off. Expanding wildcard CDN domains",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
				tencentErrorEnvelopeResponse(http.StatusOK, "req-error", tc.code),
			}}
			p := withFakeJSON(fake)
			cfg := mustTencentConfig(t, values)

			_, err := p.ExpandConfig(context.Background(), cfg)
			providertest.AssertInvalidConfigError(t, err, tc.wantField)
			for _, want := range []string{
				"cdn:DescribeDomains",
				tc.sentenceAt + " also requires the cdn:DescribeDomains permission.",
			} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("permission error does not contain %q: %v", want, err)
				}
			}
			for _, leaked := range []string{
				tencentTestSecretID, tencentTestSecretKey, "example.com", "remote-marker",
			} {
				if strings.Contains(err.Error(), leaked) {
					t.Fatalf("permission error leaked %q", leaked)
				}
			}
		})
	}
}

func TestTencentExpandConfigListServerErrorIsInternal(t *testing.T) {
	values := tencentValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentErrorEnvelopeResponse(http.StatusInternalServerError, "req-error", "InternalError"),
	}}
	p := withFakeJSON(fake)
	cfg := mustTencentConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	providertest.AssertNoSecrets(t, rpcErr.Message,
		tencentTestSecretID, tencentTestSecretKey, "example.com", "remote-marker",
	)
}

func TestTencentExpandConfigHonorsCanceledContext(t *testing.T) {
	values := tencentValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{}
	p := withFakeJSON(fake)
	cfg := mustTencentConfig(t, values)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := p.ExpandConfig(ctx, cfg)
	if !errors.Is(err, provider.ErrDeployCanceled) {
		t.Fatalf("error = %v, want ErrDeployCanceled", err)
	}
	if len(fake.Calls) != 0 {
		t.Fatalf("ExpandConfig contacted the API with a canceled context")
	}
}

func TestTencentFailureMapsContextErrorsToDeployCanceled(t *testing.T) {
	cases := map[string]error{
		"deadline exceeded": context.DeadlineExceeded,
		"context canceled":  context.Canceled,
		"wrapped deadline":  fmt.Errorf("outer: %w", context.DeadlineExceeded),
		"wrapped cancel":    fmt.Errorf("outer: %w", context.Canceled),
	}
	for name, callErr := range cases {
		t.Run(name, func(t *testing.T) {
			mapped, annotate := tencentFailure(callErr, tencentTestSecretID)
			if mapped != provider.ErrDeployCanceled {
				t.Fatalf("tencentFailure(%v) = %v, want ErrDeployCanceled", callErr, mapped)
			}
			if annotate {
				t.Fatalf("context error must not annotate a domain entry")
			}
			if listMapped := describeDomainsFailure(callErr); listMapped != provider.ErrDeployCanceled {
				t.Fatalf("describeDomainsFailure(%v) = %v, want ErrDeployCanceled", callErr, listMapped)
			}
		})
	}
}

func TestTencentExpandConfigMapsPerCallDeadlineToDeployCanceled(t *testing.T) {
	values := tencentValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{ErrAt: map[int]error{
		1: fmt.Errorf("call failed: %w", context.DeadlineExceeded),
	}}
	p := withFakeJSON(fake)

	_, err := p.ExpandConfig(context.Background(), mustTencentConfig(t, values))
	if err != provider.ErrDeployCanceled {
		t.Fatalf("error = %v, want ErrDeployCanceled", err)
	}
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("per-call timeout was wrapped as a domain failure")
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
}

func TestTencentExpandConfigThenDryRunUsesExpandedDomains(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := tencentValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDomainsResponse("req-list",
			tencentDomainEntry("b.example.com", "online"),
			tencentDomainEntry("a.example.com", "online"),
		),
		tencentDescribeResponseFor("a.example.com", http.StatusOK, "req-dry-a", map[string]any{"Switch": "off", "SslStatus": "off"}, ""),
		tencentDescribeResponseFor("b.example.com", http.StatusOK, "req-dry-b", map[string]any{"Switch": "on", "SslStatus": "on"}, ""),
	}}
	p := withFakeJSON(fake)
	cfg := mustTencentConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	result, err := p.DryRun(context.Background(), expanded)
	if err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
	if len(fake.Calls) != 3 {
		t.Fatalf("API calls = %d, want list plus two describe calls", len(fake.Calls))
	}
	if got := fake.Calls[0].Header.Get("X-TC-Action"); got != "DescribeDomains" {
		t.Fatalf("first action = %q", got)
	}
	if got := string(fake.Calls[0].Body); got != `{"Offset":0,"Limit":100}` {
		t.Fatalf("DescribeDomains body = %s", got)
	}
	wantBodies := []string{
		`{"Offset":0,"Limit":100,"Filters":[{"Name":"domain","Value":["a.example.com"],"Fuzzy":false}]}`,
		`{"Offset":0,"Limit":100,"Filters":[{"Name":"domain","Value":["b.example.com"],"Fuzzy":false}]}`,
	}
	for i, want := range wantBodies {
		call := fake.Calls[i+1]
		if got := call.Header.Get("X-TC-Action"); got != "DescribeDomainsConfig" {
			t.Fatalf("call %d action = %q", i+2, got)
		}
		if got := string(call.Body); got != want {
			t.Fatalf("call %d body = %s, want %s", i+2, got, want)
		}
		if strings.Contains(string(call.Body), "*") {
			t.Fatalf("call %d sent the wildcard pattern", i+2)
		}
	}
	if result.RequestID != "req-dry-a" || result.SSLStatus != "off" {
		t.Fatalf("dry run result = %+v", result)
	}
	providertest.AssertNoSecrets(t, result.RequestID, tencentTestSecretID, tencentTestSecretKey,
		"*.example.com", "a.example.com", "b.example.com", cert.KeyPEM, cert.CertPEM, cert.ChainPEM,
	)
}

func TestTencentExpandConfigThenPushUsesExpandedDomains(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := tencentValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDomainsResponse("req-list",
			tencentDomainEntry("b.example.com", "online"),
			tencentDomainEntry("a.example.com", "online"),
		),
		tencentDescribeResponseFor("a.example.com", http.StatusOK, "req-read-a", map[string]any{"Switch": "off", "Http2": "on"}, ""),
		tencentUpdateResponse(http.StatusOK, "req-update-a", ""),
		tencentDescribeResponseFor("b.example.com", http.StatusOK, "req-read-b", map[string]any{"Switch": "off"}, ""),
		tencentUpdateResponse(http.StatusOK, "req-update-b", ""),
	}}
	p := withFakeJSON(fake)
	cfg := mustTencentConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	result, err := p.Push(context.Background(), expanded, cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 5 {
		t.Fatalf("API calls = %d, want list, two describe and two update calls", len(fake.Calls))
	}
	wantActions := []string{"DescribeDomains", "DescribeDomainsConfig", "UpdateDomainConfig", "DescribeDomainsConfig", "UpdateDomainConfig"}
	for i, want := range wantActions {
		if got := fake.Calls[i].Header.Get("X-TC-Action"); got != want {
			t.Fatalf("call %d action = %q, want %q", i+1, got, want)
		}
	}
	wantDescribeBodies := []string{
		`{"Offset":0,"Limit":100,"Filters":[{"Name":"domain","Value":["a.example.com"],"Fuzzy":false}]}`,
		`{"Offset":0,"Limit":100,"Filters":[{"Name":"domain","Value":["b.example.com"],"Fuzzy":false}]}`,
	}
	for i, want := range wantDescribeBodies {
		if got := string(fake.Calls[i*2+1].Body); got != want {
			t.Fatalf("DescribeDomainsConfig call %d body = %s, want %s", i+1, got, want)
		}
	}
	firstDomain, _ := tencentDecodeUpdateBody(t, fake.Calls[2].Body)
	secondDomain, _ := tencentDecodeUpdateBody(t, fake.Calls[4].Body)
	if firstDomain != "a.example.com" || secondDomain != "b.example.com" {
		t.Fatalf("UpdateDomainConfig domains = %q, %q; want expanded actual domains", firstDomain, secondDomain)
	}
	for _, call := range fake.Calls {
		if strings.Contains(string(call.Body), "*") {
			t.Fatalf("API call %q sent the wildcard pattern", call.Header.Get("X-TC-Action"))
		}
	}
	if result.RequestID != "req-update-a" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
}

func TestTencentPushReusesExpansionClient(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com"})
	values := tencentValues()
	values[target.FieldCDNDomain] = "*.example.com"
	created := 0
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDomainsResponse("req-list", tencentDomainEntry("a.example.com", "online")),
		tencentDescribeResponseFor("a.example.com", http.StatusOK, "req-read", map[string]any{"Switch": "off"}, ""),
		tencentUpdateResponse(http.StatusOK, "req-update", ""),
	}}
	p := &tencentProvider{newDoer: func() provider.HTTPDoer {
		created++
		return fake
	}}
	cfg := mustTencentConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if _, err := p.Push(context.Background(), expanded, cert.DeployCertificate()); err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if created != 1 {
		t.Fatalf("created %d HTTP clients, want a single reused client", created)
	}
	if len(fake.Calls) != 3 {
		t.Fatalf("API calls = %d, want list, describe and update calls", len(fake.Calls))
	}
}

func TestTencentPushExpandedDomainFailureNamesWildcardEntry(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"exact.example.com", "a.wild.example.com", "b.wild.example.com"})
	values := tencentValues()
	values[target.FieldCDNDomain] = "exact.example.com, *.wild.example.com, other.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDomainsResponse("req-list",
			tencentDomainEntry("a.wild.example.com", "online"),
			tencentDomainEntry("b.wild.example.com", "online"),
		),
		tencentDescribeResponseFor("exact.example.com", http.StatusOK, "req-read-exact", map[string]any{"Switch": "off"}, ""),
		tencentUpdateResponse(http.StatusOK, "req-exact", ""),
		tencentDescribeResponseFor("a.wild.example.com", http.StatusOK, "req-read-a", map[string]any{"Switch": "off"}, ""),
		tencentUpdateResponse(http.StatusOK, "req-a", ""),
		tencentErrorEnvelopeResponse(http.StatusOK, "req-error", "ResourceNotFound.CdnHostNotExists"),
	}}
	p := withFakeJSON(fake)
	cfg := mustTencentConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure from the third expanded domain")
	}
	if failure.Entry != 3 {
		t.Fatalf("entry = %d, want 3", failure.Entry)
	}
	if !failure.Expanded {
		t.Fatalf("domain failure does not report that the list was expanded")
	}
	message := failure.Err.Error()
	if !strings.Contains(message, "expanded from wildcard entry 2 of 3") {
		t.Fatalf("failure does not name the source wildcard entry: %s", message)
	}
	for _, leaked := range []string{"b.wild.example.com", "a.wild.example.com", "remote-marker", tencentTestSecretID, tencentTestSecretKey} {
		if strings.Contains(message, leaked) {
			t.Fatalf("failure leaked %q", leaked)
		}
	}
	if len(fake.Calls) != 6 {
		t.Fatalf("API calls = %d, want list plus updates through the failing domain", len(fake.Calls))
	}
}

func TestTencentPushExpandedExactDomainFailureNamesConfigEntry(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.wild.example.com", "b.wild.example.com", "exact.example.com"})
	values := tencentValues()
	values[target.FieldCDNDomain] = "*.wild.example.com, exact.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDomainsResponse("req-list",
			tencentDomainEntry("a.wild.example.com", "online"),
			tencentDomainEntry("b.wild.example.com", "online"),
		),
		tencentDescribeResponseFor("a.wild.example.com", http.StatusOK, "req-read-a", map[string]any{"Switch": "off"}, ""),
		tencentUpdateResponse(http.StatusOK, "req-a", ""),
		tencentDescribeResponseFor("b.wild.example.com", http.StatusOK, "req-read-b", map[string]any{"Switch": "off"}, ""),
		tencentUpdateResponse(http.StatusOK, "req-b", ""),
		tencentDescribeResponseFor("exact.example.com", http.StatusOK, "req-read-exact", nil, ""),
	}}
	p := withFakeJSON(fake)
	cfg := mustTencentConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure from the exact entry")
	}
	if failure.Entry != 3 {
		t.Fatalf("entry = %d, want 3", failure.Entry)
	}
	if !failure.Expanded {
		t.Fatalf("domain failure does not report that the list was expanded")
	}
	message := failure.Err.Error()
	if !strings.Contains(message, "config entry 2 of 2") {
		t.Fatalf("failure does not name the source config entry: %s", message)
	}
	if strings.Contains(message, "wildcard entry") {
		t.Fatalf("failure repeated a wildcard source for an exact entry: %s", message)
	}
	for _, leaked := range []string{"exact.example.com", "a.wild.example.com", "b.wild.example.com"} {
		if strings.Contains(message, leaked) {
			t.Fatalf("failure leaked %q", leaked)
		}
	}
}

func TestTencentPushWildcardOriginOnlyAnnotatesDomainErrors(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := tencentValues()
	values[target.FieldCDNDomain] = "*.example.com"

	cases := []struct {
		name      string
		response  *http.Response
		wantField string
		internal  bool
	}{
		{
			name:      "credential error",
			response:  tencentErrorEnvelopeResponse(http.StatusOK, "req-error", "AuthFailure.SecretIdNotFound"),
			wantField: fieldTencentSecretID,
		},
		{
			name:     "internal error",
			response: tencentErrorEnvelopeResponse(http.StatusInternalServerError, "req-error", "InternalError"),
			internal: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
				tencentDomainsResponse("req-list",
					tencentDomainEntry("a.example.com", "online"),
					tencentDomainEntry("b.example.com", "online"),
				),
				tencentDescribeResponseFor("a.example.com", http.StatusOK, "req-read-a", map[string]any{"Switch": "off"}, ""),
				tencentUpdateResponse(http.StatusOK, "req-a", ""),
				tc.response,
			}}
			p := withFakeJSON(fake)
			expanded, err := p.ExpandConfig(context.Background(), mustTencentConfig(t, values))
			if err != nil {
				t.Fatalf("ExpandConfig returned %v", err)
			}

			_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
			var failure *provider.DomainFailure
			if errors.As(err, &failure) {
				t.Fatalf("non-domain error was wrapped as a domain failure")
			}
			if tc.internal {
				providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
			} else {
				providertest.AssertInvalidConfigError(t, err, tc.wantField)
			}
			message := err.Error()
			for _, banned := range []string{"wildcard entry", "config entry", "b.example.com", "remote-marker", tencentTestSecretID, tencentTestSecretKey} {
				if strings.Contains(message, banned) {
					t.Fatalf("non-domain error contained %q: %s", banned, message)
				}
			}
		})
	}
}

func TestTencentExpandConfigCancelsMidMatchLoop(t *testing.T) {
	values := tencentValues()
	values[target.FieldCDNDomain] = "*.example.com"
	items := make([]map[string]any, 1024)
	for i := range items {
		items[i] = tencentDomainEntry(fmt.Sprintf("d%d.example.com", i), "online")
	}
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDomainsResponse("req-list", items...),
	}}
	p := withFakeJSON(fake)
	cfg := mustTencentConfig(t, values)

	ctx := &tencentStepCancelContext{Context: context.Background(), remaining: 7}
	_, err := p.ExpandConfig(ctx, cfg)
	if !errors.Is(err, provider.ErrDeployCanceled) {
		t.Fatalf("error = %v, want ErrDeployCanceled", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want one list call", len(fake.Calls))
	}
}

// tencentStepCancelContext reports context.Canceled after a fixed number of
// Err calls so a test can stop ExpandConfig inside the wildcard matching loop.
type tencentStepCancelContext struct {
	context.Context
	remaining int32
}

func (c *tencentStepCancelContext) Err() error {
	if atomic.AddInt32(&c.remaining, -1) <= 0 {
		return context.Canceled
	}
	return nil
}

func TestTencentHTTPSStatusReadsSwitchFallback(t *testing.T) {
	cases := map[string]string{
		`{"SslStatus":"on","Switch":"off"}`: "on",
		`{"Switch":"on"}`:                   "on",
		`{}`:                                "",
		`null`:                              "",
	}
	for raw, want := range cases {
		if got := tencentHTTPSStatus(json.RawMessage(raw)); got != want {
			t.Errorf("tencentHTTPSStatus(%s) = %q, want %q", raw, got, want)
		}
	}
}

func tencentMultiDomainResponse(domains []map[string]any, requestID string) *http.Response {
	return providertest.JSONResponse(http.StatusOK, map[string]any{
		"Response": map[string]any{
			"RequestId": requestID,
			"Domains":   domains,
		},
	})
}

func TestTencentSelectsExactNormalizedDomain(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentMultiDomainResponse([]map[string]any{
			{"Domain": "other.example.com", "Https": map[string]any{"SslStatus": "off", "Switch": "off"}},
			{"Domain": "CDN.Example.COM", "Https": map[string]any{"SslStatus": "on", "Switch": "on"}},
		}, "req-multi"),
	}}
	p := withFakeJSON(fake)

	result, err := p.DryRun(context.Background(), mustTencentConfig(t, values))
	if err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
	if result.SSLStatus != "on" {
		t.Fatalf("dry run did not use the exact normalized domain entry: %q", result.SSLStatus)
	}
	providertest.AssertNoSecrets(t, result.RequestID, tencentTestSecretID, tencentTestSecretKey,
		values[target.FieldCDNDomain], "other.example.com", cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
}

func TestTencentMissingExactDomainIsEntryFailure(t *testing.T) {
	values := tencentValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentMultiDomainResponse([]map[string]any{
			{"Domain": "other.example.com", "Https": map[string]any{"SslStatus": "on"}},
		}, "req-missing"),
	}}
	p := withFakeJSON(fake)

	_, err := p.DryRun(context.Background(), mustTencentConfig(t, values))
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure")
	}
	if failure.Entry != 1 {
		t.Fatalf("entry = %d, want 1", failure.Entry)
	}
	if strings.Contains(err.Error(), "other.example.com") {
		t.Fatalf("error leaked the response domain")
	}
}

func TestTencentSanitizesResponseRequestID(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDescribeResponse(http.StatusOK, "a.b:injected", map[string]any{"SslStatus": "on"}, ""),
	}}
	client := newTencentClient(tencentTestSecretID, tencentTestSecretKey, fake)

	detail, err := client.describeDomainsConfig(context.Background(), "cdn.example.com")
	if err != nil {
		t.Fatalf("describeDomainsConfig returned %v", err)
	}
	if detail.requestID != "" {
		t.Fatalf("raw Response.RequestId reached the result: %q", detail.requestID)
	}
}

func TestTencentRequiresNonEmptyResponseObject(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()

	bodies := []any{
		map[string]any{},
		map[string]any{"Response": map[string]any{}},
		map[string]any{"Response": nil},
	}
	for _, body := range bodies {
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{providertest.JSONResponse(http.StatusOK, body)}}
		p := withFakeJSON(fake)

		_, err := p.DryRun(context.Background(), mustTencentConfig(t, values))
		rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
		providertest.AssertNoSecrets(t, rpcErr.Message, tencentTestSecretID, tencentTestSecretKey,
			values[target.FieldCDNDomain], cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
	}
}
