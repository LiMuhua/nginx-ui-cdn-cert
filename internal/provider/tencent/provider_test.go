package tencent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
	"github.com/limuhua/aliyun-cdn-cert/internal/providertest"
	"github.com/limuhua/aliyun-cdn-cert/internal/target"
)

var (
	_ provider.Provider = (*tencentProvider)(nil)
	_ provider.Config   = tencentConfig{}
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

	var update struct {
		Domain string `json:"Domain"`
		HTTPS  struct {
			Switch            string          `json:"Switch"`
			HTTP2             string          `json:"Http2"`
			ServerCertificate string          `json:"ServerCertificate"`
			CertInfo          map[string]any  `json:"CertInfo"`
			ClientCertInfo    map[string]any  `json:"ClientCertInfo"`
			SslStatus         json.RawMessage `json:"SslStatus"`
			CertID            json.RawMessage `json:"CertId"`
		} `json:"Https"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(fake.Calls[1].Body)))
	decoder.UseNumber()
	if err := decoder.Decode(&update); err != nil {
		t.Fatalf("UpdateDomainConfig body is not valid JSON: %v", err)
	}
	if update.Domain != "cdn.example.com" {
		t.Fatalf("Domain was not the configured value")
	}
	if update.HTTPS.Switch != "on" {
		t.Fatalf("Switch = %q, want on", update.HTTPS.Switch)
	}
	if update.HTTPS.HTTP2 != "on" {
		t.Fatalf("existing Http2 attribute was not preserved")
	}
	if update.HTTPS.ServerCertificate != "server-cert" {
		t.Fatalf("existing ServerCertificate attribute was not preserved")
	}
	if len(update.HTTPS.CertID) != 0 {
		t.Fatalf("response-only CertId was sent back")
	}
	if len(update.HTTPS.SslStatus) != 0 {
		t.Fatalf("response-only SslStatus was sent back")
	}
	if len(update.HTTPS.CertInfo) != 2 {
		t.Fatalf("CertInfo has %d fields, want Certificate and PrivateKey only", len(update.HTTPS.CertInfo))
	}
	if len(update.HTTPS.ClientCertInfo) != 2 {
		t.Fatalf("ClientCertInfo has %d fields, want Certificate and PrivateKey only", len(update.HTTPS.ClientCertInfo))
	}
	if update.HTTPS.ClientCertInfo["Certificate"] != "client-certificate" ||
		update.HTTPS.ClientCertInfo["PrivateKey"] != "client-private-key" {
		t.Fatalf("ClientCertInfo certificate fields were not preserved")
	}
	for _, key := range []string{"ExpireTime", "DeployTime", "Message", "From"} {
		if _, ok := update.HTTPS.ClientCertInfo[key]; ok {
			t.Fatalf("response-only ClientCertInfo field %s was sent back", key)
		}
	}
	wantChain := cert.CertPEM
	if !strings.HasSuffix(wantChain, "\n") {
		wantChain += "\n"
	}
	wantChain += cert.ChainPEM
	if !strings.HasSuffix(wantChain, "\n") {
		wantChain += "\n"
	}
	if update.HTTPS.CertInfo["Certificate"] != wantChain {
		t.Fatalf("CertInfo.Certificate does not match the full chain")
	}
	if update.HTTPS.CertInfo["PrivateKey"] != cert.KeyPEM {
		t.Fatalf("CertInfo.PrivateKey does not match the private key")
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
