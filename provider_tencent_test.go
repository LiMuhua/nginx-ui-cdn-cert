package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/nginxui/plugin-sdk-go/protocol"
)

var (
	_ provider       = (*tencentProvider)(nil)
	_ providerConfig = tencentConfig{}
)

const (
	tencentTestSecretID  = "testid"
	tencentTestSecretKey = "testsecret"
)

func tencentValues() map[string]string {
	return map[string]string{
		fieldTencentSecretID:  tencentTestSecretID,
		fieldTencentSecretKey: tencentTestSecretKey,
		fieldCDNDomain:        "cdn.example.com",
	}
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
	return jsonResponse(status, map[string]any{"Response": response})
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
	return jsonResponse(status, map[string]any{"Response": response})
}

// TestTencentTC3AuthorizationMatchesFixedVector pins the signer to a fixed
// timestamp and body. The expected signature is a hard-coded constant for
// SecretId "testid", SecretKey "testsecret" and the DescribeDomainsConfig
// payload; any change to canonicalization breaks this test.
func TestTencentTC3AuthorizationMatchesFixedVector(t *testing.T) {
	body := `{"Offset":0,"Limit":100,"Filters":[{"Name":"domain","Value":["cdn.example.com"],"Fuzzy":false}]}`
	hashed := hexSHA256([]byte(body))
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

func TestTencentDryRunUsesDescribeAndRealMessage(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		tencentDescribeResponse(http.StatusOK, "req-dry", map[string]any{
			"Switch":    "off",
			"SslStatus": "off",
		}, ""),
	}}
	handler := handlerForProvider(&tencentProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(tencentTargetKind, values, cert, true))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.calls))
	}
	call := fake.calls[0]
	if call.method != http.MethodPost {
		t.Fatalf("method = %q, want POST", call.method)
	}
	if call.url.Path != "/" || call.url.RawQuery != "" {
		t.Fatalf("unexpected request URL path or query")
	}
	if call.host != tencentEndpointHost {
		t.Fatalf("Host = %q", call.host)
	}
	if got := call.header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := call.header.Get("X-TC-Action"); got != "DescribeDomainsConfig" {
		t.Fatalf("X-TC-Action = %q", got)
	}
	if got := call.header.Get("X-TC-Version"); got != tencentAPIVersion {
		t.Fatalf("X-TC-Version = %q", got)
	}
	if call.header.Get("X-TC-Timestamp") == "" {
		t.Fatalf("X-TC-Timestamp is empty")
	}
	if !strings.HasPrefix(call.header.Get("Authorization"), "TC3-HMAC-SHA256 Credential="+tencentTestSecretID+"/") {
		t.Fatalf("Authorization does not use TC3-HMAC-SHA256")
	}
	wantBody := `{"Offset":0,"Limit":100,"Filters":[{"Name":"domain","Value":["cdn.example.com"],"Fuzzy":false}]}`
	if string(call.body) != wantBody {
		t.Fatalf("Describe body differs from the documented shape")
	}

	for _, want := range []string{"Dry run", "Tencent Cloud CDN", "req-dry", "1 CDN domain",
		"current SSL status is off", "No changes were made",
		cert.leaf.NotAfter.UTC().Format("2006-01-02T15:04:05Z")} {
		if !strings.Contains(message, want) {
			t.Fatalf("dry run message does not contain the required token")
		}
	}
	if strings.Contains(message, values[fieldCDNDomain]) {
		t.Fatalf("dry run message contains the configured CDN domain")
	}
	assertNoSecrets(t, message,
		tencentTestSecretID, tencentTestSecretKey, values[fieldCDNDomain],
		"cdn.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestTencentPushReadsThenUpdatesHTTPS(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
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
	handler := handlerForProvider(&tencentProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(tencentTargetKind, values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.calls))
	}
	if got := fake.calls[0].header.Get("X-TC-Action"); got != "DescribeDomainsConfig" {
		t.Fatalf("first action = %q", got)
	}
	if got := fake.calls[1].header.Get("X-TC-Action"); got != "UpdateDomainConfig" {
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
	decoder := json.NewDecoder(strings.NewReader(string(fake.calls[1].body)))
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
	wantChain := cert.certPEM
	if !strings.HasSuffix(wantChain, "\n") {
		wantChain += "\n"
	}
	wantChain += cert.chainPEM
	if !strings.HasSuffix(wantChain, "\n") {
		wantChain += "\n"
	}
	if update.HTTPS.CertInfo["Certificate"] != wantChain {
		t.Fatalf("CertInfo.Certificate does not match the full chain")
	}
	if update.HTTPS.CertInfo["PrivateKey"] != cert.keyPEM {
		t.Fatalf("CertInfo.PrivateKey does not match the private key")
	}

	for _, want := range []string{"req-update", "1 CDN domain", cert.leaf.NotAfter.UTC().Format("2006-01-02T15:04:05Z")} {
		if !strings.Contains(message, want) {
			t.Fatalf("success message does not contain the required token")
		}
	}
	if strings.Contains(message, values[fieldCDNDomain]) {
		t.Fatalf("success message contains the configured CDN domain")
	}
	assertNoSecrets(t, message,
		tencentTestSecretID, tencentTestSecretKey, values[fieldCDNDomain],
		"cdn.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestTencentDryRunEmptyDomainsIsEntryFailure(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := tencentValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	fake := &fakeJSONCDN{responses: []*http.Response{
		tencentDescribeResponseFor("a.example.com", http.StatusOK, "req-first", map[string]any{"Switch": "on", "SslStatus": "on"}, ""),
		tencentDescribeResponseFor("b.example.com", http.StatusOK, "req-second", nil, ""),
	}}
	handler := handlerForProvider(&tencentProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(tencentTargetKind, values, cert, true))
	assertInvalidConfigError(t, err, fieldCDNDomain)
	if !strings.Contains(err.Error(), "entry 2 of 3") {
		t.Fatalf("error does not identify the failing entry")
	}
	if len(fake.calls) != 2 {
		t.Fatalf("API calls = %d, want 2 and no third domain", len(fake.calls))
	}
	assertNoSecrets(t, err.Error(), "a.example.com", "b.example.com", "c.example.com",
		tencentTestSecretID, tencentTestSecretKey, cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestTencentPushStopsAtFailingDomain(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := tencentValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	fake := &fakeJSONCDN{responses: []*http.Response{
		tencentDescribeResponseFor("a.example.com", http.StatusOK, "req-read-a", map[string]any{"Switch": "off"}, ""),
		tencentUpdateResponse(http.StatusOK, "req-a", ""),
		tencentDescribeResponseFor("b.example.com", http.StatusOK, "req-read-b", map[string]any{"Switch": "off"}, ""),
		tencentUpdateResponse(http.StatusOK, "req-b", "ResourceNotFound.CdnHostNotExists"),
	}}
	handler := handlerForProvider(&tencentProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(tencentTargetKind, values, cert, false))
	if message != "" {
		t.Fatalf("Push returned a message after a failure")
	}
	assertInvalidConfigError(t, err, fieldCDNDomain)
	if !strings.Contains(err.Error(), "entry 2 of 3") {
		t.Fatalf("error does not identify the failing entry")
	}
	if len(fake.calls) != 4 {
		t.Fatalf("API calls = %d, want 4 and no calls for the third domain", len(fake.calls))
	}
	if strings.Contains(err.Error(), "b.example.com") || strings.Contains(err.Error(), "remote-marker") {
		t.Fatalf("error leaked the domain or remote message")
	}
	assertNoSecrets(t, err.Error(), "a.example.com", "b.example.com", "c.example.com",
		tencentTestSecretID, tencentTestSecretKey, cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestTencentCredentialErrorsAreNotAnnotated(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := tencentValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com,c.example.com"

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
			fake := &fakeJSONCDN{responses: []*http.Response{
				tencentDescribeResponseFor("a.example.com", http.StatusOK, "req-read", map[string]any{"Switch": "off"}, ""),
				tencentUpdateResponse(http.StatusOK, "req-error", tc.code),
			}}
			handler := handlerForProvider(&tencentProvider{newDoer: func() httpDoer { return fake }})

			_, err := handler.Push(context.Background(), deployRequestForKind(tencentTargetKind, values, cert, false))
			assertInvalidConfigError(t, err, tc.wantField)
			if strings.Contains(err.Error(), "entry ") {
				t.Fatalf("credential error was annotated with a domain entry")
			}
			if strings.Contains(err.Error(), "remote-marker") || strings.Contains(err.Error(), "b.example.com") {
				t.Fatalf("credential error leaked remote text or a domain")
			}
			assertNoSecrets(t, err.Error(), "a.example.com", "b.example.com", "c.example.com",
				tencentTestSecretID, tencentTestSecretKey, cert.keyPEM, cert.certPEM, cert.chainPEM)
		})
	}
}

func TestTencentMapsErrors(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()

	cases := []struct {
		name      string
		status    int
		code      string
		wantCode  int
		wantField string
		annotated bool
	}{
		{name: "domain not found", status: 200, code: "ResourceNotFound.CdnHostNotExists", wantCode: protocol.CodeInvalidConfig, wantField: fieldCDNDomain, annotated: true},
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
			fake := &fakeJSONCDN{responses: []*http.Response{
				tencentDescribeResponse(http.StatusOK, "req-read", map[string]any{"Switch": "off"}, ""),
				tencentUpdateResponse(tc.status, "req-error", tc.code),
			}}
			handler := handlerForProvider(&tencentProvider{newDoer: func() httpDoer { return fake }})
			_, err := handler.Push(context.Background(), deployRequestForKind(tencentTargetKind, values, cert, false))
			if len(fake.calls) != 2 {
				t.Fatalf("API calls = %d, want 2", len(fake.calls))
			}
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
			assertNoSecrets(t, err.Error(), tencentTestSecretID, tencentTestSecretKey,
				values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
		})
	}
}

func TestTencentTransportErrorIsInternalAndRedacted(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()
	fake := &fakeJSONCDN{errAt: map[int]error{
		1: errors.New("dial tcp for cdn.example.com with " + tencentTestSecretKey + " failed"),
	}}
	handler := handlerForProvider(&tencentProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(tencentTargetKind, values, cert, false))
	assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if strings.Contains(err.Error(), "dial tcp") || strings.Contains(err.Error(), values[fieldCDNDomain]) {
		t.Fatalf("internal error leaked transport details")
	}
	assertNoSecrets(t, err.Error(), tencentTestSecretID, tencentTestSecretKey,
		values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestTencentResponseTooLargeIsInternal(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()
	body := strings.Repeat("x", providerMaxResponseBytes+1)
	fake := &fakeJSONCDN{responses: []*http.Response{{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}}}
	handler := handlerForProvider(&tencentProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(tencentTargetKind, values, cert, false))
	rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
	assertNoSecrets(t, rpcErr.Message, tencentTestSecretID, tencentTestSecretKey,
		values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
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
				fieldCDNDomain:        "cdn.example.com",
			},
			field: fieldTencentSecretID,
		},
		{
			name: "missing secret key",
			values: map[string]string{
				fieldTencentSecretID: tencentTestSecretID,
				fieldCDNDomain:       "cdn.example.com",
			},
			field: fieldTencentSecretKey,
		},
		{
			name: "missing domain",
			values: map[string]string{
				fieldTencentSecretID:  tencentTestSecretID,
				fieldTencentSecretKey: tencentTestSecretKey,
			},
			field: fieldCDNDomain,
		},
		{
			name: "invalid domain",
			values: map[string]string{
				fieldTencentSecretID:  tencentTestSecretID,
				fieldTencentSecretKey: tencentTestSecretKey,
				fieldCDNDomain:        "https://cdn.example.com",
			},
			field: fieldCDNDomain,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeJSONCDN{}
			handler := handlerForProvider(&tencentProvider{newDoer: func() httpDoer { return fake }})
			if err := handler.Validate(context.Background(), tencentTargetKind, tc.values); err != nil {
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
	return jsonResponse(http.StatusOK, map[string]any{
		"Response": map[string]any{
			"RequestId": requestID,
			"Domains":   domains,
		},
	})
}

func TestTencentSelectsExactNormalizedDomain(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		tencentMultiDomainResponse([]map[string]any{
			{"Domain": "other.example.com", "Https": map[string]any{"SslStatus": "off", "Switch": "off"}},
			{"Domain": "CDN.Example.COM", "Https": map[string]any{"SslStatus": "on", "Switch": "on"}},
		}, "req-multi"),
	}}
	handler := handlerForProvider(&tencentProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(tencentTargetKind, values, cert, true))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.calls))
	}
	if !strings.Contains(message, "current SSL status is on") {
		t.Fatalf("dry run did not use the exact normalized domain entry")
	}
	if strings.Contains(message, "current SSL status is off") {
		t.Fatalf("dry run used a different domain entry")
	}
	assertNoSecrets(t, message, tencentTestSecretID, tencentTestSecretKey,
		values[fieldCDNDomain], "other.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestTencentMissingExactDomainIsEntryFailure(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		tencentMultiDomainResponse([]map[string]any{
			{"Domain": "other.example.com", "Https": map[string]any{"SslStatus": "on"}},
		}, "req-missing"),
	}}
	handler := handlerForProvider(&tencentProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(tencentTargetKind, values, cert, true))
	assertInvalidConfigError(t, err, fieldCDNDomain)
	if !strings.Contains(err.Error(), "entry 1 of 1") {
		t.Fatalf("missing exact domain was not mapped to the entry")
	}
	if strings.Contains(err.Error(), "other.example.com") {
		t.Fatalf("error leaked the response domain")
	}
	assertNoSecrets(t, err.Error(), tencentTestSecretID, tencentTestSecretKey,
		values[fieldCDNDomain], "other.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestTencentSanitizesResponseRequestID(t *testing.T) {
	fake := &fakeJSONCDN{responses: []*http.Response{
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
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()

	bodies := []any{
		map[string]any{},
		map[string]any{"Response": map[string]any{}},
		map[string]any{"Response": nil},
	}
	for i, body := range bodies {
		fake := &fakeJSONCDN{responses: []*http.Response{jsonResponse(http.StatusOK, body)}}
		handler := handlerForProvider(&tencentProvider{newDoer: func() httpDoer { return fake }})

		message, err := handler.Push(context.Background(), deployRequestForKind(tencentTargetKind, values, cert, true))
		if message != "" {
			t.Fatalf("case %d returned a success message without a Response object", i+1)
		}
		rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
		assertNoSecrets(t, rpcErr.Message, tencentTestSecretID, tencentTestSecretKey,
			values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
	}
}
