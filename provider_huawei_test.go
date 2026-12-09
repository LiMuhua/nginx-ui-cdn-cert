package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"
)

var (
	_ provider       = (*huaweiProvider)(nil)
	_ providerConfig = huaweiConfig{}
)

const (
	huaweiTestAccessKey    = "testak"
	huaweiTestSecretKey    = "testsk"
	huaweiTestProjectID    = "ep-project-123"
	huaweiRemoteMessageTag = "huawei-remote-marker"
)

func huaweiValues() map[string]string {
	return map[string]string{
		fieldAccessKeyID:         huaweiTestAccessKey,
		fieldAccessKeySecret:     huaweiTestSecretKey,
		fieldEnterpriseProjectID: huaweiTestProjectID,
		fieldCDNDomain:           "cdn.example.com",
	}
}

func huaweiErrorResponse(status int, code, requestID, headerRequestID string) *http.Response {
	resp := jsonResponse(status, map[string]any{
		"error_code": code,
		"error_msg":  huaweiRemoteMessageTag + " for cdn.example.com with testsk that must never be returned",
		"request_id": requestID,
	})
	if headerRequestID != "" {
		resp.Header.Set("X-Request-Id", headerRequestID)
	}
	return resp
}

func huaweiListResponse(domains []map[string]any, requestID, headerRequestID string) *http.Response {
	resp := jsonResponse(http.StatusOK, map[string]any{
		"request_id": requestID,
		"domains":    domains,
	})
	if headerRequestID != "" {
		resp.Header.Set("X-Request-Id", headerRequestID)
	}
	return resp
}

func huaweiUpdateResponse(status string, results []map[string]any, requestID, headerRequestID string) *http.Response {
	resp := jsonResponse(http.StatusOK, map[string]any{
		"status":     status,
		"result":     results,
		"request_id": requestID,
	})
	if headerRequestID != "" {
		resp.Header.Set("X-Request-Id", headerRequestID)
	}
	return resp
}

func huaweiSuccessResults(domains []string) []map[string]any {
	results := make([]map[string]any, 0, len(domains))
	for _, domain := range domains {
		results = append(results, map[string]any{
			"domain_name": domain,
			"status":      "success",
		})
	}
	return results
}

func huaweiConfigResponse(http2Status, originProtocol, redirectStatus, redirectType, requestID string) *http.Response {
	return jsonResponse(http.StatusOK, map[string]any{
		"configs": map[string]any{
			"https": map[string]any{
				"http2_status": http2Status,
				"force_redirect": map[string]any{
					"status": redirectStatus,
					"type":   redirectType,
				},
			},
			"origin_protocol": originProtocol,
		},
		"request_id": requestID,
	})
}

func huaweiConfigResponses(domains []string, http2Status, originProtocol, redirectStatus, redirectType, requestID string) []*http.Response {
	responses := make([]*http.Response, 0, len(domains))
	for range domains {
		responses = append(responses, huaweiConfigResponse(http2Status, originProtocol, redirectStatus, redirectType, requestID))
	}
	return responses
}

// TestHuaweiSignerMatchesFixedVector pins canonicalization and the signature
// for a fixed GET because the SDK-HMAC-SHA256 canonical request is the part
// most likely to drift.
func TestHuaweiSignerMatchesFixedVector(t *testing.T) {
	query := url.Values{}
	query.Set("domain_name", "cdn.example.com")
	query.Set("exact_match", "true")
	query.Set("page_size", "10")
	query.Set("page_number", "1")

	wantCanonical := "GET\n/v1.0/cdn/domains/\n" +
		"domain_name=cdn.example.com&exact_match=true&page_number=1&page_size=10\n" +
		"host:cdn.myhuaweicloud.com\nx-sdk-date:20261209T020304Z\n\n" +
		"host;x-sdk-date\n" +
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got := huaweiCanonicalRequest(http.MethodGet, huaweiListPath, query, "20261209T020304Z", nil); got != wantCanonical {
		t.Fatalf("canonical request mismatch\n got: %q\nwant: %q", got, wantCanonical)
	}

	const wantSignature = "ccd40dc330013ce64e3c6f6eadb0fb87997e490041cdb497134f1df1bd1e77d7"
	wantAuth := "SDK-HMAC-SHA256 Access=" + huaweiTestAccessKey +
		", SignedHeaders=host;x-sdk-date, Signature=" + wantSignature
	if got := huaweiAuthorization(huaweiTestAccessKey, huaweiTestSecretKey,
		"20261209T020304Z", http.MethodGet, huaweiListPath, query, nil); got != wantAuth {
		t.Fatalf("authorization mismatch\n got: %s\nwant: %s", got, wantAuth)
	}
}

func TestHuaweiDryRunListsEachDomain(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := huaweiValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		huaweiListResponse([]map[string]any{{
			"domain_name":   "cdn.example.com",
			"domain_status": "online",
			"https_status":  1,
		}}, "req-body", "req-header"),
	}}
	handler := handlerForProvider(&huaweiProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(huaweiTargetKind, values, cert, true))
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
	if call.url.Path != huaweiListPath {
		t.Fatalf("path = %q", call.url.Path)
	}
	query := call.url.Query()
	for key, want := range map[string]string{
		"domain_name":            "cdn.example.com",
		"exact_match":            "true",
		"page_size":              "10",
		"page_number":            "1",
		fieldEnterpriseProjectID: huaweiTestProjectID,
	} {
		if got := query.Get(key); got != want {
			t.Fatalf("query %s was not the configured value", key)
		}
	}
	if len(call.body) != 0 {
		t.Fatalf("GET request has a body")
	}
	if got := call.header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}
	if call.header.Get("X-Sdk-Date") == "" {
		t.Fatalf("X-Sdk-Date is empty")
	}
	if !strings.HasPrefix(call.header.Get("Authorization"),
		"SDK-HMAC-SHA256 Access="+huaweiTestAccessKey+", SignedHeaders=host;x-sdk-date, Signature=") {
		t.Fatalf("Authorization is not SDK-HMAC-SHA256")
	}
	if call.host != huaweiEndpointHost {
		t.Fatalf("Host = %q", call.host)
	}

	for _, want := range []string{"Dry run", "Huawei Cloud CDN", "req-header", "1 CDN domain",
		"current SSL status is on", "current domain status is online", "No changes were made",
		cert.leaf.NotAfter.UTC().Format("2006-01-02T15:04:05Z")} {
		if !strings.Contains(message, want) {
			t.Fatalf("dry run message does not contain the required token")
		}
	}
	if strings.Contains(message, values[fieldCDNDomain]) {
		t.Fatalf("dry run message contains the configured CDN domain")
	}
	assertNoSecrets(t, message, huaweiTestAccessKey, huaweiTestSecretKey,
		huaweiTestProjectID, values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func hundredDomains() []string {
	domains := make([]string, maxCDNDomains)
	for i := range domains {
		domains[i] = fmt.Sprintf("d%d.example.com", i+1)
	}
	return domains
}

func TestHuaweiPushChunksIntoBatchesOf50(t *testing.T) {
	domains := hundredDomains()
	cert := makeTestCertificate(t, domains)
	values := huaweiValues()
	values[fieldCDNDomain] = strings.Join(domains, ",")
	wantCertName := "nginx-ui-" + hexSHA256([]byte(fullChainPEM(deployCertFrom(cert))))[:24]

	responses := huaweiConfigResponses(domains, "on", "follow", "off", "http", "req-config")
	responses = append(responses,
		huaweiUpdateResponse("success", huaweiSuccessResults(domains[:50]), "req-first", "req-first-header"),
		huaweiUpdateResponse("success", huaweiSuccessResults(domains[50:]), "req-second", ""),
	)
	fake := &fakeJSONCDN{responses: responses}
	handler := handlerForProvider(&huaweiProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(huaweiTargetKind, values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != len(domains)+2 {
		t.Fatalf("API calls = %d, want %d config reads and 2 updates", len(fake.calls), len(domains))
	}

	// Every domain is read through ShowDomainFullConfig before any update.
	for i, domain := range domains {
		call := fake.calls[i]
		if call.method != http.MethodGet {
			t.Fatalf("config call %d method = %q, want GET", i+1, call.method)
		}
		if call.url.Path != huaweiDomainConfigPrefix+domain+huaweiDomainConfigSuffix {
			t.Fatalf("config call %d path = %q", i+1, call.url.Path)
		}
		if got := call.url.Query().Get(fieldEnterpriseProjectID); got != huaweiTestProjectID {
			t.Fatalf("config call %d lacks the enterprise project id", i+1)
		}
	}

	wantChain := fullChainPEM(deployCertFrom(cert))
	for batchIndex := 0; batchIndex < 2; batchIndex++ {
		callIndex := len(domains) + batchIndex
		call := fake.calls[callIndex]
		if call.method != http.MethodPut {
			t.Fatalf("update %d method = %q, want PUT", batchIndex+1, call.method)
		}
		// The wire path has no trailing slash; the signature canonical URI
		// adds one separately.
		if call.url.Path != huaweiUpdatePath {
			t.Fatalf("update %d wire path = %q, want %q", batchIndex+1, call.url.Path, huaweiUpdatePath)
		}
		if strings.HasSuffix(huaweiUpdatePath, "/") {
			t.Fatalf("update wire path must not end with a slash")
		}

		var payload struct {
			HTTPS struct {
				DomainName      string `json:"domain_name"`
				HTTPSwitch      int    `json:"https_switch"`
				CertName        string `json:"cert_name"`
				Certificate     string `json:"certificate"`
				PrivateKey      string `json:"private_key"`
				CertificateType int    `json:"certificate_type"`
				HTTP2           int    `json:"http2"`
				AccessOriginWay int    `json:"access_origin_way"`
				ForceRedirect   struct {
					Switch       int    `json:"switch"`
					RedirectType string `json:"redirect_type"`
				} `json:"force_redirect_config"`
				ForceRedirectHTTPS int `json:"force_redirect_https"`
			} `json:"https"`
		}
		if err := json.Unmarshal(call.body, &payload); err != nil {
			t.Fatalf("update %d body is not valid JSON: %v", batchIndex+1, err)
		}
		batch := domains[batchIndex*50 : (batchIndex+1)*50]
		if payload.HTTPS.DomainName != strings.Join(batch, ",") {
			t.Fatalf("update %d domain_name is not the expected batch", batchIndex+1)
		}
		if strings.Count(payload.HTTPS.DomainName, ",") != 49 {
			t.Fatalf("update %d does not contain exactly 50 domains", batchIndex+1)
		}
		if payload.HTTPS.HTTPSwitch != 1 {
			t.Fatalf("update %d https_switch != 1", batchIndex+1)
		}
		if payload.HTTPS.CertName != wantCertName {
			t.Fatalf("update %d cert_name is not deterministic", batchIndex+1)
		}
		if payload.HTTPS.Certificate != wantChain {
			t.Fatalf("update %d certificate is not the full chain", batchIndex+1)
		}
		if payload.HTTPS.PrivateKey != cert.keyPEM {
			t.Fatalf("update %d private_key does not match", batchIndex+1)
		}
		if payload.HTTPS.CertificateType != 0 {
			t.Fatalf("update %d certificate_type != 0", batchIndex+1)
		}
		if payload.HTTPS.HTTP2 != 1 || payload.HTTPS.AccessOriginWay != 1 ||
			payload.HTTPS.ForceRedirect.Switch != 0 || payload.HTTPS.ForceRedirect.RedirectType != "http" ||
			payload.HTTPS.ForceRedirectHTTPS != 0 {
			t.Fatalf("update %d did not preserve the read HTTPS settings", batchIndex+1)
		}
	}

	for _, want := range []string{"req-first-header", "100 CDN domains",
		cert.leaf.NotAfter.UTC().Format("2006-01-02T15:04:05Z")} {
		if !strings.Contains(message, want) {
			t.Fatalf("success message does not contain the required token")
		}
	}
	assertNoSecrets(t, message, huaweiTestAccessKey, huaweiTestSecretKey,
		values[fieldCDNDomain], "d1.example.com", "d100.example.com",
		cert.keyPEM, cert.certPEM, cert.chainPEM)
}

// deployCertFrom adapts the test certificate to the provider input.
func deployCertFrom(cert testCert) sdk.DeployCertificate {
	return sdk.DeployCertificate{
		CertificatePEM: cert.certPEM,
		PrivateKeyPEM:  cert.keyPEM,
		ChainPEM:       cert.chainPEM,
	}
}

func TestHuaweiPushReportsPartialFailureAtGlobalEntry(t *testing.T) {
	domains := hundredDomains()
	cert := makeTestCertificate(t, domains)
	values := huaweiValues()
	values[fieldCDNDomain] = strings.Join(domains, ",")

	responses := huaweiConfigResponses(domains, "off", "follow", "off", "http", "")
	responses = append(responses,
		huaweiUpdateResponse("success", huaweiSuccessResults(domains[:50]), "req-first", ""),
		huaweiUpdateResponse("success", []map[string]any{
			{"domain_name": domains[50], "status": "success"},
			{"domain_name": domains[51], "status": "success"},
			{"domain_name": domains[52], "status": "fail", "reason": huaweiRemoteMessageTag},
		}, "req-second", ""),
	)
	fake := &fakeJSONCDN{responses: responses}
	handler := handlerForProvider(&huaweiProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(huaweiTargetKind, values, cert, false))
	if message != "" {
		t.Fatalf("Push returned a message after a partial failure")
	}
	assertInvalidConfigError(t, err, fieldCDNDomain)
	if !strings.Contains(err.Error(), "entry 53 of 100") {
		t.Fatalf("error does not identify the failing domain entry")
	}
	if len(fake.calls) != len(domains)+2 {
		t.Fatalf("API calls = %d, want %d reads and 2 updates", len(fake.calls), len(domains))
	}
	if strings.Contains(err.Error(), huaweiRemoteMessageTag) || strings.Contains(err.Error(), domains[52]) {
		t.Fatalf("error leaked remote text or the failing domain")
	}
	assertNoSecrets(t, err.Error(), huaweiTestAccessKey, huaweiTestSecretKey,
		huaweiTestProjectID, domains[0], domains[52], cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestHuaweiPushTopLevelFailureIsEntryOne(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := huaweiValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	responses := huaweiConfigResponses([]string{"a.example.com", "b.example.com", "c.example.com"}, "off", "follow", "off", "http", "")
	responses = append(responses, huaweiUpdateResponse("fail", nil, "req-fail", ""))
	fake := &fakeJSONCDN{responses: responses}
	handler := handlerForProvider(&huaweiProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(huaweiTargetKind, values, cert, false))
	assertInvalidConfigError(t, err, fieldCDNDomain)
	if !strings.Contains(err.Error(), "entry 1 of 3") {
		t.Fatalf("error does not identify the first entry")
	}
	if len(fake.calls) != 4 {
		t.Fatalf("API calls = %d, want 3 reads and 1 update", len(fake.calls))
	}
	assertNoSecrets(t, err.Error(), huaweiTestAccessKey, huaweiTestSecretKey,
		huaweiTestProjectID, "a.example.com", "b.example.com", "c.example.com",
		cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestHuaweiDryRunEmptyDomainsIsEntryFailure(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := huaweiValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		huaweiListResponse(nil, "req-empty", ""),
	}}
	handler := handlerForProvider(&huaweiProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(huaweiTargetKind, values, cert, true))
	assertInvalidConfigError(t, err, fieldCDNDomain)
	if !strings.Contains(err.Error(), "entry 1 of 1") {
		t.Fatalf("error does not identify the failing entry")
	}
	assertNoSecrets(t, err.Error(), huaweiTestAccessKey, huaweiTestSecretKey,
		huaweiTestProjectID, values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestHuaweiMapsErrors(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := huaweiValues()

	cases := []struct {
		name      string
		status    int
		code      string
		wantCode  int
		wantField string
		annotated bool
	}{
		{name: "signature auth failure", status: 200, code: "CDN.0002", wantCode: protocol.CodeInvalidConfig, wantField: fieldAccessKeySecret},
		{name: "gateway auth failure", status: 200, code: "APIGW.0301", wantCode: protocol.CodeInvalidConfig, wantField: fieldAccessKeyID},
		{name: "access key invalid", status: 200, code: "CDN.0004", wantCode: protocol.CodeInvalidConfig, wantField: fieldAccessKeyID},
		{name: "enterprise project unauthorized", status: 200, code: "CDN.0020", wantCode: protocol.CodeInvalidConfig, wantField: fieldEnterpriseProjectID},
		{name: "account in arrears", status: 200, code: "CDN.0021", wantCode: protocol.CodeInvalidConfig, wantField: fieldAccessKeyID},
		{name: "domain not found", status: 200, code: "CDN.0105", wantCode: protocol.CodeInvalidConfig, wantField: fieldCDNDomain, annotated: true},
		{name: "domain invalid", status: 200, code: "CDN.0003", wantCode: protocol.CodeInvalidConfig, wantField: fieldCDNDomain, annotated: true},
		{name: "certificate invalid", status: 200, code: "CDN.0402", wantCode: protocol.CodeInvalidParams},
		{name: "certificate chain invalid", status: 200, code: "CDN.0414", wantCode: protocol.CodeInvalidParams},
		{name: "unauthorized", status: 401, wantCode: protocol.CodeInvalidConfig, wantField: fieldAccessKeyID},
		{name: "forbidden", status: 403, wantCode: protocol.CodeInvalidConfig, wantField: fieldAccessKeyID},
		{name: "server error", status: 500, code: "CDN.9999", wantCode: protocol.CodeInternalError},
		{name: "unknown client", status: 422, code: "CDN.7777", wantCode: protocol.CodeInternalError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeJSONCDN{responses: []*http.Response{
				huaweiErrorResponse(tc.status, tc.code, "req-error", ""),
			}}
			handler := handlerForProvider(&huaweiProvider{newDoer: func() httpDoer { return fake }})

			_, err := handler.Push(context.Background(), deployRequestForKind(huaweiTargetKind, values, cert, true))
			if tc.wantCode == protocol.CodeInvalidConfig {
				assertInvalidConfigError(t, err, tc.wantField)
			} else {
				assertRPCErrorCode(t, err, tc.wantCode)
			}
			if strings.Contains(err.Error(), "entry ") != tc.annotated {
				t.Fatalf("domain entry annotation differs from expectation")
			}
			if strings.Contains(err.Error(), huaweiRemoteMessageTag) ||
				strings.Contains(err.Error(), values[fieldCDNDomain]) ||
				strings.Contains(err.Error(), huaweiTestProjectID) {
				t.Fatalf("error leaked remote text, the domain or the enterprise project id")
			}
			assertNoSecrets(t, err.Error(), huaweiTestAccessKey, huaweiTestSecretKey,
				values[fieldCDNDomain], huaweiTestProjectID, cert.keyPEM, cert.certPEM, cert.chainPEM)
		})
	}
}

func TestHuaweiTransportErrorIsInternalAndRedacted(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := huaweiValues()
	fake := &fakeJSONCDN{errAt: map[int]error{
		1: errors.New("dial tcp for cdn.example.com with " + huaweiTestSecretKey + " failed"),
	}}
	handler := handlerForProvider(&huaweiProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(huaweiTargetKind, values, cert, false))
	assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if strings.Contains(err.Error(), "dial tcp") || strings.Contains(err.Error(), values[fieldCDNDomain]) {
		t.Fatalf("internal error leaked transport details")
	}
	assertNoSecrets(t, err.Error(), huaweiTestAccessKey, huaweiTestSecretKey,
		huaweiTestProjectID, values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestHuaweiConfigValidation(t *testing.T) {
	cases := []struct {
		name   string
		values map[string]string
		field  string
	}{
		{
			name: "missing access key id",
			values: map[string]string{
				fieldAccessKeySecret: huaweiTestSecretKey,
				fieldCDNDomain:       "cdn.example.com",
			},
			field: fieldAccessKeyID,
		},
		{
			name: "missing access key secret",
			values: map[string]string{
				fieldAccessKeyID: huaweiTestAccessKey,
				fieldCDNDomain:   "cdn.example.com",
			},
			field: fieldAccessKeySecret,
		},
		{
			name: "missing domain",
			values: map[string]string{
				fieldAccessKeyID:     huaweiTestAccessKey,
				fieldAccessKeySecret: huaweiTestSecretKey,
			},
			field: fieldCDNDomain,
		},
		{
			name: "invalid domain",
			values: map[string]string{
				fieldAccessKeyID:     huaweiTestAccessKey,
				fieldAccessKeySecret: huaweiTestSecretKey,
				fieldCDNDomain:       "*.example.com",
			},
			field: fieldCDNDomain,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeJSONCDN{}
			handler := handlerForProvider(&huaweiProvider{newDoer: func() httpDoer { return fake }})
			err := handler.Validate(context.Background(), huaweiTargetKind, tc.values)
			assertInvalidConfigError(t, err, tc.field)
			if len(fake.calls) != 0 {
				t.Fatalf("Validate contacted the provider")
			}
		})
	}

	cfg, err := parseHuaweiConfig(huaweiValues())
	if err != nil {
		t.Fatalf("parseHuaweiConfig returned %v", err)
	}
	if cfg.EnterpriseProjectID != huaweiTestProjectID {
		t.Fatalf("enterprise project id was not retained")
	}
}

func TestHuaweiCertificateErrorCode(t *testing.T) {
	for _, code := range []string{"cdn.0402", "cdn.0408", "cdn.0414"} {
		if !huaweiCertificateErrorCode(code) {
			t.Fatalf("%s was not classified as a certificate error", code)
		}
	}
	for _, code := range []string{"cdn.0401", "cdn.0415", "cdn.0003", "apigw.0301"} {
		if huaweiCertificateErrorCode(code) {
			t.Fatalf("%s was misclassified as a certificate error", code)
		}
	}
}

func TestHuaweiUpdateWirePathAndCanonicalURI(t *testing.T) {
	const wantWire = "/v1.0/cdn/domains/config-https-info"
	if huaweiUpdatePath != wantWire {
		t.Fatalf("wire path = %q, want %q", huaweiUpdatePath, wantWire)
	}
	if strings.HasSuffix(huaweiUpdatePath, "/") {
		t.Fatalf("wire path must not have a trailing slash")
	}
	if got := huaweiCanonicalURI(huaweiUpdatePath); got != wantWire+"/" {
		t.Fatalf("canonical URI = %q, want a trailing slash", got)
	}
}

func TestHuaweiHTTP200ErrorEnvelopes(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := huaweiValues()

	cases := []struct {
		name      string
		body      map[string]any
		wantField string
	}{
		{
			name: "nested error_code",
			body: map[string]any{
				"error": map[string]any{
					"error_code": "CDN.0020",
					"error_msg":  huaweiRemoteMessageTag,
				},
			},
			wantField: fieldEnterpriseProjectID,
		},
		{
			name: "nested code and message",
			body: map[string]any{
				"error": map[string]any{
					"code":    "CDN.0004",
					"message": huaweiRemoteMessageTag,
				},
			},
			wantField: fieldAccessKeyID,
		},
		{
			name: "top-level code and message",
			body: map[string]any{
				"code":    "CDN.0021",
				"message": huaweiRemoteMessageTag,
			},
			wantField: fieldAccessKeyID,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeJSONCDN{responses: []*http.Response{jsonResponse(http.StatusOK, tc.body)}}
			handler := handlerForProvider(&huaweiProvider{newDoer: func() httpDoer { return fake }})

			_, err := handler.Push(context.Background(), deployRequestForKind(huaweiTargetKind, values, cert, true))
			assertInvalidConfigError(t, err, tc.wantField)
			if strings.Contains(err.Error(), huaweiRemoteMessageTag) {
				t.Fatalf("error echoed the remote message")
			}
			assertNoSecrets(t, err.Error(), huaweiTestAccessKey, huaweiTestSecretKey,
				values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
		})
	}
}

func TestHuaweiPreservesAndGroupsHTTPSSettings(t *testing.T) {
	domains := []string{"a.example.com", "b.example.com", "c.example.com"}
	cert := makeTestCertificate(t, domains)
	values := huaweiValues()
	values[fieldCDNDomain] = strings.Join(domains, ",")

	responses := []*http.Response{
		huaweiConfigResponse("on", "https", "on", "https", "req-config-a"),
		huaweiConfigResponse("on", "https", "on", "https", "req-config-b"),
		huaweiConfigResponse("off", "follow", "off", "http", "req-config-c"),
		huaweiUpdateResponse("success", huaweiSuccessResults(domains[:2]), "req-group1", "req-header-1"),
		huaweiUpdateResponse("success", huaweiSuccessResults(domains[2:]), "req-group2", ""),
	}
	fake := &fakeJSONCDN{responses: responses}
	handler := handlerForProvider(&huaweiProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(huaweiTargetKind, values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 5 {
		t.Fatalf("API calls = %d, want 3 reads and 2 grouped updates", len(fake.calls))
	}

	type update struct {
		HTTPS struct {
			DomainName      string `json:"domain_name"`
			HTTP2           int    `json:"http2"`
			AccessOriginWay int    `json:"access_origin_way"`
			ForceRedirect   struct {
				Switch       int    `json:"switch"`
				RedirectType string `json:"redirect_type"`
			} `json:"force_redirect_config"`
			ForceRedirectHTTPS int `json:"force_redirect_https"`
		} `json:"https"`
	}

	var first update
	if err := json.Unmarshal(fake.calls[3].body, &first); err != nil {
		t.Fatalf("first update body is not valid JSON: %v", err)
	}
	if first.HTTPS.DomainName != "a.example.com,b.example.com" {
		t.Fatalf("first update domain set = %q", first.HTTPS.DomainName)
	}
	if first.HTTPS.HTTP2 != 1 || first.HTTPS.AccessOriginWay != 3 ||
		first.HTTPS.ForceRedirect.Switch != 1 || first.HTTPS.ForceRedirect.RedirectType != "https" ||
		first.HTTPS.ForceRedirectHTTPS != 1 {
		t.Fatalf("first update did not preserve on/https/redirect-https settings")
	}

	var second update
	if err := json.Unmarshal(fake.calls[4].body, &second); err != nil {
		t.Fatalf("second update body is not valid JSON: %v", err)
	}
	if second.HTTPS.DomainName != "c.example.com" {
		t.Fatalf("second update domain set = %q", second.HTTPS.DomainName)
	}
	if second.HTTPS.HTTP2 != 0 || second.HTTPS.AccessOriginWay != 1 ||
		second.HTTPS.ForceRedirect.Switch != 0 || second.HTTPS.ForceRedirect.RedirectType != "http" ||
		second.HTTPS.ForceRedirectHTTPS != 0 {
		t.Fatalf("second update did not preserve off/follow/redirect-off settings")
	}
	if !strings.Contains(message, "req-header-1") {
		t.Fatalf("success message did not use the first batch request id")
	}
	assertNoSecrets(t, message, huaweiTestAccessKey, huaweiTestSecretKey,
		huaweiTestProjectID, values[fieldCDNDomain], domains[0], domains[1], domains[2],
		cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestHuaweiTopLevelFailScansResultFirst(t *testing.T) {
	domains := []string{"a.example.com", "b.example.com"}
	cert := makeTestCertificate(t, domains)
	values := huaweiValues()
	values[fieldCDNDomain] = strings.Join(domains, ",")

	responses := huaweiConfigResponses(domains, "off", "follow", "off", "http", "")
	responses = append(responses, huaweiUpdateResponse("fail", []map[string]any{
		{"domain_name": domains[0], "status": "success"},
		{"domain_name": domains[1], "status": "fail", "reason": huaweiRemoteMessageTag},
	}, "req-fail", ""))
	fake := &fakeJSONCDN{responses: responses}
	handler := handlerForProvider(&huaweiProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(huaweiTargetKind, values, cert, false))
	assertInvalidConfigError(t, err, fieldCDNDomain)
	if !strings.Contains(err.Error(), "entry 2 of 2") {
		t.Fatalf("result scan did not select the failing domain entry, got: %s", err.Error())
	}
	if strings.Contains(err.Error(), huaweiRemoteMessageTag) || strings.Contains(err.Error(), domains[1]) {
		t.Fatalf("error leaked remote text or the failing domain")
	}
	if len(fake.calls) != 3 {
		t.Fatalf("API calls = %d, want 2 reads and 1 update", len(fake.calls))
	}
	assertNoSecrets(t, err.Error(), huaweiTestAccessKey, huaweiTestSecretKey,
		huaweiTestProjectID, domains[0], domains[1], cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestHuaweiConfigReadFailureIsEntryFailure(t *testing.T) {
	domains := []string{"a.example.com", "b.example.com"}
	cert := makeTestCertificate(t, domains)
	values := huaweiValues()
	values[fieldCDNDomain] = strings.Join(domains, ",")

	fake := &fakeJSONCDN{responses: []*http.Response{
		huaweiConfigResponse("on", "follow", "off", "http", "req-a"),
		huaweiErrorResponse(http.StatusOK, "CDN.0105", "req-b", ""),
	}}
	handler := handlerForProvider(&huaweiProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(huaweiTargetKind, values, cert, false))
	assertInvalidConfigError(t, err, fieldCDNDomain)
	if !strings.Contains(err.Error(), "entry 2 of 2") {
		t.Fatalf("read failure was not mapped to the failing entry")
	}
	if len(fake.calls) != 2 {
		t.Fatalf("API calls = %d, want 2 reads and no update", len(fake.calls))
	}
	assertNoSecrets(t, err.Error(), huaweiTestAccessKey, huaweiTestSecretKey,
		huaweiTestProjectID, domains[0], domains[1], cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestHuaweiRejectsOversizedChainBeforeNetwork(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := huaweiValues()
	req := deployRequestForKind(huaweiTargetKind, values, cert, false)
	req.Certificate.ChainPEM = strings.Repeat("A", huaweiMaxChainBytes)

	fake := &fakeJSONCDN{}
	handler := handlerForProvider(&huaweiProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), req)
	rpcErr := assertRPCErrorCode(t, err, protocol.CodeInvalidParams)
	if !strings.Contains(rpcErr.Message, "20 KB") {
		t.Fatalf("oversized chain message does not mention the 20 KB limit")
	}
	if strings.Contains(rpcErr.Message, strings.Repeat("A", 16)) {
		t.Fatalf("oversized chain message echoed chain material")
	}
	if len(fake.calls) != 0 {
		t.Fatalf("provider was contacted before the local chain check")
	}
	assertNoSecrets(t, rpcErr.Message, huaweiTestAccessKey, huaweiTestSecretKey,
		values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestHuaweiHTTPSStatusTextMapsHTTPSOrigin(t *testing.T) {
	cases := map[string]string{
		`0`: "off",
		`1`: "on",
		`2`: "configuring",
		`3`: "https_origin",
	}
	for raw, want := range cases {
		if got := huaweiHTTPSStatusText(json.RawMessage(raw)); got != want {
			t.Errorf("huaweiHTTPSStatusText(%s) = %q, want %q", raw, got, want)
		}
	}
}
