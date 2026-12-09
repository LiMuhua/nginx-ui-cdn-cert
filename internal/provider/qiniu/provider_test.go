package qiniu

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/aliyun-cdn-cert/internal/certificate"
	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
	"github.com/limuhua/aliyun-cdn-cert/internal/providertest"
	"github.com/limuhua/aliyun-cdn-cert/internal/target"
)

var (
	_ provider.Provider = (*qiniuProvider)(nil)
	_ provider.Config   = qiniuConfig{}
)

const (
	qiniuTestAccessKey = "testid"
	qiniuTestSecretKey = "testsecret"
)

func qiniuValues() map[string]string {
	return map[string]string{
		fieldQiniuAccessKey:   qiniuTestAccessKey,
		fieldQiniuSecretKey:   qiniuTestSecretKey,
		target.FieldCDNDomain: "cdn.example.com",
	}
}

func withFakeJSON(fake *providertest.FakeJSONCDN) *qiniuProvider {
	return &qiniuProvider{newDoer: func() provider.HTTPDoer { return fake }}
}

func mustQiniuConfig(t *testing.T, values map[string]string) qiniuConfig {
	t.Helper()
	cfg, err := parseQiniuConfig(values)
	if err != nil {
		t.Fatalf("parseQiniuConfig returned %v", err)
	}
	return cfg
}

func qiniuJSONResponse(status int, requestID string, value any) *http.Response {
	response := providertest.JSONResponse(status, value)
	if requestID != "" {
		response.Header.Set("X-Reqid", requestID)
	}
	return response
}

func qiniuUploadResponse(requestID, certID string) *http.Response {
	return qiniuJSONResponse(http.StatusOK, requestID, map[string]any{"certID": certID})
}

func qiniuSuccessResponse(requestID string) *http.Response {
	return qiniuJSONResponse(http.StatusOK, requestID, map[string]any{})
}

// qiniuErrorResponse builds the real error envelope: a numeric "code" plus a
// Chinese or English "error" message. "error_code" is normally empty.
func qiniuErrorResponse(status int, requestID, errorText string, code any) *http.Response {
	body := map[string]any{}
	if errorText != "" {
		body["error"] = errorText
	}
	switch value := code.(type) {
	case nil:
	case string:
		if value != "" {
			body["code"] = value
		}
	case int:
		body["code"] = value
	}
	return qiniuJSONResponse(status, requestID, body)
}

// qiniuLegacyErrorCodeResponse keeps the rarely used string error_code field
// for the fallback path.
func qiniuLegacyErrorCodeResponse(status int, requestID, errorText, errorCode string) *http.Response {
	return qiniuJSONResponse(status, requestID, map[string]any{
		"error":      errorText,
		"error_code": errorCode,
	})
}

// TestQiniuQBoxSignatureMatchesFixedVector pins the upload signature to the
// exact "/sslcert\n" signing data. The expected value is a hard-coded
// constant for access key "testid" and secret key "testsecret".
func TestQiniuQBoxSignatureMatchesFixedVector(t *testing.T) {
	const wantSign = "iEl4VMPLnsZpINqMX6mX5fXffzQ="
	if got := qiniuHMACSHA1(qiniuTestSecretKey, qiniuQBoxUploadSignData); got != wantSign {
		t.Fatalf("QBox signature mismatch\n got: %s\nwant: %s", got, wantSign)
	}
	want := "QBox " + qiniuTestAccessKey + ":" + wantSign
	if got := qiniuQBoxAuthorization(qiniuTestAccessKey, qiniuTestSecretKey, qiniuQBoxUploadSignData); got != want {
		t.Fatalf("QBox authorization mismatch\n got: %s\nwant: %s", got, want)
	}
}

// TestQiniuSignatureMatchesFixedVector pins the domain binding signature to a
// fixed method, path, date and body.
func TestQiniuSignatureMatchesFixedVector(t *testing.T) {
	const date = "2026-01-02T03:04:05Z"
	const path = "/domain/cdn.example.com/sslize"
	body := []byte(`{"certId":"cert-1","forceHttps":true,"http2Enable":true}`)

	wantSignData := "PUT " + path + "\n" +
		"Host: api.qiniu.com\n" +
		"Content-Type: application/json\n" +
		"X-Qiniu-Date: 2026-01-02T03:04:05Z\n\n" +
		`{"certId":"cert-1","forceHttps":true,"http2Enable":true}`
	if got := qiniuSignData(http.MethodPut, path, date, body); got != wantSignData {
		t.Fatalf("signing data mismatch\n got: %q\nwant: %q", got, wantSignData)
	}

	const wantSign = "Yesf8SfYQfuVaCMUQPo91WsNNbY="
	want := "Qiniu " + qiniuTestAccessKey + ":" + wantSign
	if got := qiniuAPIAuthorization(qiniuTestAccessKey, qiniuTestSecretKey, http.MethodPut, path, date, body); got != want {
		t.Fatalf("Qiniu authorization mismatch\n got: %s\nwant: %s", got, want)
	}
}

func TestQiniuPushUploadsOnceThenBindsEachDomain(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := qiniuValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuUploadResponse("req-upload", "cert-1"),
		qiniuSuccessResponse("req-bind-a"),
		qiniuSuccessResponse("req-bind-b"),
	}}
	p := withFakeJSON(fake)

	result, err := p.Push(context.Background(), mustQiniuConfig(t, values), cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 3 {
		t.Fatalf("API calls = %d, want 3 (one upload and two binds)", len(fake.Calls))
	}

	upload := fake.Calls[0]
	if upload.Method != http.MethodPost {
		t.Fatalf("upload method = %q, want POST", upload.Method)
	}
	if upload.URL.Host != qiniuUploadEndpointHost || upload.URL.Path != qiniuUploadPath {
		t.Fatalf("upload URL = %s", upload.URL.String())
	}
	if upload.Host != qiniuUploadEndpointHost {
		t.Fatalf("upload Host = %q", upload.Host)
	}
	wantUploadAuth := "QBox " + qiniuTestAccessKey + ":" +
		qiniuHMACSHA1(qiniuTestSecretKey, qiniuQBoxUploadSignData)
	if got := upload.Header.Get("Authorization"); got != wantUploadAuth {
		t.Fatalf("upload Authorization does not use QBox signing")
	}

	var uploadBody struct {
		Name string `json:"name"`
		Pri  string `json:"pri"`
		Ca   string `json:"ca"`
	}
	if err := json.Unmarshal(upload.Body, &uploadBody); err != nil {
		t.Fatalf("upload body is not valid JSON: %v", err)
	}
	wantName := qiniuCertName(cert.CertPEM)
	if uploadBody.Name != wantName || !strings.HasPrefix(wantName, "nginx-ui-") {
		t.Fatalf("certificate name is not the deterministic nginx-ui name")
	}
	if uploadBody.Pri != cert.KeyPEM {
		t.Fatalf("pri does not match the private key")
	}
	wantChain := certificate.FullChainPEM(cert.DeployCertificate())
	if uploadBody.Ca != wantChain {
		t.Fatalf("ca does not match the full certificate chain")
	}

	wantDomains := []string{"a.example.com", "b.example.com"}
	for i, domain := range wantDomains {
		bind := fake.Calls[i+1]
		if bind.Method != http.MethodPut {
			t.Fatalf("bind method = %q, want PUT", bind.Method)
		}
		if bind.URL.Host != qiniuAPIEndpointHost || bind.URL.Path != "/domain/"+domain+"/sslize" {
			t.Fatalf("bind URL = %s", bind.URL.String())
		}
		if bind.Host != qiniuAPIEndpointHost {
			t.Fatalf("bind Host = %q", bind.Host)
		}
		date := bind.Header.Get("X-Qiniu-Date")
		if date == "" {
			t.Fatalf("bind is missing X-Qiniu-Date")
		}
		wantAuth := "Qiniu " + qiniuTestAccessKey + ":" +
			qiniuHMACSHA1(qiniuTestSecretKey, qiniuSignData(http.MethodPut, "/domain/"+domain+"/sslize", date, bind.Body))
		if got := bind.Header.Get("Authorization"); got != wantAuth {
			t.Fatalf("bind Authorization does not sign the exact method, path, date and body")
		}

		var bindBody struct {
			CertID      string `json:"certId"`
			ForceHTTPS  bool   `json:"forceHttps"`
			HTTP2Enable bool   `json:"http2Enable"`
		}
		if err := json.Unmarshal(bind.Body, &bindBody); err != nil {
			t.Fatalf("bind body is not valid JSON: %v", err)
		}
		if bindBody.CertID != "cert-1" {
			t.Fatalf("bind certId = %q, want cert-1", bindBody.CertID)
		}
		if !bindBody.ForceHTTPS || !bindBody.HTTP2Enable {
			t.Fatalf("bind did not enable forceHttps and http2Enable")
		}
	}
	if result.RequestID != "req-upload" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
	if strings.Contains(result.RequestID, "cert-1") || strings.Contains(result.RequestID, "a.example.com") {
		t.Fatalf("result leaked the certificate id or a domain")
	}
}

func TestQiniuDryRunGetsDomain(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuJSONResponse(http.StatusOK, "req-dry", map[string]any{
			"name":     "cdn.example.com",
			"protocol": "https",
		}),
	}}
	p := withFakeJSON(fake)

	result, err := p.DryRun(context.Background(), mustQiniuConfig(t, qiniuValues()))
	if err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
	call := fake.Calls[0]
	if call.Method != http.MethodGet {
		t.Fatalf("method = %q, want GET", call.Method)
	}
	if call.URL.Host != qiniuAPIEndpointHost || call.URL.Path != "/domain/cdn.example.com" {
		t.Fatalf("dry run URL = %s", call.URL.String())
	}
	if call.Host != qiniuAPIEndpointHost {
		t.Fatalf("Host = %q", call.Host)
	}
	if len(call.Body) != 0 {
		t.Fatalf("dry run sent a body")
	}
	if call.Header.Get("X-Qiniu-Date") == "" {
		t.Fatalf("dry run is missing X-Qiniu-Date")
	}
	wantAuth := "Qiniu " + qiniuTestAccessKey + ":" +
		qiniuHMACSHA1(qiniuTestSecretKey, qiniuSignData(http.MethodGet, "/domain/cdn.example.com", call.Header.Get("X-Qiniu-Date"), nil))
	if got := call.Header.Get("Authorization"); got != wantAuth {
		t.Fatalf("dry run Authorization does not use Qiniu signing")
	}
	if result.RequestID != "req-dry" || result.SSLStatus != "HTTPS enabled" {
		t.Fatalf("dry run result = %+v", result)
	}
}

func TestQiniuDryRunMissingDomainIsEntryFailure(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := qiniuValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuErrorResponse(http.StatusNotFound, "req-missing", "no such domain", ""),
	}}
	p := withFakeJSON(fake)

	_, err := p.DryRun(context.Background(), mustQiniuConfig(t, values))
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure")
	}
	if failure.Entry != 1 {
		t.Fatalf("entry = %d, want 1", failure.Entry)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1 and no calls for later domains", len(fake.Calls))
	}
	providertest.AssertNoSecrets(t, err.Error(), "a.example.com", "b.example.com",
		qiniuTestAccessKey, qiniuTestSecretKey, cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
}

func TestQiniuUploadFailureSkipsBinds(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := qiniuValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuErrorResponse(http.StatusUnauthorized, "req-upload", "bad token", ""),
	}}
	p := withFakeJSON(fake)

	_, err := p.Push(context.Background(), mustQiniuConfig(t, values), cert.DeployCertificate())
	providertest.AssertInvalidConfigError(t, err, fieldQiniuAccessKey)
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1 and no binds after a failed upload", len(fake.Calls))
	}
	var failure *provider.DomainFailure
	if errors.As(err, &failure) || strings.Contains(err.Error(), "entry ") {
		t.Fatalf("upload credential error was annotated as a domain entry")
	}
}

func TestQiniuBindFailureStopsWithoutLaterDomains(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := qiniuValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com,c.example.com"

	cases := []struct {
		name      string
		status    int
		errorText string
		code      any
		wantCode  int
		wantField string
		annotated bool
	}{
		{name: "secret key signature", status: http.StatusUnauthorized, errorText: "签名不匹配", wantCode: protocol.CodeInvalidConfig, wantField: fieldQiniuSecretKey},
		{name: "domain text", status: http.StatusNotFound, errorText: "no such domain", wantCode: protocol.CodeInvalidConfig, wantField: target.FieldCDNDomain, annotated: true},
		{name: "domain numeric code", status: http.StatusNotFound, code: 404001, wantCode: protocol.CodeInvalidConfig, wantField: target.FieldCDNDomain, annotated: true},
		{name: "certificate numeric code", status: http.StatusBadRequest, code: 400324, wantCode: protocol.CodeInvalidParams},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
				qiniuUploadResponse("req-upload", "cert-1"),
				qiniuSuccessResponse("req-bind-a"),
				qiniuErrorResponse(tc.status, "req-bind-b", tc.errorText, tc.code),
			}}
			p := withFakeJSON(fake)

			_, err := p.Push(context.Background(), mustQiniuConfig(t, values), cert.DeployCertificate())
			var failure *provider.DomainFailure
			annotated := errors.As(err, &failure)
			targetErr := err
			if annotated {
				targetErr = failure.Err
			}
			if annotated != tc.annotated {
				t.Fatalf("domain entry annotation = %t, want %t", annotated, tc.annotated)
			}
			if tc.annotated && failure.Entry != 2 {
				t.Fatalf("entry = %d, want 2", failure.Entry)
			}
			if tc.wantCode == protocol.CodeInvalidConfig {
				providertest.AssertInvalidConfigError(t, targetErr, tc.wantField)
			} else {
				providertest.AssertRPCErrorCode(t, targetErr, tc.wantCode)
			}
			if len(fake.Calls) != 3 {
				t.Fatalf("API calls = %d, want 3 and no call for the third domain", len(fake.Calls))
			}
			providertest.AssertNoSecrets(t, targetErr.Error(), "a.example.com", "b.example.com", "c.example.com",
				qiniuTestAccessKey, qiniuTestSecretKey, cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
		})
	}
}

func TestQiniuMapsErrors(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := qiniuValues()

	cases := []struct {
		name      string
		status    int
		errorText string
		code      any
		legacy    bool
		empty     bool
		wantCode  int
		wantField string
	}{
		{name: "bad token", status: http.StatusUnauthorized, errorText: "bad token", wantCode: protocol.CodeInvalidConfig, wantField: fieldQiniuAccessKey},
		{name: "signature code 401001", status: http.StatusUnauthorized, code: 401001, wantCode: protocol.CodeInvalidConfig, wantField: fieldQiniuSecretKey},
		{name: "access code 401002", status: http.StatusUnauthorized, code: 401002, wantCode: protocol.CodeInvalidConfig, wantField: fieldQiniuAccessKey},
		{name: "chinese signature", status: http.StatusBadRequest, errorText: "签名不匹配", wantCode: protocol.CodeInvalidConfig, wantField: fieldQiniuSecretKey},
		{name: "chinese private key", status: http.StatusBadRequest, errorText: "私钥不匹配", wantCode: protocol.CodeInvalidParams},
		{name: "chinese certificate", status: http.StatusBadRequest, errorText: "证书链无效", wantCode: protocol.CodeInvalidParams},
		{name: "chinese domain", status: http.StatusBadRequest, errorText: "域名不存在", wantCode: protocol.CodeInvalidConfig, wantField: target.FieldCDNDomain},
		{name: "numeric certificate 400324", status: http.StatusBadRequest, code: 400324, wantCode: protocol.CodeInvalidParams},
		{name: "numeric certificate 400401", status: http.StatusBadRequest, code: 400401, wantCode: protocol.CodeInvalidParams},
		{name: "numeric domain 404001", status: http.StatusNotFound, code: 404001, wantCode: protocol.CodeInvalidConfig, wantField: target.FieldCDNDomain},
		{name: "numeric domain 400095", status: http.StatusBadRequest, code: 400095, wantCode: protocol.CodeInvalidConfig, wantField: target.FieldCDNDomain},
		{name: "numeric domain 400412", status: http.StatusBadRequest, code: 400412, wantCode: protocol.CodeInvalidConfig, wantField: target.FieldCDNDomain},
		{name: "legacy error_code domain", status: http.StatusBadRequest, legacy: true, errorText: "domain not found", code: "NoSuchDomain", wantCode: protocol.CodeInvalidConfig, wantField: target.FieldCDNDomain},
		{name: "unauthorized without body", status: http.StatusUnauthorized, empty: true, wantCode: protocol.CodeInvalidConfig, wantField: fieldQiniuAccessKey},
		{name: "server error", status: http.StatusInternalServerError, empty: true, wantCode: protocol.CodeInternalError},
		{name: "unknown client", status: http.StatusUnprocessableEntity, errorText: "weird remote text", wantCode: protocol.CodeInternalError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The first request is the certificate upload: these cases
			// exercise an upload failure, which has no domain-loop entry.
			fake := &providertest.FakeJSONCDN{}
			switch {
			case tc.empty:
				fake.Responses = append(fake.Responses, providertest.EmptyResponse(tc.status))
			case tc.legacy:
				fake.Responses = append(fake.Responses,
					qiniuLegacyErrorCodeResponse(tc.status, "req-error", tc.errorText, tc.code.(string)))
			default:
				fake.Responses = append(fake.Responses,
					qiniuErrorResponse(tc.status, "req-error", tc.errorText, tc.code))
			}
			p := withFakeJSON(fake)

			_, err := p.Push(context.Background(), mustQiniuConfig(t, values), cert.DeployCertificate())
			if tc.wantCode == protocol.CodeInvalidConfig {
				providertest.AssertInvalidConfigError(t, err, tc.wantField)
			} else {
				providertest.AssertRPCErrorCode(t, err, tc.wantCode)
			}
			// Upload failures happen outside the domain loop and are never
			// annotated with an entry number.
			var failure *provider.DomainFailure
			if errors.As(err, &failure) || strings.Contains(err.Error(), "entry ") {
				t.Fatalf("upload failure was annotated as a domain entry: %q", err.Error())
			}
			if strings.Contains(err.Error(), "weird remote text") || strings.Contains(err.Error(), values[target.FieldCDNDomain]) {
				t.Fatalf("error leaked remote text or the domain")
			}
			providertest.AssertNoSecrets(t, err.Error(), qiniuTestAccessKey, qiniuTestSecretKey,
				values[target.FieldCDNDomain], cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
		})
	}
}

// TestQiniuCode200IsSuccess covers the numeric success envelope: HTTP 200
// with {"code":200} must not be classified as a remote error.
func TestQiniuCode200IsSuccess(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := qiniuValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuJSONResponse(http.StatusOK, "req-code-200", map[string]any{
			"code":   200,
			"certID": "cert-1",
		}),
		qiniuJSONResponse(http.StatusOK, "req-bind", map[string]any{"code": 200}),
	}}
	p := withFakeJSON(fake)

	result, err := p.Push(context.Background(), mustQiniuConfig(t, values), cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
	if result.RequestID != "req-code-200" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
}

// TestQiniuMaliciousDomainShapedCodeAndRequestID checks the shared sanitizers:
// a response cannot smuggle the configured domain through the code, the
// request id, or the redacted log line.
func TestQiniuMaliciousDomainShapedCodeAndRequestID(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := qiniuValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuJSONResponse(http.StatusBadRequest, "cdn.example.com", map[string]any{
			"code":  "cdn.example.com",
			"error": "remote-marker for cdn.example.com with " + qiniuTestSecretKey,
		}),
	}}
	p := withFakeJSON(fake)

	var logs bytes.Buffer
	sdk.Logger.SetOutput(&logs)
	defer sdk.Logger.SetOutput(os.Stderr)

	_, err := p.Push(context.Background(), mustQiniuConfig(t, values), cert.DeployCertificate())
	providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	if strings.Contains(err.Error(), "cdn.example.com") || strings.Contains(logs.String(), "cdn.example.com") {
		t.Fatalf("error or redacted log leaked the domain-shaped code/request id")
	}
	if strings.Contains(err.Error(), "remote-marker") || strings.Contains(logs.String(), qiniuTestSecretKey) {
		t.Fatalf("error or redacted log leaked remote text or the secret")
	}
}

func TestQiniuDryRunAcceptsLegacyDomainField(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuJSONResponse(http.StatusOK, "req-legacy", map[string]any{
			"domain":   "cdn.example.com",
			"protocol": "https",
		}),
	}}
	p := withFakeJSON(fake)

	if _, err := p.DryRun(context.Background(), mustQiniuConfig(t, qiniuValues())); err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
}

func TestQiniuMissingCertificateIDIsInternal(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := qiniuValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuJSONResponse(http.StatusOK, "req-upload", map[string]any{}),
	}}
	p := withFakeJSON(fake)

	_, err := p.Push(context.Background(), mustQiniuConfig(t, values), cert.DeployCertificate())
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1 and no binds without a certificate id", len(fake.Calls))
	}
	providertest.AssertNoSecrets(t, rpcErr.Message, qiniuTestAccessKey, qiniuTestSecretKey,
		values[target.FieldCDNDomain], cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
}

func TestQiniuTransportErrorIsInternalAndRedacted(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := qiniuValues()
	fake := &providertest.FakeJSONCDN{ErrAt: map[int]error{
		1: errors.New("dial tcp for cdn.example.com with " + qiniuTestSecretKey + " failed"),
	}}
	p := withFakeJSON(fake)

	_, err := p.Push(context.Background(), mustQiniuConfig(t, values), cert.DeployCertificate())
	providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	if strings.Contains(err.Error(), "dial tcp") || strings.Contains(err.Error(), values[target.FieldCDNDomain]) {
		t.Fatalf("internal error leaked transport details")
	}
	providertest.AssertNoSecrets(t, err.Error(), qiniuTestAccessKey, qiniuTestSecretKey,
		values[target.FieldCDNDomain], cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
}

func TestQiniuConfigValidation(t *testing.T) {
	cases := []struct {
		name   string
		values map[string]string
		field  string
	}{
		{
			name: "missing access key",
			values: map[string]string{
				fieldQiniuSecretKey:   qiniuTestSecretKey,
				target.FieldCDNDomain: "cdn.example.com",
			},
			field: fieldQiniuAccessKey,
		},
		{
			name: "missing secret key",
			values: map[string]string{
				fieldQiniuAccessKey:   qiniuTestAccessKey,
				target.FieldCDNDomain: "cdn.example.com",
			},
			field: fieldQiniuSecretKey,
		},
		{
			name: "missing domain",
			values: map[string]string{
				fieldQiniuAccessKey: qiniuTestAccessKey,
				fieldQiniuSecretKey: qiniuTestSecretKey,
			},
			field: target.FieldCDNDomain,
		},
		{
			name: "invalid domain",
			values: map[string]string{
				fieldQiniuAccessKey:   qiniuTestAccessKey,
				fieldQiniuSecretKey:   qiniuTestSecretKey,
				target.FieldCDNDomain: "https://cdn.example.com",
			},
			field: target.FieldCDNDomain,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseQiniuConfig(tc.values)
			providertest.AssertInvalidConfigError(t, err, tc.field)
		})
	}
}
