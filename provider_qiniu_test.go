package main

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
)

var (
	_ provider       = (*qiniuProvider)(nil)
	_ providerConfig = qiniuConfig{}
)

const (
	qiniuTestAccessKey = "testid"
	qiniuTestSecretKey = "testsecret"
)

func qiniuValues() map[string]string {
	return map[string]string{
		fieldQiniuAccessKey: qiniuTestAccessKey,
		fieldQiniuSecretKey: qiniuTestSecretKey,
		fieldCDNDomain:      "cdn.example.com",
	}
}

func qiniuJSONResponse(status int, requestID string, value any) *http.Response {
	response := jsonResponse(status, value)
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
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := qiniuValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com"
	fake := &fakeJSONCDN{responses: []*http.Response{
		qiniuUploadResponse("req-upload", "cert-1"),
		qiniuSuccessResponse("req-bind-a"),
		qiniuSuccessResponse("req-bind-b"),
	}}
	handler := handlerForProvider(&qiniuProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(qiniuTargetKind, values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 3 {
		t.Fatalf("API calls = %d, want 3 (one upload and two binds)", len(fake.calls))
	}

	upload := fake.calls[0]
	if upload.method != http.MethodPost {
		t.Fatalf("upload method = %q, want POST", upload.method)
	}
	if upload.url.Host != qiniuUploadEndpointHost || upload.url.Path != qiniuUploadPath {
		t.Fatalf("upload URL = %s", upload.url.String())
	}
	if upload.host != qiniuUploadEndpointHost {
		t.Fatalf("upload Host = %q", upload.host)
	}
	wantUploadAuth := "QBox " + qiniuTestAccessKey + ":" +
		qiniuHMACSHA1(qiniuTestSecretKey, qiniuQBoxUploadSignData)
	if got := upload.header.Get("Authorization"); got != wantUploadAuth {
		t.Fatalf("upload Authorization does not use QBox signing")
	}

	var uploadBody struct {
		Name string `json:"name"`
		Pri  string `json:"pri"`
		Ca   string `json:"ca"`
	}
	if err := json.Unmarshal(upload.body, &uploadBody); err != nil {
		t.Fatalf("upload body is not valid JSON: %v", err)
	}
	wantName := qiniuCertName(cert.certPEM)
	if uploadBody.Name != wantName || !strings.HasPrefix(wantName, "nginx-ui-") {
		t.Fatalf("certificate name is not the deterministic nginx-ui name")
	}
	if uploadBody.Pri != cert.keyPEM {
		t.Fatalf("pri does not match the private key")
	}
	wantChain := fullChainPEM(sdk.DeployCertificate{
		CertificatePEM: cert.certPEM,
		ChainPEM:       cert.chainPEM,
	})
	if uploadBody.Ca != wantChain {
		t.Fatalf("ca does not match the full certificate chain")
	}

	wantDomains := []string{"a.example.com", "b.example.com"}
	for i, domain := range wantDomains {
		bind := fake.calls[i+1]
		if bind.method != http.MethodPut {
			t.Fatalf("bind method = %q, want PUT", bind.method)
		}
		if bind.url.Host != qiniuAPIEndpointHost || bind.url.Path != "/domain/"+domain+"/sslize" {
			t.Fatalf("bind URL = %s", bind.url.String())
		}
		if bind.host != qiniuAPIEndpointHost {
			t.Fatalf("bind Host = %q", bind.host)
		}
		date := bind.header.Get("X-Qiniu-Date")
		if date == "" {
			t.Fatalf("bind is missing X-Qiniu-Date")
		}
		wantAuth := "Qiniu " + qiniuTestAccessKey + ":" +
			qiniuHMACSHA1(qiniuTestSecretKey, qiniuSignData(http.MethodPut, "/domain/"+domain+"/sslize", date, bind.body))
		if got := bind.header.Get("Authorization"); got != wantAuth {
			t.Fatalf("bind Authorization does not sign the exact method, path, date and body")
		}

		var bindBody struct {
			CertID      string `json:"certId"`
			ForceHTTPS  bool   `json:"forceHttps"`
			HTTP2Enable bool   `json:"http2Enable"`
		}
		if err := json.Unmarshal(bind.body, &bindBody); err != nil {
			t.Fatalf("bind body is not valid JSON: %v", err)
		}
		if bindBody.CertID != "cert-1" {
			t.Fatalf("bind certId = %q, want cert-1", bindBody.CertID)
		}
		if !bindBody.ForceHTTPS || !bindBody.HTTP2Enable {
			t.Fatalf("bind did not enable forceHttps and http2Enable")
		}
	}

	for _, want := range []string{"req-upload", "2 CDN domains", cert.leaf.NotAfter.UTC().Format("2006-01-02T15:04:05Z")} {
		if !strings.Contains(message, want) {
			t.Fatalf("success message does not contain the required token")
		}
	}
	if strings.Contains(message, "cert-1") || strings.Contains(message, "a.example.com") {
		t.Fatalf("success message leaked the certificate id or a domain")
	}
	assertNoSecrets(t, message,
		qiniuTestAccessKey, qiniuTestSecretKey, values[fieldCDNDomain],
		"a.example.com", "b.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestQiniuDryRunGetsDomain(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := qiniuValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		qiniuJSONResponse(http.StatusOK, "req-dry", map[string]any{
			"name":     "cdn.example.com",
			"protocol": "https",
		}),
	}}
	handler := handlerForProvider(&qiniuProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(qiniuTargetKind, values, cert, true))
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
	if call.url.Host != qiniuAPIEndpointHost || call.url.Path != "/domain/cdn.example.com" {
		t.Fatalf("dry run URL = %s", call.url.String())
	}
	if call.host != qiniuAPIEndpointHost {
		t.Fatalf("Host = %q", call.host)
	}
	if len(call.body) != 0 {
		t.Fatalf("dry run sent a body")
	}
	if call.header.Get("X-Qiniu-Date") == "" {
		t.Fatalf("dry run is missing X-Qiniu-Date")
	}
	wantAuth := "Qiniu " + qiniuTestAccessKey + ":" +
		qiniuHMACSHA1(qiniuTestSecretKey, qiniuSignData(http.MethodGet, "/domain/cdn.example.com", call.header.Get("X-Qiniu-Date"), nil))
	if got := call.header.Get("Authorization"); got != wantAuth {
		t.Fatalf("dry run Authorization does not use Qiniu signing")
	}

	for _, want := range []string{"Dry run", "Qiniu CDN", "req-dry", "1 CDN domain", "HTTPS enabled", "No changes were made"} {
		if !strings.Contains(message, want) {
			t.Fatalf("dry run message does not contain the required token")
		}
	}
	if strings.Contains(message, values[fieldCDNDomain]) {
		t.Fatalf("dry run message contains the configured CDN domain")
	}
	assertNoSecrets(t, message,
		qiniuTestAccessKey, qiniuTestSecretKey, values[fieldCDNDomain],
		"cdn.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestQiniuDryRunMissingDomainIsEntryFailure(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := qiniuValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com"
	fake := &fakeJSONCDN{responses: []*http.Response{
		qiniuErrorResponse(http.StatusNotFound, "req-missing", "no such domain", ""),
	}}
	handler := handlerForProvider(&qiniuProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(qiniuTargetKind, values, cert, true))
	assertInvalidConfigError(t, err, fieldCDNDomain)
	if !strings.Contains(err.Error(), "entry 1 of 2") {
		t.Fatalf("error does not identify the failing entry")
	}
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1 and no calls for later domains", len(fake.calls))
	}
	assertNoSecrets(t, err.Error(), "a.example.com", "b.example.com",
		qiniuTestAccessKey, qiniuTestSecretKey, cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestQiniuUploadFailureSkipsBinds(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := qiniuValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		qiniuErrorResponse(http.StatusUnauthorized, "req-upload", "bad token", ""),
	}}
	handler := handlerForProvider(&qiniuProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(qiniuTargetKind, values, cert, false))
	assertInvalidConfigError(t, err, fieldQiniuAccessKey)
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1 and no binds after a failed upload", len(fake.calls))
	}
	if strings.Contains(err.Error(), "entry ") {
		t.Fatalf("upload credential error was annotated as a domain entry")
	}
	assertNoSecrets(t, err.Error(), qiniuTestAccessKey, qiniuTestSecretKey,
		values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestQiniuBindFailureStopsWithoutLaterDomains(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := qiniuValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com,c.example.com"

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
		{name: "domain text", status: http.StatusNotFound, errorText: "no such domain", wantCode: protocol.CodeInvalidConfig, wantField: fieldCDNDomain, annotated: true},
		{name: "domain numeric code", status: http.StatusNotFound, code: 404001, wantCode: protocol.CodeInvalidConfig, wantField: fieldCDNDomain, annotated: true},
		{name: "certificate numeric code", status: http.StatusBadRequest, code: 400324, wantCode: protocol.CodeInvalidParams},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeJSONCDN{responses: []*http.Response{
				qiniuUploadResponse("req-upload", "cert-1"),
				qiniuSuccessResponse("req-bind-a"),
				qiniuErrorResponse(tc.status, "req-bind-b", tc.errorText, tc.code),
			}}
			handler := handlerForProvider(&qiniuProvider{newDoer: func() httpDoer { return fake }})

			_, err := handler.Push(context.Background(), deployRequestForKind(qiniuTargetKind, values, cert, false))
			if tc.wantCode == protocol.CodeInvalidConfig {
				assertInvalidConfigError(t, err, tc.wantField)
			} else {
				assertRPCErrorCode(t, err, tc.wantCode)
			}
			if strings.Contains(err.Error(), "entry ") != tc.annotated {
				t.Fatalf("domain entry annotation = %t, want %t", !tc.annotated, tc.annotated)
			}
			if tc.annotated && !strings.Contains(err.Error(), "entry 2 of 3") {
				t.Fatalf("error does not identify the failing entry")
			}
			if len(fake.calls) != 3 {
				t.Fatalf("API calls = %d, want 3 and no call for the third domain", len(fake.calls))
			}
			assertNoSecrets(t, err.Error(), "a.example.com", "b.example.com", "c.example.com",
				qiniuTestAccessKey, qiniuTestSecretKey, cert.keyPEM, cert.certPEM, cert.chainPEM)
		})
	}
}

func TestQiniuMapsErrors(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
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
		{name: "chinese domain", status: http.StatusBadRequest, errorText: "域名不存在", wantCode: protocol.CodeInvalidConfig, wantField: fieldCDNDomain},
		{name: "numeric certificate 400324", status: http.StatusBadRequest, code: 400324, wantCode: protocol.CodeInvalidParams},
		{name: "numeric certificate 400401", status: http.StatusBadRequest, code: 400401, wantCode: protocol.CodeInvalidParams},
		{name: "numeric domain 404001", status: http.StatusNotFound, code: 404001, wantCode: protocol.CodeInvalidConfig, wantField: fieldCDNDomain},
		{name: "numeric domain 400095", status: http.StatusBadRequest, code: 400095, wantCode: protocol.CodeInvalidConfig, wantField: fieldCDNDomain},
		{name: "numeric domain 400412", status: http.StatusBadRequest, code: 400412, wantCode: protocol.CodeInvalidConfig, wantField: fieldCDNDomain},
		{name: "legacy error_code domain", status: http.StatusBadRequest, legacy: true, errorText: "domain not found", code: "NoSuchDomain", wantCode: protocol.CodeInvalidConfig, wantField: fieldCDNDomain},
		{name: "unauthorized without body", status: http.StatusUnauthorized, empty: true, wantCode: protocol.CodeInvalidConfig, wantField: fieldQiniuAccessKey},
		{name: "server error", status: http.StatusInternalServerError, empty: true, wantCode: protocol.CodeInternalError},
		{name: "unknown client", status: http.StatusUnprocessableEntity, errorText: "weird remote text", wantCode: protocol.CodeInternalError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The first request is the certificate upload: these cases
			// exercise an upload failure, which has no domain-loop entry.
			fake := &fakeJSONCDN{}
			switch {
			case tc.empty:
				fake.responses = append(fake.responses, emptyResponse(tc.status))
			case tc.legacy:
				fake.responses = append(fake.responses,
					qiniuLegacyErrorCodeResponse(tc.status, "req-error", tc.errorText, tc.code.(string)))
			default:
				fake.responses = append(fake.responses,
					qiniuErrorResponse(tc.status, "req-error", tc.errorText, tc.code))
			}
			handler := handlerForProvider(&qiniuProvider{newDoer: func() httpDoer { return fake }})
			_, err := handler.Push(context.Background(), deployRequestForKind(qiniuTargetKind, values, cert, false))
			if tc.wantCode == protocol.CodeInvalidConfig {
				assertInvalidConfigError(t, err, tc.wantField)
			} else {
				assertRPCErrorCode(t, err, tc.wantCode)
			}
			// Upload failures happen outside the domain loop and are never
			// annotated with an entry number.
			if strings.Contains(err.Error(), "entry ") {
				t.Fatalf("upload failure was annotated as a domain entry: %q", err.Error())
			}
			if strings.Contains(err.Error(), "weird remote text") || strings.Contains(err.Error(), values[fieldCDNDomain]) {
				t.Fatalf("error leaked remote text or the domain")
			}
			assertNoSecrets(t, err.Error(), qiniuTestAccessKey, qiniuTestSecretKey,
				values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
		})
	}
}

// TestQiniuCode200IsSuccess covers the numeric success envelope: HTTP 200
// with {"code":200} must not be classified as a remote error.
func TestQiniuCode200IsSuccess(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := qiniuValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		qiniuJSONResponse(http.StatusOK, "req-code-200", map[string]any{
			"code":   200,
			"certID": "cert-1",
		}),
		qiniuJSONResponse(http.StatusOK, "req-bind", map[string]any{"code": 200}),
	}}
	handler := handlerForProvider(&qiniuProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(qiniuTargetKind, values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.calls))
	}
	if !strings.Contains(message, "req-code-200") {
		t.Fatalf("success message does not carry the upload request id")
	}
	assertNoSecrets(t, message, qiniuTestAccessKey, qiniuTestSecretKey,
		values[fieldCDNDomain], "cdn.example.com", "cert-1", cert.keyPEM, cert.certPEM, cert.chainPEM)
}

// TestQiniuMaliciousDomainShapedCodeAndRequestID checks the shared sanitizers:
// a response cannot smuggle the configured domain through the code, the
// request id, or the redacted log line.
func TestQiniuMaliciousDomainShapedCodeAndRequestID(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := qiniuValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		qiniuJSONResponse(http.StatusBadRequest, "cdn.example.com", map[string]any{
			"code":  "cdn.example.com",
			"error": "remote-marker for cdn.example.com with " + qiniuTestSecretKey,
		}),
	}}
	handler := handlerForProvider(&qiniuProvider{newDoer: func() httpDoer { return fake }})

	var logs bytes.Buffer
	sdk.Logger.SetOutput(&logs)
	defer sdk.Logger.SetOutput(os.Stderr)

	_, err := handler.Push(context.Background(), deployRequestForKind(qiniuTargetKind, values, cert, false))
	assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if strings.Contains(err.Error(), "cdn.example.com") || strings.Contains(logs.String(), "cdn.example.com") {
		t.Fatalf("error or redacted log leaked the domain-shaped code/request id")
	}
	if strings.Contains(err.Error(), "remote-marker") || strings.Contains(logs.String(), qiniuTestSecretKey) {
		t.Fatalf("error or redacted log leaked remote text or the secret")
	}
	assertNoSecrets(t, err.Error(), qiniuTestAccessKey, qiniuTestSecretKey,
		values[fieldCDNDomain], "cdn.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestQiniuDryRunAcceptsLegacyDomainField(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := qiniuValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		qiniuJSONResponse(http.StatusOK, "req-legacy", map[string]any{
			"domain":   "cdn.example.com",
			"protocol": "https",
		}),
	}}
	handler := handlerForProvider(&qiniuProvider{newDoer: func() httpDoer { return fake }})

	if _, err := handler.Push(context.Background(), deployRequestForKind(qiniuTargetKind, values, cert, true)); err != nil {
		t.Fatalf("Push returned %v", err)
	}
}

func TestQiniuMissingCertificateIDIsInternal(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := qiniuValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		qiniuJSONResponse(http.StatusOK, "req-upload", map[string]any{}),
	}}
	handler := handlerForProvider(&qiniuProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(qiniuTargetKind, values, cert, false))
	rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1 and no binds without a certificate id", len(fake.calls))
	}
	assertNoSecrets(t, rpcErr.Message, qiniuTestAccessKey, qiniuTestSecretKey,
		values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestQiniuTransportErrorIsInternalAndRedacted(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := qiniuValues()
	fake := &fakeJSONCDN{errAt: map[int]error{
		1: errors.New("dial tcp for cdn.example.com with " + qiniuTestSecretKey + " failed"),
	}}
	handler := handlerForProvider(&qiniuProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(qiniuTargetKind, values, cert, false))
	assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if strings.Contains(err.Error(), "dial tcp") || strings.Contains(err.Error(), values[fieldCDNDomain]) {
		t.Fatalf("internal error leaked transport details")
	}
	assertNoSecrets(t, err.Error(), qiniuTestAccessKey, qiniuTestSecretKey,
		values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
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
				fieldQiniuSecretKey: qiniuTestSecretKey,
				fieldCDNDomain:      "cdn.example.com",
			},
			field: fieldQiniuAccessKey,
		},
		{
			name: "missing secret key",
			values: map[string]string{
				fieldQiniuAccessKey: qiniuTestAccessKey,
				fieldCDNDomain:      "cdn.example.com",
			},
			field: fieldQiniuSecretKey,
		},
		{
			name: "missing domain",
			values: map[string]string{
				fieldQiniuAccessKey: qiniuTestAccessKey,
				fieldQiniuSecretKey: qiniuTestSecretKey,
			},
			field: fieldCDNDomain,
		},
		{
			name: "invalid domain",
			values: map[string]string{
				fieldQiniuAccessKey: qiniuTestAccessKey,
				fieldQiniuSecretKey: qiniuTestSecretKey,
				fieldCDNDomain:      "https://cdn.example.com",
			},
			field: fieldCDNDomain,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeJSONCDN{}
			handler := handlerForProvider(&qiniuProvider{newDoer: func() httpDoer { return fake }})
			if err := handler.Validate(context.Background(), qiniuTargetKind, tc.values); err != nil {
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
