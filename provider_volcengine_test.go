package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"
)

var (
	_ provider       = (*volcengineProvider)(nil)
	_ providerConfig = volcengineConfig{}
)

const (
	volcengineTestAccessKeyID     = "testid"
	volcengineTestSecretAccessKey = "testsecret"
)

func volcengineValues() map[string]string {
	return map[string]string{
		fieldAccessKeyID:               volcengineTestAccessKeyID,
		fieldVolcengineSecretAccessKey: volcengineTestSecretAccessKey,
		fieldCDNDomain:                 "cdn.example.com",
	}
}

func volcengineResponse(requestID string, result any, errCode, errMessage string) *http.Response {
	metadata := map[string]any{"RequestId": requestID}
	if errCode != "" {
		metadata["Error"] = map[string]any{"Code": errCode, "Message": errMessage}
	}
	body := map[string]any{"ResponseMetadata": metadata}
	if result != nil {
		body["Result"] = result
	}
	return jsonResponse(http.StatusOK, body)
}

func volcengineListResponse(requestID, domain string, total int, rows []string) *http.Response {
	data := []any{}
	for _, row := range rows {
		data = append(data, map[string]any{"Domain": row})
	}
	return volcengineResponse(requestID, map[string]any{
		"Total": total,
		"Data":  data,
	}, "", "")
}

func volcengineBatchResponse(requestID string, entries ...map[string]any) *http.Response {
	deployResult := []any{}
	for _, entry := range entries {
		deployResult = append(deployResult, entry)
	}
	return volcengineResponse(requestID, map[string]any{"DeployResult": deployResult}, "", "")
}

func volcengineFailedDeploy(domain, status, errorMsg string) map[string]any {
	return map[string]any{"Domain": domain, "Status": status, "ErrorMsg": errorMsg}
}

// TestVolcengineSignatureV4MatchesFixedVector pins the Signature V4 signer to
// a fixed timestamp, query and body. The expected signature is a hard-coded
// constant for AccessKey ID "testid" and Secret Access Key "testsecret"; any
// change to canonicalization breaks this test.
func TestVolcengineSignatureV4MatchesFixedVector(t *testing.T) {
	const xDate = "2026-01-02T03:04:05Z"
	const date = "20260102"
	const query = "Action=AddCertificate&Version=2021-03-01"
	payload := []byte(`{"Source":"cdn_cert_hosting","CertType":"server_cert","Certificate":"CERT","PrivateKey":"KEY","EncryType":"inter_cert","Repeatable":false}`)

	wantCanonical := "POST\n/\n" + query + "\n" +
		"content-type:application/json\n" +
		"host:cdn.volcengineapi.com\n" +
		"x-content-sha256:12cd2172cee70ffcbbd3a0f00b7dcef190e074b5ae4d02095ca9a98f0a98ead2\n" +
		"x-date:2026-01-02T03:04:05Z\n\n" +
		"content-type;host;x-content-sha256;x-date\n" +
		"12cd2172cee70ffcbbd3a0f00b7dcef190e074b5ae4d02095ca9a98f0a98ead2"
	if got := volcengineCanonicalRequest(query, xDate, payload); got != wantCanonical {
		t.Fatalf("canonical request mismatch\n got: %q\nwant: %q", got, wantCanonical)
	}

	const wantSignature = "c57c03b8116bee458086890a8d4cca9e40da0e7e6e77f757b422b902242b8d8a"
	want := "HMAC-SHA256 Credential=" + volcengineTestAccessKeyID +
		"/20260102/cn-north-1/CDN/request, SignedHeaders=content-type;host;x-content-sha256;x-date, Signature=" +
		wantSignature
	if got := volcengineAuthorization(volcengineTestAccessKeyID, volcengineTestSecretAccessKey, xDate, date, query, payload); got != want {
		t.Fatalf("authorization mismatch\n got: %s\nwant: %s", got, want)
	}
}

func TestVolcenginePushUploadsWithCRLFThenDeploys(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := volcengineValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		volcengineResponse("req-add", map[string]any{"CertId": "cert-1"}, "", ""),
		volcengineBatchResponse("req-deploy",
			map[string]any{"Domain": "cdn.example.com", "Status": "success", "ErrorMsg": ""}),
	}}
	handler := handlerForProvider(&volcengineProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(volcengineTargetKind, values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.calls))
	}

	add := fake.calls[0]
	if add.method != http.MethodPost {
		t.Fatalf("AddCertificate method = %q, want POST", add.method)
	}
	if add.url.Path != "/" {
		t.Fatalf("AddCertificate path = %q, want /", add.url.Path)
	}
	if got := add.url.Query().Get("Action"); got != "AddCertificate" {
		t.Fatalf("AddCertificate Action = %q", got)
	}
	if got := add.url.Query().Get("Version"); got != volcengineAPIVersion {
		t.Fatalf("AddCertificate Version = %q", got)
	}
	if add.host != volcengineEndpointHost {
		t.Fatalf("Host = %q", add.host)
	}
	if got := add.header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := add.header.Get("X-Content-Sha256"); got != hexSHA256(add.body) {
		t.Fatalf("X-Content-Sha256 does not hash the exact sent body")
	}
	if _, err := time.Parse(volcengineDateLayout, add.header.Get("X-Date")); err != nil {
		t.Fatalf("X-Date does not use the compact UTC layout: %v", err)
	}
	if !strings.HasPrefix(add.header.Get("Authorization"), "HMAC-SHA256 Credential="+volcengineTestAccessKeyID+"/") {
		t.Fatalf("Authorization does not use Signature V4")
	}

	var addBody struct {
		Source      string `json:"Source"`
		CertType    string `json:"CertType"`
		Certificate string `json:"Certificate"`
		PrivateKey  string `json:"PrivateKey"`
		EncryType   string `json:"EncryType"`
		Repeatable  bool   `json:"Repeatable"`
	}
	if err := json.Unmarshal(add.body, &addBody); err != nil {
		t.Fatalf("AddCertificate body is not valid JSON: %v", err)
	}
	if addBody.Source != "cdn_cert_hosting" || addBody.CertType != "server_cert" ||
		addBody.EncryType != "inter_cert" || addBody.Repeatable {
		t.Fatalf("AddCertificate metadata does not match the documented shape")
	}
	wantChain := volcengineCRLF(fullChainPEM(sdk.DeployCertificate{
		CertificatePEM: cert.certPEM,
		ChainPEM:       cert.chainPEM,
	}))
	if addBody.Certificate != wantChain {
		t.Fatalf("Certificate does not match the CRLF full chain")
	}
	if addBody.PrivateKey != volcengineCRLF(cert.keyPEM) {
		t.Fatalf("PrivateKey does not match the CRLF private key")
	}
	for name, value := range map[string]string{"Certificate": addBody.Certificate, "PrivateKey": addBody.PrivateKey} {
		if !strings.Contains(value, "\r\n") {
			t.Fatalf("%s does not use CRLF line endings", name)
		}
		if strings.Contains(strings.ReplaceAll(value, "\r\n", ""), "\n") {
			t.Fatalf("%s contains a bare LF line ending", name)
		}
		if strings.Contains(strings.ReplaceAll(value, "\r\n", ""), "\r") {
			t.Fatalf("%s contains a bare CR line ending", name)
		}
	}

	deploy := fake.calls[1]
	if got := deploy.url.Query().Get("Action"); got != "BatchDeployCert" {
		t.Fatalf("BatchDeployCert Action = %q", got)
	}
	var deployBody struct {
		CertID string `json:"CertId"`
		Domain string `json:"Domain"`
	}
	if err := json.Unmarshal(deploy.body, &deployBody); err != nil {
		t.Fatalf("BatchDeployCert body is not valid JSON: %v", err)
	}
	if deployBody.CertID != "cert-1" {
		t.Fatalf("CertId = %q, want cert-1", deployBody.CertID)
	}
	if deployBody.Domain != "cdn.example.com" {
		t.Fatalf("Domain = %q", deployBody.Domain)
	}

	for _, want := range []string{"req-add", "1 CDN domain", cert.leaf.NotAfter.UTC().Format("2006-01-02T15:04:05Z")} {
		if !strings.Contains(message, want) {
			t.Fatalf("success message does not contain the required token")
		}
	}
	if strings.Contains(message, values[fieldCDNDomain]) {
		t.Fatalf("success message contains the configured CDN domain")
	}
	assertNoSecrets(t, message,
		volcengineTestAccessKeyID, volcengineTestSecretAccessKey, values[fieldCDNDomain],
		"cdn.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestVolcengineDryRunListsExactDomain(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := volcengineValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		volcengineListResponse("req-list", "cdn.example.com", 1, []string{"cdn.example.com"}),
	}}
	handler := handlerForProvider(&volcengineProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(volcengineTargetKind, values, cert, true))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.calls))
	}
	call := fake.calls[0]
	if got := call.url.Query().Get("Action"); got != "ListCdnDomains" {
		t.Fatalf("ListCdnDomains Action = %q", got)
	}
	var body struct {
		Domain     string `json:"Domain"`
		ExactMatch bool   `json:"ExactMatch"`
	}
	if err := json.Unmarshal(call.body, &body); err != nil {
		t.Fatalf("ListCdnDomains body is not valid JSON: %v", err)
	}
	if body.Domain != "cdn.example.com" || !body.ExactMatch {
		t.Fatalf("ListCdnDomains body does not use the exact domain filter")
	}

	for _, want := range []string{"Dry run", "Volcengine CDN", "req-list", "1 CDN domain", "No changes were made"} {
		if !strings.Contains(message, want) {
			t.Fatalf("dry run message does not contain the required token")
		}
	}
	if strings.Contains(message, values[fieldCDNDomain]) {
		t.Fatalf("dry run message contains the configured CDN domain")
	}
	assertNoSecrets(t, message,
		volcengineTestAccessKeyID, volcengineTestSecretAccessKey, values[fieldCDNDomain],
		"cdn.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestVolcengineDryRunMissingDomainIsEntryFailure(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := volcengineValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	fake := &fakeJSONCDN{responses: []*http.Response{
		volcengineListResponse("req-empty", "a.example.com", 0, nil),
	}}
	handler := handlerForProvider(&volcengineProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(volcengineTargetKind, values, cert, true))
	assertInvalidConfigError(t, err, fieldCDNDomain)
	if !strings.Contains(err.Error(), "entry 1 of 3") {
		t.Fatalf("error does not identify the failing entry")
	}
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1 and no calls for later domains", len(fake.calls))
	}
	assertNoSecrets(t, err.Error(), "a.example.com", "b.example.com", "c.example.com",
		volcengineTestAccessKeyID, volcengineTestSecretAccessKey, cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestVolcengineDuplicateCertificateRecovery(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := volcengineValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		volcengineResponse("req-dup", nil, volcengineDuplicateCert,
			"remote-marker: certificate cert-abc123 already exists for cdn.example.com with "+volcengineTestSecretAccessKey),
		volcengineBatchResponse("req-deploy",
			map[string]any{"Domain": "cdn.example.com", "Status": "success", "ErrorMsg": ""}),
	}}
	handler := handlerForProvider(&volcengineProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(volcengineTargetKind, values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.calls))
	}
	var deployBody struct {
		CertID string `json:"CertId"`
	}
	if err := json.Unmarshal(fake.calls[1].body, &deployBody); err != nil {
		t.Fatalf("BatchDeployCert body is not valid JSON: %v", err)
	}
	if deployBody.CertID != "cert-abc123" {
		t.Fatalf("CertId was not recovered from the duplicate message")
	}
	if strings.Contains(message, "remote-marker") || strings.Contains(message, "cert-abc123") {
		t.Fatalf("success message leaked the remote message or the certificate id")
	}
	assertNoSecrets(t, message,
		volcengineTestAccessKeyID, volcengineTestSecretAccessKey, values[fieldCDNDomain],
		"cdn.example.com", "cert-abc123", cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestVolcengineDuplicateWithoutIDIsInternal(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := volcengineValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		volcengineResponse("req-dup", nil, volcengineDuplicateCert,
			"remote-marker: duplicate certificate for cdn.example.com with "+volcengineTestSecretAccessKey),
	}}
	handler := handlerForProvider(&volcengineProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(volcengineTargetKind, values, cert, false))
	rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1 and no deploy without a certificate id", len(fake.calls))
	}
	if strings.Contains(rpcErr.Message, "remote-marker") || strings.Contains(rpcErr.Message, "cdn.example.com") {
		t.Fatalf("internal error leaked remote text or the domain")
	}
	assertNoSecrets(t, rpcErr.Message,
		volcengineTestAccessKeyID, volcengineTestSecretAccessKey, values[fieldCDNDomain],
		"cdn.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

// TestVolcengineDuplicateWithoutIDKeepsRequestIDInLog proves the sentinel
// wraps the API error, so the redacted warn line still carries the request id.
func TestVolcengineDuplicateWithoutIDKeepsRequestIDInLog(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := volcengineValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		volcengineResponse("req-dup-wrap", nil, volcengineDuplicateCert,
			"remote-marker: duplicate certificate for cdn.example.com"),
	}}
	handler := handlerForProvider(&volcengineProvider{newDoer: func() httpDoer { return fake }})

	var logs bytes.Buffer
	sdk.Logger.SetOutput(&logs)
	defer sdk.Logger.SetOutput(os.Stderr)

	_, err := handler.Push(context.Background(), deployRequestForKind(volcengineTargetKind, values, cert, false))
	rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if !strings.Contains(logs.String(), "request_id=req-dup-wrap") {
		t.Fatalf("redacted log does not carry the API request id")
	}
	if strings.Contains(logs.String(), "cdn.example.com") || strings.Contains(logs.String(), "remote-marker") {
		t.Fatalf("redacted log leaked a domain or remote message")
	}
	if strings.Contains(rpcErr.Message, "req-dup-wrap") || strings.Contains(rpcErr.Message, "cdn.example.com") {
		t.Fatalf("internal error leaked the request id or the domain")
	}
	assertNoSecrets(t, rpcErr.Message,
		volcengineTestAccessKeyID, volcengineTestSecretAccessKey, values[fieldCDNDomain],
		"cdn.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestVolcengineDuplicateCertIDExtraction(t *testing.T) {
	cases := map[string]string{
		"certificate cert-abc123 already exists":       "cert-abc123",
		"existing cert id: cert_abc":                   "cert_abc",
		"single character cert-a":                      "cert-a",
		"trailing punctuation cert-abc.":               "cert-abc",
		"no identifier here":                           "",
		"certificate already exists":                   "",
		"cert-../etc/passwd is not a valid identifier": "",
	}
	for message, want := range cases {
		if got := volcengineDuplicateCertID(message); got != want {
			t.Errorf("volcengineDuplicateCertID(%q) = %q, want %q", message, got, want)
		}
	}
}

func TestVolcengineBatchesDomainsByFifty(t *testing.T) {
	makeDomains := func(n int) []string {
		domains := make([]string, 0, n)
		for i := 0; i < n; i++ {
			domains = append(domains, fmt.Sprintf("d%d.example.com", i))
		}
		return domains
	}

	for _, count := range []int{1, 49, 50, 51, 100} {
		batches := volcengineDomainBatches(makeDomains(count))
		wantBatches := (count + volcengineBatchSize - 1) / volcengineBatchSize
		if len(batches) != wantBatches {
			t.Fatalf("%d domains produced %d batches, want %d", count, len(batches), wantBatches)
		}
		total := 0
		for _, batch := range batches {
			if len(batch) > volcengineBatchSize {
				t.Fatalf("batch has %d domains, limit is %d", len(batch), volcengineBatchSize)
			}
			total += len(batch)
		}
		if total != count {
			t.Fatalf("%d domains were split into %d entries", count, total)
		}
	}
}

func TestVolcenginePushDeploysInChunks(t *testing.T) {
	const count = 60
	names := make([]string, 0, count)
	for i := 0; i < count; i++ {
		names = append(names, fmt.Sprintf("d%d.example.com", i))
	}
	cert := makeTestCertificate(t, names)
	values := volcengineValues()
	values[fieldCDNDomain] = strings.Join(names, ",")
	fake := &fakeJSONCDN{responses: []*http.Response{
		volcengineResponse("req-add", map[string]any{"CertId": "cert-chunk"}, "", ""),
		volcengineBatchResponse("req-batch-1"),
		volcengineBatchResponse("req-batch-2"),
	}}
	handler := handlerForProvider(&volcengineProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(volcengineTargetKind, values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 3 {
		t.Fatalf("API calls = %d, want 3", len(fake.calls))
	}
	var wantSizes = []int{50, 10}
	for i, wantSize := range wantSizes {
		var body struct {
			Domain string `json:"Domain"`
		}
		if err := json.Unmarshal(fake.calls[i+1].body, &body); err != nil {
			t.Fatalf("BatchDeployCert body %d is not valid JSON: %v", i+1, err)
		}
		if got := len(strings.Split(body.Domain, ",")); got != wantSize {
			t.Fatalf("batch %d has %d domains, want %d", i+1, got, wantSize)
		}
	}
	if !strings.Contains(message, "60 CDN domains") {
		t.Fatalf("success message does not report the deployed domain count")
	}
	assertNoSecrets(t, message, "d0.example.com", "d59.example.com",
		volcengineTestAccessKeyID, volcengineTestSecretAccessKey, cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestVolcengineMapsErrors(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := volcengineValues()

	cases := []struct {
		name      string
		status    int
		code      string
		wantCode  int
		wantField string
		annotated bool
	}{
		{name: "invalid access key", status: 400, code: "InvalidAccessKey", wantCode: protocol.CodeInvalidConfig, wantField: fieldAccessKeyID},
		{name: "signature mismatch", status: 400, code: "SignatureDoesNotMatch", wantCode: protocol.CodeInvalidConfig, wantField: fieldVolcengineSecretAccessKey},
		{name: "invalid certificate", status: 400, code: "InvalidParameter.Certificate.Invalid", wantCode: protocol.CodeInvalidParams},
		{name: "domain not found", status: 400, code: "InvalidParameter.Domain.NotFound", wantCode: protocol.CodeInvalidConfig, wantField: fieldCDNDomain, annotated: true},
		{name: "unauthorized without code", status: 401, wantCode: protocol.CodeInvalidConfig, wantField: fieldAccessKeyID},
		{name: "server error", status: 500, code: "InternalError", wantCode: protocol.CodeInternalError},
		{name: "unknown client", status: 422, code: "SomethingElse", wantCode: protocol.CodeInternalError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeJSONCDN{responses: []*http.Response{
				volcengineResponse("req-add", map[string]any{"CertId": "cert-1"}, "", ""),
				volcengineResponse("req-error", nil, tc.code,
					"remote-marker with "+volcengineTestSecretAccessKey+" for cdn.example.com that must never be returned"),
			}}
			fake.errAt = nil
			handler := handlerForProvider(&volcengineProvider{newDoer: func() httpDoer { return fake }})

			// Force the classified error to arrive with the requested status
			// by wrapping the second response.
			fake.responses[1].StatusCode = tc.status
			_, err := handler.Push(context.Background(), deployRequestForKind(volcengineTargetKind, values, cert, false))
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
			assertNoSecrets(t, err.Error(), volcengineTestAccessKeyID, volcengineTestSecretAccessKey,
				values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
		})
	}
}

func TestVolcengineAddCertificateFailureSkipsDeploy(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := volcengineValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		volcengineResponse("req-add", nil, "InvalidParameter.Certificate.Invalid",
			"remote-marker with testsecret and cdn.example.com"),
	}}
	handler := handlerForProvider(&volcengineProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(volcengineTargetKind, values, cert, false))
	assertRPCErrorCode(t, err, protocol.CodeInvalidParams)
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1 and no deploy after a failed upload", len(fake.calls))
	}
	if strings.Contains(err.Error(), "remote-marker") || strings.Contains(err.Error(), "entry ") {
		t.Fatalf("certificate failure leaked remote text or was annotated as a domain entry")
	}
	assertNoSecrets(t, err.Error(), volcengineTestAccessKeyID, volcengineTestSecretAccessKey,
		values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
}

// TestVolcengineAddCertificateDomainErrorIsNotAnnotated checks that an
// upload rejection before the batch loop is not reported as domain entry 1.
func TestVolcengineAddCertificateDomainErrorIsNotAnnotated(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := volcengineValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		volcengineResponse("req-add", nil, "InvalidParameter.Domain.NotFound",
			"remote-marker with testsecret and cdn.example.com"),
	}}
	handler := handlerForProvider(&volcengineProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(volcengineTargetKind, values, cert, false))
	assertInvalidConfigError(t, err, fieldCDNDomain)
	if strings.Contains(err.Error(), "entry ") {
		t.Fatalf("AddCertificate failure was annotated as a domain entry")
	}
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1 and no deploy after a failed upload", len(fake.calls))
	}
	assertNoSecrets(t, err.Error(), volcengineTestAccessKeyID, volcengineTestSecretAccessKey,
		values[fieldCDNDomain], "cdn.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestVolcengineBatchDeployFailureIsEntryFailure(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := volcengineValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	fake := &fakeJSONCDN{responses: []*http.Response{
		volcengineResponse("req-add", map[string]any{"CertId": "cert-1"}, "", ""),
		volcengineBatchResponse("req-deploy",
			map[string]any{"Domain": "a.example.com", "Status": "success", "ErrorMsg": ""},
			volcengineFailedDeploy("b.example.com", "failed", "remote-marker with testsecret and b.example.com"),
			map[string]any{"Domain": "c.example.com", "Status": "success", "ErrorMsg": ""},
		),
	}}
	handler := handlerForProvider(&volcengineProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(volcengineTargetKind, values, cert, false))
	assertInvalidConfigError(t, err, fieldCDNDomain)
	if !strings.Contains(err.Error(), "entry 2 of 3") {
		t.Fatalf("error does not identify the failing entry")
	}
	if strings.Contains(err.Error(), "remote-marker") || strings.Contains(err.Error(), "b.example.com") {
		t.Fatalf("error leaked the deploy error message or the domain")
	}
	assertNoSecrets(t, err.Error(), "a.example.com", "b.example.com", "c.example.com",
		volcengineTestAccessKeyID, volcengineTestSecretAccessKey, cert.keyPEM, cert.certPEM, cert.chainPEM)
}

// TestVolcengineSecondBatchFailureMapsEntryOffset checks that a failure inside
// the second 50-domain chunk is reported with the absolute domain-list entry,
// not the index inside the chunk.
func TestVolcengineSecondBatchFailureMapsEntryOffset(t *testing.T) {
	const count = 60
	names := make([]string, 0, count)
	for i := 0; i < count; i++ {
		names = append(names, fmt.Sprintf("d%d.example.com", i))
	}
	cert := makeTestCertificate(t, names)
	values := volcengineValues()
	values[fieldCDNDomain] = strings.Join(names, ",")
	fake := &fakeJSONCDN{responses: []*http.Response{
		volcengineResponse("req-add", map[string]any{"CertId": "cert-chunk"}, "", ""),
		volcengineBatchResponse("req-batch-1"),
		volcengineBatchResponse("req-batch-2",
			volcengineFailedDeploy("d54.example.com", "failed", "remote-marker with testsecret and d54.example.com")),
	}}
	handler := handlerForProvider(&volcengineProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(volcengineTargetKind, values, cert, false))
	assertInvalidConfigError(t, err, fieldCDNDomain)
	// d54 is index 4 of the second chunk, which starts at entry 51.
	if !strings.Contains(err.Error(), "entry 55 of 60") {
		t.Fatalf("error does not map the second-chunk failure to entry 55 of 60")
	}
	if len(fake.calls) != 3 {
		t.Fatalf("API calls = %d, want 3", len(fake.calls))
	}
	if strings.Contains(err.Error(), "entry 5 of 60") || strings.Contains(err.Error(), "d54.example.com") {
		t.Fatalf("error used the in-chunk index or leaked the domain")
	}
	assertNoSecrets(t, err.Error(), "d0.example.com", "d54.example.com", "d59.example.com",
		volcengineTestAccessKeyID, volcengineTestSecretAccessKey, cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestVolcengineMalformedAddCertificateResponseIsInternal(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := volcengineValues()
	fake := &fakeJSONCDN{responses: []*http.Response{{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"ResponseMetadata":`)),
	}}}
	handler := handlerForProvider(&volcengineProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(volcengineTargetKind, values, cert, false))
	rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1 and no deploy of an unreadable upload", len(fake.calls))
	}
	if strings.Contains(rpcErr.Message, "cdn.example.com") || strings.Contains(rpcErr.Message, "remote-marker") {
		t.Fatalf("internal error leaked a domain or remote text")
	}
	assertNoSecrets(t, rpcErr.Message,
		volcengineTestAccessKeyID, volcengineTestSecretAccessKey, values[fieldCDNDomain],
		"cdn.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestVolcengineOversizedResponseIsInternal(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := volcengineValues()
	body := strings.Repeat("x", providerMaxResponseBytes+1)
	fake := &fakeJSONCDN{responses: []*http.Response{{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}}}
	handler := handlerForProvider(&volcengineProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(volcengineTargetKind, values, cert, false))
	rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
	assertNoSecrets(t, rpcErr.Message,
		volcengineTestAccessKeyID, volcengineTestSecretAccessKey, values[fieldCDNDomain],
		"cdn.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestVolcengineTransportErrorIsInternalAndRedacted(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := volcengineValues()
	fake := &fakeJSONCDN{errAt: map[int]error{
		1: errors.New("dial tcp for cdn.example.com with " + volcengineTestSecretAccessKey + " failed"),
	}}
	handler := handlerForProvider(&volcengineProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(volcengineTargetKind, values, cert, false))
	assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if strings.Contains(err.Error(), "dial tcp") || strings.Contains(err.Error(), values[fieldCDNDomain]) {
		t.Fatalf("internal error leaked transport details")
	}
	assertNoSecrets(t, err.Error(), volcengineTestAccessKeyID, volcengineTestSecretAccessKey,
		values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestVolcengineConfigValidation(t *testing.T) {
	cases := []struct {
		name   string
		values map[string]string
		field  string
	}{
		{
			name: "missing access key id",
			values: map[string]string{
				fieldVolcengineSecretAccessKey: volcengineTestSecretAccessKey,
				fieldCDNDomain:                 "cdn.example.com",
			},
			field: fieldAccessKeyID,
		},
		{
			name: "missing secret access key",
			values: map[string]string{
				fieldAccessKeyID: volcengineTestAccessKeyID,
				fieldCDNDomain:   "cdn.example.com",
			},
			field: fieldVolcengineSecretAccessKey,
		},
		{
			name: "missing domain",
			values: map[string]string{
				fieldAccessKeyID:               volcengineTestAccessKeyID,
				fieldVolcengineSecretAccessKey: volcengineTestSecretAccessKey,
			},
			field: fieldCDNDomain,
		},
		{
			name: "invalid domain",
			values: map[string]string{
				fieldAccessKeyID:               volcengineTestAccessKeyID,
				fieldVolcengineSecretAccessKey: volcengineTestSecretAccessKey,
				fieldCDNDomain:                 "https://cdn.example.com",
			},
			field: fieldCDNDomain,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeJSONCDN{}
			handler := handlerForProvider(&volcengineProvider{newDoer: func() httpDoer { return fake }})
			if err := handler.Validate(context.Background(), volcengineTargetKind, tc.values); err != nil {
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
