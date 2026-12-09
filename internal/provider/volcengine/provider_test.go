package volcengine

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

	"github.com/limuhua/aliyun-cdn-cert/internal/certificate"
	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
	"github.com/limuhua/aliyun-cdn-cert/internal/providertest"
	"github.com/limuhua/aliyun-cdn-cert/internal/target"
)

var (
	_ provider.Provider = (*volcengineProvider)(nil)
	_ provider.Config   = volcengineConfig{}
)

const (
	volcengineTestAccessKeyID     = "testid"
	volcengineTestSecretAccessKey = "testsecret"
)

func volcengineValues() map[string]string {
	return map[string]string{
		target.FieldAccessKeyID:        volcengineTestAccessKeyID,
		fieldVolcengineSecretAccessKey: volcengineTestSecretAccessKey,
		target.FieldCDNDomain:          "cdn.example.com",
	}
}

func withFakeJSON(fake *providertest.FakeJSONCDN) *volcengineProvider {
	return &volcengineProvider{newDoer: func() provider.HTTPDoer { return fake }}
}

func mustVolcengineConfig(t *testing.T, values map[string]string) volcengineConfig {
	t.Helper()
	cfg, err := parseVolcengineConfig(values)
	if err != nil {
		t.Fatalf("parseVolcengineConfig returned %v", err)
	}
	return cfg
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
	return providertest.JSONResponse(http.StatusOK, body)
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
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := volcengineValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineResponse("req-add", map[string]any{"CertId": "cert-1"}, "", ""),
		volcengineBatchResponse("req-deploy",
			map[string]any{"Domain": "cdn.example.com", "Status": "success", "ErrorMsg": ""}),
	}}
	p := withFakeJSON(fake)

	result, err := p.Push(context.Background(), mustVolcengineConfig(t, values), cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}

	add := fake.Calls[0]
	if add.Method != http.MethodPost {
		t.Fatalf("AddCertificate method = %q, want POST", add.Method)
	}
	if add.URL.Path != "/" {
		t.Fatalf("AddCertificate path = %q, want /", add.URL.Path)
	}
	if got := add.URL.Query().Get("Action"); got != "AddCertificate" {
		t.Fatalf("AddCertificate Action = %q", got)
	}
	if got := add.URL.Query().Get("Version"); got != volcengineAPIVersion {
		t.Fatalf("AddCertificate Version = %q", got)
	}
	if add.Host != volcengineEndpointHost {
		t.Fatalf("Host = %q", add.Host)
	}
	if got := add.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := add.Header.Get("X-Content-Sha256"); got != provider.HexSHA256(add.Body) {
		t.Fatalf("X-Content-Sha256 does not hash the exact sent body")
	}
	if _, err := time.Parse(volcengineDateLayout, add.Header.Get("X-Date")); err != nil {
		t.Fatalf("X-Date does not use the compact UTC layout: %v", err)
	}
	if !strings.HasPrefix(add.Header.Get("Authorization"), "HMAC-SHA256 Credential="+volcengineTestAccessKeyID+"/") {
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
	if err := json.Unmarshal(add.Body, &addBody); err != nil {
		t.Fatalf("AddCertificate body is not valid JSON: %v", err)
	}
	if addBody.Source != "cdn_cert_hosting" || addBody.CertType != "server_cert" ||
		addBody.EncryType != "inter_cert" || addBody.Repeatable {
		t.Fatalf("AddCertificate metadata does not match the documented shape")
	}
	wantChain := volcengineCRLF(certificate.FullChainPEM(cert.DeployCertificate()))
	if addBody.Certificate != wantChain {
		t.Fatalf("Certificate does not match the CRLF full chain")
	}
	if addBody.PrivateKey != volcengineCRLF(cert.KeyPEM) {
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

	deploy := fake.Calls[1]
	if got := deploy.URL.Query().Get("Action"); got != "BatchDeployCert" {
		t.Fatalf("BatchDeployCert Action = %q", got)
	}
	var deployBody struct {
		CertID string `json:"CertId"`
		Domain string `json:"Domain"`
	}
	if err := json.Unmarshal(deploy.Body, &deployBody); err != nil {
		t.Fatalf("BatchDeployCert body is not valid JSON: %v", err)
	}
	if deployBody.CertID != "cert-1" {
		t.Fatalf("CertId = %q, want cert-1", deployBody.CertID)
	}
	if deployBody.Domain != "cdn.example.com" {
		t.Fatalf("Domain = %q", deployBody.Domain)
	}
	if result.RequestID != "req-add" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
}

func TestVolcengineDryRunListsExactDomain(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineListResponse("req-list", "cdn.example.com", 1, []string{"cdn.example.com"}),
	}}
	p := withFakeJSON(fake)

	result, err := p.DryRun(context.Background(), mustVolcengineConfig(t, volcengineValues()))
	if err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
	call := fake.Calls[0]
	if got := call.URL.Query().Get("Action"); got != "ListCdnDomains" {
		t.Fatalf("ListCdnDomains Action = %q", got)
	}
	var body struct {
		Domain     string `json:"Domain"`
		ExactMatch bool   `json:"ExactMatch"`
	}
	if err := json.Unmarshal(call.Body, &body); err != nil {
		t.Fatalf("ListCdnDomains body is not valid JSON: %v", err)
	}
	if body.Domain != "cdn.example.com" || !body.ExactMatch {
		t.Fatalf("ListCdnDomains body does not use the exact domain filter")
	}
	if result.RequestID != "req-list" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
}

func TestVolcengineDryRunMissingDomainIsEntryFailure(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := volcengineValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineListResponse("req-empty", "a.example.com", 0, nil),
	}}
	p := withFakeJSON(fake)

	_, err := p.DryRun(context.Background(), mustVolcengineConfig(t, values))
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
	providertest.AssertNoSecrets(t, err.Error(), "a.example.com", "b.example.com", "c.example.com",
		volcengineTestAccessKeyID, volcengineTestSecretAccessKey, cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
}

func TestVolcengineDuplicateCertificateRecovery(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := volcengineValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineResponse("req-dup", nil, volcengineDuplicateCert,
			"remote-marker: certificate cert-abc123 already exists for cdn.example.com with "+volcengineTestSecretAccessKey),
		volcengineBatchResponse("req-deploy",
			map[string]any{"Domain": "cdn.example.com", "Status": "success", "ErrorMsg": ""}),
	}}
	p := withFakeJSON(fake)

	result, err := p.Push(context.Background(), mustVolcengineConfig(t, values), cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
	var deployBody struct {
		CertID string `json:"CertId"`
	}
	if err := json.Unmarshal(fake.Calls[1].Body, &deployBody); err != nil {
		t.Fatalf("BatchDeployCert body is not valid JSON: %v", err)
	}
	if deployBody.CertID != "cert-abc123" {
		t.Fatalf("CertId was not recovered from the duplicate message")
	}
	if result.RequestID != "req-dup" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
	if strings.Contains(result.RequestID, "cert-abc123") || strings.Contains(result.RequestID, "remote-marker") {
		t.Fatalf("result leaked the remote message or the certificate id")
	}
	providertest.AssertNoSecrets(t, result.RequestID,
		volcengineTestAccessKeyID, volcengineTestSecretAccessKey, values[target.FieldCDNDomain],
		"cdn.example.com", "cert-abc123", cert.KeyPEM, cert.CertPEM, cert.ChainPEM,
	)
}

func TestVolcengineDuplicateWithoutIDIsInternal(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := volcengineValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineResponse("req-dup", nil, volcengineDuplicateCert,
			"remote-marker: duplicate certificate for cdn.example.com with "+volcengineTestSecretAccessKey),
	}}
	p := withFakeJSON(fake)

	_, err := p.Push(context.Background(), mustVolcengineConfig(t, values), cert.DeployCertificate())
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1 and no deploy without a certificate id", len(fake.Calls))
	}
	if strings.Contains(rpcErr.Message, "remote-marker") || strings.Contains(rpcErr.Message, "cdn.example.com") {
		t.Fatalf("internal error leaked remote text or the domain")
	}
	providertest.AssertNoSecrets(t, rpcErr.Message,
		volcengineTestAccessKeyID, volcengineTestSecretAccessKey, values[target.FieldCDNDomain],
		"cdn.example.com", cert.KeyPEM, cert.CertPEM, cert.ChainPEM,
	)
}

// TestVolcengineDuplicateWithoutIDKeepsRequestIDInLog proves the sentinel
// wraps the API error, so the redacted warn line still carries the request id.
func TestVolcengineDuplicateWithoutIDKeepsRequestIDInLog(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := volcengineValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineResponse("req-dup-wrap", nil, volcengineDuplicateCert,
			"remote-marker: duplicate certificate for cdn.example.com"),
	}}
	p := withFakeJSON(fake)

	var logs bytes.Buffer
	sdk.Logger.SetOutput(&logs)
	defer sdk.Logger.SetOutput(os.Stderr)

	_, err := p.Push(context.Background(), mustVolcengineConfig(t, values), cert.DeployCertificate())
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	if !strings.Contains(logs.String(), "request_id=req-dup-wrap") {
		t.Fatalf("redacted log does not carry the API request id")
	}
	if strings.Contains(logs.String(), "cdn.example.com") || strings.Contains(logs.String(), "remote-marker") {
		t.Fatalf("redacted log leaked a domain or remote message")
	}
	if strings.Contains(rpcErr.Message, "req-dup-wrap") || strings.Contains(rpcErr.Message, "cdn.example.com") {
		t.Fatalf("internal error leaked the request id or the domain")
	}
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
	cert := providertest.MakeCertificate(t, names)
	values := volcengineValues()
	values[target.FieldCDNDomain] = strings.Join(names, ",")
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineResponse("req-add", map[string]any{"CertId": "cert-chunk"}, "", ""),
		volcengineBatchResponse("req-batch-1"),
		volcengineBatchResponse("req-batch-2"),
	}}
	p := withFakeJSON(fake)

	result, err := p.Push(context.Background(), mustVolcengineConfig(t, values), cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 3 {
		t.Fatalf("API calls = %d, want 3", len(fake.Calls))
	}
	var wantSizes = []int{50, 10}
	for i, wantSize := range wantSizes {
		var body struct {
			Domain string `json:"Domain"`
		}
		if err := json.Unmarshal(fake.Calls[i+1].Body, &body); err != nil {
			t.Fatalf("BatchDeployCert body %d is not valid JSON: %v", i+1, err)
		}
		if got := len(strings.Split(body.Domain, ",")); got != wantSize {
			t.Fatalf("batch %d has %d domains, want %d", i+1, got, wantSize)
		}
	}
	if result.RequestID != "req-add" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
}

func TestVolcengineMapsErrors(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := volcengineValues()

	cases := []struct {
		name      string
		status    int
		code      string
		wantCode  int
		wantField string
		annotated bool
	}{
		{name: "invalid access key", status: 400, code: "InvalidAccessKey", wantCode: protocol.CodeInvalidConfig, wantField: target.FieldAccessKeyID},
		{name: "signature mismatch", status: 400, code: "SignatureDoesNotMatch", wantCode: protocol.CodeInvalidConfig, wantField: fieldVolcengineSecretAccessKey},
		{name: "invalid certificate", status: 400, code: "InvalidParameter.Certificate.Invalid", wantCode: protocol.CodeInvalidParams},
		{name: "domain not found", status: 400, code: "InvalidParameter.Domain.NotFound", wantCode: protocol.CodeInvalidConfig, wantField: target.FieldCDNDomain, annotated: true},
		{name: "unauthorized without code", status: 401, wantCode: protocol.CodeInvalidConfig, wantField: target.FieldAccessKeyID},
		{name: "server error", status: 500, code: "InternalError", wantCode: protocol.CodeInternalError},
		{name: "unknown client", status: 422, code: "SomethingElse", wantCode: protocol.CodeInternalError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
				volcengineResponse("req-add", map[string]any{"CertId": "cert-1"}, "", ""),
				volcengineResponse("req-error", nil, tc.code,
					"remote-marker with "+volcengineTestSecretAccessKey+" for cdn.example.com that must never be returned"),
			}}
			p := withFakeJSON(fake)
			fake.Responses[1].StatusCode = tc.status

			_, err := p.Push(context.Background(), mustVolcengineConfig(t, values), cert.DeployCertificate())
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
			providertest.AssertNoSecrets(t, targetErr.Error(), volcengineTestAccessKeyID, volcengineTestSecretAccessKey,
				values[target.FieldCDNDomain], cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
		})
	}
}

func TestVolcengineAddCertificateFailureSkipsDeploy(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := volcengineValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineResponse("req-add", nil, "InvalidParameter.Certificate.Invalid",
			"remote-marker with testsecret and cdn.example.com"),
	}}
	p := withFakeJSON(fake)

	_, err := p.Push(context.Background(), mustVolcengineConfig(t, values), cert.DeployCertificate())
	providertest.AssertRPCErrorCode(t, err, protocol.CodeInvalidParams)
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1 and no deploy after a failed upload", len(fake.Calls))
	}
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("certificate failure was annotated as a domain entry")
	}
	if strings.Contains(err.Error(), "remote-marker") || strings.Contains(err.Error(), "entry ") {
		t.Fatalf("certificate failure leaked remote text or was annotated as a domain entry")
	}
	providertest.AssertNoSecrets(t, err.Error(), volcengineTestAccessKeyID, volcengineTestSecretAccessKey,
		values[target.FieldCDNDomain], cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
}

// TestVolcengineAddCertificateDomainErrorIsNotAnnotated checks that an
// upload rejection before the batch loop is not reported as domain entry 1.
func TestVolcengineAddCertificateDomainErrorIsNotAnnotated(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := volcengineValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineResponse("req-add", nil, "InvalidParameter.Domain.NotFound",
			"remote-marker with testsecret and cdn.example.com"),
	}}
	p := withFakeJSON(fake)

	_, err := p.Push(context.Background(), mustVolcengineConfig(t, values), cert.DeployCertificate())
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("AddCertificate failure was annotated as a domain entry")
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1 and no deploy after a failed upload", len(fake.Calls))
	}
}

func TestVolcengineBatchDeployFailureIsEntryFailure(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := volcengineValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineResponse("req-add", map[string]any{"CertId": "cert-1"}, "", ""),
		volcengineBatchResponse("req-deploy",
			map[string]any{"Domain": "a.example.com", "Status": "success", "ErrorMsg": ""},
			volcengineFailedDeploy("b.example.com", "failed", "remote-marker with testsecret and b.example.com"),
			map[string]any{"Domain": "c.example.com", "Status": "success", "ErrorMsg": ""},
		),
	}}
	p := withFakeJSON(fake)

	_, err := p.Push(context.Background(), mustVolcengineConfig(t, values), cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure")
	}
	if failure.Entry != 2 {
		t.Fatalf("entry = %d, want 2", failure.Entry)
	}
	providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
	if strings.Contains(err.Error(), "remote-marker") || strings.Contains(err.Error(), "b.example.com") {
		t.Fatalf("error leaked the deploy error message or the domain")
	}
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
	cert := providertest.MakeCertificate(t, names)
	values := volcengineValues()
	values[target.FieldCDNDomain] = strings.Join(names, ",")
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineResponse("req-add", map[string]any{"CertId": "cert-chunk"}, "", ""),
		volcengineBatchResponse("req-batch-1"),
		volcengineBatchResponse("req-batch-2",
			volcengineFailedDeploy("d54.example.com", "failed", "remote-marker with testsecret and d54.example.com")),
	}}
	p := withFakeJSON(fake)

	_, err := p.Push(context.Background(), mustVolcengineConfig(t, values), cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure")
	}
	// d54 is index 4 of the second chunk, which starts at entry 51.
	if failure.Entry != 55 {
		t.Fatalf("entry = %d, want 55", failure.Entry)
	}
	if len(fake.Calls) != 3 {
		t.Fatalf("API calls = %d, want 3", len(fake.Calls))
	}
	if strings.Contains(err.Error(), "d54.example.com") {
		t.Fatalf("error leaked the domain")
	}
}

func TestVolcengineMalformedAddCertificateResponseIsInternal(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := volcengineValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"ResponseMetadata":`)),
	}}}
	p := withFakeJSON(fake)

	_, err := p.Push(context.Background(), mustVolcengineConfig(t, values), cert.DeployCertificate())
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1 and no deploy of an unreadable upload", len(fake.Calls))
	}
	if strings.Contains(rpcErr.Message, "cdn.example.com") || strings.Contains(rpcErr.Message, "remote-marker") {
		t.Fatalf("internal error leaked a domain or remote text")
	}
}

func TestVolcengineOversizedResponseIsInternal(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := volcengineValues()
	body := strings.Repeat("x", provider.MaxResponseBytes+1)
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}}}
	p := withFakeJSON(fake)

	_, err := p.Push(context.Background(), mustVolcengineConfig(t, values), cert.DeployCertificate())
	providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
}

func TestVolcengineTransportErrorIsInternalAndRedacted(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := volcengineValues()
	fake := &providertest.FakeJSONCDN{ErrAt: map[int]error{
		1: errors.New("dial tcp for cdn.example.com with " + volcengineTestSecretAccessKey + " failed"),
	}}
	p := withFakeJSON(fake)

	_, err := p.Push(context.Background(), mustVolcengineConfig(t, values), cert.DeployCertificate())
	providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	if strings.Contains(err.Error(), "dial tcp") || strings.Contains(err.Error(), values[target.FieldCDNDomain]) {
		t.Fatalf("internal error leaked transport details")
	}
	providertest.AssertNoSecrets(t, err.Error(), volcengineTestAccessKeyID, volcengineTestSecretAccessKey,
		values[target.FieldCDNDomain], cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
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
				target.FieldCDNDomain:          "cdn.example.com",
			},
			field: target.FieldAccessKeyID,
		},
		{
			name: "missing secret access key",
			values: map[string]string{
				target.FieldAccessKeyID: volcengineTestAccessKeyID,
				target.FieldCDNDomain:   "cdn.example.com",
			},
			field: fieldVolcengineSecretAccessKey,
		},
		{
			name: "missing domain",
			values: map[string]string{
				target.FieldAccessKeyID:        volcengineTestAccessKeyID,
				fieldVolcengineSecretAccessKey: volcengineTestSecretAccessKey,
			},
			field: target.FieldCDNDomain,
		},
		{
			name: "invalid domain",
			values: map[string]string{
				target.FieldAccessKeyID:        volcengineTestAccessKeyID,
				fieldVolcengineSecretAccessKey: volcengineTestSecretAccessKey,
				target.FieldCDNDomain:          "https://cdn.example.com",
			},
			field: target.FieldCDNDomain,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseVolcengineConfig(tc.values)
			providertest.AssertInvalidConfigError(t, err, tc.field)
		})
	}
}
