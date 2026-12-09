package ucloud

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/aliyun-cdn-cert/internal/certificate"
	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
	"github.com/limuhua/aliyun-cdn-cert/internal/providertest"
	"github.com/limuhua/aliyun-cdn-cert/internal/target"
)

var (
	_ provider.Provider = (*ucloudProvider)(nil)
	_ provider.Config   = ucloudConfig{}
)

const (
	ucloudTestPublicKey  = "testid"
	ucloudTestPrivateKey = "testsecret"
)

func ucloudValues() map[string]string {
	return map[string]string{
		fieldUCloudPublicKey:  ucloudTestPublicKey,
		fieldUCloudPrivateKey: ucloudTestPrivateKey,
		target.FieldCDNDomain: "cdn.example.com",
	}
}

func withFake(fake *providertest.FakeCDN) *ucloudProvider {
	return &ucloudProvider{newDoer: func() provider.HTTPDoer { return fake }}
}

func mustUCloudConfig(t *testing.T, values map[string]string) ucloudConfig {
	t.Helper()
	cfg, err := parseUCloudConfig(values)
	if err != nil {
		t.Fatalf("parseUCloudConfig returned %v", err)
	}
	return cfg
}

func ucloudJSONResponse(status int, requestID string, value any) *http.Response {
	response := providertest.JSONResponse(status, value)
	if requestID != "" {
		response.Header.Set("X-Request-Id", requestID)
	}
	return response
}

type ucloudTestDomain struct {
	domain string
	id     string
}

func ucloudDomainListResponse(requestID string, total int, domains []ucloudTestDomain) *http.Response {
	list := []any{}
	for _, domain := range domains {
		list = append(list, map[string]any{
			"Domain":   domain.domain,
			"DomainId": domain.id,
		})
	}
	return ucloudJSONResponse(http.StatusOK, requestID, map[string]any{
		"RetCode":        0,
		"Action":         "GetUcdnDomainInfoListResponse",
		"TotalCount":     total,
		"DomainInfoList": list,
	})
}

func ucloudSuccessResponse(requestID string) *http.Response {
	return ucloudJSONResponse(http.StatusOK, requestID, map[string]any{"RetCode": 0})
}

func ucloudErrorResponse(httpStatus, retCode int, requestID, message string) *http.Response {
	return ucloudJSONResponse(httpStatus, requestID, map[string]any{
		"RetCode": retCode,
		"Action":  "ErrorResponse",
		"Message": message,
	})
}

// ucloudPagingFake serves GetUcdnDomainInfoList pages using the PageIndex and
// PageSize values from each request, so the test proves the client reads the
// page the server actually addresses.
type ucloudPagingFake struct {
	domains   []ucloudTestDomain
	requestID string
	calls     []providertest.APICall
}

func (f *ucloudPagingFake) Do(req *http.Request) (*http.Response, error) {
	var raw []byte
	if req.Body != nil {
		defer req.Body.Close()
		var err error
		raw, err = io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
	}
	form, err := url.ParseQuery(string(raw))
	if err != nil {
		return nil, err
	}
	f.calls = append(f.calls, providertest.APICall{
		Action:     form.Get("Action"),
		Method:     req.Method,
		Form:       form,
		URL:        req.URL,
		Header:     req.Header.Clone(),
		GetBodyNil: req.GetBody == nil,
	})

	pageIndex, _ := strconv.Atoi(form.Get("PageIndex"))
	pageSize, _ := strconv.Atoi(form.Get("PageSize"))
	if pageIndex < 1 {
		pageIndex = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	start := (pageIndex - 1) * pageSize
	if start > len(f.domains) {
		start = len(f.domains)
	}
	end := start + pageSize
	if end > len(f.domains) {
		end = len(f.domains)
	}
	page := f.domains[start:end]
	return ucloudDomainListResponse(f.requestID, len(f.domains), page), nil
}

// TestUCloudSignatureMatchesFixedVector pins the sorted name+value SHA1
// signing, including a space and a plus sign in a raw value; URL escaping must
// not enter the signature. The expected value is a hard-coded constant for
// Public Key "testid" and Private Key "testsecret".
func TestUCloudSignatureMatchesFixedVector(t *testing.T) {
	params := map[string]string{
		"Action":    "GetUcdnDomainInfoList",
		"Limit":     "100",
		"Offset":    "0",
		"ProjectId": "project one+two",
		"PublicKey": "testid",
	}
	const want = "c734de3ee3c268e236fb6dd3771c4e21a633289a"
	if got := ucloudSignature(params, ucloudTestPrivateKey); got != want {
		t.Fatalf("signature mismatch\n got: %s\nwant: %s", got, want)
	}
}

func assertUCloudFormSignature(t *testing.T, call providertest.APICall) {
	t.Helper()
	params := map[string]string{}
	for name := range call.Form {
		if name == "Signature" {
			continue
		}
		params[name] = call.Form.Get(name)
	}
	if got, want := call.Form.Get("Signature"), ucloudSignature(params, ucloudTestPrivateKey); got != want {
		t.Fatalf("Signature does not cover the raw form values")
	}
}

func TestUCloudDryRunPagesAndFindsDomains(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := ucloudValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com"

	const domainCount = 120
	domains := make([]ucloudTestDomain, 0, domainCount)
	for i := 0; i < domainCount; i++ {
		domains = append(domains, ucloudTestDomain{
			domain: "domain-" + strconv.Itoa(i) + ".example.com",
			id:     "ucdn-" + strconv.Itoa(i),
		})
	}
	// One target on the first page and one on the second, which is beyond the
	// first 100 domains and only returned when PageIndex is honored.
	domains[0] = ucloudTestDomain{domain: "a.example.com", id: "ucdn-a"}
	domains[105] = ucloudTestDomain{domain: "b.example.com", id: "ucdn-b"}

	fake := &ucloudPagingFake{domains: domains, requestID: "req-page1"}
	p := &ucloudProvider{newDoer: func() provider.HTTPDoer { return fake }}

	result, err := p.DryRun(context.Background(), mustUCloudConfig(t, values))
	if err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
	if len(fake.calls) != 2 {
		t.Fatalf("API calls = %d, want 2 pages", len(fake.calls))
	}
	for i, call := range fake.calls {
		if call.Method != http.MethodPost {
			t.Fatalf("page %d method = %q, want POST", i+1, call.Method)
		}
		if call.URL.Host != ucloudEndpointHost {
			t.Fatalf("page %d host = %q", i+1, call.URL.Host)
		}
		if got := call.Header.Get("Content-Type"); got != "application/x-www-form-urlencoded" {
			t.Fatalf("page %d Content-Type = %q", i+1, got)
		}
		if got := call.Form.Get("Action"); got != "GetUcdnDomainInfoList" {
			t.Fatalf("page %d Action = %q", i+1, got)
		}
		if got := call.Form.Get("PublicKey"); got != ucloudTestPublicKey {
			t.Fatalf("page %d PublicKey was not sent", i+1)
		}
		if got := call.Form.Get("PageSize"); got != strconv.Itoa(ucloudDomainPageLimit) {
			t.Fatalf("page %d PageSize = %q, want %d", i+1, got, ucloudDomainPageLimit)
		}
		if got := call.Form.Get("PageIndex"); got != strconv.Itoa(i+1) {
			t.Fatalf("page %d PageIndex = %q, want %d", i+1, got, i+1)
		}
		if call.Form.Has("Offset") || call.Form.Has("Limit") {
			t.Fatalf("page %d still sends Offset/Limit", i+1)
		}
		assertUCloudFormSignature(t, call)
	}
	if result.RequestID != "req-page1" || result.DomainStatus != "2 of 2 target domains found" {
		t.Fatalf("dry run result = %+v", result)
	}
	providertest.AssertNoSecrets(t, result.DomainStatus, ucloudTestPublicKey, ucloudTestPrivateKey,
		values[target.FieldCDNDomain], "a.example.com", "b.example.com",
		cert.KeyPEM, cert.CertPEM, cert.ChainPEM,
	)
}

func TestUCloudMissingDomainIsEntryFailure(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := ucloudValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		ucloudDomainListResponse("req-list", 1, []ucloudTestDomain{
			{domain: "a.example.com", id: "ucdn-a"},
		}),
	}}
	p := withFake(fake)

	_, err := p.DryRun(context.Background(), mustUCloudConfig(t, values))
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure")
	}
	if failure.Entry != 2 {
		t.Fatalf("entry = %d, want 2", failure.Entry)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
	providertest.AssertNoSecrets(t, err.Error(), ucloudTestPublicKey, ucloudTestPrivateKey,
		values[target.FieldCDNDomain], "a.example.com", "b.example.com",
		cert.KeyPEM, cert.CertPEM, cert.ChainPEM,
	)
}

func TestUCloudPushUploadsOnceThenBindsEachDomain(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := ucloudValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com"
	values[fieldUCloudProjectID] = "project-1"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		ucloudDomainListResponse("req-list", 2, []ucloudTestDomain{
			{domain: "a.example.com", id: "ucdn-a"},
			{domain: "b.example.com", id: "ucdn-b"},
		}),
		ucloudSuccessResponse("req-upload"),
		ucloudSuccessResponse("req-bind-a"),
		ucloudSuccessResponse("req-bind-b"),
	}}
	p := withFake(fake)

	result, err := p.Push(context.Background(), mustUCloudConfig(t, values), cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 4 {
		t.Fatalf("API calls = %d, want 4 (list, one upload, two binds)", len(fake.Calls))
	}

	chain := certificate.FullChainPEM(cert.DeployCertificate())
	wantCertName := ucloudCertName(chain)

	upload := fake.Calls[1]
	if got := upload.Form.Get("Action"); got != "AddCertificate" {
		t.Fatalf("upload Action = %q", got)
	}
	if got := upload.Form.Get("CertName"); got != wantCertName {
		t.Fatalf("CertName is not the deterministic full-chain hash name")
	}
	if got := upload.Form.Get("UserCert"); got != chain {
		t.Fatalf("UserCert does not match the full chain PEM")
	}
	if got := upload.Form.Get("PrivateKey"); got != cert.KeyPEM {
		t.Fatalf("PrivateKey does not match the private key PEM")
	}
	if got := upload.Form.Get("CaCert"); got != cert.ChainPEM {
		t.Fatalf("CaCert does not match the chain PEM")
	}
	if got := upload.Form.Get("ProjectId"); got != "project-1" {
		t.Fatalf("upload ProjectId = %q", got)
	}

	wantIDs := []string{"ucdn-a", "ucdn-b"}
	for i, id := range wantIDs {
		bind := fake.Calls[i+2]
		if got := bind.Form.Get("Action"); got != "UpdateUcdnDomainHttpsConfigV2" {
			t.Fatalf("bind %d Action = %q", i+1, got)
		}
		if got := bind.Form.Get("DomainId"); got != id {
			t.Fatalf("bind %d DomainId = %q", i+1, got)
		}
		if got := bind.Form.Get("CertName"); got != wantCertName {
			t.Fatalf("bind %d CertName does not match the uploaded certificate", i+1)
		}
		if got := bind.Form.Get("CertType"); got != "ucdn" {
			t.Fatalf("bind %d CertType = %q", i+1, got)
		}
		if got := bind.Form.Get("HttpsStatusCn"); got != "enable" {
			t.Fatalf("bind %d HttpsStatusCn = %q", i+1, got)
		}
		if got := bind.Form.Get("HttpsStatusAbroad"); got != "enable" {
			t.Fatalf("bind %d HttpsStatusAbroad = %q", i+1, got)
		}
		if got := bind.Form.Get("ProjectId"); got != "project-1" {
			t.Fatalf("bind %d ProjectId = %q", i+1, got)
		}
	}
	for _, call := range fake.Calls {
		assertUCloudFormSignature(t, call)
	}
	if result.RequestID != "req-upload" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
	if strings.Contains(result.RequestID, wantCertName) ||
		strings.Contains(result.RequestID, "a.example.com") || strings.Contains(result.RequestID, "b.example.com") ||
		strings.Contains(result.RequestID, "ucdn-a") || strings.Contains(result.RequestID, "ucdn-b") {
		t.Fatalf("result leaked a remote identifier or domain")
	}
}

func TestUCloudDuplicateCertificateNameContinuesToBind(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := ucloudValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		ucloudDomainListResponse("req-list", 2, []ucloudTestDomain{
			{domain: "a.example.com", id: "ucdn-a"},
			{domain: "b.example.com", id: "ucdn-b"},
		}),
		ucloudErrorResponse(http.StatusOK, 8030, "req-upload", "certificate name already exists"),
		ucloudSuccessResponse("req-bind-a"),
		ucloudSuccessResponse("req-bind-b"),
	}}
	p := withFake(fake)

	result, err := p.Push(context.Background(), mustUCloudConfig(t, values), cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 4 {
		t.Fatalf("API calls = %d, want 4 and both binds after a duplicate-name upload error", len(fake.Calls))
	}
	if result.RequestID != "req-upload" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
}

func TestUCloudRequestUUIDHeader(t *testing.T) {
	values := ucloudValues()

	const uuid = "123e4567-e89b-12d3-a456-426614174000"
	response := ucloudDomainListResponse("", 1, []ucloudTestDomain{
		{domain: "cdn.example.com", id: "ucdn-a"},
	})
	response.Header.Set("X-UCLOUD-REQUEST-UUID", uuid)
	// A hostile fallback must never win over the real header.
	response.Header.Set("X-Request-Id", "cdn.example.com")

	fake := &providertest.FakeCDN{Responses: []*http.Response{response}}
	p := withFake(fake)

	result, err := p.DryRun(context.Background(), mustUCloudConfig(t, values))
	if err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
	if result.RequestID != uuid {
		t.Fatalf("result.RequestID = %q, want the UUID request id", result.RequestID)
	}
}

func TestUCloudDuplicateCertificateNameVariants(t *testing.T) {
	cases := []struct {
		name    string
		retCode int
		message string
	}{
		{
			name:    "english already exists",
			retCode: 9009,
			message: "certificate name already exists",
		},
		{
			name:    "chinese 已存在",
			retCode: 9009,
			message: "证书名称已存在",
		},
		{
			name:    "chinese 已经存在",
			retCode: 9009,
			message: "证书已经存在",
		},
		{
			name:    "known duplicate RetCode without message text",
			retCode: ucloudDuplicateCertRetCode,
			message: "remote-marker",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
			values := ucloudValues()
			values[target.FieldCDNDomain] = "a.example.com,b.example.com"
			fake := &providertest.FakeCDN{Responses: []*http.Response{
				ucloudDomainListResponse("req-list", 2, []ucloudTestDomain{
					{domain: "a.example.com", id: "ucdn-a"},
					{domain: "b.example.com", id: "ucdn-b"},
				}),
				ucloudErrorResponse(http.StatusOK, tc.retCode, "req-upload", tc.message),
				ucloudSuccessResponse("req-bind-a"),
				ucloudSuccessResponse("req-bind-b"),
			}}
			p := withFake(fake)

			result, err := p.Push(context.Background(), mustUCloudConfig(t, values), cert.DeployCertificate())
			if err != nil {
				t.Fatalf("Push returned %v", err)
			}
			if len(fake.Calls) != 4 {
				t.Fatalf("API calls = %d, want 4 and both binds after a duplicate certificate name", len(fake.Calls))
			}
			if strings.Contains(result.RequestID, "remote-marker") {
				t.Fatalf("result leaked remote text")
			}
		})
	}
}

func TestUCloudAuthRetCodeWithDuplicateTextIsNotSwallowed(t *testing.T) {
	cases := []struct {
		name    string
		retCode int
		field   string
	}{
		{name: "signature error", retCode: 171, field: fieldUCloudPrivateKey},
		{name: "token missing", retCode: 174, field: fieldUCloudPublicKey},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert := providertest.MakeCertificate(t, []string{"a.example.com"})
			values := ucloudValues()
			values[target.FieldCDNDomain] = "a.example.com"
			fake := &providertest.FakeCDN{Responses: []*http.Response{
				ucloudDomainListResponse("req-list", 1, []ucloudTestDomain{
					{domain: "a.example.com", id: "ucdn-a"},
				}),
				ucloudErrorResponse(http.StatusOK, tc.retCode, "req-upload", "certificate name already exists"),
			}}
			p := withFake(fake)

			_, err := p.Push(context.Background(), mustUCloudConfig(t, values), cert.DeployCertificate())
			providertest.AssertInvalidConfigError(t, err, tc.field)
			var failure *provider.DomainFailure
			if errors.As(err, &failure) || strings.Contains(err.Error(), "entry ") {
				t.Fatalf("auth failure was annotated as a domain entry")
			}
			if len(fake.Calls) != 2 {
				t.Fatalf("API calls = %d, want 2 (the upload must stop before binding)", len(fake.Calls))
			}
		})
	}
}

func TestUCloudBindFailureAtSecondEntryIsAnnotated(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := ucloudValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		ucloudDomainListResponse("req-list", 3, []ucloudTestDomain{
			{domain: "a.example.com", id: "ucdn-a"},
			{domain: "b.example.com", id: "ucdn-b"},
			{domain: "c.example.com", id: "ucdn-c"},
		}),
		ucloudSuccessResponse("req-upload"),
		ucloudSuccessResponse("req-bind-a"),
		ucloudErrorResponse(http.StatusOK, 9001, "req-bind-b", "domain not exist"),
	}}
	p := withFake(fake)

	_, err := p.Push(context.Background(), mustUCloudConfig(t, values), cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure")
	}
	if failure.Entry != 2 {
		t.Fatalf("entry = %d, want 2", failure.Entry)
	}
	providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
	if len(fake.Calls) != 4 {
		t.Fatalf("API calls = %d, want 4 (list, upload, first bind, failing second bind)", len(fake.Calls))
	}
}

func TestUCloudMapsErrors(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com"})
	values := ucloudValues()
	values[target.FieldCDNDomain] = "a.example.com"

	cases := []struct {
		name       string
		status     int
		retCode    int
		message    string
		wantCode   int
		wantField  string
		wantText   string
		rejectText string
	}{
		{
			name:      "HTTP unauthorized",
			status:    http.StatusUnauthorized,
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldUCloudPublicKey,
		},
		{
			name:      "signature error",
			status:    http.StatusOK,
			retCode:   171,
			message:   "signature error",
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldUCloudPrivateKey,
		},
		{
			name:      "public key does not exist",
			status:    http.StatusOK,
			retCode:   172,
			message:   "user does not exist",
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldUCloudPublicKey,
		},
		{
			name:      "public key not authorized for project",
			status:    http.StatusOK,
			retCode:   293,
			message:   "remote-marker",
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldUCloudPublicKey,
		},
		{
			name:      "IAM permission",
			status:    http.StatusOK,
			retCode:   299,
			message:   "IAM permission check failed",
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldUCloudPublicKey,
		},
		{
			name:       "missing signature is a plugin defect",
			status:     http.StatusOK,
			retCode:    170,
			message:    "remote-marker",
			wantCode:   protocol.CodeInternalError,
			wantText:   "plugin defect",
			rejectText: "rejected the Private Key",
		},
		{
			name:       "missing token is a token problem",
			status:     http.StatusOK,
			retCode:    174,
			message:    "remote-marker",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  fieldUCloudPublicKey,
			wantText:   "API token",
			rejectText: "rejected the Public Key",
		},
		{
			name:      "source IP denied",
			status:    http.StatusOK,
			retCode:   294,
			message:   "remote-marker",
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldUCloudPublicKey,
			wantText:  "IP allowlist",
		},
		{
			name:      "security lock",
			status:    http.StatusOK,
			retCode:   295,
			message:   "remote-marker",
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldUCloudPublicKey,
			wantText:  "security",
		},
		{
			name:      "project does not exist",
			status:    http.StatusOK,
			retCode:   292,
			message:   "project does not exist",
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldUCloudProjectID,
		},
		{
			name:      "domain related upload error is not entry annotated",
			status:    http.StatusOK,
			retCode:   9001,
			message:   "domain not exist",
			wantCode:  protocol.CodeInvalidConfig,
			wantField: target.FieldCDNDomain,
		},
		{
			name:     "certificate related",
			status:   http.StatusOK,
			retCode:  9002,
			message:  "certificate format invalid",
			wantCode: protocol.CodeInvalidParams,
		},
		{
			name:     "server error",
			status:   http.StatusInternalServerError,
			wantCode: protocol.CodeInternalError,
		},
		{
			name:     "unknown client error",
			status:   http.StatusBadRequest,
			retCode:  7777,
			message:  "remote-marker",
			wantCode: protocol.CodeInternalError,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeCDN{Responses: []*http.Response{
				ucloudDomainListResponse("req-list", 1, []ucloudTestDomain{
					{domain: "a.example.com", id: "ucdn-a"},
				}),
			}}
			if tc.status == http.StatusInternalServerError && tc.message == "" {
				fake.Responses = append(fake.Responses, providertest.EmptyResponse(tc.status))
			} else {
				fake.Responses = append(fake.Responses,
					ucloudErrorResponse(tc.status, tc.retCode, "req-error", tc.message))
			}
			p := withFake(fake)

			_, err := p.Push(context.Background(), mustUCloudConfig(t, values), cert.DeployCertificate())
			if tc.wantCode == protocol.CodeInvalidConfig {
				providertest.AssertInvalidConfigError(t, err, tc.wantField)
			} else {
				providertest.AssertRPCErrorCode(t, err, tc.wantCode)
			}
			var failure *provider.DomainFailure
			if errors.As(err, &failure) || strings.Contains(err.Error(), "entry ") {
				t.Fatalf("upload failure was annotated as a domain entry")
			}
			if tc.wantText != "" && !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("error does not contain %q", tc.wantText)
			}
			if tc.rejectText != "" && strings.Contains(err.Error(), tc.rejectText) {
				t.Fatalf("error contains the misleading text %q", tc.rejectText)
			}
			if strings.Contains(err.Error(), "remote-marker") ||
				strings.Contains(err.Error(), values[target.FieldCDNDomain]) {
				t.Fatalf("error leaked remote text or the domain")
			}
			providertest.AssertNoSecrets(t, err.Error(), ucloudTestPublicKey, ucloudTestPrivateKey,
				values[target.FieldCDNDomain], "a.example.com", cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
		})
	}
}

func TestUCloudTransportErrorIsInternalAndRedacted(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := ucloudValues()
	fake := &providertest.FakeCDN{ErrAt: map[int]error{
		1: errors.New("dial tcp for cdn.example.com with " + ucloudTestPrivateKey + " failed"),
	}}
	p := withFake(fake)

	_, err := p.DryRun(context.Background(), mustUCloudConfig(t, values))
	providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	if strings.Contains(err.Error(), "dial tcp") || strings.Contains(err.Error(), values[target.FieldCDNDomain]) {
		t.Fatalf("internal error leaked transport details")
	}
	providertest.AssertNoSecrets(t, err.Error(), ucloudTestPublicKey, ucloudTestPrivateKey,
		values[target.FieldCDNDomain], cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
}

func TestUCloudConfigValidation(t *testing.T) {
	cases := []struct {
		name   string
		values map[string]string
		field  string
	}{
		{
			name: "missing public key",
			values: map[string]string{
				fieldUCloudPrivateKey: ucloudTestPrivateKey,
				target.FieldCDNDomain: "cdn.example.com",
			},
			field: fieldUCloudPublicKey,
		},
		{
			name: "missing private key",
			values: map[string]string{
				fieldUCloudPublicKey:  ucloudTestPublicKey,
				target.FieldCDNDomain: "cdn.example.com",
			},
			field: fieldUCloudPrivateKey,
		},
		{
			name: "missing domain",
			values: map[string]string{
				fieldUCloudPublicKey:  ucloudTestPublicKey,
				fieldUCloudPrivateKey: ucloudTestPrivateKey,
			},
			field: target.FieldCDNDomain,
		},
		{
			name: "invalid domain",
			values: map[string]string{
				fieldUCloudPublicKey:  ucloudTestPublicKey,
				fieldUCloudPrivateKey: ucloudTestPrivateKey,
				target.FieldCDNDomain: "https://cdn.example.com",
			},
			field: target.FieldCDNDomain,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseUCloudConfig(tc.values)
			providertest.AssertInvalidConfigError(t, err, tc.field)
		})
	}
}
