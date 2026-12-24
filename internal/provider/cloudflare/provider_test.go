package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/providertest"
	"github.com/limuhua/cdn-cert/internal/target"
)

var (
	_ provider.Provider       = (*cloudflareProvider)(nil)
	_ provider.ConfigExpander = (*cloudflareProvider)(nil)
	_ provider.Config         = cloudflareConfig{}
)

const (
	cloudflareTestToken    = "cf-test-token"
	cloudflareTestZoneID   = "023e105f4ecef8ad9ca31a8372d0c353"
	cloudflareRemoteMarker = "cloudflare-remote-marker"
)

func cloudflareValues() map[string]string {
	return map[string]string{
		fieldAPIToken:         cloudflareTestToken,
		fieldZoneID:           cloudflareTestZoneID,
		target.FieldCDNDomain: "cdn.example.com",
	}
}

func withFakeJSON(fake *providertest.FakeJSONCDN) *cloudflareProvider {
	return &cloudflareProvider{newDoer: func() provider.HTTPDoer { return fake }}
}

func mustCloudflareConfig(t *testing.T, values map[string]string) cloudflareConfig {
	t.Helper()
	cfg, err := parseCloudflareConfig(values)
	if err != nil {
		t.Fatalf("parseCloudflareConfig returned %v", err)
	}
	return cfg
}

func cloudflareEnvelopeResponse(status int, success bool, result any, totalPages int, errs []map[string]any, ray string) *http.Response {
	body := map[string]any{
		"success":  success,
		"errors":   errs,
		"messages": []any{},
		"result":   result,
	}
	if totalPages > 0 {
		body["result_info"] = map[string]any{
			"page":        1,
			"per_page":    cloudflareCertPageSize,
			"total_pages": totalPages,
		}
	}
	resp := providertest.JSONResponse(status, body)
	if ray != "" {
		resp.Header.Set("CF-Ray", ray)
	}
	return resp
}

func cloudflareListResponse(certs []map[string]any, totalPages int, ray string) *http.Response {
	return cloudflareEnvelopeResponse(http.StatusOK, true, certs, totalPages, nil, ray)
}

func cloudflareMutationResponse(id, ray string) *http.Response {
	return cloudflareEnvelopeResponse(http.StatusOK, true, map[string]any{"id": id}, 0, nil, ray)
}

func cloudflareErrorResponse(status int, codes []int, message, ray string) *http.Response {
	var errs []map[string]any
	for _, code := range codes {
		errs = append(errs, map[string]any{
			"code":    code,
			"message": message,
		})
	}
	return cloudflareEnvelopeResponse(status, false, nil, 0, errs, ray)
}

func TestCloudflareDryRunFindsCustomCertificate(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareListResponse([]map[string]any{{
			"id":     "cert-1",
			"hosts":  []string{"cdn.example.com"},
			"status": "active",
		}}, 0, "ray-dry"),
	}}
	p := withFakeJSON(fake)

	result, err := p.DryRun(context.Background(), mustCloudflareConfig(t, cloudflareValues()))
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
	if call.URL.Path != "/client/v4/zones/"+cloudflareTestZoneID+"/custom_certificates" {
		t.Fatalf("path = %q", call.URL.Path)
	}
	query := call.URL.Query()
	if query.Get("per_page") != "50" || query.Get("page") != "1" {
		t.Fatalf("list query is not per_page=50&page=1")
	}
	if got := call.Header.Get("Authorization"); got != "Bearer "+cloudflareTestToken {
		t.Fatalf("Authorization is not a bearer token")
	}
	if got := call.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}
	if call.Host != cloudflareEndpointHost {
		t.Fatalf("Host = %q", call.Host)
	}
	if result.RequestID != "ray-dry" || result.SSLStatus != "active" {
		t.Fatalf("dry run result = %+v", result)
	}
}

func TestCloudflareDryRunWithoutCertificateSaysSo(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareListResponse([]map[string]any{{
			"id":     "cert-other",
			"hosts":  []string{"other.example.com"},
			"status": "active",
		}}, 0, "ray-none"),
	}}
	p := withFakeJSON(fake)

	result, err := p.DryRun(context.Background(), mustCloudflareConfig(t, cloudflareValues()))
	if err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
	if result.SSLStatus != "no custom certificate" {
		t.Fatalf("dry run did not report the missing custom certificate: %q", result.SSLStatus)
	}
	if result.RequestID != "ray-none" {
		t.Fatalf("dry run result.RequestID = %q", result.RequestID)
	}
}

func TestCloudflarePushPatchesExistingCertificate(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := cloudflareValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareListResponse([]map[string]any{{
			"id":     "cert-1",
			"hosts":  []string{"a.example.com", "b.example.com"},
			"status": "active",
		}}, 0, "ray-list"),
		cloudflareMutationResponse("cert-1", "ray-patch"),
	}}
	p := withFakeJSON(fake)

	result, err := p.Push(context.Background(), mustCloudflareConfig(t, values), cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
	mutation := fake.Calls[1]
	if mutation.Method != http.MethodPatch {
		t.Fatalf("mutation method = %q, want PATCH", mutation.Method)
	}
	if mutation.URL.Path != "/client/v4/zones/"+cloudflareTestZoneID+"/custom_certificates/cert-1" {
		t.Fatalf("mutation path = %q", mutation.URL.Path)
	}

	var body map[string]json.RawMessage
	if err := json.Unmarshal(mutation.Body, &body); err != nil {
		t.Fatalf("PATCH body is not valid JSON: %v", err)
	}
	if len(body) != 3 {
		t.Fatalf("PATCH body has %d fields, want certificate, private_key, bundle_method", len(body))
	}
	if _, ok := body["type"]; ok {
		t.Fatalf("PATCH body must not send type")
	}
	var certificate, privateKey, bundleMethod string
	if err := json.Unmarshal(body["certificate"], &certificate); err != nil {
		t.Fatalf("certificate field is not a string")
	}
	if err := json.Unmarshal(body["private_key"], &privateKey); err != nil {
		t.Fatalf("private_key field is not a string")
	}
	if err := json.Unmarshal(body["bundle_method"], &bundleMethod); err != nil {
		t.Fatalf("bundle_method field is not a string")
	}
	if certificate != cert.CertPEM {
		t.Fatalf("certificate is not the leaf PEM only")
	}
	if strings.Contains(certificate, strings.TrimSpace(cert.ChainPEM)) {
		t.Fatalf("certificate contains the chain")
	}
	if privateKey != cert.KeyPEM {
		t.Fatalf("private_key does not match")
	}
	if bundleMethod != "ubiquitous" {
		t.Fatalf("bundle_method = %q", bundleMethod)
	}
	if result.RequestID != "ray-patch" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
}

func TestCloudflarePushCreatesCertificateWhenNoMatch(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := cloudflareValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareListResponse([]map[string]any{}, 0, "ray-list"),
		cloudflareMutationResponse("cert-new", "ray-post"),
	}}
	p := withFakeJSON(fake)

	result, err := p.Push(context.Background(), mustCloudflareConfig(t, values), cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
	mutation := fake.Calls[1]
	if mutation.Method != http.MethodPost {
		t.Fatalf("mutation method = %q, want POST", mutation.Method)
	}
	if mutation.URL.Path != "/client/v4/zones/"+cloudflareTestZoneID+"/custom_certificates" {
		t.Fatalf("mutation path = %q", mutation.URL.Path)
	}

	var body map[string]json.RawMessage
	if err := json.Unmarshal(mutation.Body, &body); err != nil {
		t.Fatalf("POST body is not valid JSON: %v", err)
	}
	if len(body) != 3 {
		t.Fatalf("POST body has %d fields, want certificate, private_key, type", len(body))
	}
	if _, ok := body["bundle_method"]; ok {
		t.Fatalf("POST body must not send bundle_method")
	}
	var certificate, privateKey, certType string
	if err := json.Unmarshal(body["certificate"], &certificate); err != nil {
		t.Fatalf("certificate field is not a string")
	}
	if err := json.Unmarshal(body["private_key"], &privateKey); err != nil {
		t.Fatalf("private_key field is not a string")
	}
	if err := json.Unmarshal(body["type"], &certType); err != nil {
		t.Fatalf("type field is not a string")
	}
	if certificate != cert.CertPEM {
		t.Fatalf("certificate is not the leaf PEM only")
	}
	if privateKey != cert.KeyPEM {
		t.Fatalf("private_key does not match")
	}
	if certType != "sni_custom" {
		t.Fatalf("type = %q", certType)
	}
	if result.RequestID != "ray-post" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
}

func TestCloudflareMapsEnvelopeErrors(t *testing.T) {
	values := cloudflareValues()

	cases := []struct {
		name      string
		status    int
		codes     []int
		message   string
		wantCode  int
		wantField string
	}{
		{
			name: "invalid token", status: 401, codes: []int{9109},
			message:  cloudflareRemoteMarker + " token is invalid",
			wantCode: protocol.CodeInvalidConfig, wantField: fieldAPIToken,
		},
		{
			name: "forbidden", status: 403,
			message:  cloudflareRemoteMarker + " forbidden",
			wantCode: protocol.CodeInvalidConfig, wantField: fieldAPIToken,
		},
		{
			name: "zone route error", status: 404, codes: []int{7003},
			message:  cloudflareRemoteMarker + " could not route to the zone",
			wantCode: protocol.CodeInvalidConfig, wantField: fieldZoneID,
		},
		{
			name: "bad zone request", status: 400, codes: []int{7000},
			message:  cloudflareRemoteMarker + " zone is invalid",
			wantCode: protocol.CodeInvalidConfig, wantField: fieldZoneID,
		},
		{
			name: "server error", status: 500,
			message:  cloudflareRemoteMarker + " internal",
			wantCode: protocol.CodeInternalError,
		},
		{
			name: "unknown client error", status: 422, codes: []int{1234},
			message:  cloudflareRemoteMarker + " unknown",
			wantCode: protocol.CodeInternalError,
		},
		{
			name: "token code on http 200", status: 200, codes: []int{9109},
			message:  cloudflareRemoteMarker + " token is invalid",
			wantCode: protocol.CodeInvalidConfig, wantField: fieldAPIToken,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
				cloudflareErrorResponse(tc.status, tc.codes, tc.message, "ray-error"),
			}}
			p := withFakeJSON(fake)

			_, err := p.DryRun(context.Background(), mustCloudflareConfig(t, values))
			if tc.wantCode == protocol.CodeInvalidConfig {
				providertest.AssertInvalidConfigError(t, err, tc.wantField)
			} else {
				providertest.AssertRPCErrorCode(t, err, tc.wantCode)
			}
			if strings.Contains(err.Error(), cloudflareRemoteMarker) ||
				strings.Contains(err.Error(), cloudflareTestZoneID) ||
				strings.Contains(err.Error(), values[target.FieldCDNDomain]) {
				t.Fatalf("error leaked remote text, the zone id or the domain")
			}
			var failure *provider.DomainFailure
			if errors.As(err, &failure) || strings.Contains(err.Error(), "entry ") {
				t.Fatalf("Cloudflare error was annotated with a domain entry")
			}
		})
	}
}

func TestCloudflarePaginationScansAllPages(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareListResponse([]map[string]any{{
			"id": "cert-page-1", "hosts": []string{"other.example.com"}, "status": "active",
		}}, 2, "ray-page-1"),
		cloudflareListResponse([]map[string]any{{
			"id": "cert-page-2", "hosts": []string{"cdn.example.com"}, "status": "pending_validation",
		}}, 2, "ray-page-2"),
	}}
	p := withFakeJSON(fake)

	result, err := p.DryRun(context.Background(), mustCloudflareConfig(t, cloudflareValues()))
	if err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2 pages", len(fake.Calls))
	}
	if got := fake.Calls[1].URL.Query().Get("page"); got != "2" {
		t.Fatalf("second page query = %q", got)
	}
	if result.SSLStatus != "pending_validation" {
		t.Fatalf("dry run did not use the certificate found on the second page")
	}
	if result.RequestID != "ray-page-1" {
		t.Fatalf("dry run did not use the first page request id")
	}
}

func TestCloudflareTransportErrorIsInternalAndRedacted(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := cloudflareValues()
	fake := &providertest.FakeJSONCDN{ErrAt: map[int]error{
		1: errors.New("dial tcp for cdn.example.com with " + cloudflareTestToken + " failed"),
	}}
	p := withFakeJSON(fake)

	_, err := p.Push(context.Background(), mustCloudflareConfig(t, values), cert.DeployCertificate())
	providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	if strings.Contains(err.Error(), "dial tcp") || strings.Contains(err.Error(), values[target.FieldCDNDomain]) {
		t.Fatalf("internal error leaked transport details")
	}
	providertest.AssertNoSecrets(t, err.Error(), cloudflareTestToken, cloudflareTestZoneID,
		values[target.FieldCDNDomain], cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
}

func TestCloudflareConfigValidation(t *testing.T) {
	cases := []struct {
		name   string
		values map[string]string
		field  string
	}{
		{
			name: "missing API token",
			values: map[string]string{
				fieldZoneID:           cloudflareTestZoneID,
				target.FieldCDNDomain: "cdn.example.com",
			},
			field: fieldAPIToken,
		},
		{
			name: "token with whitespace",
			values: map[string]string{
				fieldAPIToken:         "bad token value",
				fieldZoneID:           cloudflareTestZoneID,
				target.FieldCDNDomain: "cdn.example.com",
			},
			field: fieldAPIToken,
		},
		{
			name: "missing zone id",
			values: map[string]string{
				fieldAPIToken:         cloudflareTestToken,
				target.FieldCDNDomain: "cdn.example.com",
			},
			field: fieldZoneID,
		},
		{
			name: "zone id with a path",
			values: map[string]string{
				fieldAPIToken:         cloudflareTestToken,
				fieldZoneID:           "../zones/other",
				target.FieldCDNDomain: "cdn.example.com",
			},
			field: fieldZoneID,
		},
		{
			name: "missing domain",
			values: map[string]string{
				fieldAPIToken: cloudflareTestToken,
				fieldZoneID:   cloudflareTestZoneID,
			},
			field: target.FieldCDNDomain,
		},
		{
			name: "invalid domain",
			values: map[string]string{
				fieldAPIToken:         cloudflareTestToken,
				fieldZoneID:           cloudflareTestZoneID,
				target.FieldCDNDomain: "https://cdn.example.com",
			},
			field: target.FieldCDNDomain,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseCloudflareConfig(tc.values)
			providertest.AssertInvalidConfigError(t, err, tc.field)
		})
	}
}

func TestCloudflareMatchCertificate(t *testing.T) {
	certs := []cloudflareCertificate{
		{ID: "one", Hosts: []string{"a.example.com"}},
		{ID: "two", Hosts: []string{"A.Example.COM", "b.example.com"}},
	}
	match := cloudflareMatchCertificate(certs, []string{"a.example.com", "B.example.com"})
	if match == nil || match.ID != "two" {
		t.Fatalf("matching certificate was not found")
	}
	if cloudflareMatchCertificate(certs, []string{"a.example.com", "c.example.com"}) != nil {
		t.Fatalf("certificate with missing host matched")
	}
}

func TestCloudflareMatchCertificateWildcardHost(t *testing.T) {
	certs := []cloudflareCertificate{
		{ID: "wild", Hosts: []string{"*.example.com"}, Status: "active"},
	}
	for _, domain := range []string{"cdn.example.com", "a.b.example.com"} {
		if domain == "a.b.example.com" {
			if cloudflareMatchCertificate(certs, []string{domain}) != nil {
				t.Fatalf("wildcard certificate must not match a multi-label host")
			}
			continue
		}
		match := cloudflareMatchCertificate(certs, []string{domain})
		if match == nil || match.ID != "wild" {
			t.Fatalf("wildcard certificate did not match %q", domain)
		}
	}
}

func TestCloudflareHostsEqual(t *testing.T) {
	if !cloudflareHostsEqual([]string{"a.example.com", "B.Example.COM"}, []string{"b.example.com", "a.example.com"}) {
		t.Fatalf("equal sets were not recognized")
	}
	if cloudflareHostsEqual([]string{"a.example.com"}, []string{"a.example.com", "b.example.com"}) {
		t.Fatalf("subset was treated as equal")
	}
	if cloudflareHostsEqual([]string{"a.example.com", "b.example.com"}, []string{"a.example.com"}) {
		t.Fatalf("superset was treated as equal")
	}
}

func TestCloudflarePushPreservesExtraHostsWhenLeafCoversThem(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := cloudflareValues()
	values[target.FieldCDNDomain] = "a.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareListResponse([]map[string]any{{
			"id":     "cert-extra",
			"hosts":  []string{"a.example.com", "b.example.com"},
			"status": "active",
		}}, 0, "ray-list"),
		cloudflareMutationResponse("cert-extra", "ray-patch"),
	}}
	p := withFakeJSON(fake)

	result, err := p.Push(context.Background(), mustCloudflareConfig(t, values), cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want list plus one mutation", len(fake.Calls))
	}
	if fake.Calls[1].Method != http.MethodPatch {
		t.Fatalf("leaf covering every existing host should PATCH, got %q", fake.Calls[1].Method)
	}
	if result.RequestID != "ray-patch" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
}

func TestCloudflarePushCreatesWhenLeafDoesNotCoverExtraHosts(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com"})
	values := cloudflareValues()
	values[target.FieldCDNDomain] = "a.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareListResponse([]map[string]any{{
			"id":     "cert-extra",
			"hosts":  []string{"a.example.com", "b.example.com"},
			"status": "active",
		}}, 0, "ray-list"),
		cloudflareMutationResponse("cert-new", "ray-post"),
	}}
	p := withFakeJSON(fake)

	result, err := p.Push(context.Background(), mustCloudflareConfig(t, values), cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want list plus one mutation", len(fake.Calls))
	}
	if fake.Calls[1].Method != http.MethodPost {
		t.Fatalf("dropping extra host coverage must create a new certificate, got %q", fake.Calls[1].Method)
	}
	if result.RequestID != "ray-post" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
}

func TestCloudflarePushCreatesWhenExistingHostsAreSubset(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := cloudflareValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareListResponse([]map[string]any{{
			"id":     "cert-subset",
			"hosts":  []string{"a.example.com"},
			"status": "active",
		}}, 0, "ray-list"),
		cloudflareMutationResponse("cert-new", "ray-post"),
	}}
	p := withFakeJSON(fake)

	result, err := p.Push(context.Background(), mustCloudflareConfig(t, values), cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want list plus one mutation", len(fake.Calls))
	}
	if fake.Calls[1].Method != http.MethodPost {
		t.Fatalf("existing hosts subset of configured domains must create, got %q", fake.Calls[1].Method)
	}
	if result.RequestID != "ray-post" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
}

func TestCloudflareMapsPlanError1011(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareErrorResponse(http.StatusBadRequest, []int{1011}, cloudflareRemoteMarker, "ray-error"),
	}}
	p := withFakeJSON(fake)

	_, err := p.DryRun(context.Background(), mustCloudflareConfig(t, cloudflareValues()))
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInvalidParams)
	if !strings.Contains(rpcErr.Message, "Business") || !strings.Contains(rpcErr.Message, "Enterprise") {
		t.Fatalf("plan error did not mention the required plan")
	}
	if strings.Contains(rpcErr.Message, cloudflareRemoteMarker) || strings.Contains(rpcErr.Message, "entry ") {
		t.Fatalf("plan error leaked remote text or was annotated")
	}
}

func TestCloudflareSanitizesCFRay(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareListResponse([]map[string]any{}, 0, "ray.with:colon"),
	}}
	p := withFakeJSON(fake)

	result, err := p.DryRun(context.Background(), mustCloudflareConfig(t, cloudflareValues()))
	if err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
	if strings.Contains(result.RequestID, "ray.with") || strings.Contains(result.RequestID, "ray.with:colon") {
		t.Fatalf("dry-run result kept an unsanitized CF-Ray value")
	}
	if result.RequestID != "" {
		t.Fatalf("result.RequestID = %q, want empty", result.RequestID)
	}
}

func TestCloudflareSafeID(t *testing.T) {
	for _, value := range []string{"cert-1", "abc_DEF", "123"} {
		if !cloudflareSafeID(value) {
			t.Fatalf("%q was rejected", value)
		}
	}
	for _, value := range []string{"", "../evil", "a/b", "a b", strings.Repeat("a", 65)} {
		if cloudflareSafeID(value) {
			t.Fatalf("%q was accepted", value)
		}
	}
}

func TestCloudflareZoneErrorCodes(t *testing.T) {
	if !cloudflareZoneError([]string{"7003"}, false) {
		t.Fatalf("7003 was not classified as zone-related")
	}
	if !cloudflareZoneError(nil, true) {
		t.Fatalf("zone-related message hint was ignored")
	}
	if cloudflareZoneError([]string{"1234"}, false) {
		t.Fatalf("unknown code was classified as zone-related")
	}
	if !cloudflareAuthCode([]string{"9109"}) || cloudflareAuthCode([]string{"7003"}) {
		t.Fatalf("auth code classification is wrong")
	}
}
