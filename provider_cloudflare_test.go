package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/nginxui/plugin-sdk-go/protocol"
)

var (
	_ provider       = (*cloudflareProvider)(nil)
	_ providerConfig = cloudflareConfig{}
)

const (
	cloudflareTestToken    = "cf-test-token"
	cloudflareTestZoneID   = "023e105f4ecef8ad9ca31a8372d0c353"
	cloudflareRemoteMarker = "cloudflare-remote-marker"
)

func cloudflareValues() map[string]string {
	return map[string]string{
		fieldAPIToken:  cloudflareTestToken,
		fieldZoneID:    cloudflareTestZoneID,
		fieldCDNDomain: "cdn.example.com",
	}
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
	resp := jsonResponse(status, body)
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
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := cloudflareValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		cloudflareListResponse([]map[string]any{{
			"id":     "cert-1",
			"hosts":  []string{"cdn.example.com"},
			"status": "active",
		}}, 0, "ray-dry"),
	}}
	handler := handlerForProvider(&cloudflareProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(cloudflareTargetKind, values, cert, true))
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
	if call.url.Path != "/client/v4/zones/"+cloudflareTestZoneID+"/custom_certificates" {
		t.Fatalf("path = %q", call.url.Path)
	}
	query := call.url.Query()
	if query.Get("per_page") != "50" || query.Get("page") != "1" {
		t.Fatalf("list query is not per_page=50&page=1")
	}
	if got := call.header.Get("Authorization"); got != "Bearer "+cloudflareTestToken {
		t.Fatalf("Authorization is not a bearer token")
	}
	if got := call.header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}
	if call.host != cloudflareEndpointHost {
		t.Fatalf("Host = %q", call.host)
	}

	for _, want := range []string{"Dry run", "Cloudflare CDN", "ray-dry", "1 CDN domain",
		"current SSL status is active", "No changes were made",
		cert.leaf.NotAfter.UTC().Format("2006-01-02T15:04:05Z")} {
		if !strings.Contains(message, want) {
			t.Fatalf("dry run message does not contain the required token")
		}
	}
	if strings.Contains(message, values[fieldCDNDomain]) || strings.Contains(message, cloudflareTestZoneID) {
		t.Fatalf("dry run message contains the domain or zone id")
	}
	assertNoSecrets(t, message, cloudflareTestToken, cloudflareTestZoneID,
		values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestCloudflareDryRunWithoutCertificateSaysSo(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := cloudflareValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		cloudflareListResponse([]map[string]any{{
			"id":     "cert-other",
			"hosts":  []string{"other.example.com"},
			"status": "active",
		}}, 0, "ray-none"),
	}}
	handler := handlerForProvider(&cloudflareProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(cloudflareTargetKind, values, cert, true))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if !strings.Contains(message, "current SSL status is no custom certificate") {
		t.Fatalf("dry run message does not report the missing custom certificate")
	}
	if !strings.Contains(message, "ray-none") {
		t.Fatalf("dry run message does not contain the request id")
	}
	assertNoSecrets(t, message, cloudflareTestToken, cloudflareTestZoneID,
		values[fieldCDNDomain], "other.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestCloudflarePushPatchesExistingCertificate(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := cloudflareValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com"
	fake := &fakeJSONCDN{responses: []*http.Response{
		cloudflareListResponse([]map[string]any{{
			"id":     "cert-1",
			"hosts":  []string{"a.example.com", "b.example.com"},
			"status": "active",
		}}, 0, "ray-list"),
		cloudflareMutationResponse("cert-1", "ray-patch"),
	}}
	handler := handlerForProvider(&cloudflareProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(cloudflareTargetKind, values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.calls))
	}
	mutation := fake.calls[1]
	if mutation.method != http.MethodPatch {
		t.Fatalf("mutation method = %q, want PATCH", mutation.method)
	}
	if mutation.url.Path != "/client/v4/zones/"+cloudflareTestZoneID+"/custom_certificates/cert-1" {
		t.Fatalf("mutation path = %q", mutation.url.Path)
	}

	var body map[string]json.RawMessage
	if err := json.Unmarshal(mutation.body, &body); err != nil {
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
	if certificate != cert.certPEM {
		t.Fatalf("certificate is not the leaf PEM only")
	}
	if strings.Contains(certificate, strings.TrimSpace(cert.chainPEM)) {
		t.Fatalf("certificate contains the chain")
	}
	if privateKey != cert.keyPEM {
		t.Fatalf("private_key does not match")
	}
	if bundleMethod != "ubiquitous" {
		t.Fatalf("bundle_method = %q", bundleMethod)
	}

	if !strings.Contains(message, "ray-patch") || !strings.Contains(message, "2 CDN domains") {
		t.Fatalf("success message is missing the request id or domain count")
	}
	assertNoSecrets(t, message, cloudflareTestToken, cloudflareTestZoneID,
		"a.example.com", "b.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestCloudflarePushCreatesCertificateWhenNoMatch(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := cloudflareValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		cloudflareListResponse([]map[string]any{}, 0, "ray-list"),
		cloudflareMutationResponse("cert-new", "ray-post"),
	}}
	handler := handlerForProvider(&cloudflareProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(cloudflareTargetKind, values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.calls))
	}
	mutation := fake.calls[1]
	if mutation.method != http.MethodPost {
		t.Fatalf("mutation method = %q, want POST", mutation.method)
	}
	if mutation.url.Path != "/client/v4/zones/"+cloudflareTestZoneID+"/custom_certificates" {
		t.Fatalf("mutation path = %q", mutation.url.Path)
	}

	var body map[string]json.RawMessage
	if err := json.Unmarshal(mutation.body, &body); err != nil {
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
	if certificate != cert.certPEM {
		t.Fatalf("certificate is not the leaf PEM only")
	}
	if privateKey != cert.keyPEM {
		t.Fatalf("private_key does not match")
	}
	if certType != "sni_custom" {
		t.Fatalf("type = %q", certType)
	}
	if !strings.Contains(message, "ray-post") {
		t.Fatalf("success message is missing the request id")
	}
	assertNoSecrets(t, message, cloudflareTestToken, cloudflareTestZoneID,
		values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestCloudflareMapsEnvelopeErrors(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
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
			fake := &fakeJSONCDN{responses: []*http.Response{
				cloudflareErrorResponse(tc.status, tc.codes, tc.message, "ray-error"),
			}}
			handler := handlerForProvider(&cloudflareProvider{newDoer: func() httpDoer { return fake }})

			_, err := handler.Push(context.Background(), deployRequestForKind(cloudflareTargetKind, values, cert, true))
			if tc.wantCode == protocol.CodeInvalidConfig {
				assertInvalidConfigError(t, err, tc.wantField)
			} else {
				assertRPCErrorCode(t, err, tc.wantCode)
			}
			if strings.Contains(err.Error(), cloudflareRemoteMarker) ||
				strings.Contains(err.Error(), cloudflareTestZoneID) ||
				strings.Contains(err.Error(), values[fieldCDNDomain]) {
				t.Fatalf("error leaked remote text, the zone id or the domain")
			}
			if strings.Contains(err.Error(), "entry ") {
				t.Fatalf("Cloudflare error was annotated with a domain entry")
			}
			assertNoSecrets(t, err.Error(), cloudflareTestToken, cloudflareTestZoneID,
				values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
		})
	}
}

func TestCloudflarePaginationScansAllPages(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := cloudflareValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		cloudflareListResponse([]map[string]any{{
			"id": "cert-page-1", "hosts": []string{"other.example.com"}, "status": "active",
		}}, 2, "ray-page-1"),
		cloudflareListResponse([]map[string]any{{
			"id": "cert-page-2", "hosts": []string{"cdn.example.com"}, "status": "pending_validation",
		}}, 2, "ray-page-2"),
	}}
	handler := handlerForProvider(&cloudflareProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(cloudflareTargetKind, values, cert, true))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 2 {
		t.Fatalf("API calls = %d, want 2 pages", len(fake.calls))
	}
	if got := fake.calls[1].url.Query().Get("page"); got != "2" {
		t.Fatalf("second page query = %q", got)
	}
	if !strings.Contains(message, "current SSL status is pending_validation") {
		t.Fatalf("dry run did not use the certificate found on the second page")
	}
	if !strings.Contains(message, "ray-page-1") {
		t.Fatalf("dry run did not use the first page request id")
	}
	assertNoSecrets(t, message, cloudflareTestToken, cloudflareTestZoneID,
		values[fieldCDNDomain], "other.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestCloudflareTransportErrorIsInternalAndRedacted(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := cloudflareValues()
	fake := &fakeJSONCDN{errAt: map[int]error{
		1: errors.New("dial tcp for cdn.example.com with " + cloudflareTestToken + " failed"),
	}}
	handler := handlerForProvider(&cloudflareProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(cloudflareTargetKind, values, cert, false))
	assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if strings.Contains(err.Error(), "dial tcp") || strings.Contains(err.Error(), values[fieldCDNDomain]) {
		t.Fatalf("internal error leaked transport details")
	}
	assertNoSecrets(t, err.Error(), cloudflareTestToken, cloudflareTestZoneID,
		values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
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
				fieldZoneID:    cloudflareTestZoneID,
				fieldCDNDomain: "cdn.example.com",
			},
			field: fieldAPIToken,
		},
		{
			name: "token with whitespace",
			values: map[string]string{
				fieldAPIToken:  "bad token value",
				fieldZoneID:    cloudflareTestZoneID,
				fieldCDNDomain: "cdn.example.com",
			},
			field: fieldAPIToken,
		},
		{
			name: "missing zone id",
			values: map[string]string{
				fieldAPIToken:  cloudflareTestToken,
				fieldCDNDomain: "cdn.example.com",
			},
			field: fieldZoneID,
		},
		{
			name: "zone id with a path",
			values: map[string]string{
				fieldAPIToken:  cloudflareTestToken,
				fieldZoneID:    "../zones/other",
				fieldCDNDomain: "cdn.example.com",
			},
			field: fieldZoneID,
		},
		{
			name: "missing domain",
			values: map[string]string{
				fieldAPIToken: cloudflareTestToken,
				fieldZoneID:   cloudflareTestZoneID,
			},
			field: fieldCDNDomain,
		},
		{
			name: "invalid domain",
			values: map[string]string{
				fieldAPIToken:  cloudflareTestToken,
				fieldZoneID:    cloudflareTestZoneID,
				fieldCDNDomain: "https://cdn.example.com",
			},
			field: fieldCDNDomain,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeJSONCDN{}
			handler := handlerForProvider(&cloudflareProvider{newDoer: func() httpDoer { return fake }})
			err := handler.Validate(context.Background(), cloudflareTargetKind, tc.values)
			assertInvalidConfigError(t, err, tc.field)
			if len(fake.calls) != 0 {
				t.Fatalf("Validate contacted the provider")
			}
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
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := cloudflareValues()
	values[fieldCDNDomain] = "a.example.com"
	fake := &fakeJSONCDN{responses: []*http.Response{
		cloudflareListResponse([]map[string]any{{
			"id":     "cert-extra",
			"hosts":  []string{"a.example.com", "b.example.com"},
			"status": "active",
		}}, 0, "ray-list"),
		cloudflareMutationResponse("cert-extra", "ray-patch"),
	}}
	handler := handlerForProvider(&cloudflareProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(cloudflareTargetKind, values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 2 {
		t.Fatalf("API calls = %d, want list plus one mutation", len(fake.calls))
	}
	if fake.calls[1].method != http.MethodPatch {
		t.Fatalf("leaf covering every existing host should PATCH, got %q", fake.calls[1].method)
	}
	if !strings.Contains(message, "ray-patch") {
		t.Fatalf("success message is missing the request id")
	}
	assertNoSecrets(t, message, cloudflareTestToken, cloudflareTestZoneID,
		"a.example.com", "b.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestCloudflarePushCreatesWhenLeafDoesNotCoverExtraHosts(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com"})
	values := cloudflareValues()
	values[fieldCDNDomain] = "a.example.com"
	fake := &fakeJSONCDN{responses: []*http.Response{
		cloudflareListResponse([]map[string]any{{
			"id":     "cert-extra",
			"hosts":  []string{"a.example.com", "b.example.com"},
			"status": "active",
		}}, 0, "ray-list"),
		cloudflareMutationResponse("cert-new", "ray-post"),
	}}
	handler := handlerForProvider(&cloudflareProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(cloudflareTargetKind, values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 2 {
		t.Fatalf("API calls = %d, want list plus one mutation", len(fake.calls))
	}
	if fake.calls[1].method != http.MethodPost {
		t.Fatalf("dropping extra host coverage must create a new certificate, got %q", fake.calls[1].method)
	}
	if !strings.Contains(message, "ray-post") {
		t.Fatalf("success message is missing the request id")
	}
	assertNoSecrets(t, message, cloudflareTestToken, cloudflareTestZoneID,
		"a.example.com", "b.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestCloudflarePushCreatesWhenExistingHostsAreSubset(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := cloudflareValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com"
	fake := &fakeJSONCDN{responses: []*http.Response{
		cloudflareListResponse([]map[string]any{{
			"id":     "cert-subset",
			"hosts":  []string{"a.example.com"},
			"status": "active",
		}}, 0, "ray-list"),
		cloudflareMutationResponse("cert-new", "ray-post"),
	}}
	handler := handlerForProvider(&cloudflareProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(cloudflareTargetKind, values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 2 {
		t.Fatalf("API calls = %d, want list plus one mutation", len(fake.calls))
	}
	if fake.calls[1].method != http.MethodPost {
		t.Fatalf("existing hosts subset of configured domains must create, got %q", fake.calls[1].method)
	}
	if !strings.Contains(message, "ray-post") {
		t.Fatalf("success message is missing the request id")
	}
	assertNoSecrets(t, message, cloudflareTestToken, cloudflareTestZoneID,
		"a.example.com", "b.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestCloudflareMapsPlanError1011(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := cloudflareValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		cloudflareErrorResponse(http.StatusBadRequest, []int{1011}, cloudflareRemoteMarker, "ray-error"),
	}}
	handler := handlerForProvider(&cloudflareProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(cloudflareTargetKind, values, cert, true))
	rpcErr := assertRPCErrorCode(t, err, protocol.CodeInvalidParams)
	if !strings.Contains(rpcErr.Message, "Business") || !strings.Contains(rpcErr.Message, "Enterprise") {
		t.Fatalf("plan error did not mention the required plan")
	}
	if strings.Contains(rpcErr.Message, cloudflareRemoteMarker) || strings.Contains(rpcErr.Message, "entry ") {
		t.Fatalf("plan error leaked remote text or was annotated")
	}
	assertNoSecrets(t, rpcErr.Message, cloudflareTestToken, cloudflareTestZoneID,
		values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestCloudflareSanitizesCFRay(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := cloudflareValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		cloudflareListResponse([]map[string]any{}, 0, "ray.with:colon"),
	}}
	handler := handlerForProvider(&cloudflareProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(cloudflareTargetKind, values, cert, true))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if strings.Contains(message, "ray.with") || strings.Contains(message, "ray.with:colon") {
		t.Fatalf("dry-run message echoed an unsanitized CF-Ray value")
	}
	if strings.Contains(message, "RequestId") {
		t.Fatalf("dry-run message added an empty RequestId")
	}
	assertNoSecrets(t, message, cloudflareTestToken, cloudflareTestZoneID,
		values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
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
