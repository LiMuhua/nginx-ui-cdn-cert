package bunny

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/cdn-cert/internal/certificate"
	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/providertest"
	"github.com/limuhua/cdn-cert/internal/target"
)

var (
	_ provider.Provider = (*bunnyProvider)(nil)
	_ provider.Config   = bunnyConfig{}
)

const (
	bunnyTestAPIKey     = "bunny-test-key"
	bunnyTestPullZoneID = "12345"
)

func bunnyValues() map[string]string {
	return map[string]string{
		fieldBunnyAPIKey:      bunnyTestAPIKey,
		fieldBunnyPullZoneID:  bunnyTestPullZoneID,
		target.FieldCDNDomain: "cdn.example.com",
	}
}

func withFakeJSON(fake *providertest.FakeJSONCDN) *bunnyProvider {
	return &bunnyProvider{newDoer: func() provider.HTTPDoer { return fake }}
}

func mustBunnyConfig(t *testing.T, values map[string]string) bunnyConfig {
	t.Helper()
	cfg, err := parseBunnyConfig(values)
	if err != nil {
		t.Fatalf("parseBunnyConfig returned %v", err)
	}
	return cfg
}

func bunnyJSONResponse(status int, requestID string, value any) *http.Response {
	response := providertest.JSONResponse(status, value)
	if requestID != "" {
		response.Header.Set("X-Bunny-Request-Id", requestID)
	}
	return response
}

type bunnyTestHostname struct {
	value             string
	hasCertificate    bool
	isSystemHostname  bool
	isManagedHostname bool
}

func bunnyPullZoneResponse(requestID string, hostnames []bunnyTestHostname) *http.Response {
	values := []any{}
	for _, hostname := range hostnames {
		entry := map[string]any{
			"Value":          hostname.value,
			"HasCertificate": hostname.hasCertificate,
		}
		if hostname.isSystemHostname {
			entry["IsSystemHostname"] = true
		}
		if hostname.isManagedHostname {
			entry["IsManagedHostname"] = true
		}
		values = append(values, entry)
	}
	return bunnyJSONResponse(http.StatusOK, requestID, map[string]any{"Hostnames": values})
}

func bunnyErrorResponse(status int, requestID, errorKey, message, field string) *http.Response {
	body := map[string]any{
		"ErrorKey":   errorKey,
		"Message":    message,
		"StatusCode": status,
	}
	if field != "" {
		body["Field"] = field
	}
	return bunnyJSONResponse(status, requestID, body)
}

func bunnyNoContentResponse(status int) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{},
		Body:       http.NoBody,
	}
}

func TestBunnyDryRunDetectsHostnames(t *testing.T) {
	values := bunnyValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		bunnyPullZoneResponse("req-dry", []bunnyTestHostname{
			{value: "a.example.com", hasCertificate: true},
			{value: "other.example.com", hasCertificate: true},
		}),
	}}
	p := withFakeJSON(fake)

	result, err := p.DryRun(context.Background(), mustBunnyConfig(t, values))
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
	if call.URL.Host != bunnyEndpointHost || call.URL.Path != "/pullzone/"+bunnyTestPullZoneID {
		t.Fatalf("dry run URL = %s", call.URL.String())
	}
	if call.URL.Query().Has("includeCertificate") {
		t.Fatalf("dry run must not request certificate data")
	}
	if call.Host != bunnyEndpointHost {
		t.Fatalf("Host = %q", call.Host)
	}
	if got := call.Header.Get("AccessKey"); got != bunnyTestAPIKey {
		t.Fatalf("AccessKey header does not carry the configured API key")
	}
	if len(call.Body) != 0 {
		t.Fatalf("dry run sent a body")
	}
	if result.RequestID != "req-dry" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
	if result.SSLStatus != "certificate configured on 1 of 2 target hostnames" {
		t.Fatalf("result.SSLStatus = %q", result.SSLStatus)
	}
	if result.DomainStatus != "1 of 2 target hostnames present" {
		t.Fatalf("result.DomainStatus = %q", result.DomainStatus)
	}
}

func TestBunnyPushRejectsMissingHostname(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := bunnyValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		bunnyPullZoneResponse("req-refresh", []bunnyTestHostname{{value: "a.example.com"}}),
	}}
	p := withFakeJSON(fake)

	_, err := p.Push(context.Background(), mustBunnyConfig(t, values), cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure, got %v", err)
	}
	if failure.Entry != 2 {
		t.Fatalf("entry = %d, want 2", failure.Entry)
	}
	providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
	if strings.Contains(failure.Err.Error(), "b.example.com") || strings.Contains(failure.Err.Error(), "a.example.com") {
		t.Fatalf("error leaked the domain")
	}
	providertest.AssertNoSecrets(t, failure.Err.Error(),
		bunnyTestAPIKey, bunnyTestPullZoneID, values[target.FieldCDNDomain],
		"a.example.com", "b.example.com", cert.KeyPEM, cert.CertPEM, cert.ChainPEM,
	)
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1 (refresh only)", len(fake.Calls))
	}
	if fake.Calls[0].Method != http.MethodGet || fake.Calls[0].URL.Path != "/pullzone/"+bunnyTestPullZoneID {
		t.Fatalf("push did not stop after refreshing the pull zone")
	}
}

func TestBunnyPushBindsCertificateToPresentHostnames(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := bunnyValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		bunnyPullZoneResponse("req-refresh", []bunnyTestHostname{
			{value: "a.example.com"},
			{value: "b.example.com"},
		}),
		bunnyNoContentResponse(http.StatusNoContent),
		bunnyNoContentResponse(http.StatusNoContent),
	}}
	p := withFakeJSON(fake)

	result, err := p.Push(context.Background(), mustBunnyConfig(t, values), cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 3 {
		t.Fatalf("API calls = %d, want 3 (refresh and two addCertificate)", len(fake.Calls))
	}
	refresh := fake.Calls[0]
	if refresh.Method != http.MethodGet || refresh.URL.Path != "/pullzone/"+bunnyTestPullZoneID {
		t.Fatalf("push did not refresh the pull zone first")
	}

	wantChain := certificate.FullChainPEM(cert.DeployCertificate())
	wantCertificate := base64.StdEncoding.EncodeToString([]byte(wantChain))
	wantCertificateKey := base64.StdEncoding.EncodeToString([]byte(cert.KeyPEM))

	wantDomains := []string{"a.example.com", "b.example.com"}
	for i, domain := range wantDomains {
		call := fake.Calls[i+1]
		if call.Method != http.MethodPost || call.URL.Path != "/pullzone/"+bunnyTestPullZoneID+"/addCertificate" {
			t.Fatalf("certificate call %d has an unexpected method or path", i+1)
		}
		if call.Header.Get("AccessKey") != bunnyTestAPIKey {
			t.Fatalf("certificate call %d is missing the AccessKey header", i+1)
		}
		var body struct {
			Hostname       string `json:"Hostname"`
			Certificate    string `json:"Certificate"`
			CertificateKey string `json:"CertificateKey"`
		}
		if err := json.Unmarshal(call.Body, &body); err != nil {
			t.Fatalf("addCertificate body is not valid JSON: %v", err)
		}
		if body.Hostname != domain {
			t.Fatalf("addCertificate target does not match the configured domain")
		}
		if body.Certificate != wantCertificate {
			t.Fatalf("Certificate is not base64 of the exact full chain PEM")
		}
		if body.CertificateKey != wantCertificateKey {
			t.Fatalf("CertificateKey is not base64 of the exact private key PEM")
		}
		decoded, err := base64.StdEncoding.DecodeString(body.Certificate)
		if err != nil {
			t.Fatalf("Certificate is not valid standard base64: %v", err)
		}
		if string(decoded) != wantChain {
			t.Fatalf("decoded Certificate does not equal the full chain PEM including newlines")
		}
	}
	if result.RequestID != "req-refresh" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
}

func TestBunnyMapsErrors(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := bunnyValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com"

	cases := []struct {
		name      string
		responses []*http.Response
		wantCode  int
		wantField string
		annotated bool
		wantCalls int
	}{
		{
			name:      "unauthorized",
			responses: []*http.Response{bunnyErrorResponse(http.StatusUnauthorized, "req-auth", "Unauthorized", "remote-marker", "")},
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldBunnyAPIKey,
			wantCalls: 1,
		},
		{
			name:      "missing pull zone",
			responses: []*http.Response{bunnyErrorResponse(http.StatusNotFound, "req-404", "PullZone.NotFound", "remote-marker", "")},
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldBunnyPullZoneID,
			wantCalls: 1,
		},
		{
			name: "hostname rejected",
			responses: []*http.Response{
				bunnyPullZoneResponse("req-refresh", []bunnyTestHostname{
					{value: "a.example.com"},
					{value: "b.example.com"},
				}),
				bunnyErrorResponse(http.StatusBadRequest, "req-hostname", "Hostname.AlreadyExists", "remote-marker", "Hostname"),
			},
			wantCode:  protocol.CodeInvalidConfig,
			wantField: target.FieldCDNDomain,
			annotated: true,
			wantCalls: 2,
		},
		{
			name: "unknown client error",
			responses: []*http.Response{
				bunnyPullZoneResponse("req-refresh", []bunnyTestHostname{
					{value: "a.example.com"},
					{value: "b.example.com"},
				}),
				bunnyErrorResponse(http.StatusBadRequest, "req-unknown", "Something.WentWrong", "remote-marker", ""),
			},
			wantCode:  protocol.CodeInternalError,
			wantCalls: 2,
		},
		{
			name: "server error",
			responses: []*http.Response{
				bunnyPullZoneResponse("req-refresh", []bunnyTestHostname{
					{value: "a.example.com"},
					{value: "b.example.com"},
				}),
				bunnyErrorResponse(http.StatusInternalServerError, "req-500", "Internal", "remote-marker", ""),
			},
			wantCode:  protocol.CodeInternalError,
			wantCalls: 2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: tc.responses}
			p := withFakeJSON(fake)

			_, err := p.Push(context.Background(), mustBunnyConfig(t, values), cert.DeployCertificate())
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
			if tc.annotated && failure.Entry != 1 {
				t.Fatalf("entry = %d, want 1", failure.Entry)
			}
			if len(fake.Calls) != tc.wantCalls {
				t.Fatalf("API calls = %d, want %d", len(fake.Calls), tc.wantCalls)
			}
			if strings.Contains(targetErr.Error(), "remote-marker") ||
				strings.Contains(targetErr.Error(), values[target.FieldCDNDomain]) {
				t.Fatalf("error leaked remote text or the domain")
			}
			providertest.AssertNoSecrets(t, targetErr.Error(),
				bunnyTestAPIKey, bunnyTestPullZoneID, values[target.FieldCDNDomain],
				"a.example.com", "b.example.com", cert.KeyPEM, cert.CertPEM, cert.ChainPEM,
			)
		})
	}
}

func TestBunnyHostnameMutation404Mapping(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := bunnyValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com"

	cases := []struct {
		name      string
		responses []*http.Response
		wantField string
		annotated bool
	}{
		{
			name: "addCertificate 404 with hostname field",
			responses: []*http.Response{
				bunnyPullZoneResponse("req-refresh", []bunnyTestHostname{
					{value: "a.example.com"},
					{value: "b.example.com"},
				}),
				bunnyErrorResponse(http.StatusNotFound, "req-hostname", "NotFound", "remote-marker", "Hostname"),
			},
			wantField: target.FieldCDNDomain,
			annotated: true,
		},
		{
			name: "addCertificate 404 with hostname message",
			responses: []*http.Response{
				bunnyPullZoneResponse("req-refresh", []bunnyTestHostname{
					{value: "a.example.com"},
					{value: "b.example.com"},
				}),
				bunnyErrorResponse(http.StatusNotFound, "req-cert", "NotFound", "Hostname not found: remote-marker", ""),
			},
			wantField: target.FieldCDNDomain,
			annotated: true,
		},
		{
			name: "hostname mutation 404 without hostname hint",
			responses: []*http.Response{
				bunnyPullZoneResponse("req-refresh", []bunnyTestHostname{
					{value: "a.example.com"},
					{value: "b.example.com"},
				}),
				bunnyErrorResponse(http.StatusNotFound, "req-zone", "NotFound", "remote-marker", ""),
			},
			wantField: fieldBunnyPullZoneID,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: tc.responses}
			p := withFakeJSON(fake)

			_, err := p.Push(context.Background(), mustBunnyConfig(t, values), cert.DeployCertificate())
			var failure *provider.DomainFailure
			annotated := errors.As(err, &failure)
			targetErr := err
			if annotated {
				targetErr = failure.Err
			}
			if annotated != tc.annotated {
				t.Fatalf("domain entry annotation = %t, want %t", annotated, tc.annotated)
			}
			providertest.AssertInvalidConfigError(t, targetErr, tc.wantField)
		})
	}
}

func TestBunnyTransportErrorIsInternalAndRedacted(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := bunnyValues()
	fake := &providertest.FakeJSONCDN{ErrAt: map[int]error{
		1: errors.New("dial tcp for cdn.example.com with " + bunnyTestAPIKey + " failed"),
	}}
	p := withFakeJSON(fake)

	_, err := p.DryRun(context.Background(), mustBunnyConfig(t, values))
	providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	if strings.Contains(err.Error(), "dial tcp") || strings.Contains(err.Error(), values[target.FieldCDNDomain]) {
		t.Fatalf("internal error leaked transport details")
	}
	providertest.AssertNoSecrets(t, err.Error(), bunnyTestAPIKey, bunnyTestPullZoneID,
		values[target.FieldCDNDomain], cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
}

func TestBunnyDryRunCertificateStatePerHostname(t *testing.T) {
	values := bunnyValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com"

	cases := []struct {
		name      string
		hostnames []bunnyTestHostname
		wantState string
	}{
		{
			name: "all",
			hostnames: []bunnyTestHostname{
				{value: "a.example.com", hasCertificate: true},
				{value: "b.example.com", hasCertificate: true},
			},
			wantState: "certificate configured on all target hostnames",
		},
		{
			name: "some",
			hostnames: []bunnyTestHostname{
				{value: "a.example.com", hasCertificate: true},
				{value: "b.example.com", hasCertificate: false},
			},
			wantState: "certificate configured on 1 of 2 target hostnames",
		},
		{
			name: "none",
			hostnames: []bunnyTestHostname{
				{value: "a.example.com", hasCertificate: false},
				{value: "b.example.com", hasCertificate: false},
			},
			wantState: "no certificate",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
				bunnyPullZoneResponse("req-state", tc.hostnames),
			}}
			p := withFakeJSON(fake)

			result, err := p.DryRun(context.Background(), mustBunnyConfig(t, values))
			if err != nil {
				t.Fatalf("DryRun returned %v", err)
			}
			if result.SSLStatus != tc.wantState {
				t.Fatalf("dry run SSLStatus = %q, want %q", result.SSLStatus, tc.wantState)
			}
			if len(fake.Calls) != 1 {
				t.Fatalf("API calls = %d, want 1", len(fake.Calls))
			}
			if fake.Calls[0].URL.Query().Has("includeCertificate") {
				t.Fatalf("dry run must not request certificate data")
			}
		})
	}
}

func TestBunnySecondEntryFailuresAreAnnotated(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := bunnyValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com"

	cases := []struct {
		name      string
		responses []*http.Response
	}{
		{
			name: "addCertificate failure at entry 2",
			responses: []*http.Response{
				bunnyPullZoneResponse("req-refresh", []bunnyTestHostname{
					{value: "a.example.com"},
					{value: "b.example.com"},
				}),
				bunnyNoContentResponse(http.StatusNoContent),
				bunnyErrorResponse(http.StatusBadRequest, "req-cert", "Certificate.Invalid", "Hostname rejected: remote-marker", ""),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: tc.responses}
			p := withFakeJSON(fake)

			_, err := p.Push(context.Background(), mustBunnyConfig(t, values), cert.DeployCertificate())
			var failure *provider.DomainFailure
			if !errors.As(err, &failure) {
				t.Fatalf("expected a domain failure")
			}
			if failure.Entry != 2 {
				t.Fatalf("entry = %d, want 2", failure.Entry)
			}
			providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
			if failure.Err.Error() != "" && (strings.Contains(failure.Err.Error(), "remote-marker") ||
				strings.Contains(failure.Err.Error(), values[target.FieldCDNDomain])) {
				t.Fatalf("error leaked remote text or the domain")
			}
		})
	}
}

func TestBunnyRequestIDIsSanitized(t *testing.T) {
	values := bunnyValues()

	t.Run("accepts identifier", func(t *testing.T) {
		const requestID = "123e4567-e89b-12d3-a456-426614174000"
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			bunnyPullZoneResponse(requestID, nil),
		}}
		p := withFakeJSON(fake)

		result, err := p.DryRun(context.Background(), mustBunnyConfig(t, values))
		if err != nil {
			t.Fatalf("DryRun returned %v", err)
		}
		if result.RequestID != requestID {
			t.Fatalf("result.RequestID = %q, want the safe request id", result.RequestID)
		}
	})

	t.Run("rejects hostname shape and uses fallback", func(t *testing.T) {
		response := bunnyPullZoneResponse("cdn.example.com", nil)
		response.Header.Set("X-Request-Id", "cf-ray-8f2a1c3d4e5f-SIN")
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{response}}
		p := withFakeJSON(fake)

		result, err := p.DryRun(context.Background(), mustBunnyConfig(t, values))
		if err != nil {
			t.Fatalf("DryRun returned %v", err)
		}
		if result.RequestID != "cf-ray-8f2a1c3d4e5f-SIN" {
			t.Fatalf("result.RequestID = %q, want the safe fallback", result.RequestID)
		}
		if strings.Contains(result.RequestID, "cdn.example.com") {
			t.Fatalf("result leaked a hostname-shaped request id")
		}
	})
}

func TestBunnyConfigValidation(t *testing.T) {
	cases := []struct {
		name   string
		values map[string]string
		field  string
	}{
		{
			name: "missing API key",
			values: map[string]string{
				fieldBunnyPullZoneID:  bunnyTestPullZoneID,
				target.FieldCDNDomain: "cdn.example.com",
			},
			field: fieldBunnyAPIKey,
		},
		{
			name: "missing pull zone ID",
			values: map[string]string{
				fieldBunnyAPIKey:      bunnyTestAPIKey,
				target.FieldCDNDomain: "cdn.example.com",
			},
			field: fieldBunnyPullZoneID,
		},
		{
			name: "non-numeric pull zone ID",
			values: map[string]string{
				fieldBunnyAPIKey:      bunnyTestAPIKey,
				fieldBunnyPullZoneID:  "pullzone-1",
				target.FieldCDNDomain: "cdn.example.com",
			},
			field: fieldBunnyPullZoneID,
		},
		{
			name: "negative pull zone ID",
			values: map[string]string{
				fieldBunnyAPIKey:      bunnyTestAPIKey,
				fieldBunnyPullZoneID:  "-1",
				target.FieldCDNDomain: "cdn.example.com",
			},
			field: fieldBunnyPullZoneID,
		},
		{
			name: "missing domain",
			values: map[string]string{
				fieldBunnyAPIKey:     bunnyTestAPIKey,
				fieldBunnyPullZoneID: bunnyTestPullZoneID,
			},
			field: target.FieldCDNDomain,
		},
		{
			name: "invalid domain",
			values: map[string]string{
				fieldBunnyAPIKey:      bunnyTestAPIKey,
				fieldBunnyPullZoneID:  bunnyTestPullZoneID,
				target.FieldCDNDomain: "https://cdn.example.com",
			},
			field: target.FieldCDNDomain,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseBunnyConfig(tc.values)
			providertest.AssertInvalidConfigError(t, err, tc.field)
		})
	}
}

func TestBunnyConfigWildcardParsing(t *testing.T) {
	t.Run("accepts wildcards", func(t *testing.T) {
		cases := []struct {
			name string
			raw  string
			want []string
		}{
			{name: "single wildcard", raw: "*.example.com", want: []string{"*.example.com"}},
			{name: "mixed exact and wildcard", raw: "a.example.com, *.EXAMPLE.com.", want: []string{"a.example.com", "*.example.com"}},
			{name: "json array", raw: `["*.example.com", "www.example.org"]`, want: []string{"*.example.com", "www.example.org"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				values := bunnyValues()
				values[target.FieldCDNDomain] = tc.raw
				cfg := mustBunnyConfig(t, values)
				if !slices.Equal(cfg.CDNDomains, tc.want) {
					t.Fatalf("CDNDomains = %v, want %v", cfg.CDNDomains, tc.want)
				}
				if cfg.expansion.Active() || cfg.client != nil || cfg.zone != nil {
					t.Fatalf("parsed wildcard config carries deployment state")
				}
			})
		}
	})

	t.Run("rejects malformed wildcards", func(t *testing.T) {
		cases := []struct {
			name string
			raw  string
		}{
			{name: "missing leading dot", raw: "*example.com"},
			{name: "wildcard not first label", raw: "a.*.example.com"},
			{name: "embedded wildcard", raw: "foo*.example.com"},
			{name: "two wildcards", raw: "**.example.com"},
			{name: "single base label", raw: "*.com"},
			{name: "empty base", raw: "*."},
			{name: "bare star", raw: "*"},
			{name: "empty label in base", raw: "*.example..com"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				values := bunnyValues()
				values[target.FieldCDNDomain] = tc.raw
				_, err := parseBunnyConfig(values)
				providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
			})
		}
	})
}

func TestBunnyExpandConfigWithoutWildcardSkipsBunny(t *testing.T) {
	fake := &providertest.FakeJSONCDN{}
	doers := 0
	p := &bunnyProvider{newDoer: func() provider.HTTPDoer {
		doers++
		return fake
	}}
	cfg := mustBunnyConfig(t, bunnyValues())

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if doers != 0 || len(fake.Calls) != 0 {
		t.Fatalf("ExpandConfig used the API for an exact-only config: doers=%d calls=%d", doers, len(fake.Calls))
	}
	got, ok := expanded.(bunnyConfig)
	if !ok {
		t.Fatalf("ExpandConfig returned %T", expanded)
	}
	if !slices.Equal(got.CDNDomains, []string{"cdn.example.com"}) {
		t.Fatalf("expanded domains = %v, want the parsed config unchanged", got.CDNDomains)
	}
	if got.expansion.Active() || got.client != nil || got.zone != nil {
		t.Fatalf("exact-only ExpandConfig attached deployment state")
	}
}

func TestBunnyExpandConfigMatchesSortsAndDeduplicates(t *testing.T) {
	values := bunnyValues()
	values[target.FieldCDNDomain] = "b.example.com, *.example.com, *.other.test"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		bunnyPullZoneResponse("req-expand", []bunnyTestHostname{
			{value: "c.example.com"},
			{value: "a.example.com"},
			{value: "b.example.com"},
			{value: "  A.EXAMPLE.COM.  "},
			{value: "deep.a.example.com"},
			{value: "z.other.test"},
			{value: "x.other.test"},
			{value: "not-example.com"},
		}),
	}}
	p := withFakeJSON(fake)

	expanded, err := p.ExpandConfig(context.Background(), mustBunnyConfig(t, values))
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	cfg, ok := expanded.(bunnyConfig)
	if !ok {
		t.Fatalf("ExpandConfig returned %T", expanded)
	}
	want := []string{"b.example.com", "a.example.com", "c.example.com", "x.other.test", "z.other.test"}
	if !slices.Equal(cfg.CDNDomains, want) {
		t.Fatalf("expanded domains = %v, want %v", cfg.CDNDomains, want)
	}
	if !cfg.expansion.Active() {
		t.Fatalf("expansion is not active")
	}
	if cfg.zone == nil || cfg.client == nil {
		t.Fatalf("ExpandConfig did not cache the client and pull zone")
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
	call := fake.Calls[0]
	if call.Method != http.MethodGet || call.URL.Path != "/pullzone/"+bunnyTestPullZoneID {
		t.Fatalf("ExpandConfig call = %s %s, want the pull-zone GET", call.Method, call.URL.Path)
	}
}

func TestBunnyExpandConfigExcludesNonUserHostnames(t *testing.T) {
	values := bunnyValues()
	values[target.FieldCDNDomain] = "*.example.com"

	t.Run("matches only user hostnames", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			bunnyPullZoneResponse("req-users", []bunnyTestHostname{
				{value: "a.example.com"},
				{value: "system.example.com", isSystemHostname: true},
				{value: "managed.example.com", isManagedHostname: true},
				{value: "*.example.com"},
				{value: "bad_host.example.com"},
				{value: "A.EXAMPLE.COM."},
			}),
		}}
		p := withFakeJSON(fake)

		expanded, err := p.ExpandConfig(context.Background(), mustBunnyConfig(t, values))
		if err != nil {
			t.Fatalf("ExpandConfig returned %v", err)
		}
		cfg, ok := expanded.(bunnyConfig)
		if !ok {
			t.Fatalf("ExpandConfig returned %T", expanded)
		}
		if !slices.Equal(cfg.CDNDomains, []string{"a.example.com"}) {
			t.Fatalf("expanded domains = %v, want only the user hostname", cfg.CDNDomains)
		}
		if len(fake.Calls) != 1 {
			t.Fatalf("API calls = %d, want 1", len(fake.Calls))
		}
	})

	t.Run("excluded only is zero match", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			bunnyPullZoneResponse("req-excluded", []bunnyTestHostname{
				{value: "system.example.com", isSystemHostname: true},
				{value: "managed.example.com", isManagedHostname: true},
				{value: "*.example.com"},
			}),
		}}
		p := withFakeJSON(fake)

		_, err := p.ExpandConfig(context.Background(), mustBunnyConfig(t, values))
		if err == nil {
			t.Fatalf("ExpandConfig succeeded with only excluded hostnames")
		}
		var failure *provider.DomainFailure
		if errors.As(err, &failure) {
			t.Fatalf("ExpandConfig returned a domain failure: %v", err)
		}
		providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
		if !strings.Contains(err.Error(), "wildcard entry 1 of 1") {
			t.Fatalf("zero-match error does not name entry/total: %v", err)
		}
		providertest.AssertNoSecrets(t, err.Error(),
			bunnyTestAPIKey, bunnyTestPullZoneID, "*.example.com",
			"system.example.com", "managed.example.com")
		if len(fake.Calls) != 1 {
			t.Fatalf("API calls = %d, want 1", len(fake.Calls))
		}
	})
}

func TestBunnyExpandConfigZeroMatchAndMissingHostnames(t *testing.T) {
	values := bunnyValues()
	values[target.FieldCDNDomain] = "*.example.com"

	cases := []struct {
		name     string
		response *http.Response
		banned   []string
	}{
		{
			name:     "unrelated hostname",
			response: bunnyPullZoneResponse("req-zero", []bunnyTestHostname{{value: "other.example.org"}}),
			banned:   []string{"other.example.org", "*.example.com"},
		},
		{
			name:     "missing hostnames field",
			response: bunnyJSONResponse(http.StatusOK, "req-missing", map[string]any{}),
			banned:   []string{"*.example.com"},
		},
		{
			name:     "null hostnames field",
			response: bunnyJSONResponse(http.StatusOK, "req-null", map[string]any{"Hostnames": nil}),
			banned:   []string{"*.example.com"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{tc.response}}
			p := withFakeJSON(fake)

			_, err := p.ExpandConfig(context.Background(), mustBunnyConfig(t, values))
			if err == nil {
				t.Fatalf("ExpandConfig succeeded without matching hostnames")
			}
			var failure *provider.DomainFailure
			if errors.As(err, &failure) {
				t.Fatalf("ExpandConfig returned a domain failure: %v", err)
			}
			providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
			for _, snippet := range []string{
				"wildcard entry 1 of 1",
				"must already be attached to this Bunny CDN pull zone",
				"system and managed hostnames are excluded",
				"must be added in the Bunny CDN console first",
			} {
				if !strings.Contains(err.Error(), snippet) {
					t.Fatalf("zero-match error missing %q: %v", snippet, err)
				}
			}
			secrets := append([]string{bunnyTestAPIKey, bunnyTestPullZoneID}, tc.banned...)
			providertest.AssertNoSecrets(t, err.Error(), secrets...)
			if len(fake.Calls) != 1 {
				t.Fatalf("API calls = %d, want 1", len(fake.Calls))
			}
		})
	}
}

func TestBunnyExpandConfigRejectsOverLimit(t *testing.T) {
	values := bunnyValues()
	values[target.FieldCDNDomain] = "exact.example.org, *.example.com"
	hostnames := []bunnyTestHostname{{value: "exact.example.org"}}
	for i := 0; i < target.MaxCDNDomains; i++ {
		hostnames = append(hostnames, bunnyTestHostname{value: fmt.Sprintf("h%03d.example.com", i)})
	}
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		bunnyPullZoneResponse("req-limit", hostnames),
	}}
	p := withFakeJSON(fake)

	_, err := p.ExpandConfig(context.Background(), mustBunnyConfig(t, values))
	if err == nil {
		t.Fatalf("ExpandConfig succeeded above the domain limit")
	}
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("ExpandConfig returned a domain failure: %v", err)
	}
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if !strings.Contains(err.Error(), fmt.Sprintf("produced %d CDN domains", target.MaxCDNDomains+1)) ||
		!strings.Contains(err.Error(), fmt.Sprintf("at most %d", target.MaxCDNDomains)) {
		t.Fatalf("limit error does not report the expanded count: %v", err)
	}
	providertest.AssertNoSecrets(t, err.Error(),
		bunnyTestAPIKey, bunnyTestPullZoneID, "exact.example.org", "*.example.com",
		"h000.example.com", fmt.Sprintf("h%03d.example.com", target.MaxCDNDomains-1))
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
}

func TestBunnyExpandConfigErrorsArePlainAndHonorCancellation(t *testing.T) {
	values := bunnyValues()
	values[target.FieldCDNDomain] = "*.example.com"

	t.Run("canceled before request", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{}
		p := withFakeJSON(fake)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := p.ExpandConfig(ctx, mustBunnyConfig(t, values))
		if !errors.Is(err, provider.ErrDeployCanceled) {
			t.Fatalf("error = %v, want ErrDeployCanceled", err)
		}
		if len(fake.Calls) != 0 {
			t.Fatalf("ExpandConfig contacted the API with a canceled context")
		}
	})

	t.Run("canceled after response", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		fake := &providertest.FakeJSONCDN{
			Responses: []*http.Response{
				bunnyPullZoneResponse("req-cancel", []bunnyTestHostname{{value: "a.example.com"}}),
			},
			Hook: func(call int) {
				if call == 1 {
					cancel()
				}
			},
		}
		p := withFakeJSON(fake)

		_, err := p.ExpandConfig(ctx, mustBunnyConfig(t, values))
		if !errors.Is(err, provider.ErrDeployCanceled) {
			t.Fatalf("error = %v, want ErrDeployCanceled", err)
		}
		if len(fake.Calls) != 1 {
			t.Fatalf("API calls = %d, want 1", len(fake.Calls))
		}
	})

	t.Run("hostname related pull zone error is plain", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			bunnyErrorResponse(http.StatusBadRequest, "req-bad", "PullZone.Invalid",
				"Hostname rejected: remote-marker", "Hostname"),
		}}
		p := withFakeJSON(fake)

		_, err := p.ExpandConfig(context.Background(), mustBunnyConfig(t, values))
		if err == nil {
			t.Fatalf("ExpandConfig succeeded on an API error")
		}
		var failure *provider.DomainFailure
		if errors.As(err, &failure) {
			t.Fatalf("ExpandConfig returned a domain failure: %v", err)
		}
		providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
		providertest.AssertNoSecrets(t, err.Error(),
			bunnyTestAPIKey, bunnyTestPullZoneID, values[target.FieldCDNDomain],
			"remote-marker", "Hostname rejected")
		if len(fake.Calls) != 1 {
			t.Fatalf("API calls = %d, want 1", len(fake.Calls))
		}
	})
}

func TestBunnyFailureMapsContextErrorsToDeployCanceled(t *testing.T) {
	cases := map[string]error{
		"deadline exceeded": context.DeadlineExceeded,
		"context canceled":  context.Canceled,
		"wrapped deadline":  fmt.Errorf("outer: %w", context.DeadlineExceeded),
		"wrapped cancel":    fmt.Errorf("outer: %w", context.Canceled),
	}
	for name, callErr := range cases {
		t.Run(name, func(t *testing.T) {
			mapped, annotate := bunnyFailure(callErr, bunnyTestAPIKey)
			if mapped != provider.ErrDeployCanceled {
				t.Fatalf("bunnyFailure(%v) = %v, want ErrDeployCanceled", callErr, mapped)
			}
			if annotate {
				t.Fatalf("context error must not annotate a domain entry")
			}
		})
	}
}

func TestBunnyExpandConfigMapsPerCallDeadlineToDeployCanceled(t *testing.T) {
	values := bunnyValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{ErrAt: map[int]error{
		1: fmt.Errorf("call failed: %w", context.DeadlineExceeded),
	}}
	p := withFakeJSON(fake)

	_, err := p.ExpandConfig(context.Background(), mustBunnyConfig(t, values))
	if err != provider.ErrDeployCanceled {
		t.Fatalf("error = %v, want ErrDeployCanceled", err)
	}
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("per-call timeout was wrapped as a domain failure")
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
}

func TestBunnyExpandConfigAndPushSharePullZoneGet(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := bunnyValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		bunnyPullZoneResponse("req-wild", []bunnyTestHostname{
			{value: "b.example.com"},
			{value: "a.example.com"},
		}),
		bunnyNoContentResponse(http.StatusNoContent),
		bunnyNoContentResponse(http.StatusNoContent),
	}}
	doers := 0
	p := &bunnyProvider{newDoer: func() provider.HTTPDoer {
		doers++
		return fake
	}}

	cfg, err := p.ExpandConfig(context.Background(), mustBunnyConfig(t, values))
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if doers != 1 || len(fake.Calls) != 1 {
		t.Fatalf("expand: doers=%d calls=%d, want 1 and 1", doers, len(fake.Calls))
	}

	result, err := p.Push(context.Background(), cfg, cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if doers != 1 {
		t.Fatalf("newDoer calls = %d, want 1 (cached client reused)", doers)
	}
	if len(fake.Calls) != 3 {
		t.Fatalf("total API calls = %d, want 3 (one pull-zone GET and two addCertificate)", len(fake.Calls))
	}
	get := fake.Calls[0]
	if get.Method != http.MethodGet || get.URL.Path != "/pullzone/"+bunnyTestPullZoneID {
		t.Fatalf("first call = %s %s, want the single pull-zone GET", get.Method, get.URL.Path)
	}
	if result.RequestID != "req-wild" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
	for i, want := range []string{"a.example.com", "b.example.com"} {
		call := fake.Calls[i+1]
		if call.Method != http.MethodPost || call.URL.Path != "/pullzone/"+bunnyTestPullZoneID+"/addCertificate" {
			t.Fatalf("call %d = %s %s, want addCertificate", i+2, call.Method, call.URL.Path)
		}
		var body struct {
			Hostname string `json:"Hostname"`
		}
		if err := json.Unmarshal(call.Body, &body); err != nil {
			t.Fatalf("call %d body is not JSON: %v", i+2, err)
		}
		if body.Hostname != want {
			t.Fatalf("call %d hostname = %q, want %q", i+2, body.Hostname, want)
		}
	}
}

func TestBunnyDryRunUsesExpandedDomains(t *testing.T) {
	values := bunnyValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		bunnyPullZoneResponse("req-dry-wild", []bunnyTestHostname{
			{value: "a.example.com", hasCertificate: true},
			{value: "b.example.com"},
			{value: "other.example.org", hasCertificate: true},
		}),
	}}
	p := withFakeJSON(fake)

	cfg, err := p.ExpandConfig(context.Background(), mustBunnyConfig(t, values))
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	result, err := p.DryRun(context.Background(), cfg)
	if err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1 (the pull-zone GET is reused)", len(fake.Calls))
	}
	if result.RequestID != "req-dry-wild" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
	if result.SSLStatus != "certificate configured on 1 of 2 target hostnames" {
		t.Fatalf("result.SSLStatus = %q", result.SSLStatus)
	}
	if result.DomainStatus != "2 of 2 target hostnames present" {
		t.Fatalf("result.DomainStatus = %q", result.DomainStatus)
	}
}

func TestBunnyPushAnnotatesExpandedCertificateFailures(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"exact.example.com", "a.example.com", "b.example.com"})
	newFailureResponse := func() *http.Response {
		return bunnyErrorResponse(http.StatusBadRequest, "req-cert",
			"Certificate.Invalid", "Hostname rejected: remote-marker", "")
	}

	cases := []struct {
		name           string
		domains        string
		hostnames      []bunnyTestHostname
		responses      []*http.Response
		wantEntry      int
		wantAnnotation string
		forbid         string
		wantCalls      int
	}{
		{
			name:    "wildcard match failure",
			domains: "*.example.com",
			hostnames: []bunnyTestHostname{
				{value: "a.example.com"},
				{value: "b.example.com"},
			},
			responses: []*http.Response{
				bunnyNoContentResponse(http.StatusNoContent),
				newFailureResponse(),
			},
			wantEntry:      2,
			wantAnnotation: "(expanded from wildcard entry 1 of 1)",
			forbid:         "(config entry",
			wantCalls:      3,
		},
		{
			name:    "exact entry failure in mixed config",
			domains: "exact.example.com, *.example.com",
			hostnames: []bunnyTestHostname{
				{value: "exact.example.com"},
				{value: "a.example.com"},
			},
			responses: []*http.Response{
				newFailureResponse(),
			},
			wantEntry:      1,
			wantAnnotation: "(config entry 1 of 2)",
			forbid:         "wildcard entry",
			wantCalls:      2,
		},
		{
			name:    "wildcard match failure in mixed config",
			domains: "exact.example.com, *.example.com",
			hostnames: []bunnyTestHostname{
				{value: "exact.example.com"},
				{value: "a.example.com"},
			},
			responses: []*http.Response{
				bunnyNoContentResponse(http.StatusNoContent),
				newFailureResponse(),
			},
			wantEntry:      2,
			wantAnnotation: "(expanded from wildcard entry 2 of 2)",
			forbid:         "(config entry",
			wantCalls:      3,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			values := bunnyValues()
			values[target.FieldCDNDomain] = tc.domains
			responses := []*http.Response{bunnyPullZoneResponse("req-expand", tc.hostnames)}
			responses = append(responses, tc.responses...)
			fake := &providertest.FakeJSONCDN{Responses: responses}
			p := withFakeJSON(fake)

			cfg, err := p.ExpandConfig(context.Background(), mustBunnyConfig(t, values))
			if err != nil {
				t.Fatalf("ExpandConfig returned %v", err)
			}
			_, err = p.Push(context.Background(), cfg, cert.DeployCertificate())
			var failure *provider.DomainFailure
			if !errors.As(err, &failure) {
				t.Fatalf("expected a domain failure, got %v", err)
			}
			if failure.Entry != tc.wantEntry {
				t.Fatalf("entry = %d, want %d", failure.Entry, tc.wantEntry)
			}
			if !failure.Expanded {
				t.Fatalf("failure.Expanded = false, want true")
			}
			providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
			message := failure.Err.Error()
			if !strings.Contains(message, tc.wantAnnotation) {
				t.Fatalf("failure message %q does not contain %q", message, tc.wantAnnotation)
			}
			if strings.Contains(message, tc.forbid) {
				t.Fatalf("failure message %q contains forbidden origin %q", message, tc.forbid)
			}
			if strings.Contains(message, "remote-marker") || strings.Contains(message, "example.com") {
				t.Fatalf("failure message leaked remote text or the domain: %q", message)
			}
			providertest.AssertNoSecrets(t, message,
				bunnyTestAPIKey, bunnyTestPullZoneID, values[target.FieldCDNDomain],
				"exact.example.com", "a.example.com", "b.example.com",
				cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
			if len(fake.Calls) != tc.wantCalls {
				t.Fatalf("API calls = %d, want %d", len(fake.Calls), tc.wantCalls)
			}
		})
	}
}

func TestBunnyPushMissingExpandedExactHostnameIsAnnotated(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "missing.example.com"})
	values := bunnyValues()
	values[target.FieldCDNDomain] = "*.example.com, missing.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		bunnyPullZoneResponse("req-expand", []bunnyTestHostname{{value: "a.example.com"}}),
	}}
	p := withFakeJSON(fake)

	cfg, err := p.ExpandConfig(context.Background(), mustBunnyConfig(t, values))
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	expanded, ok := cfg.(bunnyConfig)
	if !ok {
		t.Fatalf("ExpandConfig returned %T", cfg)
	}
	if !slices.Equal(expanded.CDNDomains, []string{"a.example.com", "missing.example.com"}) {
		t.Fatalf("expanded domains = %v", expanded.CDNDomains)
	}

	_, err = p.Push(context.Background(), cfg, cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure, got %v", err)
	}
	if failure.Entry != 2 {
		t.Fatalf("entry = %d, want 2", failure.Entry)
	}
	if !failure.Expanded {
		t.Fatalf("failure.Expanded = false, want true")
	}
	providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
	message := failure.Err.Error()
	if !strings.Contains(message, "(config entry 2 of 2)") {
		t.Fatalf("failure message %q does not name config entry 2 of 2", message)
	}
	if strings.Contains(message, "wildcard entry") {
		t.Fatalf("failure message repeated a wildcard origin for an exact entry: %q", message)
	}
	if strings.Contains(message, "example.com") {
		t.Fatalf("failure message leaked a domain: %q", message)
	}
	providertest.AssertNoSecrets(t, message,
		bunnyTestAPIKey, bunnyTestPullZoneID, values[target.FieldCDNDomain],
		"a.example.com", "missing.example.com", cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1 (the cached pull-zone GET only)", len(fake.Calls))
	}
}
