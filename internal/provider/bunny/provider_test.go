package bunny

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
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
	value          string
	hasCertificate bool
}

func bunnyPullZoneResponse(requestID string, hostnames []bunnyTestHostname) *http.Response {
	values := []any{}
	for _, hostname := range hostnames {
		values = append(values, map[string]any{
			"Value":          hostname.value,
			"HasCertificate": hostname.hasCertificate,
		})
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
