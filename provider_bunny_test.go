package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"
)

var (
	_ provider       = (*bunnyProvider)(nil)
	_ providerConfig = bunnyConfig{}
)

const (
	bunnyTestAPIKey     = "bunny-test-key"
	bunnyTestPullZoneID = "12345"
)

func bunnyValues() map[string]string {
	return map[string]string{
		fieldBunnyAPIKey:     bunnyTestAPIKey,
		fieldBunnyPullZoneID: bunnyTestPullZoneID,
		fieldCDNDomain:       "cdn.example.com",
	}
}

func bunnyJSONResponse(status int, requestID string, value any) *http.Response {
	response := jsonResponse(status, value)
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
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := bunnyValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com"
	fake := &fakeJSONCDN{responses: []*http.Response{
		bunnyPullZoneResponse("req-dry", []bunnyTestHostname{
			{value: "a.example.com", hasCertificate: true},
			{value: "other.example.com", hasCertificate: true},
		}),
	}}
	handler := handlerForProvider(&bunnyProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(bunnyTargetKind, values, cert, true))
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
	if call.url.Host != bunnyEndpointHost || call.url.Path != "/pullzone/"+bunnyTestPullZoneID {
		t.Fatalf("dry run URL = %s", call.url.String())
	}
	if call.url.Query().Has("includeCertificate") {
		t.Fatalf("dry run must not request certificate data")
	}
	if call.host != bunnyEndpointHost {
		t.Fatalf("Host = %q", call.host)
	}
	if got := call.header.Get("AccessKey"); got != bunnyTestAPIKey {
		t.Fatalf("AccessKey header does not carry the configured API key")
	}
	if len(call.body) != 0 {
		t.Fatalf("dry run sent a body")
	}

	for _, want := range []string{"Dry run", "Bunny CDN", "req-dry", "2 CDN domains",
		"1 of 2 target hostnames present", "certificate configured on 1 of 2 target hostnames",
		"No changes were made",
		cert.leaf.NotAfter.UTC().Format("2006-01-02T15:04:05Z")} {
		if !strings.Contains(message, want) {
			t.Fatalf("dry run message does not contain the required token")
		}
	}
	assertNoSecrets(t, message,
		bunnyTestAPIKey, bunnyTestPullZoneID, values[fieldCDNDomain],
		"a.example.com", "b.example.com", "other.example.com",
		cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestBunnyPushAddsMissingHostnameThenCertificates(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := bunnyValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com"
	fake := &fakeJSONCDN{responses: []*http.Response{
		bunnyPullZoneResponse("req-refresh", []bunnyTestHostname{{value: "a.example.com"}}),
		bunnyNoContentResponse(http.StatusNoContent),
		bunnyNoContentResponse(http.StatusNoContent),
		bunnyNoContentResponse(http.StatusNoContent),
	}}
	handler := handlerForProvider(&bunnyProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(bunnyTargetKind, values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 4 {
		t.Fatalf("API calls = %d, want 4 (refresh, one addHostname and two addCertificate)", len(fake.calls))
	}

	refresh := fake.calls[0]
	if refresh.method != http.MethodGet || refresh.url.Path != "/pullzone/"+bunnyTestPullZoneID {
		t.Fatalf("push did not refresh the pull zone first")
	}

	// The already-present domain gets its certificate first; the missing
	// domain is then added before its own certificate call.
	addHostname := fake.calls[2]
	if addHostname.method != http.MethodPost || addHostname.url.Path != "/pullzone/"+bunnyTestPullZoneID+"/addHostname" {
		t.Fatalf("missing hostname was not added after the first certificate call")
	}
	var hostnameBody struct {
		Hostname string `json:"Hostname"`
	}
	if err := json.Unmarshal(addHostname.body, &hostnameBody); err != nil {
		t.Fatalf("addHostname body is not valid JSON: %v", err)
	}
	if hostnameBody.Hostname != "b.example.com" {
		t.Fatalf("addHostname did not add the missing domain")
	}

	wantChain := fullChainPEM(sdk.DeployCertificate{
		CertificatePEM: cert.certPEM,
		ChainPEM:       cert.chainPEM,
	})
	wantCertificate := base64.StdEncoding.EncodeToString([]byte(wantChain))
	wantCertificateKey := base64.StdEncoding.EncodeToString([]byte(cert.keyPEM))

	wantDomains := []string{"a.example.com", "b.example.com"}
	certCallIndexes := []int{1, 3}
	for i, domain := range wantDomains {
		call := fake.calls[certCallIndexes[i]]
		if call.method != http.MethodPost || call.url.Path != "/pullzone/"+bunnyTestPullZoneID+"/addCertificate" {
			t.Fatalf("certificate call %d has an unexpected method or path", i+1)
		}
		if call.header.Get("AccessKey") != bunnyTestAPIKey {
			t.Fatalf("certificate call %d is missing the AccessKey header", i+1)
		}
		var body struct {
			Hostname       string `json:"Hostname"`
			Certificate    string `json:"Certificate"`
			CertificateKey string `json:"CertificateKey"`
		}
		if err := json.Unmarshal(call.body, &body); err != nil {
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

	if !strings.Contains(message, "2 CDN domains") {
		t.Fatalf("success message does not contain the domain count")
	}
	if strings.Contains(message, "a.example.com") || strings.Contains(message, "b.example.com") {
		t.Fatalf("success message leaked a domain")
	}
	assertNoSecrets(t, message,
		bunnyTestAPIKey, bunnyTestPullZoneID, values[fieldCDNDomain],
		"a.example.com", "b.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestBunnyMapsErrors(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := bunnyValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com"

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
				bunnyPullZoneResponse("req-refresh", nil),
				bunnyErrorResponse(http.StatusBadRequest, "req-hostname", "Hostname.AlreadyExists", "remote-marker", "Hostname"),
			},
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldCDNDomain,
			annotated: true,
			wantCalls: 2,
		},
		{
			name: "unknown client error",
			responses: []*http.Response{
				bunnyPullZoneResponse("req-refresh", []bunnyTestHostname{{value: "a.example.com"}}),
				bunnyErrorResponse(http.StatusBadRequest, "req-unknown", "Something.WentWrong", "remote-marker", ""),
			},
			wantCode:  protocol.CodeInternalError,
			wantCalls: 2,
		},
		{
			name: "server error",
			responses: []*http.Response{
				bunnyPullZoneResponse("req-refresh", []bunnyTestHostname{{value: "a.example.com"}}),
				bunnyErrorResponse(http.StatusInternalServerError, "req-500", "Internal", "remote-marker", ""),
			},
			wantCode:  protocol.CodeInternalError,
			wantCalls: 2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeJSONCDN{responses: tc.responses}
			handler := handlerForProvider(&bunnyProvider{newDoer: func() httpDoer { return fake }})

			_, err := handler.Push(context.Background(), deployRequestForKind(bunnyTargetKind, values, cert, false))
			if tc.wantCode == protocol.CodeInvalidConfig {
				assertInvalidConfigError(t, err, tc.wantField)
			} else {
				assertRPCErrorCode(t, err, tc.wantCode)
			}
			if strings.Contains(err.Error(), "entry ") != tc.annotated {
				t.Fatalf("domain entry annotation = %t, want %t", !tc.annotated, tc.annotated)
			}
			if tc.annotated && !strings.Contains(err.Error(), "entry 1 of 2") {
				t.Fatalf("error does not identify the failing entry")
			}
			if len(fake.calls) != tc.wantCalls {
				t.Fatalf("API calls = %d, want %d", len(fake.calls), tc.wantCalls)
			}
			if strings.Contains(err.Error(), "remote-marker") ||
				strings.Contains(err.Error(), values[fieldCDNDomain]) {
				t.Fatalf("error leaked remote text or the domain")
			}
			assertNoSecrets(t, err.Error(),
				bunnyTestAPIKey, bunnyTestPullZoneID, values[fieldCDNDomain],
				"a.example.com", "b.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM,
			)
		})
	}
}

func TestBunnyHostnameMutation404Mapping(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := bunnyValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com"

	cases := []struct {
		name      string
		responses []*http.Response
		wantField string
		annotated bool
	}{
		{
			name: "addHostname 404 with hostname field",
			responses: []*http.Response{
				bunnyPullZoneResponse("req-refresh", nil),
				bunnyErrorResponse(http.StatusNotFound, "req-hostname", "NotFound", "remote-marker", "Hostname"),
			},
			wantField: fieldCDNDomain,
			annotated: true,
		},
		{
			name: "addCertificate 404 with hostname message",
			responses: []*http.Response{
				bunnyPullZoneResponse("req-refresh", []bunnyTestHostname{{value: "a.example.com"}}),
				bunnyErrorResponse(http.StatusNotFound, "req-cert", "NotFound", "Hostname not found: remote-marker", ""),
			},
			wantField: fieldCDNDomain,
			annotated: true,
		},
		{
			name: "hostname mutation 404 without hostname hint",
			responses: []*http.Response{
				bunnyPullZoneResponse("req-refresh", []bunnyTestHostname{{value: "a.example.com"}}),
				bunnyErrorResponse(http.StatusNotFound, "req-zone", "NotFound", "remote-marker", ""),
			},
			wantField: fieldBunnyPullZoneID,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeJSONCDN{responses: tc.responses}
			handler := handlerForProvider(&bunnyProvider{newDoer: func() httpDoer { return fake }})

			_, err := handler.Push(context.Background(), deployRequestForKind(bunnyTargetKind, values, cert, false))
			assertInvalidConfigError(t, err, tc.wantField)
			if strings.Contains(err.Error(), "entry ") != tc.annotated {
				t.Fatalf("domain entry annotation = %t, want %t", !tc.annotated, tc.annotated)
			}
			if strings.Contains(err.Error(), "remote-marker") || strings.Contains(err.Error(), values[fieldCDNDomain]) {
				t.Fatalf("error leaked remote text or the domain")
			}
			assertNoSecrets(t, err.Error(), bunnyTestAPIKey, bunnyTestPullZoneID,
				values[fieldCDNDomain], cert.keyPEM, cert.certPEM, cert.chainPEM)
		})
	}
}

func TestBunnyTransportErrorIsInternalAndRedacted(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := bunnyValues()
	fake := &fakeJSONCDN{errAt: map[int]error{
		1: errors.New("dial tcp for cdn.example.com with " + bunnyTestAPIKey + " failed"),
	}}
	handler := handlerForProvider(&bunnyProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(bunnyTargetKind, values, cert, true))
	assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if strings.Contains(err.Error(), "dial tcp") || strings.Contains(err.Error(), values[fieldCDNDomain]) {
		t.Fatalf("internal error leaked transport details")
	}
	assertNoSecrets(t, err.Error(),
		bunnyTestAPIKey, bunnyTestPullZoneID, values[fieldCDNDomain],
		cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestBunnyDryRunCertificateStatePerHostname(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := bunnyValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com"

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
			fake := &fakeJSONCDN{responses: []*http.Response{
				bunnyPullZoneResponse("req-state", tc.hostnames),
			}}
			handler := handlerForProvider(&bunnyProvider{newDoer: func() httpDoer { return fake }})

			message, err := handler.Push(context.Background(), deployRequestForKind(bunnyTargetKind, values, cert, true))
			if err != nil {
				t.Fatalf("Push returned %v", err)
			}
			if !strings.Contains(message, tc.wantState) {
				t.Fatalf("dry run message does not contain %q", tc.wantState)
			}
			if len(fake.calls) != 1 {
				t.Fatalf("API calls = %d, want 1", len(fake.calls))
			}
			if fake.calls[0].url.Query().Has("includeCertificate") {
				t.Fatalf("dry run must not request certificate data")
			}
			assertNoSecrets(t, message,
				bunnyTestAPIKey, bunnyTestPullZoneID, values[fieldCDNDomain],
				"a.example.com", "b.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM,
			)
		})
	}
}

func TestBunnySecondEntryFailuresAreAnnotated(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := bunnyValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com"

	cases := []struct {
		name      string
		responses []*http.Response
	}{
		{
			name: "addHostname failure at entry 2",
			responses: []*http.Response{
				bunnyPullZoneResponse("req-refresh", []bunnyTestHostname{{value: "a.example.com"}}),
				bunnyNoContentResponse(http.StatusNoContent),
				bunnyErrorResponse(http.StatusBadRequest, "req-hostname", "Hostname.Invalid", "remote-marker", "Hostname"),
			},
		},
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
			fake := &fakeJSONCDN{responses: tc.responses}
			handler := handlerForProvider(&bunnyProvider{newDoer: func() httpDoer { return fake }})

			_, err := handler.Push(context.Background(), deployRequestForKind(bunnyTargetKind, values, cert, false))
			assertInvalidConfigError(t, err, fieldCDNDomain)
			if !strings.Contains(err.Error(), "entry 2 of 2") {
				t.Fatalf("error does not identify the second entry")
			}
			if strings.Contains(err.Error(), "remote-marker") ||
				strings.Contains(err.Error(), values[fieldCDNDomain]) {
				t.Fatalf("error leaked remote text or the domain")
			}
			assertNoSecrets(t, err.Error(), bunnyTestAPIKey, bunnyTestPullZoneID,
				values[fieldCDNDomain], "a.example.com", "b.example.com",
				cert.keyPEM, cert.certPEM, cert.chainPEM)
		})
	}
}

func TestBunnyRequestIDIsSanitized(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := bunnyValues()

	t.Run("accepts identifier", func(t *testing.T) {
		const requestID = "123e4567-e89b-12d3-a456-426614174000"
		fake := &fakeJSONCDN{responses: []*http.Response{
			bunnyPullZoneResponse(requestID, nil),
		}}
		handler := handlerForProvider(&bunnyProvider{newDoer: func() httpDoer { return fake }})

		message, err := handler.Push(context.Background(), deployRequestForKind(bunnyTargetKind, values, cert, true))
		if err != nil {
			t.Fatalf("Push returned %v", err)
		}
		if !strings.Contains(message, requestID) {
			t.Fatalf("dry run message does not contain the safe request id")
		}
	})

	t.Run("rejects hostname shape and uses fallback", func(t *testing.T) {
		response := bunnyPullZoneResponse("cdn.example.com", nil)
		response.Header.Set("X-Request-Id", "cf-ray-8f2a1c3d4e5f-SIN")
		fake := &fakeJSONCDN{responses: []*http.Response{response}}
		handler := handlerForProvider(&bunnyProvider{newDoer: func() httpDoer { return fake }})

		message, err := handler.Push(context.Background(), deployRequestForKind(bunnyTargetKind, values, cert, true))
		if err != nil {
			t.Fatalf("Push returned %v", err)
		}
		if !strings.Contains(message, "cf-ray-8f2a1c3d4e5f-SIN") {
			t.Fatalf("dry run message does not contain the safe fallback request id")
		}
		if strings.Contains(message, "cdn.example.com") {
			t.Fatalf("dry run message leaked a hostname-shaped request id")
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
				fieldBunnyPullZoneID: bunnyTestPullZoneID,
				fieldCDNDomain:       "cdn.example.com",
			},
			field: fieldBunnyAPIKey,
		},
		{
			name: "missing pull zone ID",
			values: map[string]string{
				fieldBunnyAPIKey: bunnyTestAPIKey,
				fieldCDNDomain:   "cdn.example.com",
			},
			field: fieldBunnyPullZoneID,
		},
		{
			name: "non-numeric pull zone ID",
			values: map[string]string{
				fieldBunnyAPIKey:     bunnyTestAPIKey,
				fieldBunnyPullZoneID: "pullzone-1",
				fieldCDNDomain:       "cdn.example.com",
			},
			field: fieldBunnyPullZoneID,
		},
		{
			name: "negative pull zone ID",
			values: map[string]string{
				fieldBunnyAPIKey:     bunnyTestAPIKey,
				fieldBunnyPullZoneID: "-1",
				fieldCDNDomain:       "cdn.example.com",
			},
			field: fieldBunnyPullZoneID,
		},
		{
			name: "missing domain",
			values: map[string]string{
				fieldBunnyAPIKey:     bunnyTestAPIKey,
				fieldBunnyPullZoneID: bunnyTestPullZoneID,
			},
			field: fieldCDNDomain,
		},
		{
			name: "invalid domain",
			values: map[string]string{
				fieldBunnyAPIKey:     bunnyTestAPIKey,
				fieldBunnyPullZoneID: bunnyTestPullZoneID,
				fieldCDNDomain:       "https://cdn.example.com",
			},
			field: fieldCDNDomain,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeJSONCDN{}
			handler := handlerForProvider(&bunnyProvider{newDoer: func() httpDoer { return fake }})
			if err := handler.Validate(context.Background(), bunnyTargetKind, tc.values); err != nil {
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
