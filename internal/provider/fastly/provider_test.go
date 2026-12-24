package fastly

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

	"github.com/limuhua/cdn-cert/internal/certificate"
	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/providertest"
	"github.com/limuhua/cdn-cert/internal/target"
)

var (
	_ provider.Provider = (*fastlyProvider)(nil)
	_ provider.Config   = fastlyConfig{}
)

const (
	fastlyTestAPIToken  = "{{SECRET_f4stly}}"
	fastlyTestConfigID  = "cfg-1"
	fastlyTestOldSerial = "1999"
)

func fastlyValues() map[string]string {
	return map[string]string{
		fieldFastlyAPIToken:           fastlyTestAPIToken,
		fieldFastlyTLSConfigurationID: fastlyTestConfigID,
		target.FieldCDNDomain:         "a.example.com,b.example.com",
	}
}

func fastlyNewProvider(fake *providertest.FakeJSONCDN) *fastlyProvider {
	return &fastlyProvider{newDoer: func() provider.HTTPDoer { return fake }}
}

func mustFastlyConfig(t *testing.T, values map[string]string) fastlyConfig {
	t.Helper()
	cfg, err := parseFastlyConfig(values)
	if err != nil {
		t.Fatalf("parseFastlyConfig returned %v", err)
	}
	return cfg
}

func fastlyJSONResponse(status int, requestID string, value any) *http.Response {
	response := providertest.JSONResponse(status, value)
	if requestID != "" {
		response.Header.Set("Fastly-Request-Id", requestID)
	}
	return response
}

func fastlyConfigurationsResponse(requestID string, ids ...string) *http.Response {
	values := []any{}
	for _, id := range ids {
		values = append(values, map[string]any{"id": id, "type": "tls_configuration"})
	}
	return fastlyJSONResponse(http.StatusOK, requestID, map[string]any{"data": values})
}

func fastlyConfigurationsPageResponse(requestID string, totalPages int, ids ...string) *http.Response {
	values := []any{}
	for _, id := range ids {
		values = append(values, map[string]any{"id": id, "type": "tls_configuration"})
	}
	body := map[string]any{"data": values}
	if totalPages > 0 {
		body["meta"] = map[string]any{"total_pages": totalPages}
	}
	return fastlyJSONResponse(http.StatusOK, requestID, body)
}

func fastlyCertificateResource(id, serial, notAfter string) map[string]any {
	return map[string]any{
		"id":   id,
		"type": "tls_certificate",
		"attributes": map[string]any{
			"serial_number": serial,
			"not_after":     notAfter,
		},
	}
}

type fastlyTestActivation struct {
	id              string
	certificateID   string
	configurationID string
	domain          string
	serial          string
	notAfter        string
}

func fastlyActivationsResponse(requestID string, activations []fastlyTestActivation) *http.Response {
	data := []any{}
	included := []any{}
	for _, activation := range activations {
		data = append(data, map[string]any{
			"id":   activation.id,
			"type": "tls_activation",
			"relationships": map[string]any{
				"tls_certificate": map[string]any{
					"data": map[string]any{"id": activation.certificateID, "type": "tls_certificate"},
				},
				"tls_configuration": map[string]any{
					"data": map[string]any{"id": activation.configurationID, "type": "tls_configuration"},
				},
				"tls_domain": map[string]any{
					"data": map[string]any{"id": activation.domain, "type": "tls_domain"},
				},
			},
		})
		if activation.certificateID != "" {
			included = append(included, fastlyCertificateResource(activation.certificateID,
				activation.serial, activation.notAfter))
		}
	}
	return fastlyJSONResponse(http.StatusOK, requestID, map[string]any{
		"data":     data,
		"included": included,
	})
}

func fastlyCertificateCreateResponse(requestID, certificateID string, domains ...string) *http.Response {
	values := []any{}
	for _, domain := range domains {
		values = append(values, map[string]any{"id": domain, "type": "tls_domain"})
	}
	return fastlyJSONResponse(http.StatusOK, requestID, map[string]any{
		"data": map[string]any{
			"id":   certificateID,
			"type": "tls_certificate",
			"relationships": map[string]any{
				"tls_domains": map[string]any{"data": values},
			},
		},
	})
}

func fastlyMutationResponse(status int, requestID string) *http.Response {
	return fastlyJSONResponse(status, requestID, map[string]any{
		"data": map[string]any{"id": "act-1", "type": "tls_activation"},
	})
}

func fastlyErrorResponse(status int, requestID, title, detail string) *http.Response {
	return fastlyJSONResponse(status, requestID, map[string]any{
		"errors": []any{
			map[string]any{"title": title, "detail": detail},
		},
	})
}

func fastlyAssertHeaders(t *testing.T, call providertest.JSONCall) {
	t.Helper()
	if call.Header.Get("Fastly-Key") != fastlyTestAPIToken {
		t.Fatalf("Fastly-Key header does not carry the configured API token")
	}
	if call.Header.Get("Accept") != fastlyMediaType {
		t.Fatalf("Accept header = %q", call.Header.Get("Accept"))
	}
	if call.Header.Get("Content-Type") != fastlyMediaType {
		t.Fatalf("Content-Type header = %q", call.Header.Get("Content-Type"))
	}
	if call.Host != fastlyEndpointHost {
		t.Fatalf("Host = %q", call.Host)
	}
}

func fastlyNotAfterText(cert providertest.Cert) string {
	return cert.Leaf.NotAfter.UTC().Format("2006-01-02T15:04:05Z")
}

func TestFastlyDryRunChecksConfigurationsAndActivations(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := fastlyValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsResponse("req-dry", fastlyTestConfigID),
		fastlyActivationsResponse("req-a", []fastlyTestActivation{{
			id:              "act-a",
			certificateID:   "cert-old",
			configurationID: fastlyTestConfigID,
			domain:          "a.example.com",
			serial:          fastlyTestOldSerial,
			notAfter:        fastlyNotAfterText(cert),
		}}),
		fastlyActivationsResponse("req-b", nil),
	}}
	p := fastlyNewProvider(fake)

	result, err := p.DryRun(context.Background(), mustFastlyConfig(t, values))
	if err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
	if len(fake.Calls) != 3 {
		t.Fatalf("API calls = %d, want 3", len(fake.Calls))
	}
	if fake.Calls[0].Method != http.MethodGet || fake.Calls[0].URL.Path != "/tls/configurations" {
		t.Fatalf("dry run did not verify the token first")
	}
	fastlyAssertHeaders(t, fake.Calls[0])
	fastlyAssertHeaders(t, fake.Calls[1])
	fastlyAssertHeaders(t, fake.Calls[2])

	for i, domain := range []string{"a.example.com", "b.example.com"} {
		call := fake.Calls[i+1]
		if call.Method != http.MethodGet || call.URL.Path != "/tls/activations" {
			t.Fatalf("activation call %d has an unexpected method or path", i+1)
		}
		if got := call.URL.Query().Get("filter[tls_domain.id]"); got != domain {
			t.Fatalf("activation filter does not match the configured domain")
		}
		if got := call.URL.Query().Get("include"); got != "tls_certificate,tls_configuration,tls_domain" {
			t.Fatalf("include = %q", got)
		}
		if len(call.Body) != 0 {
			t.Fatalf("dry run sent a body")
		}
	}
	if result.RequestID != "req-dry" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
	if result.SSLStatus != "TLS activation present on 1 of 2 target domains" {
		t.Fatalf("result.SSLStatus = %q", result.SSLStatus)
	}
	if result.DomainStatus != "certificate present on 1 of 2 target domains" {
		t.Fatalf("result.DomainStatus = %q", result.DomainStatus)
	}
}

func TestFastlyPushCreatesKeyCertificateAndActivations(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := fastlyValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsResponse("req-config", fastlyTestConfigID),
		fastlyActivationsResponse("req-a", nil),
		fastlyActivationsResponse("req-b", nil),
		fastlyJSONResponse(http.StatusOK, "req-key", map[string]any{
			"data": map[string]any{"id": "key-1", "type": "tls_private_key"},
		}),
		fastlyCertificateCreateResponse("req-cert", "cert-new", "a.example.com", "b.example.com"),
		fastlyMutationResponse(http.StatusOK, "req-act-a"),
		fastlyMutationResponse(http.StatusOK, "req-act-b"),
	}}
	p := fastlyNewProvider(fake)

	result, err := p.Push(context.Background(), mustFastlyConfig(t, values), cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 7 {
		t.Fatalf("API calls = %d, want 7", len(fake.Calls))
	}

	configCall := fake.Calls[0]
	if configCall.Method != http.MethodGet || configCall.URL.Path != "/tls/configurations" {
		t.Fatalf("push did not verify the token first")
	}
	fastlyAssertHeaders(t, configCall)

	keyCall := fake.Calls[3]
	if keyCall.Method != http.MethodPost || keyCall.URL.Path != "/tls/private_keys" {
		t.Fatalf("private key was not uploaded")
	}
	fastlyAssertHeaders(t, keyCall)
	var keyBody struct {
		Data struct {
			Type       string `json:"type"`
			Attributes struct {
				Key  string `json:"key"`
				Name string `json:"name"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(keyCall.Body, &keyBody); err != nil {
		t.Fatalf("private key body is not valid JSON: %v", err)
	}
	if keyBody.Data.Type != "tls_private_key" {
		t.Fatalf("private key type = %q", keyBody.Data.Type)
	}
	if keyBody.Data.Attributes.Key != cert.KeyPEM {
		t.Fatalf("private key body does not carry the exact key PEM")
	}
	if !strings.HasPrefix(keyBody.Data.Attributes.Name, "nginx-ui-") ||
		len(keyBody.Data.Attributes.Name) > 64 {
		t.Fatalf("private key name has an unexpected shape")
	}

	certCall := fake.Calls[4]
	if certCall.Method != http.MethodPost || certCall.URL.Path != "/tls/certificates" {
		t.Fatalf("certificate was not uploaded")
	}
	fastlyAssertHeaders(t, certCall)
	var certBody struct {
		Data struct {
			Type       string `json:"type"`
			Attributes struct {
				CertBlob string `json:"cert_blob"`
				Name     string `json:"name"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(certCall.Body, &certBody); err != nil {
		t.Fatalf("certificate body is not valid JSON: %v", err)
	}
	if certBody.Data.Type != "tls_certificate" {
		t.Fatalf("certificate type = %q", certBody.Data.Type)
	}
	wantChain := certificate.FullChainPEM(cert.DeployCertificate())
	if certBody.Data.Attributes.CertBlob != wantChain {
		t.Fatalf("cert_blob is not the exact full chain PEM")
	}
	if certBody.Data.Attributes.Name != keyBody.Data.Attributes.Name {
		t.Fatalf("certificate and private key names are not deterministic and equal")
	}

	for i, domain := range []string{"a.example.com", "b.example.com"} {
		call := fake.Calls[5+i]
		if call.Method != http.MethodPost || call.URL.Path != "/tls/activations" {
			t.Fatalf("activation %d has an unexpected method or path", i+1)
		}
		fastlyAssertHeaders(t, call)
		var body struct {
			Data struct {
				Type          string `json:"type"`
				Relationships map[string]struct {
					Data struct {
						Type string `json:"type"`
						ID   string `json:"id"`
					} `json:"data"`
				} `json:"relationships"`
			} `json:"data"`
		}
		if err := json.Unmarshal(call.Body, &body); err != nil {
			t.Fatalf("activation body is not valid JSON: %v", err)
		}
		if body.Data.Type != "tls_activation" {
			t.Fatalf("activation type = %q", body.Data.Type)
		}
		certificateRef := body.Data.Relationships["tls_certificate"].Data
		if certificateRef.Type != "tls_certificate" || certificateRef.ID != "cert-new" {
			t.Fatalf("activation does not reference the uploaded certificate")
		}
		domainRef := body.Data.Relationships["tls_domain"].Data
		if domainRef.Type != "tls_domain" || domainRef.ID != domain {
			t.Fatalf("activation does not reference the configured domain")
		}
		configRef := body.Data.Relationships["tls_configuration"].Data
		if configRef.Type != "tls_configuration" || configRef.ID != fastlyTestConfigID {
			t.Fatalf("activation does not reference the configured TLS configuration")
		}
	}
	if result.RequestID != "req-config" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
}

func TestFastlyReusesCertificateWithSameSerial(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := fastlyValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsResponse("req-config", fastlyTestConfigID),
		fastlyActivationsResponse("req-a", []fastlyTestActivation{
			{
				id:              "act-a",
				certificateID:   "cert-existing",
				configurationID: fastlyTestConfigID,
				domain:          "a.example.com",
				serial:          cert.Leaf.SerialNumber.String(),
				notAfter:        fastlyNotAfterText(cert),
			},
			{
				id:              "act-a-other",
				certificateID:   "cert-other",
				configurationID: "cfg-other",
				domain:          "a.example.com",
				serial:          fastlyTestOldSerial,
				notAfter:        fastlyNotAfterText(cert),
			},
		}),
		fastlyActivationsResponse("req-b", []fastlyTestActivation{{
			id:              "act-b",
			certificateID:   "cert-existing",
			configurationID: fastlyTestConfigID,
			domain:          "b.example.com",
			serial:          cert.Leaf.SerialNumber.String(),
			notAfter:        fastlyNotAfterText(cert),
		}}),
	}}
	p := fastlyNewProvider(fake)

	result, err := p.Push(context.Background(), mustFastlyConfig(t, values), cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 3 {
		t.Fatalf("API calls = %d, want 3; repeated push must not upload or mutate", len(fake.Calls))
	}
	for _, call := range fake.Calls {
		if call.Method != http.MethodGet {
			t.Fatalf("repeated push made a mutation")
		}
	}
	if result.RequestID != "req-config" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
}

func TestFastlyPatchesActivationWhenCertificateChanges(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := fastlyValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsResponse("req-config", fastlyTestConfigID),
		fastlyActivationsResponse("req-a", []fastlyTestActivation{{
			id:              "act-a",
			certificateID:   "cert-old",
			configurationID: fastlyTestConfigID,
			domain:          "a.example.com",
			serial:          fastlyTestOldSerial,
			notAfter:        fastlyNotAfterText(cert),
		}}),
		fastlyActivationsResponse("req-b", nil),
		fastlyJSONResponse(http.StatusOK, "req-key", map[string]any{
			"data": map[string]any{"id": "key-1", "type": "tls_private_key"},
		}),
		fastlyCertificateCreateResponse("req-cert", "cert-new", "a.example.com", "b.example.com"),
		fastlyMutationResponse(http.StatusOK, "req-patch"),
		fastlyMutationResponse(http.StatusOK, "req-create"),
	}}
	p := fastlyNewProvider(fake)

	_, err := p.Push(context.Background(), mustFastlyConfig(t, values), cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 7 {
		t.Fatalf("API calls = %d, want 7", len(fake.Calls))
	}

	patch := fake.Calls[5]
	if patch.Method != http.MethodPatch || patch.URL.Path != "/tls/activations/act-a" {
		t.Fatalf("activation was not patched at the expected path")
	}
	fastlyAssertHeaders(t, patch)
	var body struct {
		Data struct {
			Type          string `json:"type"`
			ID            string `json:"id"`
			Relationships map[string]struct {
				Data struct {
					Type string `json:"type"`
					ID   string `json:"id"`
				} `json:"data"`
			} `json:"relationships"`
		} `json:"data"`
	}
	if err := json.Unmarshal(patch.Body, &body); err != nil {
		t.Fatalf("PATCH body is not valid JSON: %v", err)
	}
	if body.Data.Type != "tls_activation" || body.Data.ID != "act-a" {
		t.Fatalf("PATCH body does not carry the activation id")
	}
	certificateRef := body.Data.Relationships["tls_certificate"].Data
	if certificateRef.Type != "tls_certificate" || certificateRef.ID != "cert-new" {
		t.Fatalf("PATCH body does not reference the new certificate")
	}
	if _, ok := body.Data.Relationships["tls_configuration"]; ok {
		t.Fatalf("PATCH body must not change the TLS configuration")
	}

	create := fake.Calls[6]
	if create.Method != http.MethodPost || create.URL.Path != "/tls/activations" {
		t.Fatalf("missing activation for the second domain was not created")
	}
}

func TestFastlyMissingCertificateDomainFailsEntry(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := fastlyValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsResponse("req-config", fastlyTestConfigID),
		fastlyActivationsResponse("req-a", nil),
		fastlyActivationsResponse("req-b", nil),
		fastlyJSONResponse(http.StatusOK, "req-key", map[string]any{
			"data": map[string]any{"id": "key-1", "type": "tls_private_key"},
		}),
		fastlyCertificateCreateResponse("req-cert", "cert-new", "a.example.com"),
	}}
	p := fastlyNewProvider(fake)

	_, err := p.Push(context.Background(), mustFastlyConfig(t, values), cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure")
	}
	if failure.Entry != 2 {
		t.Fatalf("entry = %d, want 2", failure.Entry)
	}
	providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
	if len(fake.Calls) != 5 {
		t.Fatalf("API calls = %d, want 5; no activation should be created", len(fake.Calls))
	}
	if strings.Contains(failure.Err.Error(), "a.example.com") || strings.Contains(failure.Err.Error(), "b.example.com") {
		t.Fatalf("error leaked a domain")
	}
}

func TestFastlyRejectsActivationWithDifferentConfiguration(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := fastlyValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsResponse("req-config", fastlyTestConfigID),
		fastlyActivationsResponse("req-a", []fastlyTestActivation{{
			id:              "act-a",
			certificateID:   "cert-old",
			configurationID: "cfg-other",
			domain:          "a.example.com",
			serial:          fastlyTestOldSerial,
			notAfter:        fastlyNotAfterText(cert),
		}}),
	}}
	p := fastlyNewProvider(fake)

	_, err := p.Push(context.Background(), mustFastlyConfig(t, values), cert.DeployCertificate())
	providertest.AssertInvalidConfigError(t, err, fieldFastlyTLSConfigurationID)
	var failure *provider.DomainFailure
	if errors.As(err, &failure) || strings.Contains(err.Error(), "entry ") {
		t.Fatalf("configuration errors must not be annotated with a domain entry")
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2; no upload or mutation should happen", len(fake.Calls))
	}
}

func TestFastlyMapsErrors(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := fastlyValues()

	pushResponses := func(activationResponse *http.Response) []*http.Response {
		return []*http.Response{
			fastlyConfigurationsResponse("req-config", fastlyTestConfigID),
			fastlyActivationsResponse("req-a", nil),
			fastlyActivationsResponse("req-b", nil),
			fastlyJSONResponse(http.StatusOK, "req-key", map[string]any{
				"data": map[string]any{"id": "key-1", "type": "tls_private_key"},
			}),
			fastlyCertificateCreateResponse("req-cert", "cert-new", "a.example.com", "b.example.com"),
			activationResponse,
		}
	}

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
			responses: []*http.Response{fastlyErrorResponse(http.StatusUnauthorized, "req-auth", "Unauthorized", "remote-marker "+fastlyTestAPIToken)},
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldFastlyAPIToken,
			wantCalls: 1,
		},
		{
			name:      "forbidden",
			responses: []*http.Response{fastlyErrorResponse(http.StatusForbidden, "req-forbidden", "Forbidden", "remote-marker "+fastlyTestAPIToken)},
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldFastlyAPIToken,
			wantCalls: 1,
		},
		{
			name:      "rate limited",
			responses: []*http.Response{fastlyErrorResponse(http.StatusTooManyRequests, "req-rate", "Too Many Requests", "remote-marker")},
			wantCode:  protocol.CodeInternalError,
			wantCalls: 1,
		},
		{
			name:      "server error",
			responses: []*http.Response{fastlyErrorResponse(http.StatusInternalServerError, "req-500", "Internal Server Error", "remote-marker")},
			wantCode:  protocol.CodeInternalError,
			wantCalls: 1,
		},
		{
			name: "activation 404 is a domain error",
			responses: []*http.Response{
				fastlyConfigurationsResponse("req-config", fastlyTestConfigID),
				fastlyErrorResponse(http.StatusNotFound, "req-404", "Not Found", "remote-marker tls activation"),
			},
			wantCode:  protocol.CodeInvalidConfig,
			wantField: target.FieldCDNDomain,
			annotated: true,
			wantCalls: 2,
		},
		{
			name:      "activation 404 naming the configuration",
			responses: pushResponses(fastlyErrorResponse(http.StatusNotFound, "req-404-config", "Not Found", "remote-marker TLS configuration")),
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldFastlyTLSConfigurationID,
			wantCalls: 6,
		},
		{
			name:      "activation 422 is a domain error",
			responses: pushResponses(fastlyErrorResponse(http.StatusUnprocessableEntity, "req-422", "Unprocessable Entity", "remote-marker domain activation")),
			wantCode:  protocol.CodeInvalidConfig,
			wantField: target.FieldCDNDomain,
			annotated: true,
			wantCalls: 6,
		},
		{
			name: "certificate 422 is invalid params",
			responses: []*http.Response{
				fastlyConfigurationsResponse("req-config", fastlyTestConfigID),
				fastlyActivationsResponse("req-a", nil),
				fastlyActivationsResponse("req-b", nil),
				fastlyJSONResponse(http.StatusOK, "req-key", map[string]any{
					"data": map[string]any{"id": "key-1", "type": "tls_private_key"},
				}),
				fastlyErrorResponse(http.StatusUnprocessableEntity, "req-422-cert", "Unprocessable Entity", "remote-marker certificate"),
			},
			wantCode:  protocol.CodeInvalidParams,
			wantCalls: 5,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: tc.responses}
			p := fastlyNewProvider(fake)

			_, err := p.Push(context.Background(), mustFastlyConfig(t, values), cert.DeployCertificate())
			var failure *provider.DomainFailure
			annotated := errors.As(err, &failure)
			targetErr := err
			if annotated {
				targetErr = failure.Err
			}
			if annotated != tc.annotated {
				t.Fatalf("domain entry annotation = %t, want %t", annotated, tc.annotated)
			}
			if tc.wantField != "" {
				providertest.AssertInvalidConfigError(t, targetErr, tc.wantField)
			} else {
				providertest.AssertRPCErrorCode(t, targetErr, tc.wantCode)
			}
			if len(fake.Calls) != tc.wantCalls {
				t.Fatalf("API calls = %d, want %d", len(fake.Calls), tc.wantCalls)
			}
			if strings.Contains(targetErr.Error(), "remote-marker") ||
				strings.Contains(targetErr.Error(), values[target.FieldCDNDomain]) {
				t.Fatalf("error leaked remote text or the domain")
			}
			providertest.AssertNoSecrets(t, targetErr.Error(),
				fastlyTestAPIToken, fastlyTestConfigID, values[target.FieldCDNDomain],
				"a.example.com", "b.example.com", cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
		})
	}
}

func TestFastlyTransportErrorIsInternalAndRedacted(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := fastlyValues()
	fake := &providertest.FakeJSONCDN{ErrAt: map[int]error{
		1: errors.New("dial tcp for a.example.com with " + fastlyTestAPIToken + " failed"),
	}}
	p := fastlyNewProvider(fake)

	_, err := p.DryRun(context.Background(), mustFastlyConfig(t, values))
	providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	if strings.Contains(err.Error(), "dial tcp") || strings.Contains(err.Error(), "a.example.com") {
		t.Fatalf("internal error leaked transport details")
	}
	providertest.AssertNoSecrets(t, err.Error(),
		fastlyTestAPIToken, fastlyTestConfigID, values[target.FieldCDNDomain],
		cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
}

func TestFastlyRequestIDIsSanitized(t *testing.T) {
	values := fastlyValues()
	values[target.FieldCDNDomain] = "a.example.com"

	t.Run("accepts identifier", func(t *testing.T) {
		const requestID = "fastly-req-123"
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			fastlyConfigurationsResponse(requestID, fastlyTestConfigID),
			fastlyActivationsResponse("req-a", nil),
		}}
		p := fastlyNewProvider(fake)

		result, err := p.DryRun(context.Background(), mustFastlyConfig(t, values))
		if err != nil {
			t.Fatalf("DryRun returned %v", err)
		}
		if result.RequestID != requestID {
			t.Fatalf("result.RequestID = %q, want the safe request id", result.RequestID)
		}
	})

	t.Run("rejects hostname shape and uses fallback", func(t *testing.T) {
		response := fastlyConfigurationsResponse("a.example.com", fastlyTestConfigID)
		response.Header.Set("X-Request-Id", "req-fallback-456")
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			response,
			fastlyActivationsResponse("req-a", nil),
		}}
		p := fastlyNewProvider(fake)

		result, err := p.DryRun(context.Background(), mustFastlyConfig(t, values))
		if err != nil {
			t.Fatalf("DryRun returned %v", err)
		}
		if result.RequestID != "req-fallback-456" {
			t.Fatalf("result.RequestID = %q, want the safe fallback", result.RequestID)
		}
		if strings.Contains(result.RequestID, "a.example.com") {
			t.Fatalf("result leaked a hostname-shaped request id")
		}
	})
}

func TestFastlyLogsDoNotContainSecrets(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := fastlyValues()
	detail := "remote-marker " + fastlyTestAPIToken + " a.example.com " + cert.KeyPEM
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyErrorResponse(http.StatusUnauthorized, "req-log", "Unauthorized", detail),
	}}
	p := fastlyNewProvider(fake)

	var logs bytes.Buffer
	sdk.Logger.SetOutput(&logs)
	defer sdk.Logger.SetOutput(os.Stderr)

	_, err := p.Push(context.Background(), mustFastlyConfig(t, values), cert.DeployCertificate())
	providertest.AssertInvalidConfigError(t, err, fieldFastlyAPIToken)

	logText := logs.String()
	if !strings.Contains(logText, "Fastly CDN request failed") {
		t.Fatalf("failure was not logged")
	}
	for _, secret := range []string{fastlyTestAPIToken, "remote-marker", "a.example.com", cert.KeyPEM, cert.CertPEM} {
		if secret != "" && strings.Contains(logText, secret) {
			t.Fatalf("log contains secret material of length %d", len(secret))
		}
	}
	if strings.Contains(err.Error(), "remote-marker") || strings.Contains(err.Error(), fastlyTestAPIToken) {
		t.Fatalf("error leaked remote detail or the token")
	}
}

func TestFastlyConfigValidation(t *testing.T) {
	cases := []struct {
		name   string
		values map[string]string
		field  string
	}{
		{
			name: "missing API token",
			values: map[string]string{
				target.FieldCDNDomain: "cdn.example.com",
			},
			field: fieldFastlyAPIToken,
		},
		{
			name: "API token with whitespace",
			values: map[string]string{
				fieldFastlyAPIToken:   "token with space",
				target.FieldCDNDomain: "cdn.example.com",
			},
			field: fieldFastlyAPIToken,
		},
		{
			name: "TLS configuration ID with path characters",
			values: map[string]string{
				fieldFastlyAPIToken:           fastlyTestAPIToken,
				fieldFastlyTLSConfigurationID: "cfg/1",
				target.FieldCDNDomain:         "cdn.example.com",
			},
			field: fieldFastlyTLSConfigurationID,
		},
		{
			name: "TLS configuration ID too long",
			values: map[string]string{
				fieldFastlyAPIToken:           fastlyTestAPIToken,
				fieldFastlyTLSConfigurationID: strings.Repeat("a", 65),
				target.FieldCDNDomain:         "cdn.example.com",
			},
			field: fieldFastlyTLSConfigurationID,
		},
		{
			name: "missing domain",
			values: map[string]string{
				fieldFastlyAPIToken: fastlyTestAPIToken,
			},
			field: target.FieldCDNDomain,
		},
		{
			name: "invalid domain",
			values: map[string]string{
				fieldFastlyAPIToken:   fastlyTestAPIToken,
				target.FieldCDNDomain: "https://cdn.example.com",
			},
			field: target.FieldCDNDomain,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseFastlyConfig(tc.values)
			providertest.AssertInvalidConfigError(t, err, tc.field)
		})
	}

	valid := map[string]string{
		fieldFastlyAPIToken:           fastlyTestAPIToken,
		fieldFastlyTLSConfigurationID: "",
		target.FieldCDNDomain:         "cdn.example.com",
	}
	cfg, err := parseFastlyConfig(valid)
	if err != nil {
		t.Fatalf("parseFastlyConfig rejected a valid config: %v", err)
	}
	if cfg.Configuration != "" {
		t.Fatalf("empty TLS configuration was not retained as empty")
	}
}

func TestFastlyActivationRequestOmitsEmptyConfiguration(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com"})
	values := fastlyValues()
	values[fieldFastlyTLSConfigurationID] = ""
	values[target.FieldCDNDomain] = "a.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsResponse("req-config"),
		fastlyActivationsResponse("req-a", nil),
		fastlyJSONResponse(http.StatusOK, "req-key", map[string]any{
			"data": map[string]any{"id": "key-1", "type": "tls_private_key"},
		}),
		fastlyCertificateCreateResponse("req-cert", "cert-new", "a.example.com"),
		fastlyMutationResponse(http.StatusOK, "req-create"),
	}}
	p := fastlyNewProvider(fake)

	_, err := p.Push(context.Background(), mustFastlyConfig(t, values), cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	var body struct {
		Data struct {
			Relationships map[string]json.RawMessage `json:"relationships"`
		} `json:"data"`
	}
	if err := json.Unmarshal(fake.Calls[4].Body, &body); err != nil {
		t.Fatalf("activation body is not valid JSON: %v", err)
	}
	if _, ok := body.Data.Relationships["tls_configuration"]; ok {
		t.Fatalf("activation must omit the TLS configuration relationship when the field is empty")
	}
	if _, ok := body.Data.Relationships["tls_certificate"]; !ok {
		t.Fatalf("activation is missing the certificate relationship")
	}
	if _, ok := body.Data.Relationships["tls_domain"]; !ok {
		t.Fatalf("activation is missing the domain relationship")
	}
}

func TestFastlyTLSConfigurationMustExist(t *testing.T) {
	values := fastlyValues()
	values[target.FieldCDNDomain] = "a.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsResponse("req-config", "cfg-other"),
	}}
	p := fastlyNewProvider(fake)

	_, err := p.DryRun(context.Background(), mustFastlyConfig(t, values))
	providertest.AssertInvalidConfigError(t, err, fieldFastlyTLSConfigurationID)
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
	if strings.Contains(err.Error(), "cfg-other") || strings.Contains(err.Error(), fastlyTestConfigID) {
		t.Fatalf("error leaked a configuration id")
	}
}

func TestFastlyActivationFilterUsesConfiguredDomains(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"wild.example.com"})
	values := fastlyValues()
	values[target.FieldCDNDomain] = "wild.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsResponse("req-config", fastlyTestConfigID),
		fastlyActivationsResponse("req-a", nil),
		fastlyJSONResponse(http.StatusOK, "req-key", map[string]any{
			"data": map[string]any{"id": "key-1", "type": "tls_private_key"},
		}),
		fastlyCertificateCreateResponse("req-cert", "cert-new", "*.other.example.com"),
		fastlyMutationResponse(http.StatusOK, "req-create"),
	}}
	p := fastlyNewProvider(fake)

	_, err := p.Push(context.Background(), mustFastlyConfig(t, values), cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure")
	}
	if failure.Entry != 1 {
		t.Fatalf("entry = %d, want 1", failure.Entry)
	}
	if len(fake.Calls) != 4 {
		t.Fatalf("API calls = %d, want 4; no activation should be created", len(fake.Calls))
	}
}
