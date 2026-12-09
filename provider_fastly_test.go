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
	_ provider       = (*fastlyProvider)(nil)
	_ providerConfig = fastlyConfig{}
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
		fieldCDNDomain:                "a.example.com,b.example.com",
	}
}

func fastlyJSONResponse(status int, requestID string, value any) *http.Response {
	response := jsonResponse(status, value)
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

func fastlyNewProvider(fake *fakeJSONCDN) *fastlyProvider {
	return &fastlyProvider{newDoer: func() httpDoer { return fake }}
}

func fastlyAssertHeaders(t *testing.T, call jsonCall) {
	t.Helper()
	if call.header.Get("Fastly-Key") != fastlyTestAPIToken {
		t.Fatalf("Fastly-Key header does not carry the configured API token")
	}
	if call.header.Get("Accept") != fastlyMediaType {
		t.Fatalf("Accept header = %q", call.header.Get("Accept"))
	}
	if call.header.Get("Content-Type") != fastlyMediaType {
		t.Fatalf("Content-Type header = %q", call.header.Get("Content-Type"))
	}
	if call.host != fastlyEndpointHost {
		t.Fatalf("Host = %q", call.host)
	}
}

func fastlyNotAfterText(cert testCert) string {
	return cert.leaf.NotAfter.UTC().Format("2006-01-02T15:04:05Z")
}

func TestFastlyDryRunChecksConfigurationsAndActivations(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := fastlyValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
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
	handler := handlerForProvider(fastlyNewProvider(fake))

	message, err := handler.Push(context.Background(), deployRequestForKind(fastlyTargetKind, values, cert, true))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 3 {
		t.Fatalf("API calls = %d, want 3", len(fake.calls))
	}
	if fake.calls[0].method != http.MethodGet || fake.calls[0].url.Path != "/tls/configurations" {
		t.Fatalf("dry run did not verify the token first")
	}
	fastlyAssertHeaders(t, fake.calls[0])
	fastlyAssertHeaders(t, fake.calls[1])
	fastlyAssertHeaders(t, fake.calls[2])

	for i, domain := range []string{"a.example.com", "b.example.com"} {
		call := fake.calls[i+1]
		if call.method != http.MethodGet || call.url.Path != "/tls/activations" {
			t.Fatalf("activation call %d has an unexpected method or path", i+1)
		}
		if got := call.url.Query().Get("filter[tls_domain.id]"); got != domain {
			t.Fatalf("activation filter does not match the configured domain")
		}
		if got := call.url.Query().Get("include"); got != "tls_certificate,tls_configuration,tls_domain" {
			t.Fatalf("include = %q", got)
		}
		if len(call.body) != 0 {
			t.Fatalf("dry run sent a body")
		}
	}

	for _, want := range []string{"Dry run", "Fastly CDN", "req-dry", "2 CDN domains",
		"TLS activation present on 1 of 2 target domains", "certificate present on 1 of 2 target domains",
		"No changes were made", fastlyNotAfterText(cert)} {
		if !strings.Contains(message, want) {
			t.Fatalf("dry run message does not contain %q", want)
		}
	}
	assertNoSecrets(t, message,
		fastlyTestAPIToken, fastlyTestConfigID, values[fieldCDNDomain],
		"a.example.com", "b.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestFastlyPushCreatesKeyCertificateAndActivations(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := fastlyValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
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
	handler := handlerForProvider(fastlyNewProvider(fake))

	message, err := handler.Push(context.Background(), deployRequestForKind(fastlyTargetKind, values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 7 {
		t.Fatalf("API calls = %d, want 7", len(fake.calls))
	}

	configCall := fake.calls[0]
	if configCall.method != http.MethodGet || configCall.url.Path != "/tls/configurations" {
		t.Fatalf("push did not verify the token first")
	}
	fastlyAssertHeaders(t, configCall)

	keyCall := fake.calls[3]
	if keyCall.method != http.MethodPost || keyCall.url.Path != "/tls/private_keys" {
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
	if err := json.Unmarshal(keyCall.body, &keyBody); err != nil {
		t.Fatalf("private key body is not valid JSON: %v", err)
	}
	if keyBody.Data.Type != "tls_private_key" {
		t.Fatalf("private key type = %q", keyBody.Data.Type)
	}
	if keyBody.Data.Attributes.Key != cert.keyPEM {
		t.Fatalf("private key body does not carry the exact key PEM")
	}
	if !strings.HasPrefix(keyBody.Data.Attributes.Name, "nginx-ui-") ||
		len(keyBody.Data.Attributes.Name) > 64 {
		t.Fatalf("private key name has an unexpected shape")
	}

	certCall := fake.calls[4]
	if certCall.method != http.MethodPost || certCall.url.Path != "/tls/certificates" {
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
	if err := json.Unmarshal(certCall.body, &certBody); err != nil {
		t.Fatalf("certificate body is not valid JSON: %v", err)
	}
	if certBody.Data.Type != "tls_certificate" {
		t.Fatalf("certificate type = %q", certBody.Data.Type)
	}
	wantChain := fullChainPEM(sdk.DeployCertificate{
		CertificatePEM: cert.certPEM,
		ChainPEM:       cert.chainPEM,
	})
	if certBody.Data.Attributes.CertBlob != wantChain {
		t.Fatalf("cert_blob is not the exact full chain PEM")
	}
	if certBody.Data.Attributes.Name != keyBody.Data.Attributes.Name {
		t.Fatalf("certificate and private key names are not deterministic and equal")
	}

	for i, domain := range []string{"a.example.com", "b.example.com"} {
		call := fake.calls[5+i]
		if call.method != http.MethodPost || call.url.Path != "/tls/activations" {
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
		if err := json.Unmarshal(call.body, &body); err != nil {
			t.Fatalf("activation body is not valid JSON: %v", err)
		}
		if body.Data.Type != "tls_activation" {
			t.Fatalf("activation type = %q", body.Data.Type)
		}
		certificate := body.Data.Relationships["tls_certificate"].Data
		if certificate.Type != "tls_certificate" || certificate.ID != "cert-new" {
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

	if !strings.Contains(message, "2 CDN domains") || !strings.Contains(message, "Fastly CDN") {
		t.Fatalf("success message does not contain the domain count and provider label")
	}
	assertNoSecrets(t, message,
		fastlyTestAPIToken, fastlyTestConfigID, values[fieldCDNDomain],
		"a.example.com", "b.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestFastlyReusesCertificateWithSameSerial(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := fastlyValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		fastlyConfigurationsResponse("req-config", fastlyTestConfigID),
		fastlyActivationsResponse("req-a", []fastlyTestActivation{
			{
				id:              "act-a",
				certificateID:   "cert-existing",
				configurationID: fastlyTestConfigID,
				domain:          "a.example.com",
				serial:          cert.leaf.SerialNumber.String(),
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
			serial:          cert.leaf.SerialNumber.String(),
			notAfter:        fastlyNotAfterText(cert),
		}}),
	}}
	handler := handlerForProvider(fastlyNewProvider(fake))

	message, err := handler.Push(context.Background(), deployRequestForKind(fastlyTargetKind, values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 3 {
		t.Fatalf("API calls = %d, want 3; repeated push must not upload or mutate", len(fake.calls))
	}
	for _, call := range fake.calls {
		if call.method != http.MethodGet {
			t.Fatalf("repeated push made a mutation")
		}
	}
	if !strings.Contains(message, "2 CDN domains") {
		t.Fatalf("success message does not contain the domain count")
	}
	assertNoSecrets(t, message,
		fastlyTestAPIToken, fastlyTestConfigID, values[fieldCDNDomain],
		"a.example.com", "b.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestFastlyPatchesActivationWhenCertificateChanges(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := fastlyValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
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
	handler := handlerForProvider(fastlyNewProvider(fake))

	_, err := handler.Push(context.Background(), deployRequestForKind(fastlyTargetKind, values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 7 {
		t.Fatalf("API calls = %d, want 7", len(fake.calls))
	}

	patch := fake.calls[5]
	if patch.method != http.MethodPatch || patch.url.Path != "/tls/activations/act-a" {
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
	if err := json.Unmarshal(patch.body, &body); err != nil {
		t.Fatalf("PATCH body is not valid JSON: %v", err)
	}
	if body.Data.Type != "tls_activation" || body.Data.ID != "act-a" {
		t.Fatalf("PATCH body does not carry the activation id")
	}
	certificate := body.Data.Relationships["tls_certificate"].Data
	if certificate.Type != "tls_certificate" || certificate.ID != "cert-new" {
		t.Fatalf("PATCH body does not reference the new certificate")
	}
	if _, ok := body.Data.Relationships["tls_configuration"]; ok {
		t.Fatalf("PATCH body must not change the TLS configuration")
	}

	create := fake.calls[6]
	if create.method != http.MethodPost || create.url.Path != "/tls/activations" {
		t.Fatalf("missing activation for the second domain was not created")
	}
}

func TestFastlyMissingCertificateDomainFailsEntry(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := fastlyValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
		fastlyConfigurationsResponse("req-config", fastlyTestConfigID),
		fastlyActivationsResponse("req-a", nil),
		fastlyActivationsResponse("req-b", nil),
		fastlyJSONResponse(http.StatusOK, "req-key", map[string]any{
			"data": map[string]any{"id": "key-1", "type": "tls_private_key"},
		}),
		fastlyCertificateCreateResponse("req-cert", "cert-new", "a.example.com"),
	}}
	handler := handlerForProvider(fastlyNewProvider(fake))

	_, err := handler.Push(context.Background(), deployRequestForKind(fastlyTargetKind, values, cert, false))
	assertInvalidConfigError(t, err, fieldCDNDomain)
	if !strings.Contains(err.Error(), "entry 2 of 2") {
		t.Fatalf("error does not identify the missing second domain entry")
	}
	if len(fake.calls) != 5 {
		t.Fatalf("API calls = %d, want 5; no activation should be created", len(fake.calls))
	}
	if strings.Contains(err.Error(), "a.example.com") || strings.Contains(err.Error(), "b.example.com") {
		t.Fatalf("error leaked a domain")
	}
	assertNoSecrets(t, err.Error(),
		fastlyTestAPIToken, fastlyTestConfigID, values[fieldCDNDomain],
		"a.example.com", "b.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestFastlyRejectsActivationWithDifferentConfiguration(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := fastlyValues()
	fake := &fakeJSONCDN{responses: []*http.Response{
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
	handler := handlerForProvider(fastlyNewProvider(fake))

	_, err := handler.Push(context.Background(), deployRequestForKind(fastlyTargetKind, values, cert, false))
	assertInvalidConfigError(t, err, fieldFastlyTLSConfigurationID)
	if strings.Contains(err.Error(), "entry ") {
		t.Fatalf("configuration errors must not be annotated with a domain entry")
	}
	if len(fake.calls) != 2 {
		t.Fatalf("API calls = %d, want 2; no upload or mutation should happen", len(fake.calls))
	}
	assertNoSecrets(t, err.Error(),
		fastlyTestAPIToken, fastlyTestConfigID, "cfg-other", values[fieldCDNDomain],
		"a.example.com", "b.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestFastlyMapsErrors(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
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
			wantField: fieldCDNDomain,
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
			wantField: fieldCDNDomain,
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
			fake := &fakeJSONCDN{responses: tc.responses}
			handler := handlerForProvider(fastlyNewProvider(fake))

			_, err := handler.Push(context.Background(), deployRequestForKind(fastlyTargetKind, values, cert, false))
			if tc.wantField != "" {
				assertInvalidConfigError(t, err, tc.wantField)
			} else {
				assertRPCErrorCode(t, err, tc.wantCode)
			}
			if strings.Contains(err.Error(), "entry ") != tc.annotated {
				t.Fatalf("domain entry annotation = %t, want %t", !tc.annotated, tc.annotated)
			}
			if len(fake.calls) != tc.wantCalls {
				t.Fatalf("API calls = %d, want %d", len(fake.calls), tc.wantCalls)
			}
			if strings.Contains(err.Error(), "remote-marker") ||
				strings.Contains(err.Error(), values[fieldCDNDomain]) {
				t.Fatalf("error leaked remote text or the domain")
			}
			assertNoSecrets(t, err.Error(),
				fastlyTestAPIToken, fastlyTestConfigID, values[fieldCDNDomain],
				"a.example.com", "b.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM)
		})
	}
}

func TestFastlyTransportErrorIsInternalAndRedacted(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := fastlyValues()
	fake := &fakeJSONCDN{errAt: map[int]error{
		1: errors.New("dial tcp for a.example.com with " + fastlyTestAPIToken + " failed"),
	}}
	handler := handlerForProvider(fastlyNewProvider(fake))

	_, err := handler.Push(context.Background(), deployRequestForKind(fastlyTargetKind, values, cert, true))
	assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if strings.Contains(err.Error(), "dial tcp") || strings.Contains(err.Error(), "a.example.com") {
		t.Fatalf("internal error leaked transport details")
	}
	assertNoSecrets(t, err.Error(),
		fastlyTestAPIToken, fastlyTestConfigID, values[fieldCDNDomain],
		cert.keyPEM, cert.certPEM, cert.chainPEM)
}

func TestFastlyRequestIDIsSanitized(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com"})
	values := fastlyValues()
	values[fieldCDNDomain] = "a.example.com"

	t.Run("accepts identifier", func(t *testing.T) {
		const requestID = "fastly-req-123"
		fake := &fakeJSONCDN{responses: []*http.Response{
			fastlyConfigurationsResponse(requestID, fastlyTestConfigID),
			fastlyActivationsResponse("req-a", nil),
		}}
		handler := handlerForProvider(fastlyNewProvider(fake))

		message, err := handler.Push(context.Background(), deployRequestForKind(fastlyTargetKind, values, cert, true))
		if err != nil {
			t.Fatalf("Push returned %v", err)
		}
		if !strings.Contains(message, requestID) {
			t.Fatalf("dry run message does not contain the safe request id")
		}
	})

	t.Run("rejects hostname shape and uses fallback", func(t *testing.T) {
		response := fastlyConfigurationsResponse("a.example.com", fastlyTestConfigID)
		response.Header.Set("X-Request-Id", "req-fallback-456")
		fake := &fakeJSONCDN{responses: []*http.Response{
			response,
			fastlyActivationsResponse("req-a", nil),
		}}
		handler := handlerForProvider(fastlyNewProvider(fake))

		message, err := handler.Push(context.Background(), deployRequestForKind(fastlyTargetKind, values, cert, true))
		if err != nil {
			t.Fatalf("Push returned %v", err)
		}
		if !strings.Contains(message, "req-fallback-456") {
			t.Fatalf("dry run message does not contain the safe fallback request id")
		}
		if strings.Contains(message, "a.example.com") {
			t.Fatalf("dry run message leaked a hostname-shaped request id")
		}
	})
}

func TestFastlyLogsDoNotContainSecrets(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := fastlyValues()
	detail := "remote-marker " + fastlyTestAPIToken + " a.example.com " + cert.keyPEM
	fake := &fakeJSONCDN{responses: []*http.Response{
		fastlyErrorResponse(http.StatusUnauthorized, "req-log", "Unauthorized", detail),
	}}
	handler := handlerForProvider(fastlyNewProvider(fake))

	var logs bytes.Buffer
	sdk.Logger.SetOutput(&logs)
	defer sdk.Logger.SetOutput(os.Stderr)

	_, err := handler.Push(context.Background(), deployRequestForKind(fastlyTargetKind, values, cert, false))
	assertInvalidConfigError(t, err, fieldFastlyAPIToken)

	logText := logs.String()
	if !strings.Contains(logText, "Fastly CDN request failed") {
		t.Fatalf("failure was not logged")
	}
	for _, secret := range []string{fastlyTestAPIToken, "remote-marker", "a.example.com", cert.keyPEM, cert.certPEM} {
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
				fieldCDNDomain: "cdn.example.com",
			},
			field: fieldFastlyAPIToken,
		},
		{
			name: "API token with whitespace",
			values: map[string]string{
				fieldFastlyAPIToken: "token with space",
				fieldCDNDomain:      "cdn.example.com",
			},
			field: fieldFastlyAPIToken,
		},
		{
			name: "TLS configuration ID with path characters",
			values: map[string]string{
				fieldFastlyAPIToken:           fastlyTestAPIToken,
				fieldFastlyTLSConfigurationID: "cfg/1",
				fieldCDNDomain:                "cdn.example.com",
			},
			field: fieldFastlyTLSConfigurationID,
		},
		{
			name: "TLS configuration ID too long",
			values: map[string]string{
				fieldFastlyAPIToken:           fastlyTestAPIToken,
				fieldFastlyTLSConfigurationID: strings.Repeat("a", 65),
				fieldCDNDomain:                "cdn.example.com",
			},
			field: fieldFastlyTLSConfigurationID,
		},
		{
			name: "missing domain",
			values: map[string]string{
				fieldFastlyAPIToken: fastlyTestAPIToken,
			},
			field: fieldCDNDomain,
		},
		{
			name: "invalid domain",
			values: map[string]string{
				fieldFastlyAPIToken: fastlyTestAPIToken,
				fieldCDNDomain:      "https://cdn.example.com",
			},
			field: fieldCDNDomain,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeJSONCDN{}
			handler := handlerForProvider(fastlyNewProvider(fake))
			if err := handler.Validate(context.Background(), fastlyTargetKind, tc.values); err != nil {
				assertInvalidConfigError(t, err, tc.field)
			} else {
				t.Fatalf("Validate accepted invalid config")
			}
			if len(fake.calls) != 0 {
				t.Fatalf("Validate contacted the provider")
			}
		})
	}

	valid := map[string]string{
		fieldFastlyAPIToken:           fastlyTestAPIToken,
		fieldFastlyTLSConfigurationID: "",
		fieldCDNDomain:                "cdn.example.com",
	}
	fake := &fakeJSONCDN{}
	handler := handlerForProvider(fastlyNewProvider(fake))
	if err := handler.Validate(context.Background(), fastlyTargetKind, valid); err != nil {
		t.Fatalf("Validate rejected a valid config: %v", err)
	}
	if len(fake.calls) != 0 {
		t.Fatalf("Validate contacted the provider")
	}
}

func TestFastlyActivationRequestOmitsEmptyConfiguration(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com"})
	values := fastlyValues()
	values[fieldFastlyTLSConfigurationID] = ""
	values[fieldCDNDomain] = "a.example.com"
	fake := &fakeJSONCDN{responses: []*http.Response{
		fastlyConfigurationsResponse("req-config"),
		fastlyActivationsResponse("req-a", nil),
		fastlyJSONResponse(http.StatusOK, "req-key", map[string]any{
			"data": map[string]any{"id": "key-1", "type": "tls_private_key"},
		}),
		fastlyCertificateCreateResponse("req-cert", "cert-new", "a.example.com"),
		fastlyMutationResponse(http.StatusOK, "req-create"),
	}}
	handler := handlerForProvider(fastlyNewProvider(fake))

	_, err := handler.Push(context.Background(), deployRequestForKind(fastlyTargetKind, values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	var body struct {
		Data struct {
			Relationships map[string]json.RawMessage `json:"relationships"`
		} `json:"data"`
	}
	if err := json.Unmarshal(fake.calls[4].body, &body); err != nil {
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
	cert := makeTestCertificate(t, []string{"a.example.com"})
	values := fastlyValues()
	values[fieldCDNDomain] = "a.example.com"
	fake := &fakeJSONCDN{responses: []*http.Response{
		fastlyConfigurationsResponse("req-config", "cfg-other"),
	}}
	handler := handlerForProvider(fastlyNewProvider(fake))

	_, err := handler.Push(context.Background(), deployRequestForKind(fastlyTargetKind, values, cert, true))
	assertInvalidConfigError(t, err, fieldFastlyTLSConfigurationID)
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.calls))
	}
	if strings.Contains(err.Error(), "cfg-other") || strings.Contains(err.Error(), fastlyTestConfigID) {
		t.Fatalf("error leaked a configuration id")
	}
}

func TestFastlyActivationFilterUsesConfiguredDomains(t *testing.T) {
	cert := makeTestCertificate(t, []string{"wild.example.com"})
	values := fastlyValues()
	values[fieldCDNDomain] = "wild.example.com"
	fake := &fakeJSONCDN{responses: []*http.Response{
		fastlyConfigurationsResponse("req-config", fastlyTestConfigID),
		fastlyActivationsResponse("req-a", nil),
		fastlyJSONResponse(http.StatusOK, "req-key", map[string]any{
			"data": map[string]any{"id": "key-1", "type": "tls_private_key"},
		}),
		fastlyCertificateCreateResponse("req-cert", "cert-new", "*.example.com"),
		fastlyMutationResponse(http.StatusOK, "req-create"),
	}}
	handler := handlerForProvider(fastlyNewProvider(fake))

	_, err := handler.Push(context.Background(), deployRequestForKind(fastlyTargetKind, values, cert, false))
	assertInvalidConfigError(t, err, fieldCDNDomain)
	if !strings.Contains(err.Error(), "entry 1 of 1") {
		t.Fatalf("wildcard-only certificate domains must fail the literal configured domain")
	}
	if len(fake.calls) != 4 {
		t.Fatalf("API calls = %d, want 4; no activation should be created", len(fake.calls))
	}
}
