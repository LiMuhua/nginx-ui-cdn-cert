package deploy

import (
	"context"
	"strings"
	"testing"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/cdn-cert/internal/provider/tencent"
	"github.com/limuhua/cdn-cert/internal/providertest"
	"github.com/limuhua/cdn-cert/internal/target"
)

func TestValidateRequest(t *testing.T) {
	const pemMalformed = "-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n"

	cases := []struct {
		name    string
		domains []string
		ctx     *sdk.DeployCertificateContext
		wantErr bool
	}{
		{
			name: "nil certificate keeps old behavior",
		},
		{
			name:    "certificate domains cover config",
			domains: []string{"cdn.example.com"},
			ctx:     &sdk.DeployCertificateContext{Domains: []string{"cdn.example.com"}},
		},
		{
			name:    "certificate SAN wildcard covers exact config",
			domains: []string{"cdn.example.com"},
			ctx:     &sdk.DeployCertificateContext{Domains: []string{"*.example.com"}},
		},
		{
			name:    "uncovered exact config",
			domains: []string{"cdn.example.com"},
			ctx:     &sdk.DeployCertificateContext{Domains: []string{"other.example.com"}},
			wantErr: true,
		},
		{
			name:    "wildcard config needs same wildcard",
			domains: []string{"*.example.team"},
			ctx:     &sdk.DeployCertificateContext{Domains: []string{"*.example.top"}},
			wantErr: true,
		},
		{
			name:    "wildcard config with same wildcard",
			domains: []string{"*.example.com"},
			ctx:     &sdk.DeployCertificateContext{Domains: []string{"*.example.com"}},
		},
		{
			name:    "wildcard config with only exact SAN",
			domains: []string{"*.example.com"},
			ctx:     &sdk.DeployCertificateContext{Domains: []string{"cdn.example.com"}},
			wantErr: true,
		},
		{
			name:    "malformed PEM is advisory",
			domains: []string{"cdn.example.com"},
			ctx:     &sdk.DeployCertificateContext{CertificatePEM: pemMalformed},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeProvider{kind: "fake-kind", label: "Fake CDN"}
			if tc.domains != nil {
				fake.domains = tc.domains
			}
			handler := handlerWith(fake)

			err := handler.ValidateRequest(context.Background(), sdk.DeployValidateRequest{
				Kind:        "fake-kind",
				Config:      map[string]string{},
				Certificate: tc.ctx,
			})
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("ValidateRequest returned %v", err)
				}
				return
			}
			providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
			if !strings.Contains(err.Error(), "entry 1 of 1") {
				t.Fatalf("error does not identify the entry: %v", err)
			}
			for _, value := range fake.domains {
				if strings.Contains(err.Error(), value) {
					t.Fatalf("error leaked a configured domain")
				}
			}
		})
	}
}

func TestValidateRequestTencentWildcardCertificateCoverage(t *testing.T) {
	handler := handlerWith(tencent.New())
	config := map[string]string{
		"secret_id":           "test-id",
		"secret_key":          "test-secret",
		target.FieldCDNDomain: "*.example.com",
	}

	err := handler.ValidateRequest(context.Background(), sdk.DeployValidateRequest{
		Kind:        tencent.Kind,
		Config:      config,
		Certificate: &sdk.DeployCertificateContext{Domains: []string{"*.example.com"}},
	})
	if err != nil {
		t.Fatalf("ValidateRequest rejected a matching wildcard SAN: %v", err)
	}

	err = handler.ValidateRequest(context.Background(), sdk.DeployValidateRequest{
		Kind:        tencent.Kind,
		Config:      config,
		Certificate: &sdk.DeployCertificateContext{Domains: []string{"cdn.example.com"}},
	})
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if !strings.Contains(err.Error(), "must contain the same wildcard name") {
		t.Fatalf("wildcard coverage error lost wildcard wording: %v", err)
	}
}

func TestValidateRequestUnknownKind(t *testing.T) {
	fake := &fakeProvider{kind: "fake-kind", label: "Fake CDN"}
	handler := handlerWith(fake)

	err := handler.ValidateRequest(context.Background(), sdk.DeployValidateRequest{
		Kind: "not-a-kind",
	})
	providertest.AssertRPCErrorCode(t, err, protocol.CodeInvalidParams)
}

func TestValidateRequestRequiresDomains(t *testing.T) {
	fake := &fakeProvider{kind: "fake-kind", label: "Fake CDN", domains: []string{}}
	handler := handlerWith(fake)

	err := handler.ValidateRequest(context.Background(), sdk.DeployValidateRequest{
		Kind:        "fake-kind",
		Certificate: &sdk.DeployCertificateContext{Domains: []string{"cdn.example.com"}},
	})
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
}
