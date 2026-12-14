package certificate

import (
	"context"
	"crypto/x509"
	"strings"
	"testing"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/cdn-cert/internal/providertest"
	"github.com/limuhua/cdn-cert/internal/target"
)

func TestCoversDomain(t *testing.T) {
	cert := &x509.Certificate{
		DNSNames: []string{
			"example.com",
			"*.wild.example.com",
			"deep.sub.example.com",
		},
	}

	cases := []struct {
		domain string
		want   bool
	}{
		{"example.com", true},
		{"EXAMPLE.COM", true},
		{"example.com.", true},
		{"cdn.wild.example.com", true},
		{"a.b.wild.example.com", false},
		{"wild.example.com", false},
		{"cdn.wild.example.com.evil", false},
		{"deep.sub.example.com", true},
		{"other.example.com", false},
		{"203.0.113.10", false},
		{"2001:db8::5", false},
		{"203.0.113.11", false},
		{"", false},
	}

	for _, tc := range cases {
		if got := CoversDomain(cert, tc.domain); got != tc.want {
			t.Errorf("CoversDomain(%q) = %t, want %t", tc.domain, got, tc.want)
		}
	}
}

func TestValidateContext(t *testing.T) {
	covered := providertest.MakeCertificate(t, []string{"cdn.example.com", "*.wild.example.com"})
	sameWildcard := providertest.MakeCertificate(t, []string{"*.example.com"})
	otherWildcard := providertest.MakeCertificate(t, []string{"*.example.top"})
	exactOnly := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	const malformedPEM = "-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n"

	cases := []struct {
		name    string
		ctx     sdk.DeployCertificateContext
		domains []string
		wantErr bool
	}{
		{
			name:    "no context passes",
			domains: []string{"cdn.example.com"},
		},
		{
			name:    "exact domain covered by exact SAN via PEM",
			ctx:     sdk.DeployCertificateContext{CertificatePEM: covered.CertPEM},
			domains: []string{"cdn.example.com"},
		},
		{
			name:    "exact domain covered by single-level wildcard via PEM",
			ctx:     sdk.DeployCertificateContext{CertificatePEM: covered.CertPEM},
			domains: []string{"a.wild.example.com"},
		},
		{
			name:    "exact domain uncovered via PEM",
			ctx:     sdk.DeployCertificateContext{CertificatePEM: covered.CertPEM},
			domains: []string{"other.example.com"},
			wantErr: true,
		},
		{
			name:    "wildcard config with same wildcard SAN via PEM",
			ctx:     sdk.DeployCertificateContext{CertificatePEM: sameWildcard.CertPEM},
			domains: []string{"*.example.com"},
		},
		{
			name:    "wildcard config with different wildcard SAN via PEM",
			ctx:     sdk.DeployCertificateContext{CertificatePEM: otherWildcard.CertPEM},
			domains: []string{"*.example.team"},
			wantErr: true,
		},
		{
			name:    "wildcard config with exact SAN only via PEM",
			ctx:     sdk.DeployCertificateContext{CertificatePEM: exactOnly.CertPEM},
			domains: []string{"*.example.com"},
			wantErr: true,
		},
		{
			name:    "wildcard config with exact SAN only via domains",
			ctx:     sdk.DeployCertificateContext{Domains: []string{"cdn.example.com"}},
			domains: []string{"*.example.com"},
			wantErr: true,
		},
		{
			name:    "domains only exact covered",
			ctx:     sdk.DeployCertificateContext{Domains: []string{"cdn.example.com"}},
			domains: []string{"cdn.example.com"},
		},
		{
			name:    "domains only exact covered by wildcard SAN",
			ctx:     sdk.DeployCertificateContext{Domains: []string{"*.example.com"}},
			domains: []string{"a.example.com"},
		},
		{
			name:    "domains only exact uncovered",
			ctx:     sdk.DeployCertificateContext{Domains: []string{"cdn.example.com"}},
			domains: []string{"other.example.com"},
			wantErr: true,
		},
		{
			name:    "domains only wildcard config with same wildcard",
			ctx:     sdk.DeployCertificateContext{Domains: []string{"*.example.com"}},
			domains: []string{"*.example.com"},
		},
		{
			name:    "domains only wildcard config without wildcard",
			ctx:     sdk.DeployCertificateContext{Domains: []string{"a.example.com", "b.example.com"}},
			domains: []string{"*.example.com"},
			wantErr: true,
		},
		{
			name:    "malformed PEM passes advisory",
			ctx:     sdk.DeployCertificateContext{CertificatePEM: malformedPEM},
			domains: []string{"cdn.example.com"},
		},
		{
			name:    "malformed PEM with wildcard config passes advisory",
			ctx:     sdk.DeployCertificateContext{CertificatePEM: malformedPEM},
			domains: []string{"*.example.com"},
		},
		{
			name: "domains win over PEM",
			ctx: sdk.DeployCertificateContext{
				Domains:        []string{"*.example.com"},
				CertificatePEM: covered.CertPEM,
			},
			domains: []string{"*.example.com"},
		},
		{
			name:    "wildcard config is case and trailing dot insensitive",
			ctx:     sdk.DeployCertificateContext{Domains: []string{"*.Example.COM."}},
			domains: []string{"*.example.com"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateContext(context.Background(), tc.ctx, tc.domains)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("ValidateContext returned %v", err)
				}
				return
			}
			providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
			if !strings.Contains(err.Error(), "entry 1 of 1") {
				t.Fatalf("error does not identify the entry: %v", err)
			}
			for _, value := range append(tc.ctx.Domains, tc.domains...) {
				if strings.Contains(err.Error(), value) {
					t.Fatalf("error leaked a domain value")
				}
			}
		})
	}
}
