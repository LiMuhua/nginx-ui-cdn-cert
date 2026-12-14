// Package certificate validates deploy certificate material and builds the
// chain forms providers expect.
package certificate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/cdn-cert/internal/target"
)

// Validate proves that the certificate and private key form a pair, parses
// the leaf, and checks that it covers every target domain. This runs before
// any provider network call.
func Validate(cert sdk.DeployCertificate, domains []string) (*x509.Certificate, error) {
	if strings.TrimSpace(cert.CertificatePEM) == "" {
		return nil, sdk.InvalidParams("certificate_pem is empty")
	}
	if strings.TrimSpace(cert.PrivateKeyPEM) == "" {
		return nil, sdk.InvalidParams("private_key_pem is empty")
	}

	pair, err := tls.X509KeyPair([]byte(cert.CertificatePEM), []byte(cert.PrivateKeyPEM))
	if err != nil {
		return nil, sdk.InvalidParams("certificate_pem and private_key_pem are not a valid certificate and private key pair")
	}
	if len(pair.Certificate) == 0 {
		return nil, sdk.InvalidParams("certificate_pem does not contain a certificate")
	}

	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, sdk.InvalidParams("certificate_pem is not a valid X.509 certificate")
	}
	for i, domain := range domains {
		if !CoversDomain(leaf, domain) {
			return nil, sdk.InvalidConfig(target.FieldCDNDomain,
				fmt.Sprintf("The certificate does not cover CDN domain entry %d of %d. Add the exact hostname or a matching single-level wildcard to the certificate",
					i+1, len(domains)))
		}
	}
	return leaf, nil
}

// ValidateContext checks the certificate context the host sends with
// deploy.validate against the configured CDN domains. The context is
// advisory: when it carries neither domains nor a parseable leaf, validation
// passes, so a host that cannot read the certificate never blocks a save. It
// never inspects a private key and never contacts a provider.
//
// A configured "*.base" entry requires the certificate to contain that exact
// wildcard SAN. A certificate with only exact names or a different wildcard
// does not cover it. Exact configured domains use CoversDomain, so an exact
// SAN or a single-label wildcard covers them.
func ValidateContext(_ context.Context, certCtx sdk.DeployCertificateContext, domains []string) error {
	sans, ok := contextSANs(certCtx)
	if !ok {
		return nil
	}
	leaf := &x509.Certificate{DNSNames: sans}

	for i, domain := range domains {
		if strings.HasPrefix(target.NormalizeDomain(domain), "*.") {
			if !hasSAN(sans, target.NormalizeDomain(domain)) {
				return sdk.InvalidConfig(target.FieldCDNDomain,
					fmt.Sprintf("The certificate does not cover CDN domain entry %d of %d. The certificate must contain the same wildcard name",
						i+1, len(domains)))
			}
			continue
		}
		if !CoversDomain(leaf, domain) {
			return sdk.InvalidConfig(target.FieldCDNDomain,
				fmt.Sprintf("The certificate does not cover CDN domain entry %d of %d. Add the exact hostname or a matching single-level wildcard to the certificate",
					i+1, len(domains)))
		}
	}
	return nil
}

// contextSANs returns the certificate names the validate context describes.
// The host-provided Domains list wins. When it is empty, the leaf in
// CertificatePEM is parsed. The second result is false when neither source is
// available, or when the PEM is empty or malformed.
func contextSANs(certCtx sdk.DeployCertificateContext) ([]string, bool) {
	if names := normalizeSANs(certCtx.Domains); len(names) > 0 {
		return names, true
	}

	pemText := strings.TrimSpace(certCtx.CertificatePEM)
	if pemText == "" {
		return nil, false
	}
	block, _ := pem.Decode([]byte(pemText))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, false
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, false
	}
	return normalizeSANs(leaf.DNSNames), true
}

func normalizeSANs(names []string) []string {
	normalized := make([]string, 0, len(names))
	for _, name := range names {
		if value := target.NormalizeDomain(name); value != "" {
			normalized = append(normalized, value)
		}
	}
	return normalized
}

func hasSAN(sans []string, name string) bool {
	for _, san := range sans {
		if san == name {
			return true
		}
	}
	return false
}

// FullChainPEM returns the leaf followed by the intermediates and ends with a
// newline, which is what CDN providers expect in a chain field.
func FullChainPEM(cert sdk.DeployCertificate) string {
	chain := sdk.FullChainPEM(cert)
	if chain != "" && !strings.HasSuffix(chain, "\n") {
		chain += "\n"
	}
	return chain
}

// CoversDomain matches the target against the leaf's DNS SANs: exact names
// and single-label wildcards. CDN targets only accept hostnames, so IP SANs
// are not considered.
func CoversDomain(cert *x509.Certificate, domain string) bool {
	if cert == nil {
		return false
	}
	targetDomain := target.NormalizeDomain(domain)
	if targetDomain == "" {
		return false
	}

	for _, name := range cert.DNSNames {
		if target.DNSNameMatches(name, targetDomain) {
			return true
		}
	}
	return false
}
