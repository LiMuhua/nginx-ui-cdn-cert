// Package certificate validates deploy certificate material and builds the
// chain forms providers expect.
package certificate

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/aliyun-cdn-cert/internal/target"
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
