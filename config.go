package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"
)

const (
	fieldAccessKeyID     = "access_key_id"
	fieldAccessKeySecret = "access_key_secret"
	fieldCDNDomain       = "cdn_domain"

	maxCDNDomains = 100
)

// parseCDNDomains splits a target's line breaks, English/Chinese commas,
// semicolons, ideographic commas, spaces and tabs. Domains are normalized,
// de-duplicated in first-seen order, and validated as a 1-100 entry hostname
// list. Errors name the entry and total but never echo the value.
func parseCDNDomains(raw string) ([]string, error) {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		switch r {
		case '\n', '\r', ',', ';', ' ', '\t', '，', '；', '、':
			return true
		}
		return false
	})

	seen := make(map[string]struct{}, len(parts))
	domains := make([]string, 0, len(parts))
	for _, part := range parts {
		domain := normalizeDomain(part)
		if domain == "" {
			continue
		}
		if _, ok := seen[domain]; ok {
			continue
		}
		seen[domain] = struct{}{}
		domains = append(domains, domain)
	}

	if len(domains) == 0 {
		return nil, sdk.InvalidConfig(fieldCDNDomain, "at least one CDN domain is required")
	}
	if len(domains) > maxCDNDomains {
		return nil, sdk.InvalidConfig(fieldCDNDomain,
			fmt.Sprintf("at most %d CDN domains are allowed", maxCDNDomains))
	}
	for i, domain := range domains {
		if err := validateCDNDomain(domain); err != nil {
			return nil, sdk.InvalidConfig(fieldCDNDomain,
				fmt.Sprintf("CDN domain entry %d of %d: %s", i+1, len(domains), err.Error()))
		}
	}
	return domains, nil
}

func normalizeDomain(value string) string {
	domain := strings.ToLower(strings.TrimSpace(value))
	for strings.HasSuffix(domain, ".") {
		domain = strings.TrimSuffix(domain, ".")
	}
	return domain
}

func validateCDNDomain(domain string) error {
	if domain == "" {
		return errors.New("CDN domain is required")
	}
	if net.ParseIP(domain) != nil {
		return errors.New("CDN domain must be a hostname, not an IP address; CDN accelerated domains are hostnames")
	}
	if len(domain) > 253 {
		return errors.New("CDN domain is longer than 253 characters")
	}
	if strings.ContainsAny(domain, " /\\*:@?#[]%") {
		return errors.New("CDN domain must be a bare hostname without a scheme, path, port, wildcard or brackets")
	}

	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return errors.New("CDN domain must contain at least two labels, for example cdn.example.com")
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return errors.New("every label of the CDN domain must be between 1 and 63 characters")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("a label of the CDN domain must not start or end with a hyphen")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return errors.New("CDN domain may contain only ASCII letters, digits, hyphens and dots; use punycode for internationalized names")
		}
	}
	return nil
}

// validateCertificate proves that the certificate and private key form a pair,
// parses the leaf, and checks that it covers every target domain. This runs
// before any provider network call.
func validateCertificate(cert sdk.DeployCertificate, domains []string) (*x509.Certificate, error) {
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
		if !certificateCoversDomain(leaf, domain) {
			return nil, sdk.InvalidConfig(fieldCDNDomain,
				fmt.Sprintf("The certificate does not cover CDN domain entry %d of %d. Add the exact hostname or a matching single-level wildcard to the certificate",
					i+1, len(domains)))
		}
	}
	return leaf, nil
}

// fullChainPEM returns the leaf followed by the intermediates and ends with a
// newline, which is what CDN providers expect in a chain field.
func fullChainPEM(cert sdk.DeployCertificate) string {
	chain := sdk.FullChainPEM(cert)
	if chain != "" && !strings.HasSuffix(chain, "\n") {
		chain += "\n"
	}
	return chain
}

// certificateCoversDomain matches the target against the leaf's DNS SANs:
// exact names and single-label wildcards. CDN targets only accept hostnames,
// so IP SANs are not considered.
func certificateCoversDomain(cert *x509.Certificate, domain string) bool {
	if cert == nil {
		return false
	}
	target := normalizeDomain(domain)
	if target == "" {
		return false
	}

	for _, name := range cert.DNSNames {
		if dnsNameMatches(name, target) {
			return true
		}
	}
	return false
}

func dnsNameMatches(pattern, host string) bool {
	pattern = normalizeDomain(pattern)
	host = normalizeDomain(host)
	if pattern == "" || host == "" {
		return false
	}
	if pattern == host {
		return true
	}
	if !strings.HasPrefix(pattern, "*.") {
		return false
	}

	base := pattern[2:]
	if base == "" || strings.Contains(base, "*") {
		return false
	}
	if !strings.HasSuffix(host, "."+base) {
		return false
	}
	left := strings.TrimSuffix(host, "."+base)
	return left != "" && !strings.Contains(left, ".")
}
