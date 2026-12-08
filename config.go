package main

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"
)

const (
	targetKind = "aliyun-cdn"

	fieldAccessKeyID     = "access_key_id"
	fieldAccessKeySecret = "access_key_secret"
	fieldCDNDomain       = "cdn_domain"
	fieldCertRegion      = "cert_region"

	regionDefault         = "cn-hangzhou"
	regionInternational   = "ap-southeast-1"
	endpointDomestic      = "cdn.aliyuncs.com"
	endpointInternational = "cdn.ap-southeast-1.aliyuncs.com"

	maxCDNDomains = 100
)

type config struct {
	AccessKeyID     string
	AccessKeySecret string
	CDNDomains      []string
	CertRegion      string
}

// parseConfig reads the target form values, applies defaults and rejects bad
// input with sdk.InvalidConfig naming the offending field.
func parseConfig(values map[string]string) (config, error) {
	cfg := config{
		AccessKeyID:     strings.TrimSpace(values[fieldAccessKeyID]),
		AccessKeySecret: strings.TrimSpace(values[fieldAccessKeySecret]),
		CDNDomains:      parseCDNDomains(values[fieldCDNDomain]),
		CertRegion:      strings.TrimSpace(values[fieldCertRegion]),
	}

	if cfg.AccessKeyID == "" {
		return config{}, sdk.InvalidConfig(fieldAccessKeyID, "AccessKey ID is required")
	}
	if cfg.AccessKeySecret == "" {
		return config{}, sdk.InvalidConfig(fieldAccessKeySecret, "AccessKey Secret is required")
	}
	if len(cfg.CDNDomains) == 0 {
		return config{}, sdk.InvalidConfig(fieldCDNDomain, "at least one CDN domain is required")
	}
	if len(cfg.CDNDomains) > maxCDNDomains {
		return config{}, sdk.InvalidConfig(fieldCDNDomain,
			fmt.Sprintf("at most %d CDN domains are allowed", maxCDNDomains))
	}

	if cfg.CertRegion == "" {
		cfg.CertRegion = regionDefault
	}
	switch cfg.CertRegion {
	case regionDefault, regionInternational:
	default:
		return config{}, sdk.InvalidConfig(fieldCertRegion,
			"Certificate region must be empty, cn-hangzhou or ap-southeast-1")
	}

	for i, domain := range cfg.CDNDomains {
		if err := validateCDNDomain(domain); err != nil {
			return config{}, sdk.InvalidConfig(fieldCDNDomain,
				fmt.Sprintf("CDN domain entry %d: %s", i+1, err.Error()))
		}
	}

	return cfg, nil
}

// parseCDNDomains splits the textarea value on line breaks, commas,
// semicolons, whitespace and their full-width Chinese counterparts. Domains
// are normalized and de-duplicated while keeping the first-seen order.
func parseCDNDomains(raw string) []string {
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
	return domains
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
		return errors.New("CDN domain must be a hostname, not an IP address; Aliyun CDN accelerated domains are hostnames")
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

func endpointForRegion(region string) string {
	if region == regionInternational {
		return endpointInternational
	}
	return endpointDomestic
}

// certificateCoversDomain matches the target against the leaf's DNS SANs:
// exact names and single-label wildcards. The CDN target only accepts
// hostnames, so IP SANs are not considered.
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
