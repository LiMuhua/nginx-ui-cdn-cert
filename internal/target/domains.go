// Package target parses and validates CDN deploy target fields. It imports
// only the plugin SDK.
package target

import (
	"errors"
	"fmt"
	"net"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"
)

const (
	// FieldAccessKeyID is the shared AccessKey ID form field.
	FieldAccessKeyID = "access_key_id"
	// FieldAccessKeySecret is the shared AccessKey Secret form field.
	FieldAccessKeySecret = "access_key_secret"
	// FieldCDNDomain is the shared multi-line CDN domain field.
	FieldCDNDomain = "cdn_domain"

	// MaxCDNDomains is the maximum accepted CDN domain entries per target.
	MaxCDNDomains = 100
)

// ParseDomains splits a target's line breaks, English/Chinese commas,
// semicolons, ideographic commas, spaces and tabs. Domains are normalized,
// de-duplicated in first-seen order, and validated as a 1-100 entry hostname
// list. Errors name the entry and total but never echo the value.
func ParseDomains(raw string) ([]string, error) {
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
		domain := NormalizeDomain(part)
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
		return nil, sdk.InvalidConfig(FieldCDNDomain, "at least one CDN domain is required")
	}
	if len(domains) > MaxCDNDomains {
		return nil, sdk.InvalidConfig(FieldCDNDomain,
			fmt.Sprintf("at most %d CDN domains are allowed", MaxCDNDomains))
	}
	for i, domain := range domains {
		if err := validateCDNDomain(domain); err != nil {
			return nil, sdk.InvalidConfig(FieldCDNDomain,
				fmt.Sprintf("CDN domain entry %d of %d: %s", i+1, len(domains), err.Error()))
		}
	}
	return domains, nil
}

// NormalizeDomain lowercases a hostname and removes trailing dots.
func NormalizeDomain(value string) string {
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
