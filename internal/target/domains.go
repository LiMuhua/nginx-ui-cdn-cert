// Package target parses and validates CDN deploy target fields. It imports
// only the plugin SDK.
package target

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"unicode/utf8"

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

// MissingDomainsError reports that the CDN domain field carries no entries.
// It wraps the InvalidConfig wire error, so callers that do not localize keep
// the English detail and the cdn_domain field, while the deploy handler can
// render the detail in the request locale.
type MissingDomainsError struct{ err error }

func newMissingDomainsError() *MissingDomainsError {
	return &MissingDomainsError{
		err: sdk.InvalidConfig(FieldCDNDomain, "at least one CDN domain is required"),
	}
}

// Error returns the English fallback detail.
func (e *MissingDomainsError) Error() string { return e.err.Error() }

// Unwrap exposes the InvalidConfig wire error to errors.As.
func (e *MissingDomainsError) Unwrap() error { return e.err }

// ParseDomains accepts either a JSON array of strings produced by the host
// list control or a legacy textarea value split on line breaks, English/Chinese
// commas, semicolons, ideographic commas, spaces and tabs. Domains are
// normalized, de-duplicated in first-seen order, and validated as a 1-100
// entry hostname list. Errors name the entry and total but never echo the
// value. Wildcards are rejected; wildcard-supporting providers use
// ParseDomainsAllowWildcards and expand them during ExpandConfig.
func ParseDomains(raw string) ([]string, error) {
	return parseDomains(raw, false)
}

// ParseDomainsAllowWildcards behaves like ParseDomains but additionally
// accepts "*.base" entries. Only the whole first label may be "*", and the
// base must pass the plain bare-hostname rules with at least two labels. The
// wildcard is syntactic only; a provider must expand it to real hostnames
// before deploying.
func ParseDomainsAllowWildcards(raw string) ([]string, error) {
	return parseDomains(raw, true)
}

func parseDomains(raw string, allowWildcards bool) ([]string, error) {
	var parts []string
	if strings.HasPrefix(strings.TrimSpace(raw), "[") {
		var err error
		parts, err = parseJSONDomainArray(raw)
		if err != nil {
			return nil, err
		}
	} else {
		parts = strings.FieldsFunc(raw, func(r rune) bool {
			switch r {
			case '\n', '\r', ',', ';', ' ', '\t', '，', '；', '、':
				return true
			}
			return false
		})
	}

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
		return nil, newMissingDomainsError()
	}
	if len(domains) > MaxCDNDomains {
		return nil, sdk.InvalidConfig(FieldCDNDomain,
			fmt.Sprintf("at most %d CDN domains are allowed", MaxCDNDomains))
	}
	for i, domain := range domains {
		var err error
		if allowWildcards {
			err = validateCDNDomainAllowWildcards(domain)
		} else {
			err = validateCDNDomain(domain)
		}
		if err != nil {
			return nil, sdk.InvalidConfig(FieldCDNDomain,
				fmt.Sprintf("CDN domain entry %d of %d: %s", i+1, len(domains), err.Error()))
		}
	}
	return domains, nil
}

// parseJSONDomainArray decodes the host list control value into raw entries.
// It rejects invalid UTF-8, malformed JSON and non-string elements, and never
// includes the rejected value or the decoder detail in the error.
func parseJSONDomainArray(raw string) ([]string, error) {
	if !utf8.ValidString(raw) {
		return nil, sdk.InvalidConfig(FieldCDNDomain,
			"CDN domain list must be a valid UTF-8 JSON array of strings")
	}
	var values []string
	if err := json.Unmarshal([]byte(raw), &values); err != nil {
		return nil, sdk.InvalidConfig(FieldCDNDomain,
			"CDN domain list must be a JSON array of strings")
	}
	return values, nil
}

// validateCDNDomainAllowWildcards accepts exactly "*.base" wildcards and
// delegates everything else to the strict hostname validator. Error text
// distinguishes a malformed wildcard from an unsupported plain wildcard.
func validateCDNDomainAllowWildcards(domain string) error {
	if !strings.Contains(domain, "*") {
		return validateCDNDomain(domain)
	}
	if len(domain) > 253 {
		return errors.New("CDN domain is longer than 253 characters")
	}
	if !strings.HasPrefix(domain, "*.") {
		return errors.New("wildcard CDN domain must start with \"*.\"; the wildcard must be the entire first label")
	}
	base := domain[2:]
	if base == "" || strings.Contains(base, "*") {
		return errors.New("wildcard CDN domain must have exactly one wildcard, written as *.example.com")
	}
	if err := validateCDNDomain(base); err != nil {
		return fmt.Errorf("wildcard CDN domain base is invalid: %s", err.Error())
	}
	return nil
}

// NormalizeDomain lowercases a hostname and removes trailing dots.
func NormalizeDomain(value string) string {
	domain := strings.ToLower(strings.TrimSpace(value))
	for strings.HasSuffix(domain, ".") {
		domain = strings.TrimSuffix(domain, ".")
	}
	return domain
}

// ValidateHostname validates one bare hostname with the same strict rules as
// the CDN domain form field, but it never accepts a wildcard. Callers that
// validate remote domain lists must normalize the value first (NormalizeDomain)
// and must not expose the returned error text, which is intended for local
// diagnostics only.
func ValidateHostname(hostname string) error {
	return validateCDNDomain(hostname)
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
