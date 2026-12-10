package target

import "strings"

// DNSNameMatches matches a certificate DNS name against a target host:
// exact names and single-label wildcards. It never treats an IP literal as a
// hostname and never lets a wildcard match more than one label.
func DNSNameMatches(pattern, host string) bool {
	return DNSNameMatchesNormalized(NormalizeDomain(pattern), NormalizeDomain(host))
}

// DNSNameMatchesNormalized is DNSNameMatches for pattern and host already
// passed through NormalizeDomain. Callers that match one wildcard entry
// against an entire normalized domain list should use this form so the list
// is not normalized again for every entry.
func DNSNameMatchesNormalized(pattern, host string) bool {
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
