package target

import (
	"fmt"
	"strings"
	"testing"

	"github.com/limuhua/cdn-cert/internal/providertest"
)

func TestParseDomainsSplitsMultipleDomains(t *testing.T) {
	raw := " A.Example.COM.\nB.Example.COM\r\nc.example.com, d.example.com," +
		" e.example.com; f.example.com; g.example.com h.example.com\t" +
		"i.example.com，J.example.com；K.example.com、l.example.com"
	domains, err := ParseDomains(raw)
	if err != nil {
		t.Fatalf("ParseDomains returned %v", err)
	}

	want := []string{
		"a.example.com", "b.example.com", "c.example.com", "d.example.com",
		"e.example.com", "f.example.com", "g.example.com", "h.example.com",
		"i.example.com", "j.example.com", "k.example.com", "l.example.com",
	}
	if len(domains) != len(want) {
		t.Fatalf("got %d domains, want %d", len(domains), len(want))
	}
	for i := range want {
		if domains[i] != want[i] {
			t.Fatalf("domain order or normalization differs at index %d", i)
		}
	}
}

func TestParseDomainsDeduplicates(t *testing.T) {
	domains, err := ParseDomains("b.example.com, A.example.com, b.example.com; a.example.com.")
	if err != nil {
		t.Fatalf("ParseDomains returned %v", err)
	}
	want := []string{"b.example.com", "a.example.com"}
	if len(domains) != len(want) {
		t.Fatalf("got %d domains, want %d", len(domains), len(want))
	}
	for i := range want {
		if domains[i] != want[i] {
			t.Fatalf("domain order or normalization differs at index %d", i)
		}
	}
}

func TestParseDomainsAcceptsExactlyMaxDomains(t *testing.T) {
	names := make([]string, MaxCDNDomains)
	for i := range names {
		names[i] = fmt.Sprintf("d%d.example.com", i)
	}
	domains, err := ParseDomains(strings.Join(names, ","))
	if err != nil {
		t.Fatalf("ParseDomains returned %v for exactly %d domains", err, MaxCDNDomains)
	}
	if len(domains) != MaxCDNDomains {
		t.Fatalf("got %d domains, want %d", len(domains), MaxCDNDomains)
	}
}

func TestParseDomainsRejectsTooManyDomains(t *testing.T) {
	names := make([]string, MaxCDNDomains+1)
	for i := range names {
		names[i] = fmt.Sprintf("d%d.example.com", i)
	}
	_, err := ParseDomains(strings.Join(names, ","))
	providertest.AssertInvalidConfigError(t, err, FieldCDNDomain)
}

func TestParseDomainsEntryErrorDoesNotLeakValue(t *testing.T) {
	const badEntry = "https://secret.example.com"
	_, err := ParseDomains("ok.example.com," + badEntry)
	providertest.AssertInvalidConfigError(t, err, FieldCDNDomain)
	if strings.Contains(err.Error(), badEntry) || strings.Contains(err.Error(), "secret.example.com") {
		t.Fatalf("error message leaked the invalid domain value")
	}
	if !strings.Contains(err.Error(), "entry 2") {
		t.Fatalf("error message does not identify the failing entry")
	}
}

func TestParseDomainsRejectsIPAddresses(t *testing.T) {
	for _, domain := range []string{"203.0.113.10", "2001:DB8::1", "2001:db8::2"} {
		_, err := ParseDomains(domain)
		providertest.AssertInvalidConfigError(t, err, FieldCDNDomain)
	}
}

func TestParseDomainsRejectsBadHostnames(t *testing.T) {
	cases := []string{
		"https://cdn.example.com",
		"cdn.example.com/path",
		"*.example.com",
		"localhost",
		"bad_domain.example.com",
		"-bad.example.com",
		"cdn..example.com",
		"cdn.例子.com",
	}
	for _, domain := range cases {
		t.Run(domain, func(t *testing.T) {
			_, err := ParseDomains(domain)
			providertest.AssertInvalidConfigError(t, err, FieldCDNDomain)
		})
	}
}

func TestDNSNameMatchesOnlyOneWildcardLabel(t *testing.T) {
	if DNSNameMatches("*.example.com", "a.b.example.com") {
		t.Fatal("wildcard matched two labels")
	}
	if DNSNameMatches("*.example.com", "example.com") {
		t.Fatal("wildcard matched the bare base name")
	}
	if DNSNameMatches("*.*.example.com", "a.b.example.com") {
		t.Fatal("a pattern with two wildcards matched")
	}
	if !DNSNameMatches("*.example.com", "cdn.example.com") {
		t.Fatal("wildcard did not match a single label")
	}
}

func TestParseDomainsAllowWildcardsAcceptsValidWildcards(t *testing.T) {
	cases := []struct {
		raw  string
		want []string
	}{
		{
			raw:  " *.Example.COM. ",
			want: []string{"*.example.com"},
		},
		{
			raw:  "*.cdn.example.com",
			want: []string{"*.cdn.example.com"},
		},
		{
			raw:  "cdn.example.com, *.Example.COM",
			want: []string{"cdn.example.com", "*.example.com"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			domains, err := ParseDomainsAllowWildcards(tc.raw)
			if err != nil {
				t.Fatalf("ParseDomainsAllowWildcards returned %v", err)
			}
			if len(domains) != len(tc.want) {
				t.Fatalf("got %d domains, want %d", len(domains), len(tc.want))
			}
			for i := range tc.want {
				if domains[i] != tc.want[i] {
					t.Fatalf("normalized domain differs at index %d", i)
				}
			}
		})
	}
}

func TestParseDomainsAllowWildcardsRejectsBadWildcards(t *testing.T) {
	cases := []string{
		"*",
		"*.*.secret.example.com",
		"a.*.secret.example.com",
		"*.com",
		"*.",
		"**.secret.example.com",
		"*.secret.example.com*",
		"*.secret.example.com/path",
		"*.secret..example.com",
		"*.secret.example.com:443",
		"*.203.0.113.10",
		"*.2001:db8::1",
		"*.例子.example.com",
		"*." + strings.Repeat("a", 70) + ".example.com",
	}
	for _, domain := range cases {
		t.Run(domain, func(t *testing.T) {
			_, err := ParseDomainsAllowWildcards(domain)
			providertest.AssertInvalidConfigError(t, err, FieldCDNDomain)
			if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "例子") {
				t.Fatalf("error message leaked the invalid domain value")
			}
			if !strings.Contains(err.Error(), "wildcard CDN domain") {
				t.Fatalf("error message does not describe a malformed wildcard: %v", err)
			}
		})
	}

	t.Run("overlong wildcard", func(t *testing.T) {
		overlong := "*." + strings.Repeat("a", 260) + ".example.com"
		_, err := ParseDomainsAllowWildcards(overlong)
		providertest.AssertInvalidConfigError(t, err, FieldCDNDomain)
		if strings.Contains(err.Error(), "aaaa") {
			t.Fatalf("error message leaked the invalid domain value")
		}
		if !strings.Contains(err.Error(), "longer than 253 characters") {
			t.Fatalf("error message does not report the length limit: %v", err)
		}
	})
}

func TestParseDomainsAllowWildcardsKeepsNormalizationAndDeduplication(t *testing.T) {
	domains, err := ParseDomainsAllowWildcards("*.B.example.com, *.b.example.com.; A.example.com, a.example.com.")
	if err != nil {
		t.Fatalf("ParseDomainsAllowWildcards returned %v", err)
	}
	want := []string{"*.b.example.com", "a.example.com"}
	if len(domains) != len(want) {
		t.Fatalf("got %d domains, want %d", len(domains), len(want))
	}
	for i := range want {
		if domains[i] != want[i] {
			t.Fatalf("domain order or normalization differs at index %d", i)
		}
	}
}

func TestParseDomainsAllowWildcardsEnforcesMaxEntries(t *testing.T) {
	names := make([]string, MaxCDNDomains)
	for i := range names {
		names[i] = fmt.Sprintf("*.d%d.example.com", i)
	}
	domains, err := ParseDomainsAllowWildcards(strings.Join(names, ","))
	if err != nil {
		t.Fatalf("ParseDomainsAllowWildcards returned %v for exactly %d entries", err, MaxCDNDomains)
	}
	if len(domains) != MaxCDNDomains {
		t.Fatalf("got %d domains, want %d", len(domains), MaxCDNDomains)
	}

	names = append(names, "*.overflow.example.com")
	_, err = ParseDomainsAllowWildcards(strings.Join(names, ","))
	providertest.AssertInvalidConfigError(t, err, FieldCDNDomain)
}

func TestValidateHostnameRejectsNonBareHostnames(t *testing.T) {
	overlong := strings.Repeat("a", 260) + ".example.com"
	cases := []string{
		"",
		"*",
		"*.example.com",
		"a*b.example.com",
		"203.0.113.10",
		"2001:db8::1",
		"cdn.例子.com",
		overlong,
		"cdn.example.com.",
		"cdn.example.com..",
		"https://cdn.example.com",
		"cdn.example.com/path",
		"cdn.example.com:443",
	}
	for _, hostname := range cases {
		t.Run(hostname, func(t *testing.T) {
			err := ValidateHostname(hostname)
			if err == nil {
				t.Fatalf("ValidateHostname accepted a non-bare hostname")
			}
			if hostname != "" && strings.Contains(err.Error(), hostname) {
				t.Fatalf("validation error echoed the value")
			}
		})
	}
}

func TestValidateHostnameAcceptsNormalizedHostnames(t *testing.T) {
	for _, hostname := range []string{
		"cdn.example.com",
		"a.b.example.com",
		"xn--fiqs8s.example.com",
		"cdn-1.example.com",
	} {
		if err := ValidateHostname(hostname); err != nil {
			t.Fatalf("ValidateHostname rejected a valid hostname")
		}
	}
}

func TestParseDomainsRejectsWildcardWithTargetUnsupportedMessage(t *testing.T) {
	_, err := ParseDomains("*.example.com")
	providertest.AssertInvalidConfigError(t, err, FieldCDNDomain)
	if !strings.Contains(err.Error(), "without a scheme, path, port, wildcard or brackets") {
		t.Fatalf("strict parser no longer reports that wildcards are unsupported: %v", err)
	}

	_, err = ParseDomainsAllowWildcards("*")
	providertest.AssertInvalidConfigError(t, err, FieldCDNDomain)
	if !strings.Contains(err.Error(), "wildcard CDN domain must start") {
		t.Fatalf("wildcard parser does not report a malformed wildcard: %v", err)
	}
}

func TestParseDomainsParsesJSONArray(t *testing.T) {
	raw := " \n\t[\" A.Example.COM. \", \"b.example.com\", \"a.example.com.\", " +
		"\"   \", null, \"C.example.com\", \"\"]"
	domains, err := ParseDomains(raw)
	if err != nil {
		t.Fatalf("ParseDomains returned %v for a JSON array", err)
	}
	want := []string{"a.example.com", "b.example.com", "c.example.com"}
	if len(domains) != len(want) {
		t.Fatalf("got %d domains, want %d", len(domains), len(want))
	}
	for i := range want {
		if domains[i] != want[i] {
			t.Fatalf("domain order or normalization differs at index %d", i)
		}
	}
}

func TestParseDomainsJSONArrayTreatsEmptyValuesAsEmptyList(t *testing.T) {
	cases := []string{
		"[]",
		"[\"\"]",
		"[\"   \"]",
		"[null]",
		"[\"\", \"   \", null]",
	}
	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			_, err := ParseDomains(raw)
			providertest.AssertInvalidConfigError(t, err, FieldCDNDomain)
			if !strings.Contains(err.Error(), "at least one CDN domain is required") {
				t.Fatalf("empty JSON array no longer reports the required domain: %v", err)
			}
		})
	}
}

func TestParseDomainsJSONArrayRejectsMalformedInput(t *testing.T) {
	cases := []string{
		"[a.example.com]",
		"[\"a.example.com\"",
		"[\"a.example.com\",]",
		"[\"a.example.com\"] extra",
		"[\"a.example.com\", 1]",
		"[\"a.example.com\", true]",
		"[\"a.example.com\", null, {\"x\": 1}]",
		"[\"a.example.com\", [\"nested\"]]",
	}
	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			_, err := ParseDomains(raw)
			providertest.AssertInvalidConfigError(t, err, FieldCDNDomain)
			if !strings.Contains(err.Error(), "JSON array of strings") {
				t.Fatalf("JSON decoder error does not describe the expected shape: %v", err)
			}
			if strings.Contains(err.Error(), "a.example.com") || strings.Contains(err.Error(), "nested") {
				t.Fatalf("error message leaked an entry value")
			}
		})
	}

	t.Run("invalid UTF-8", func(t *testing.T) {
		raw := "[\"bad\xff.example.com\"]"
		_, err := ParseDomains(raw)
		providertest.AssertInvalidConfigError(t, err, FieldCDNDomain)
		if !strings.Contains(err.Error(), "UTF-8") {
			t.Fatalf("invalid UTF-8 error does not describe the encoding requirement: %v", err)
		}
	})
}

func TestParseDomainsJSONArrayEntryErrorNamesEntryWithoutLeakingValue(t *testing.T) {
	const badEntry = "https://secret.example.com"
	raw := "[\"ok.example.com\", \"" + badEntry + "\"]"
	_, err := ParseDomains(raw)
	providertest.AssertInvalidConfigError(t, err, FieldCDNDomain)
	if strings.Contains(err.Error(), badEntry) || strings.Contains(err.Error(), "secret.example.com") {
		t.Fatalf("error message leaked the invalid domain value")
	}
	if !strings.Contains(err.Error(), "entry 2") {
		t.Fatalf("error message does not identify the failing entry")
	}
}

func TestParseDomainsJSONArrayRejectsIPAddresses(t *testing.T) {
	cases := []string{
		"[\"203.0.113.10\"]",
		"[\"2001:DB8::1\"]",
		"[\"ok.example.com\", \"2001:db8::2\"]",
	}
	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			_, err := ParseDomains(raw)
			providertest.AssertInvalidConfigError(t, err, FieldCDNDomain)
		})
	}
}

func TestParseDomainsJSONArrayDoesNotSplitOnDelimiters(t *testing.T) {
	cases := []string{
		"[\"a.example.com,b.example.com\"]",
		"[\"a.example.com b.example.com\"]",
	}
	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			_, err := ParseDomains(raw)
			providertest.AssertInvalidConfigError(t, err, FieldCDNDomain)
		})
	}
}

func TestParseDomainsJSONArrayEnforcesMaxEntries(t *testing.T) {
	names := make([]string, MaxCDNDomains)
	for i := range names {
		names[i] = fmt.Sprintf("%q", fmt.Sprintf("d%d.example.com", i))
	}
	raw := "[" + strings.Join(names, ",") + "]"
	domains, err := ParseDomains(raw)
	if err != nil {
		t.Fatalf("ParseDomains returned %v for exactly %d domains", err, MaxCDNDomains)
	}
	if len(domains) != MaxCDNDomains {
		t.Fatalf("got %d domains, want %d", len(domains), MaxCDNDomains)
	}

	names = append(names, fmt.Sprintf("%q", "overflow.example.com"))
	_, err = ParseDomains("[" + strings.Join(names, ",") + "]")
	providertest.AssertInvalidConfigError(t, err, FieldCDNDomain)
}

func TestParseDomainsAllowWildcardsParsesJSONArray(t *testing.T) {
	domains, err := ParseDomainsAllowWildcards(
		"[\"*.Example.COM.\", \"cdn.example.com\", \"*.example.com\", \"\"]")
	if err != nil {
		t.Fatalf("ParseDomainsAllowWildcards returned %v for a JSON array", err)
	}
	want := []string{"*.example.com", "cdn.example.com"}
	if len(domains) != len(want) {
		t.Fatalf("got %d domains, want %d", len(domains), len(want))
	}
	for i := range want {
		if domains[i] != want[i] {
			t.Fatalf("domain order or normalization differs at index %d", i)
		}
	}
}

func TestParseDomainsJSONArrayKeepsWildcardRulesPerTarget(t *testing.T) {
	raw := "[\"*.example.com\", \"cdn.example.com\"]"

	domains, err := ParseDomainsAllowWildcards(raw)
	if err != nil {
		t.Fatalf("ParseDomainsAllowWildcards rejected a wildcard JSON array: %v", err)
	}
	if len(domains) != 2 || domains[0] != "*.example.com" {
		t.Fatalf("wildcard order or count differs from the JSON array")
	}

	_, err = ParseDomains(raw)
	providertest.AssertInvalidConfigError(t, err, FieldCDNDomain)
	if !strings.Contains(err.Error(), "without a scheme, path, port, wildcard or brackets") {
		t.Fatalf("strict parser no longer reports that wildcards are unsupported: %v", err)
	}
}

func TestParseDomainsLegacyTextareaStillWorks(t *testing.T) {
	domains, err := ParseDomains(" A.Example.COM. \n b.example.com, a.example.com; c.example.com ")
	if err != nil {
		t.Fatalf("ParseDomains returned %v for a legacy textarea value", err)
	}
	want := []string{"a.example.com", "b.example.com", "c.example.com"}
	if len(domains) != len(want) {
		t.Fatalf("got %d domains, want %d", len(domains), len(want))
	}
	for i := range want {
		if domains[i] != want[i] {
			t.Fatalf("domain order or normalization differs at index %d", i)
		}
	}
}
