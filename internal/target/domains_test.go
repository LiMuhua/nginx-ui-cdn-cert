package target

import (
	"fmt"
	"strings"
	"testing"

	"github.com/limuhua/aliyun-cdn-cert/internal/providertest"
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
