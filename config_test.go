package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"strings"
	"testing"

	"github.com/nginxui/plugin-sdk-go/protocol"
)

func TestParseConfigDefaultsAndNormalizes(t *testing.T) {
	cfg, err := parseConfig(map[string]string{
		fieldAccessKeyID:     "  LTAI-test-id  ",
		fieldAccessKeySecret: "  test-secret  ",
		fieldCDNDomain:       "  CDN.Example.COM.  ",
	})
	if err != nil {
		t.Fatalf("parseConfig returned %v", err)
	}

	if cfg.AccessKeyID != "LTAI-test-id" {
		t.Fatalf("AccessKeyID has unexpected length %d", len(cfg.AccessKeyID))
	}
	if cfg.AccessKeySecret != "test-secret" {
		t.Fatalf("AccessKeySecret has unexpected length %d", len(cfg.AccessKeySecret))
	}
	if len(cfg.CDNDomains) != 1 || cfg.CDNDomains[0] != "cdn.example.com" {
		t.Fatalf("CDNDomains was not normalized to the expected single value")
	}
	if cfg.CertRegion != regionDefault {
		t.Fatalf("CertRegion was not the default value")
	}
}

func TestParseConfigSplitsMultipleDomains(t *testing.T) {
	raw := " A.Example.COM.\nB.Example.COM\r\nc.example.com, d.example.com," +
		" e.example.com; f.example.com; g.example.com h.example.com\t" +
		"i.example.com，J.example.com；K.example.com、l.example.com"
	cfg, err := parseConfig(map[string]string{
		fieldAccessKeyID:     "LTAI-test-id",
		fieldAccessKeySecret: "test-secret",
		fieldCDNDomain:       raw,
	})
	if err != nil {
		t.Fatalf("parseConfig returned %v", err)
	}

	want := []string{
		"a.example.com", "b.example.com", "c.example.com", "d.example.com",
		"e.example.com", "f.example.com", "g.example.com", "h.example.com",
		"i.example.com", "j.example.com", "k.example.com", "l.example.com",
	}
	if len(cfg.CDNDomains) != len(want) {
		t.Fatalf("got %d domains, want %d", len(cfg.CDNDomains), len(want))
	}
	for i := range want {
		if cfg.CDNDomains[i] != want[i] {
			t.Fatalf("domain order or normalization differs at index %d", i)
		}
	}
}

func TestParseConfigDeduplicatesDomains(t *testing.T) {
	cfg, err := parseConfig(map[string]string{
		fieldAccessKeyID:     "LTAI-test-id",
		fieldAccessKeySecret: "test-secret",
		fieldCDNDomain:       "b.example.com, A.example.com, b.example.com; a.example.com.",
	})
	if err != nil {
		t.Fatalf("parseConfig returned %v", err)
	}
	want := []string{"b.example.com", "a.example.com"}
	if len(cfg.CDNDomains) != len(want) {
		t.Fatalf("got %d domains, want %d", len(cfg.CDNDomains), len(want))
	}
	for i := range want {
		if cfg.CDNDomains[i] != want[i] {
			t.Fatalf("domain order or normalization differs at index %d", i)
		}
	}
}

func TestParseConfigAcceptsExactlyMaxDomains(t *testing.T) {
	names := make([]string, maxCDNDomains)
	for i := range names {
		names[i] = fmt.Sprintf("d%d.example.com", i)
	}
	cfg, err := parseConfig(map[string]string{
		fieldAccessKeyID:     "LTAI-test-id",
		fieldAccessKeySecret: "test-secret",
		fieldCDNDomain:       strings.Join(names, ","),
	})
	if err != nil {
		t.Fatalf("parseConfig returned %v for exactly %d domains", err, maxCDNDomains)
	}
	if len(cfg.CDNDomains) != maxCDNDomains {
		t.Fatalf("got %d domains, want %d", len(cfg.CDNDomains), maxCDNDomains)
	}
}

func TestParseConfigRejectsTooManyDomains(t *testing.T) {
	names := make([]string, maxCDNDomains+1)
	for i := range names {
		names[i] = fmt.Sprintf("d%d.example.com", i)
	}
	_, err := parseConfig(map[string]string{
		fieldAccessKeyID:     "LTAI-test-id",
		fieldAccessKeySecret: "test-secret",
		fieldCDNDomain:       strings.Join(names, ","),
	})
	assertInvalidConfigError(t, err, fieldCDNDomain)
}

func TestParseConfigDomainEntryErrorDoesNotLeakValue(t *testing.T) {
	const badEntry = "https://secret.example.com"
	_, err := parseConfig(map[string]string{
		fieldAccessKeyID:     "LTAI-test-id",
		fieldAccessKeySecret: "test-secret",
		fieldCDNDomain:       "ok.example.com," + badEntry,
	})
	assertInvalidConfigError(t, err, fieldCDNDomain)
	if strings.Contains(err.Error(), badEntry) || strings.Contains(err.Error(), "secret.example.com") {
		t.Fatalf("error message leaked the invalid domain value")
	}
	if !strings.Contains(err.Error(), "entry 2") {
		t.Fatalf("error message does not identify the failing entry")
	}
}

func TestParseConfigKeepsExplicitRegion(t *testing.T) {
	cfg, err := parseConfig(map[string]string{
		fieldAccessKeyID:     "LTAI-test-id",
		fieldAccessKeySecret: "test-secret",
		fieldCDNDomain:       "cdn.example.com",
		fieldCertRegion:      regionInternational,
	})
	if err != nil {
		t.Fatalf("parseConfig returned %v", err)
	}
	if cfg.CertRegion != regionInternational {
		t.Fatalf("CertRegion was not the explicit value")
	}
}

func TestParseConfigRejectsIPAddresses(t *testing.T) {
	for _, domain := range []string{"203.0.113.10", "2001:DB8::1", "2001:db8::2"} {
		_, err := parseConfig(map[string]string{
			fieldAccessKeyID:     "LTAI-test-id",
			fieldAccessKeySecret: "test-secret",
			fieldCDNDomain:       domain,
		})
		assertInvalidConfigError(t, err, fieldCDNDomain)
	}
}

func TestParseConfigRejectsBadFields(t *testing.T) {
	cases := []struct {
		name   string
		values map[string]string
		field  string
	}{
		{
			name: "missing access key id",
			values: map[string]string{
				fieldAccessKeySecret: "test-secret",
				fieldCDNDomain:       "cdn.example.com",
			},
			field: fieldAccessKeyID,
		},
		{
			name: "missing access key secret",
			values: map[string]string{
				fieldAccessKeyID: "LTAI-test-id",
				fieldCDNDomain:   "cdn.example.com",
			},
			field: fieldAccessKeySecret,
		},
		{
			name: "missing domain",
			values: map[string]string{
				fieldAccessKeyID:     "LTAI-test-id",
				fieldAccessKeySecret: "test-secret",
			},
			field: fieldCDNDomain,
		},
		{
			name: "bad region",
			values: map[string]string{
				fieldAccessKeyID:     "LTAI-test-id",
				fieldAccessKeySecret: "test-secret",
				fieldCDNDomain:       "cdn.example.com",
				fieldCertRegion:      "us-west-1",
			},
			field: fieldCertRegion,
		},
		{
			name: "domain with scheme",
			values: map[string]string{
				fieldAccessKeyID:     "LTAI-test-id",
				fieldAccessKeySecret: "test-secret",
				fieldCDNDomain:       "https://cdn.example.com",
			},
			field: fieldCDNDomain,
		},
		{
			name: "domain with path",
			values: map[string]string{
				fieldAccessKeyID:     "LTAI-test-id",
				fieldAccessKeySecret: "test-secret",
				fieldCDNDomain:       "cdn.example.com/path",
			},
			field: fieldCDNDomain,
		},
		{
			name: "wildcard domain",
			values: map[string]string{
				fieldAccessKeyID:     "LTAI-test-id",
				fieldAccessKeySecret: "test-secret",
				fieldCDNDomain:       "*.example.com",
			},
			field: fieldCDNDomain,
		},
		{
			name: "single label",
			values: map[string]string{
				fieldAccessKeyID:     "LTAI-test-id",
				fieldAccessKeySecret: "test-secret",
				fieldCDNDomain:       "localhost",
			},
			field: fieldCDNDomain,
		},
		{
			name: "underscore",
			values: map[string]string{
				fieldAccessKeyID:     "LTAI-test-id",
				fieldAccessKeySecret: "test-secret",
				fieldCDNDomain:       "bad_domain.example.com",
			},
			field: fieldCDNDomain,
		},
		{
			name: "leading hyphen",
			values: map[string]string{
				fieldAccessKeyID:     "LTAI-test-id",
				fieldAccessKeySecret: "test-secret",
				fieldCDNDomain:       "-bad.example.com",
			},
			field: fieldCDNDomain,
		},
		{
			name: "empty label",
			values: map[string]string{
				fieldAccessKeyID:     "LTAI-test-id",
				fieldAccessKeySecret: "test-secret",
				fieldCDNDomain:       "cdn..example.com",
			},
			field: fieldCDNDomain,
		},
		{
			name: "non ascii hostname",
			values: map[string]string{
				fieldAccessKeyID:     "LTAI-test-id",
				fieldAccessKeySecret: "test-secret",
				fieldCDNDomain:       "cdn.例子.com",
			},
			field: fieldCDNDomain,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseConfig(tc.values)
			assertInvalidConfigError(t, err, tc.field)
		})
	}
}

func TestValidateChecksConfigWithoutNetwork(t *testing.T) {
	fake := &fakeCDN{}
	handler := handlerWith(fake)
	if err := handler.Validate(context.Background(), targetKind, validConfigValues()); err != nil {
		t.Fatalf("Validate returned %v", err)
	}

	err := handler.Validate(context.Background(), targetKind, map[string]string{})
	assertInvalidConfigError(t, err, fieldAccessKeyID)

	err = handler.Validate(context.Background(), "some-other-kind", validConfigValues())
	assertRPCErrorCode(t, err, protocol.CodeInvalidParams)

	if len(fake.calls) != 0 {
		t.Fatalf("Validate contacted the provider %d times", len(fake.calls))
	}
}

func TestEndpointForRegion(t *testing.T) {
	if got := endpointForRegion(regionDefault); got != endpointDomestic {
		t.Fatalf("endpoint for %q = %q", regionDefault, got)
	}
	if got := endpointForRegion(regionInternational); got != endpointInternational {
		t.Fatalf("endpoint for %q = %q", regionInternational, got)
	}
	if got := endpointForRegion(""); got != endpointDomestic {
		t.Fatalf("endpoint for empty region = %q", got)
	}
}

func TestAliyunClientHonorsCanceledContext(t *testing.T) {
	fake := &fakeCDN{}
	client := newAliyunClient("test-id", "test-secret", regionDefault, fake)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := client.describeCdnDomainDetail(ctx, "cdn.example.com"); err == nil {
		t.Fatalf("describeCdnDomainDetail returned no error for a canceled context")
	}
	if _, err := client.setCdnDomainSSLCertificate(ctx, "cdn.example.com", "certificate", "private-key"); err == nil {
		t.Fatalf("setCdnDomainSSLCertificate returned no error for a canceled context")
	}
	if len(fake.calls) != 0 {
		t.Fatalf("the fake transport received %d requests for a canceled context", len(fake.calls))
	}
}

func TestCertificateCoversDomain(t *testing.T) {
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
		if got := certificateCoversDomain(cert, tc.domain); got != tc.want {
			t.Errorf("certificateCoversDomain(%q) = %t, want %t", tc.domain, got, tc.want)
		}
	}
}

func TestDNSNameMatchesOnlyOneWildcardLabel(t *testing.T) {
	if dnsNameMatches("*.example.com", "a.b.example.com") {
		t.Fatal("wildcard matched two labels")
	}
	if dnsNameMatches("*.example.com", "example.com") {
		t.Fatal("wildcard matched the bare base name")
	}
	if dnsNameMatches("*.*.example.com", "a.b.example.com") {
		t.Fatal("a pattern with two wildcards matched")
	}
	if !dnsNameMatches("*.example.com", "cdn.example.com") {
		t.Fatal("wildcard did not match a single label")
	}
}
