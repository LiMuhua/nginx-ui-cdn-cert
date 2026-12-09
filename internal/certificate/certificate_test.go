package certificate

import (
	"crypto/x509"
	"testing"
)

func TestCoversDomain(t *testing.T) {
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
		if got := CoversDomain(cert, tc.domain); got != tc.want {
			t.Errorf("CoversDomain(%q) = %t, want %t", tc.domain, got, tc.want)
		}
	}
}
