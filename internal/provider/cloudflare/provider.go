// Package cloudflare implements the Cloudflare CDN deploy target with the
// stdlib Cloudflare API client.
package cloudflare

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/cdn-cert/internal/certificate"
	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/target"
)

const (
	// Kind is the target code declared in the plugin manifest.
	Kind = "cloudflare-cdn"
	// Label is the vendor name used in user-visible messages.
	Label = "Cloudflare CDN"

	cloudflareAPIBase      = "https://api.cloudflare.com/client/v4"
	cloudflareEndpointHost = "api.cloudflare.com"

	fieldAPIToken = "api_token"
	fieldZoneID   = "zone_id"

	cloudflareCertPageSize = 50
	cloudflareMaxCertPages = 20
)

// cloudflareConfig is the validated Cloudflare CDN target.
type cloudflareConfig struct {
	APIToken   string
	ZoneID     string
	CDNDomains []string

	// expansion records how wildcard entries were replaced with the zone's
	// proxied DNS hostnames, so a later Push or DryRun can inspect expansion
	// state without echoing any domain. The zero value is inactive.
	expansion provider.Expansion
	// client caches the client created during wildcard expansion so Push and
	// DryRun reuse it instead of building a second HTTP client.
	client *cloudflareClient
}

func (c cloudflareConfig) Domains() []string { return c.CDNDomains }

func parseCloudflareConfig(values map[string]string) (cloudflareConfig, error) {
	cfg := cloudflareConfig{
		APIToken: strings.TrimSpace(values[fieldAPIToken]),
		ZoneID:   strings.TrimSpace(values[fieldZoneID]),
	}
	if cfg.APIToken == "" {
		return cloudflareConfig{}, sdk.InvalidConfig(fieldAPIToken, "API token is required")
	}
	for _, r := range cfg.APIToken {
		if r <= 0x20 || r == 0x7f {
			return cloudflareConfig{}, sdk.InvalidConfig(fieldAPIToken,
				"API token must not contain whitespace or control characters")
		}
	}
	if cfg.ZoneID == "" {
		return cloudflareConfig{}, sdk.InvalidConfig(fieldZoneID, "Zone ID is required")
	}
	if len(cfg.ZoneID) > 64 {
		return cloudflareConfig{}, sdk.InvalidConfig(fieldZoneID, "Zone ID is longer than 64 characters")
	}
	for i := 0; i < len(cfg.ZoneID); i++ {
		c := cfg.ZoneID[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return cloudflareConfig{}, sdk.InvalidConfig(fieldZoneID,
			"Zone ID may contain only letters, digits, hyphens and underscores")
	}

	// Wildcard entries are syntactic only: ExpandConfig lists the zone's
	// proxied DNS records and replaces each wildcard with matching hostnames
	// before deployment.
	domains, err := target.ParseDomainsAllowWildcards(values[target.FieldCDNDomain])
	if err != nil {
		return cloudflareConfig{}, err
	}
	cfg.CDNDomains = domains
	return cfg, nil
}

// cloudflareProvider implements the provider interface with the stdlib
// Cloudflare API client. newDoer is a test seam.
type cloudflareProvider struct {
	newDoer func() provider.HTTPDoer
}

var (
	_ provider.Provider       = (*cloudflareProvider)(nil)
	_ provider.ConfigExpander = (*cloudflareProvider)(nil)
)

// New returns the Cloudflare CDN provider.
func New() provider.Provider {
	return newCloudflareProvider()
}

func newCloudflareProvider() *cloudflareProvider {
	return &cloudflareProvider{newDoer: provider.NewHTTPDoer}
}

func (p *cloudflareProvider) Kind() string  { return Kind }
func (p *cloudflareProvider) Label() string { return Label }

func (p *cloudflareProvider) ParseConfig(values map[string]string) (provider.Config, error) {
	cfg, err := parseCloudflareConfig(values)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func (p *cloudflareProvider) client(cfg cloudflareConfig) *cloudflareClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = provider.NewHTTPDoer
	}
	return newCloudflareClient(cfg.APIToken, newDoer())
}

// clientFor reuses the client created by ExpandConfig when the config was
// expanded, so one wildcard deploy operation owns one HTTP client.
func (p *cloudflareProvider) clientFor(cfg cloudflareConfig) *cloudflareClient {
	if cfg.client != nil {
		return cfg.client
	}
	return p.client(cfg)
}

// ExpandConfig replaces "*.base" entries with the CDN hostnames in this
// Cloudflare zone that match them. Only proxied A, AAAA and CNAME DNS records
// participate because DNS-only records bypass Cloudflare. Exact entries stay in
// place, wildcard matches are sorted lexicographically, and every entry is
// de-duplicated in first-seen order. A config without any wildcard is returned
// unchanged and never calls the DNS API, so a token with only custom
// certificate permissions keeps working.
func (p *cloudflareProvider) ExpandConfig(ctx context.Context, cfg provider.Config) (provider.Config, error) {
	c, ok := cfg.(cloudflareConfig)
	if !ok {
		return nil, sdk.Internal("internal provider configuration mismatch")
	}
	if !provider.HasWildcard(c.CDNDomains) {
		return c, nil
	}

	if ctx.Err() != nil {
		return nil, provider.ErrDeployCanceled
	}
	client := p.client(c)
	list, err := client.listProxiedDNSRecords(ctx, c.ZoneID)
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, provider.ErrDeployCanceled) ||
			errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, provider.ErrDeployCanceled
		}
		// Expansion errors are ordinary errors, never DomainFailure: the
		// expanded list does not exist yet. Domain names are never added here.
		return nil, dnsRecordsFailure(err, c.APIToken)
	}
	if ctx.Err() != nil {
		return nil, provider.ErrDeployCanceled
	}
	// The request id and record count are safe to log; hostnames never are.
	sdk.Infof("cloudflare DNS record list provider=%s domains=%d request_id=%s", Kind, len(list.domains), list.requestID)

	expanded, expansion, err := provider.ExpandWildcardDomains(ctx, c.CDNDomains, list.domains, func(entry, total int) string {
		return fmt.Sprintf("wildcard entry %d of %d matched no CDN domains; only proxied A, AAAA or CNAME DNS records in this Cloudflare zone participate in matching, so add the DNS records and enable proxy in Cloudflare first", entry, total)
	})
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, provider.ErrDeployCanceled
	}

	c.CDNDomains = expanded
	c.expansion = expansion
	c.client = client
	return c, nil
}

func (p *cloudflareProvider) DryRun(ctx context.Context, cfg provider.Config) (provider.Result, error) {
	c, ok := cfg.(cloudflareConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}
	if ctx.Err() != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}

	client := p.clientFor(c)
	certs, requestID, err := client.listCustomCertificates(ctx, c.ZoneID)
	if err != nil {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		return provider.Result{}, cloudflareFailure(err, c.APIToken)
	}
	if ctx.Err() != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}

	result := provider.Result{RequestID: requestID}
	if match := cloudflareMatchCertificate(certs, c.CDNDomains); match != nil {
		result.SSLStatus = match.Status
	} else {
		result.SSLStatus = "no custom certificate"
	}
	return result, nil
}

func (p *cloudflareProvider) Push(ctx context.Context, cfg provider.Config, cert sdk.DeployCertificate) (provider.Result, error) {
	c, ok := cfg.(cloudflareConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}
	if ctx.Err() != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}

	client := p.clientFor(c)
	certs, _, err := client.listCustomCertificates(ctx, c.ZoneID)
	if err != nil {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		return provider.Result{}, cloudflareFailure(err, c.APIToken)
	}
	if ctx.Err() != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}

	// Cloudflare builds the chain itself: upload the leaf only, never the
	// intermediate bundle.
	leafPEM := cert.CertificatePEM
	leafCert, err := cloudflareLeafCertificate(leafPEM)
	if err != nil {
		return provider.Result{}, sdk.Internal("Cloudflare CDN could not use the leaf certificate")
	}

	// PATCH replaces the certificate's host list with the leaf's SANs. Only
	// reuse an existing certificate when its host set is exactly the configured
	// set, or when the new leaf covers every host it currently serves.
	match := cloudflareMatchCertificate(certs, c.CDNDomains)
	patch := match != nil && (cloudflareHostsEqual(match.Hosts, c.CDNDomains) ||
		cloudflareCertificateCoversHosts(leafCert, match.Hosts))

	var requestID string
	if patch {
		requestID, err = client.patchCustomCertificate(ctx, c.ZoneID, match.ID, leafPEM, cert.PrivateKeyPEM)
	} else {
		requestID, err = client.createCustomCertificate(ctx, c.ZoneID, leafPEM, cert.PrivateKeyPEM)
	}
	if err != nil {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		return provider.Result{}, cloudflareFailure(err, c.APIToken)
	}
	if ctx.Err() != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}
	return provider.Result{RequestID: requestID}, nil
}

type cloudflareCertificate struct {
	ID     string   `json:"id"`
	Hosts  []string `json:"hosts"`
	Status string   `json:"status"`
}

func cloudflareMatchCertificate(certs []cloudflareCertificate, domains []string) *cloudflareCertificate {
	for i := range certs {
		covers := true
		for _, domain := range domains {
			matched := false
			for _, host := range certs[i].Hosts {
				if target.DNSNameMatches(host, domain) {
					matched = true
					break
				}
			}
			if !matched {
				covers = false
				break
			}
		}
		if covers {
			return &certs[i]
		}
	}
	return nil
}

// cloudflareHostsEqual reports whether the certificate covers exactly the
// configured domain set. Order and case are ignored.
func cloudflareHostsEqual(hosts, domains []string) bool {
	if len(hosts) != len(domains) {
		return false
	}
	wanted := make(map[string]struct{}, len(domains))
	for _, domain := range domains {
		wanted[target.NormalizeDomain(domain)] = struct{}{}
	}
	for _, host := range hosts {
		normalized := target.NormalizeDomain(host)
		if _, ok := wanted[normalized]; !ok {
			return false
		}
	}
	return true
}

// cloudflareCertificateCoversHosts reports whether the leaf certificate can
// replace a certificate whose hosts include every entry. A PATCH would replace
// that certificate's host coverage with the leaf's SANs, so every existing host
// must be covered before it is safe.
func cloudflareCertificateCoversHosts(leaf *x509.Certificate, hosts []string) bool {
	if leaf == nil {
		return false
	}
	for _, host := range hosts {
		normalized := target.NormalizeDomain(host)
		if normalized == "" {
			continue
		}
		if !certificate.CoversDomain(leaf, normalized) {
			return false
		}
	}
	return true
}

// cloudflareLeafCertificate parses the leaf from a PEM certificate.
func cloudflareLeafCertificate(certPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return nil, errors.New("Cloudflare CDN could not parse the leaf certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}
