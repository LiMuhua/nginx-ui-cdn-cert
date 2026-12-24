// Package tencent implements the Tencent Cloud CDN deploy target with the
// stdlib TC3-HMAC-SHA256 client.
package tencent

import (
	"context"
	"fmt"
	"sort"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/cdn-cert/internal/certificate"
	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/target"
)

const (
	// Kind is the target code declared in the plugin manifest.
	Kind = "tencent-cdn"
	// Label is the vendor name used in user-visible messages.
	Label = "Tencent Cloud CDN"

	tencentEndpoint       = "https://cdn.tencentcloudapi.com/"
	tencentEndpointHost   = "cdn.tencentcloudapi.com"
	tencentAPIVersion     = "2018-06-06"
	tencentSignatureScope = "cdn"

	fieldTencentSecretID  = "secret_id"
	fieldTencentSecretKey = "secret_key"
)

// tencentConfig is the validated Tencent Cloud CDN target.
type tencentConfig struct {
	SecretID   string
	SecretKey  string
	CDNDomains []string

	// origins is parallel to CDNDomains after wildcard expansion. It records
	// the one-based original config entry that produced each domain, so a
	// later Push or DryRun failure can name the wildcard without echoing the
	// domain. It is nil before expansion.
	origins []domainOrigin
	// originTotal is the number of config entries before expansion.
	originTotal int
	// client caches the list client created during expansion so Push and
	// DryRun for a wildcard config reuse it instead of building a second one.
	client *tencentClient
}

// domainOrigin identifies the original config entry behind an expanded domain.
type domainOrigin struct {
	entry    int
	wildcard bool
}

func (c tencentConfig) Domains() []string { return c.CDNDomains }

// originFor returns the recorded origin for the expanded domain at index.
func (c tencentConfig) originFor(index int) (domainOrigin, bool) {
	if index < 0 || index >= len(c.origins) {
		return domainOrigin{}, false
	}
	return c.origins[index], true
}

func parseTencentConfig(values map[string]string) (tencentConfig, error) {
	cfg := tencentConfig{
		SecretID:  strings.TrimSpace(values[fieldTencentSecretID]),
		SecretKey: strings.TrimSpace(values[fieldTencentSecretKey]),
	}
	if cfg.SecretID == "" {
		return tencentConfig{}, sdk.InvalidConfig(fieldTencentSecretID, "SecretId is required")
	}
	if cfg.SecretKey == "" {
		return tencentConfig{}, sdk.InvalidConfig(fieldTencentSecretKey, "SecretKey is required")
	}

	// Wildcard entries are syntactic only: ExpandConfig lists the account's
	// CDN domains with DescribeDomains and replaces each wildcard with the
	// matching online domains before deployment.
	domains, err := target.ParseDomainsAllowWildcards(values[target.FieldCDNDomain])
	if err != nil {
		return tencentConfig{}, err
	}
	cfg.CDNDomains = domains
	return cfg, nil
}

// tencentProvider implements the provider interface with the stdlib
// TC3-HMAC-SHA256 client. newDoer is a test seam; production uses a fresh
// HTTP client per deploy operation.
type tencentProvider struct {
	newDoer func() provider.HTTPDoer
}

var (
	_ provider.Provider       = (*tencentProvider)(nil)
	_ provider.ConfigExpander = (*tencentProvider)(nil)
)

// New returns the Tencent Cloud CDN provider.
func New() provider.Provider {
	return newTencentProvider()
}

func newTencentProvider() *tencentProvider {
	return &tencentProvider{newDoer: provider.NewHTTPDoer}
}

func (p *tencentProvider) Kind() string  { return Kind }
func (p *tencentProvider) Label() string { return Label }

func (p *tencentProvider) ParseConfig(values map[string]string) (provider.Config, error) {
	cfg, err := parseTencentConfig(values)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func (p *tencentProvider) newClient(cfg tencentConfig) *tencentClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = provider.NewHTTPDoer
	}
	return newTencentClient(cfg.SecretID, cfg.SecretKey, newDoer())
}

// clientFor reuses the client created by ExpandConfig when the config was
// expanded, so one wildcard deploy operation owns one HTTP client.
func (p *tencentProvider) clientFor(cfg tencentConfig) *tencentClient {
	if cfg.client != nil {
		return cfg.client
	}
	return p.newClient(cfg)
}

// ExpandConfig replaces "*.base" entries with the account's actual online CDN
// domains that match them. Exact entries stay in place, wildcard matches are
// sorted lexicographically, and every entry is de-duplicated in first-seen
// order. A config without any wildcard is returned unchanged and never calls
// DescribeDomains, so a credential with only certificate permissions keeps
// working.
func (p *tencentProvider) ExpandConfig(ctx context.Context, cfg provider.Config) (provider.Config, error) {
	c, ok := cfg.(tencentConfig)
	if !ok {
		return nil, sdk.Internal("internal provider configuration mismatch")
	}

	hasWildcard := false
	for _, domain := range c.CDNDomains {
		if strings.Contains(domain, "*") {
			hasWildcard = true
			break
		}
	}
	if !hasWildcard {
		return c, nil
	}

	if ctx.Err() != nil {
		return nil, provider.ErrDeployCanceled
	}
	client := p.newClient(c)
	list, err := client.describeDomains(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, provider.ErrDeployCanceled
		}
		return nil, describeDomainsFailure(err)
	}
	if ctx.Err() != nil {
		return nil, provider.ErrDeployCanceled
	}
	// The listed domains are already normalized, validated and unique, so the
	// match loops below only compare them. The request id and online domain
	// count are safe to log; the domain names never are.
	sdk.Infof("tencent domain list provider=%s domains=%d request_id=%s", Kind, len(list.domains), list.requestID)

	entryTotal := len(c.CDNDomains)
	expanded := make([]string, 0, entryTotal)
	origins := make([]domainOrigin, 0, entryTotal)
	seen := make(map[string]struct{}, entryTotal)
	add := func(domain string, origin domainOrigin) {
		if _, ok := seen[domain]; ok {
			return
		}
		seen[domain] = struct{}{}
		expanded = append(expanded, domain)
		origins = append(origins, origin)
	}

	for i, entry := range c.CDNDomains {
		if ctx.Err() != nil {
			return nil, provider.ErrDeployCanceled
		}
		origin := domainOrigin{entry: i + 1}
		if !strings.HasPrefix(entry, "*.") {
			add(entry, origin)
			continue
		}
		origin.wildcard = true

		// matches grows only with the domains this wildcard actually matches,
		// not with the account list size.
		var matches []string
		for j, actual := range list.domains {
			// The account list can be large; check the deadline periodically
			// instead of only between wildcard entries.
			if j%256 == 0 && ctx.Err() != nil {
				return nil, provider.ErrDeployCanceled
			}
			if target.DNSNameMatchesNormalized(entry, actual) {
				matches = append(matches, actual)
			}
		}
		sort.Strings(matches)
		if len(matches) == 0 {
			return nil, sdk.InvalidConfig(target.FieldCDNDomain,
				fmt.Sprintf("wildcard entry %d of %d matched no CDN domains in this account; only online CDN domains participate in matching, and domains that are offline, under review, rejected, or processing must be fixed in the Tencent Cloud CDN console first", i+1, entryTotal))
		}
		for _, match := range matches {
			add(match, origin)
		}
	}

	// Count every expanded entry, including exact entries, before failing so
	// the message reports the actual matched count instead of the first value
	// that crossed the limit.
	if len(expanded) > target.MaxCDNDomains {
		return nil, sdk.InvalidConfig(target.FieldCDNDomain,
			fmt.Sprintf("wildcard expansion produced %d CDN domains, but at most %d are allowed", len(expanded), target.MaxCDNDomains))
	}

	c.CDNDomains = expanded
	c.origins = origins
	c.originTotal = entryTotal
	c.client = client
	return c, nil
}

// tencentDomainFailure wraps a mapped cdn_domain error for entry index. After
// wildcard expansion, the original config entry is appended to the message: a
// wildcard source for an expanded match, or the exact config entry whose
// expanded position shifted. The domain value itself is never included.
func tencentDomainFailure(c tencentConfig, index int, mapped error) *provider.DomainFailure {
	if origin, ok := c.originFor(index); ok {
		mapped = annotateTencentDomainOrigin(mapped, origin, c.originTotal)
	}
	return &provider.DomainFailure{
		Entry:    index + 1,
		Expanded: len(c.origins) > 0,
		Err:      mapped,
	}
}

func (p *tencentProvider) DryRun(ctx context.Context, cfg provider.Config) (provider.Result, error) {
	c, ok := cfg.(tencentConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.clientFor(c)
	var result provider.Result
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		detail, err := client.describeDomainsConfig(ctx, domain)
		if err != nil {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			failure, annotate := tencentFailure(err, c.SecretID)
			if annotate {
				return provider.Result{}, tencentDomainFailure(c, i, failure)
			}
			return provider.Result{}, failure
		}
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		match, found := detail.find(domain)
		if !found {
			return provider.Result{}, tencentDomainFailure(c, i, tencentMissingDomainFailure())
		}
		if i == 0 {
			result.RequestID = detail.requestID
			result.SSLStatus = tencentHTTPSStatus(match.https)
		}
	}
	return result, nil
}

func (p *tencentProvider) Push(ctx context.Context, cfg provider.Config, cert sdk.DeployCertificate) (provider.Result, error) {
	c, ok := cfg.(tencentConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.clientFor(c)
	chain := certificate.FullChainPEM(cert)
	var result provider.Result
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		// Read the live HTTPS block first so every settable attribute
		// (HTTP/2, TLS versions, ...) survives the certificate update.
		detail, err := client.describeDomainsConfig(ctx, domain)
		if err != nil {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			failure, annotate := tencentFailure(err, c.SecretID)
			if annotate {
				return provider.Result{}, tencentDomainFailure(c, i, failure)
			}
			return provider.Result{}, failure
		}
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		match, found := detail.find(domain)
		if !found {
			return provider.Result{}, tencentDomainFailure(c, i, tencentMissingDomainFailure())
		}

		https, err := tencentHTTPSForUpdate(match.https, match.advance, chain, cert.PrivateKeyPEM)
		if err != nil {
			return provider.Result{}, sdk.Internal("Tencent Cloud CDN returned an HTTPS configuration that could not be updated")
		}

		requestID, err := client.updateDomainConfig(ctx, domain, https)
		if err != nil {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			failure, annotate := tencentFailure(err, c.SecretID)
			if annotate {
				return provider.Result{}, tencentDomainFailure(c, i, failure)
			}
			return provider.Result{}, failure
		}
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		if i == 0 {
			result.RequestID = requestID
		}
	}
	return result, nil
}
