// Package aliyun implements the Aliyun CDN deploy target with the stdlib RPC
// client.
package aliyun

import (
	"context"
	"fmt"
	"sort"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/aliyun-cdn-cert/internal/certificate"
	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
	"github.com/limuhua/aliyun-cdn-cert/internal/target"
)

const (
	// Kind is the target code declared in the plugin manifest.
	Kind = "aliyun-cdn"
	// Label is the vendor name used in user-visible messages.
	Label = "Aliyun CDN"

	fieldCertRegion = "cert_region"

	regionDefault         = "cn-hangzhou"
	regionInternational   = "ap-southeast-1"
	endpointDomestic      = "cdn.aliyuncs.com"
	endpointInternational = "cdn.ap-southeast-1.aliyuncs.com"
)

// aliyunConfig is the validated Aliyun CDN target.
type aliyunConfig struct {
	AccessKeyID     string
	AccessKeySecret string
	CDNDomains      []string
	CertRegion      string

	// origins is parallel to CDNDomains after wildcard expansion. It records
	// the one-based original config entry that produced each domain, so a
	// later Push or DryRun failure can name the wildcard without echoing the
	// domain. It is nil before expansion.
	origins []domainOrigin
	// originTotal is the number of config entries before expansion.
	originTotal int
	// client caches the list client created during expansion so Push and
	// DryRun for a wildcard config reuse it instead of building a second one.
	client *aliyunClient
}

// domainOrigin identifies the original config entry behind an expanded domain.
type domainOrigin struct {
	entry    int
	wildcard bool
}

func (c aliyunConfig) Domains() []string { return c.CDNDomains }

// originFor returns the recorded origin for the expanded domain at index.
func (c aliyunConfig) originFor(index int) (domainOrigin, bool) {
	if index < 0 || index >= len(c.origins) {
		return domainOrigin{}, false
	}
	return c.origins[index], true
}

// aliyunProvider implements the provider interface with the stdlib Aliyun RPC
// client. newDoer is a test seam; production uses a fresh HTTP client per
// deploy operation.
type aliyunProvider struct {
	newDoer func() provider.HTTPDoer
}

var (
	_ provider.Provider       = (*aliyunProvider)(nil)
	_ provider.ConfigExpander = (*aliyunProvider)(nil)
)

// New returns the Aliyun CDN provider.
func New() provider.Provider {
	return newAliyunProvider()
}

func newAliyunProvider() *aliyunProvider {
	return &aliyunProvider{newDoer: provider.NewHTTPDoer}
}

func (p *aliyunProvider) Kind() string  { return Kind }
func (p *aliyunProvider) Label() string { return Label }

func (p *aliyunProvider) ParseConfig(values map[string]string) (provider.Config, error) {
	cfg, err := parseConfig(values)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

// parseConfig reads the Aliyun target form values, applies defaults, and
// rejects bad input with sdk.InvalidConfig naming the offending field.
func parseConfig(values map[string]string) (aliyunConfig, error) {
	cfg := aliyunConfig{
		AccessKeyID:     strings.TrimSpace(values[target.FieldAccessKeyID]),
		AccessKeySecret: strings.TrimSpace(values[target.FieldAccessKeySecret]),
		CertRegion:      strings.TrimSpace(values[fieldCertRegion]),
	}

	if cfg.AccessKeyID == "" {
		return aliyunConfig{}, sdk.InvalidConfig(target.FieldAccessKeyID, "AccessKey ID is required")
	}
	if cfg.AccessKeySecret == "" {
		return aliyunConfig{}, sdk.InvalidConfig(target.FieldAccessKeySecret, "AccessKey Secret is required")
	}

	domains, err := target.ParseDomainsAllowWildcards(values[target.FieldCDNDomain])
	if err != nil {
		return aliyunConfig{}, err
	}
	cfg.CDNDomains = domains

	if cfg.CertRegion == "" {
		cfg.CertRegion = regionDefault
	}
	switch cfg.CertRegion {
	case regionDefault, regionInternational:
	default:
		return aliyunConfig{}, sdk.InvalidConfig(fieldCertRegion,
			"Certificate region must be empty, cn-hangzhou or ap-southeast-1")
	}

	return cfg, nil
}

func (p *aliyunProvider) newClient(cfg aliyunConfig) *aliyunClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = provider.NewHTTPDoer
	}
	return newAliyunClient(cfg.AccessKeyID, cfg.AccessKeySecret, cfg.CertRegion, newDoer())
}

// clientFor reuses the client created by ExpandConfig when the config was
// expanded, so one wildcard deploy operation owns one HTTP client.
func (p *aliyunProvider) clientFor(cfg aliyunConfig) *aliyunClient {
	if cfg.client != nil {
		return cfg.client
	}
	return p.newClient(cfg)
}

// ExpandConfig replaces "*.base" entries with the account's actual CDN
// domains that match them. Exact entries stay in place, wildcard matches are
// sorted lexicographically, and every entry is de-duplicated in first-seen
// order. A config without any wildcard is returned unchanged and never calls
// DescribeUserDomains, so an AccessKey with only certificate permissions keeps
// working.
func (p *aliyunProvider) ExpandConfig(ctx context.Context, cfg provider.Config) (provider.Config, error) {
	c, ok := cfg.(aliyunConfig)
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
	list, err := client.describeUserDomains(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, provider.ErrDeployCanceled
		}
		return nil, describeUserDomainsFailure(err)
	}
	if ctx.Err() != nil {
		return nil, provider.ErrDeployCanceled
	}
	// The listed domains are already normalized and unique, so the match
	// loops below only compare them. The request id and domain count are safe
	// to log; the domain names never are.
	sdk.Infof("aliyun domain list provider=%s domains=%d request_id=%s", Kind, len(list.domains), list.requestID)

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
				fmt.Sprintf("wildcard entry %d of %d matched no CDN domains in this account; only normal-status CDN domains participate in matching, and domains still under review, with a failed review, or with a failed configuration must be fixed in the Aliyun CDN console first", i+1, entryTotal))
		}
		for _, match := range matches {
			add(match, origin)
		}
	}

	// Count every expanded entry, including exact entries, before failing so
	// the message reports the actual matched count instead of the first
	// value that crossed the limit.
	if len(expanded) > target.MaxCDNDomains {
		return nil, wildcardExpansionLimitError(len(expanded))
	}

	c.CDNDomains = expanded
	c.origins = origins
	c.originTotal = entryTotal
	c.client = client
	return c, nil
}

func wildcardExpansionLimitError(count int) error {
	return sdk.InvalidConfig(target.FieldCDNDomain,
		fmt.Sprintf("wildcard expansion produced %d CDN domains, but at most %d are allowed", count, target.MaxCDNDomains))
}

// domainFailure maps a per-domain client error and carries the one-based
// index into the domain list of the current stage. After wildcard expansion,
// the original config entry is appended to a cdn_domain error: a wildcard
// source for an expanded match, or the exact config entry whose expanded
// position shifted. The domain value itself is never included.
func domainFailure(c aliyunConfig, index int, err error) *provider.DomainFailure {
	mapped := aliyunFailure(err)
	if origin, ok := c.originFor(index); ok {
		mapped = annotateDomainOrigin(mapped, origin, c.originTotal)
	}
	return &provider.DomainFailure{
		Entry:    index + 1,
		Expanded: len(c.origins) > 0,
		Err:      mapped,
	}
}

func (p *aliyunProvider) DryRun(ctx context.Context, cfg provider.Config) (provider.Result, error) {
	c, ok := cfg.(aliyunConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.clientFor(c)
	var result provider.Result
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		detail, err := client.describeCdnDomainDetail(ctx, domain)
		if err != nil {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			return provider.Result{}, domainFailure(c, i, err)
		}
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		if detail == nil || detail.model == nil {
			return provider.Result{}, sdk.Internal("Aliyun CDN returned an empty domain detail response")
		}
		if i == 0 {
			result.RequestID = detail.requestID
			result.SSLStatus = aliyunStatusText(detail.model.serverCertificateStatus)
			result.DomainStatus = aliyunStatusText(detail.model.domainStatus)
		}
	}
	return result, nil
}

func (p *aliyunProvider) Push(ctx context.Context, cfg provider.Config, cert sdk.DeployCertificate) (provider.Result, error) {
	c, ok := cfg.(aliyunConfig)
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
		requestID, err := client.setCdnDomainSSLCertificate(ctx, domain, chain, cert.PrivateKeyPEM)
		if err != nil {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			return provider.Result{}, domainFailure(c, i, err)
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
