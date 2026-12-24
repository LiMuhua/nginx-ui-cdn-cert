// Package bunny implements the Bunny CDN deploy target with the stdlib Bunny
// CDN client.
package bunny

import (
	"context"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/cdn-cert/internal/certificate"
	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/target"
)

const (
	// Kind is the target code declared in the plugin manifest.
	Kind = "bunny-cdn"
	// Label is the vendor name used in user-visible messages.
	Label = "Bunny CDN"

	bunnyEndpoint     = "https://api.bunny.net"
	bunnyEndpointHost = "api.bunny.net"

	fieldBunnyAPIKey     = "api_key"
	fieldBunnyPullZoneID = "pull_zone_id"
)

// bunnyConfig is the validated Bunny CDN target.
type bunnyConfig struct {
	APIKey     string
	PullZoneID string
	CDNDomains []string

	// expansion records how wildcard entries were replaced with actual pull
	// zone hostnames, so a later Push or DryRun failure can name the original
	// config entry without echoing the domain. The zero value is inactive.
	expansion provider.Expansion
	// client caches the client created during wildcard expansion so Push and
	// DryRun reuse it instead of building a second HTTP client.
	client *bunnyClient
	// zone caches the pull-zone response fetched during wildcard expansion so
	// Push and DryRun reuse it without a second GET.
	zone *bunnyPullZone
}

func (c bunnyConfig) Domains() []string { return c.CDNDomains }

func parseBunnyConfig(values map[string]string) (bunnyConfig, error) {
	cfg := bunnyConfig{
		APIKey:     strings.TrimSpace(values[fieldBunnyAPIKey]),
		PullZoneID: strings.TrimSpace(values[fieldBunnyPullZoneID]),
	}
	if cfg.APIKey == "" {
		return bunnyConfig{}, sdk.InvalidConfig(fieldBunnyAPIKey, "API key is required")
	}
	if cfg.PullZoneID == "" {
		return bunnyConfig{}, sdk.InvalidConfig(fieldBunnyPullZoneID, "Pull zone ID is required")
	}
	if !validBunnyPullZoneID(cfg.PullZoneID) {
		return bunnyConfig{}, sdk.InvalidConfig(fieldBunnyPullZoneID,
			"Pull zone ID must be a positive numeric ID, for example 123456")
	}

	// Wildcard entries are syntactic only: ExpandConfig reads the configured
	// pull zone and replaces each wildcard with the matching attached
	// hostnames before deployment.
	domains, err := target.ParseDomainsAllowWildcards(values[target.FieldCDNDomain])
	if err != nil {
		return bunnyConfig{}, err
	}
	cfg.CDNDomains = domains
	return cfg, nil
}

// validBunnyPullZoneID accepts only a positive decimal integer. The value is
// placed in the request path, so signs, spaces and other shapes are rejected
// before any network access.
func validBunnyPullZoneID(value string) bool {
	if value == "" || len(value) > 19 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	id, err := strconv.ParseInt(value, 10, 64)
	return err == nil && id > 0
}

// bunnyProvider implements the provider interface with the stdlib Bunny CDN
// client. newDoer is a test seam.
type bunnyProvider struct {
	newDoer func() provider.HTTPDoer
}

var _ provider.ConfigExpander = (*bunnyProvider)(nil)

// New returns the Bunny CDN provider.
func New() provider.Provider {
	return newBunnyProvider()
}

func newBunnyProvider() *bunnyProvider {
	return &bunnyProvider{newDoer: provider.NewHTTPDoer}
}

func (p *bunnyProvider) Kind() string  { return Kind }
func (p *bunnyProvider) Label() string { return Label }

func (p *bunnyProvider) ParseConfig(values map[string]string) (provider.Config, error) {
	cfg, err := parseBunnyConfig(values)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func (p *bunnyProvider) client(cfg bunnyConfig) *bunnyClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = provider.NewHTTPDoer
	}
	return newBunnyClient(cfg.APIKey, newDoer())
}

// clientFor reuses the client created by ExpandConfig when the config was
// expanded, so one wildcard deploy operation owns one HTTP client.
func (p *bunnyProvider) clientFor(cfg bunnyConfig) *bunnyClient {
	if cfg.client != nil {
		return cfg.client
	}
	return p.client(cfg)
}

// ExpandConfig replaces "*.base" entries with hostnames already attached to
// the configured Bunny CDN pull zone. Exact entries stay in place, wildcard
// matches are sorted lexicographically, and every entry is de-duplicated in
// first-seen order. System and managed hostnames never participate in
// matching. A config without any wildcard is returned unchanged and never
// calls the Bunny API.
func (p *bunnyProvider) ExpandConfig(ctx context.Context, cfg provider.Config) (provider.Config, error) {
	c, ok := cfg.(bunnyConfig)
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
	zone, err := client.getPullZone(ctx, c.PullZoneID)
	if err != nil {
		if ctx.Err() != nil {
			return nil, provider.ErrDeployCanceled
		}
		// Expansion errors are ordinary errors, never DomainFailure: the
		// expanded list does not exist yet. Domain names are never added here.
		failure, _ := bunnyFailure(err, c.APIKey)
		return nil, failure
	}
	if ctx.Err() != nil {
		return nil, provider.ErrDeployCanceled
	}

	expanded, expansion, err := provider.ExpandWildcardDomains(ctx, c.CDNDomains, zone.matchable, func(entry, total int) string {
		return fmt.Sprintf("wildcard entry %d of %d matched no CDN domains: matching hostnames must already be attached to this Bunny CDN pull zone, system and managed hostnames are excluded, and hostnames must be added in the Bunny CDN console first", entry, total)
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
	c.zone = zone
	return c, nil
}

// pullZone returns the pull zone cached by ExpandConfig or reads it from the
// API once, preserving the existing error mapping for that read.
func (p *bunnyProvider) pullZone(ctx context.Context, c bunnyConfig, client *bunnyClient) (*bunnyPullZone, error) {
	if ctx.Err() != nil {
		return nil, provider.ErrDeployCanceled
	}
	if c.zone != nil {
		return c.zone, nil
	}
	zone, err := client.getPullZone(ctx, c.PullZoneID)
	if err != nil {
		if ctx.Err() != nil {
			return nil, provider.ErrDeployCanceled
		}
		failure, annotate := bunnyFailure(err, c.APIKey)
		if annotate {
			return nil, &provider.DomainFailure{Entry: 1, Err: failure}
		}
		return nil, failure
	}
	if ctx.Err() != nil {
		return nil, provider.ErrDeployCanceled
	}
	return zone, nil
}

func (p *bunnyProvider) DryRun(ctx context.Context, cfg provider.Config) (provider.Result, error) {
	c, ok := cfg.(bunnyConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.clientFor(c)
	zone, err := p.pullZone(ctx, c, client)
	if err != nil {
		return provider.Result{}, err
	}

	result := provider.Result{RequestID: zone.requestID}
	present := 0
	certified := 0
	for _, domain := range c.CDNDomains {
		hasCertificate, ok := zone.hostnames[domain]
		if !ok {
			continue
		}
		present++
		if hasCertificate {
			certified++
		}
	}
	result.SSLStatus = bunnyCertificateStatus(certified, len(c.CDNDomains))
	result.DomainStatus = fmt.Sprintf("%d of %d target hostnames present", present, len(c.CDNDomains))
	return result, nil
}

func (p *bunnyProvider) Push(ctx context.Context, cfg provider.Config, cert sdk.DeployCertificate) (provider.Result, error) {
	c, ok := cfg.(bunnyConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.clientFor(c)

	// Load the hostname list once before the loop, reusing the zone cached by
	// ExpandConfig when present. The plugin only uploads and binds
	// certificates; it never adds hostnames to the pull zone.
	zone, err := p.pullZone(ctx, c, client)
	if err != nil {
		return provider.Result{}, err
	}

	// Every configured hostname must already be attached to the pull zone.
	// Validate the whole list before any write so a stale or mistyped entry
	// cannot cause a partial certificate update or a new hostname attachment.
	for i, domain := range c.CDNDomains {
		if _, ok := zone.hostnames[domain]; !ok {
			missingErr := sdk.InvalidConfig(target.FieldCDNDomain,
				"Bunny CDN pull zone does not contain this CDN domain. Add the hostname to the pull zone first")
			return provider.Result{}, &provider.DomainFailure{
				Entry:    i + 1,
				Expanded: c.expansion.Active(),
				Err:      c.expansion.Annotate(missingErr, i),
			}
		}
	}

	var result provider.Result
	result.RequestID = zone.requestID

	chain := certificate.FullChainPEM(cert)
	certificateB64 := base64.StdEncoding.EncodeToString([]byte(chain))
	certificateKey := base64.StdEncoding.EncodeToString([]byte(cert.PrivateKeyPEM))

	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		requestID, err := client.addCertificate(ctx, c.PullZoneID, domain, certificateB64, certificateKey)
		if err != nil {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			failure, annotate := bunnyFailure(err, c.APIKey)
			if annotate {
				return provider.Result{}, &provider.DomainFailure{
					Entry:    i + 1,
					Expanded: c.expansion.Active(),
					Err:      c.expansion.Annotate(failure, i),
				}
			}
			return provider.Result{}, failure
		}
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		if result.RequestID == "" {
			result.RequestID = requestID
		}
	}
	return result, nil
}

type bunnyPullZone struct {
	requestID string
	// hostnames maps a normalized hostname to its HasCertificate flag.
	hostnames map[string]bool
	// matchable lists normalized user hostnames eligible for wildcard
	// expansion. System, managed, malformed and literal wildcard hostnames are
	// excluded.
	matchable []string
}

// bunnyCertificateStatus describes certificate presence across the configured
// domains only: all, some, or none.
func bunnyCertificateStatus(certified, total int) string {
	switch {
	case certified == 0:
		return "no certificate"
	case certified == total:
		return "certificate configured on all target hostnames"
	default:
		return fmt.Sprintf("certificate configured on %d of %d target hostnames", certified, total)
	}
}
