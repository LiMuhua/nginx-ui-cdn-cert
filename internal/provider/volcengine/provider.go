// Package volcengine implements the Volcengine CDN deploy target with the
// stdlib Signature V4 client.
package volcengine

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/cdn-cert/internal/certificate"
	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/target"
)

const (
	// Kind is the target code declared in the plugin manifest.
	Kind = "volcengine-cdn"
	// Label is the vendor name used in user-visible messages.
	Label = "Volcengine CDN"

	volcengineEndpoint      = "https://cdn.volcengineapi.com/"
	volcengineEndpointHost  = "cdn.volcengineapi.com"
	volcengineAPIVersion    = "2021-03-01"
	volcengineRegion        = "cn-north-1"
	volcengineService       = "CDN"
	volcengineRequestType   = "request"
	volcengineSignatureAlg  = "HMAC-SHA256"
	volcengineDateLayout    = "20060102T150405Z"
	volcengineDayLayout     = "20060102"
	volcengineSignedHeaders = "content-type;host;x-content-sha256;x-date"
	volcengineBatchSize     = 50
	volcengineDuplicateCert = "InvalidParameter.Certificate.Duplicated"

	fieldVolcengineSecretAccessKey = "secret_access_key"
)

var volcengineCertIDPattern = regexp.MustCompile(`cert[_-][A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?`)

// volcengineConfig is the validated Volcengine CDN target.
type volcengineConfig struct {
	AccessKeyID     string
	SecretAccessKey string
	CDNDomains      []string

	// expansion records the original config entries behind CDNDomains after
	// wildcard expansion, so a later Push or DryRun failure can name the
	// wildcard without echoing the domain. It is inactive before expansion.
	expansion provider.Expansion
	// client caches the list client created during expansion so Push and
	// DryRun for a wildcard config reuse it instead of building a second one.
	client *volcengineClient
}

func (c volcengineConfig) Domains() []string { return c.CDNDomains }

func parseVolcengineConfig(values map[string]string) (volcengineConfig, error) {
	cfg := volcengineConfig{
		AccessKeyID:     strings.TrimSpace(values[target.FieldAccessKeyID]),
		SecretAccessKey: strings.TrimSpace(values[fieldVolcengineSecretAccessKey]),
	}
	if cfg.AccessKeyID == "" {
		return volcengineConfig{}, sdk.InvalidConfig(target.FieldAccessKeyID, "AccessKey ID is required")
	}
	if cfg.SecretAccessKey == "" {
		return volcengineConfig{}, sdk.InvalidConfig(fieldVolcengineSecretAccessKey, "Secret Access Key is required")
	}

	// Wildcard entries are syntactic only: ExpandConfig lists the account's
	// CDN domains with ListCdnDomains and replaces each wildcard with the
	// matching online domains before deployment.
	domains, err := target.ParseDomainsAllowWildcards(values[target.FieldCDNDomain])
	if err != nil {
		return volcengineConfig{}, err
	}
	cfg.CDNDomains = domains
	return cfg, nil
}

// volcengineProvider implements the provider interface with the stdlib
// Signature V4 client. newDoer is a test seam.
type volcengineProvider struct {
	newDoer func() provider.HTTPDoer
}

var _ provider.ConfigExpander = (*volcengineProvider)(nil)

// New returns the Volcengine CDN provider.
func New() provider.Provider {
	return newVolcengineProvider()
}

func newVolcengineProvider() *volcengineProvider {
	return &volcengineProvider{newDoer: provider.NewHTTPDoer}
}

func (p *volcengineProvider) Kind() string  { return Kind }
func (p *volcengineProvider) Label() string { return Label }

func (p *volcengineProvider) ParseConfig(values map[string]string) (provider.Config, error) {
	cfg, err := parseVolcengineConfig(values)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func (p *volcengineProvider) newClient(cfg volcengineConfig) *volcengineClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = provider.NewHTTPDoer
	}
	return newVolcengineClient(cfg.AccessKeyID, cfg.SecretAccessKey, newDoer())
}

// clientFor reuses the client created by ExpandConfig when the config was
// expanded, so one wildcard deploy operation owns one HTTP client.
func (p *volcengineProvider) clientFor(cfg volcengineConfig) *volcengineClient {
	if cfg.client != nil {
		return cfg.client
	}
	return p.newClient(cfg)
}

// ExpandConfig replaces "*.base" entries with the account's actual online CDN
// domains that match them. Exact entries stay in place, wildcard matches are
// sorted lexicographically, and every entry is de-duplicated in first-seen
// order. A config without any wildcard is returned unchanged and never calls
// ListCdnDomains, so an AccessKey with only certificate permissions keeps
// working.
func (p *volcengineProvider) ExpandConfig(ctx context.Context, cfg provider.Config) (provider.Config, error) {
	c, ok := cfg.(volcengineConfig)
	if !ok {
		return nil, sdk.Internal("internal provider configuration mismatch")
	}

	if !provider.HasWildcard(c.CDNDomains) {
		return c, nil
	}

	if ctx.Err() != nil {
		return nil, provider.ErrDeployCanceled
	}
	client := p.newClient(c)
	list, err := client.listAllDomains(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, provider.ErrDeployCanceled
		}
		return nil, listAllDomainsFailure(err, c.AccessKeyID)
	}
	if ctx.Err() != nil {
		return nil, provider.ErrDeployCanceled
	}
	// The listed online domains are already normalized and unique. The
	// request id and online domain count are safe to log; domain names never are.
	sdk.Infof("volcengine domain list provider=%s domains=%d request_id=%s", Kind, len(list.domains), list.requestID)

	expanded, expansion, err := provider.ExpandWildcardDomains(ctx, c.CDNDomains, list.domains, func(entry, total int) string {
		return fmt.Sprintf("wildcard entry %d of %d matched no online Volcengine CDN domains in this account; only online CDN domains participate in matching, and non-online domains must be fixed in the Volcengine CDN console first", entry, total)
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

// domainFailure wraps a mapped cdn_domain error for the expanded domain at
// zero-based index. After wildcard expansion, c.expansion.Annotate appends
// the original config entry to the message and Expanded tells the handler to
// label the position as an expanded entry. The domain value itself is never
// included.
func domainFailure(c volcengineConfig, index int, mapped error) *provider.DomainFailure {
	return &provider.DomainFailure{
		Entry:    index + 1,
		Expanded: c.expansion.Active(),
		Err:      c.expansion.Annotate(mapped, index),
	}
}

func (p *volcengineProvider) DryRun(ctx context.Context, cfg provider.Config) (provider.Result, error) {
	c, ok := cfg.(volcengineConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.clientFor(c)
	var result provider.Result
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		detail, err := client.listDomain(ctx, domain)
		if err != nil {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			failure, annotate := volcengineFailure(err, c.AccessKeyID)
			if annotate {
				return provider.Result{}, domainFailure(c, i, failure)
			}
			return provider.Result{}, failure
		}
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		if !detail.found {
			return provider.Result{}, domainFailure(c, i, volcengineMissingDomainFailure())
		}
		if i == 0 {
			result.RequestID = detail.requestID
		}
	}
	return result, nil
}

func (p *volcengineProvider) Push(ctx context.Context, cfg provider.Config, cert sdk.DeployCertificate) (provider.Result, error) {
	c, ok := cfg.(volcengineConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.clientFor(c)
	chain := volcengineCRLF(certificate.FullChainPEM(cert))
	privateKey := volcengineCRLF(cert.PrivateKeyPEM)
	var result provider.Result

	certID, uploadRequestID, err := client.addCertificate(ctx, chain, privateKey)
	if err != nil {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		// AddCertificate runs before the batch domain loop, so a rejection
		// there is not one particular CDN domain's entry.
		failure, _ := volcengineFailure(err, c.AccessKeyID)
		return provider.Result{}, failure
	}
	if ctx.Err() != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}
	result.RequestID = uploadRequestID

	start := 0
	for _, batch := range volcengineDomainBatches(c.CDNDomains) {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}

		outcome, err := client.batchDeployCert(ctx, certID, batch)
		if err != nil {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			failure, annotate := volcengineFailure(err, c.AccessKeyID)
			if annotate {
				return provider.Result{}, domainFailure(c, start, failure)
			}
			return provider.Result{}, failure
		}
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		if outcome.failureIndex >= 0 {
			index := outcome.failureIndex
			if index >= len(batch) {
				index = 0
			}
			return provider.Result{}, domainFailure(c, start+index,
				sdk.InvalidConfig(target.FieldCDNDomain, volcengineDomainMessage(outcome.failureCode)))
		}
		if result.RequestID == "" {
			result.RequestID = outcome.requestID
		}
		start += len(batch)
	}
	return result, nil
}

type volcengineDomainDetail struct {
	requestID string
	found     bool
}
