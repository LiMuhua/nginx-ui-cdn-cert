// Package baidu implements the Baidu AI Cloud CDN deploy target with the
// stdlib BCE-HMAC-SHA256 client.
package baidu

import (
	"context"
	"fmt"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/target"
)

const (
	// Kind is the target code declared in the plugin manifest.
	Kind = "baidu-cdn"
	// Label is the vendor name used in user-visible messages.
	Label = "Baidu AI Cloud CDN"

	baiduEndpoint      = "https://cdn.baidubce.com"
	baiduEndpointHost  = "cdn.baidubce.com"
	baiduDateLayout    = "2006-01-02T15:04:05Z"
	baiduAuthVersion   = "bce-auth-v1"
	baiduAuthExpiry    = "1800"
	baiduContentType   = "application/json"
	baiduSignedHeaders = "content-type;host;x-bce-date"

	fieldBaiduSecretAccessKey = "secret_access_key"
)

// baiduConfig is the validated Baidu AI Cloud CDN target.
type baiduConfig struct {
	AccessKeyID     string
	SecretAccessKey string
	CDNDomains      []string

	// expansion records the original config entry that produced each expanded
	// domain, so a later Push or DryRun failure can name the wildcard without
	// echoing the domain. The zero value is inactive before expansion and for
	// configs without wildcards.
	expansion provider.Expansion
	// client caches the list client created during expansion so Push and
	// DryRun for a wildcard config reuse it instead of building a second one.
	client *baiduClient
}

func (c baiduConfig) Domains() []string { return c.CDNDomains }

func parseBaiduConfig(values map[string]string) (baiduConfig, error) {
	cfg := baiduConfig{
		AccessKeyID:     strings.TrimSpace(values[target.FieldAccessKeyID]),
		SecretAccessKey: strings.TrimSpace(values[fieldBaiduSecretAccessKey]),
	}
	if cfg.AccessKeyID == "" {
		return baiduConfig{}, sdk.InvalidConfig(target.FieldAccessKeyID, "AccessKey ID is required")
	}
	if cfg.SecretAccessKey == "" {
		return baiduConfig{}, sdk.InvalidConfig(fieldBaiduSecretAccessKey, "Secret Access Key is required")
	}

	// Wildcard entries are syntactic only: ExpandConfig lists the account's
	// RUNNING CDN domains with QueryDomainList and replaces each wildcard with
	// the matching domains before deployment.
	domains, err := target.ParseDomainsAllowWildcards(values[target.FieldCDNDomain])
	if err != nil {
		return baiduConfig{}, err
	}
	cfg.CDNDomains = domains
	return cfg, nil
}

// baiduProvider implements the provider interface with the stdlib
// BCE-HMAC-SHA256 client. newDoer is a test seam.
type baiduProvider struct {
	newDoer func() provider.HTTPDoer
}

var (
	_ provider.Provider       = (*baiduProvider)(nil)
	_ provider.ConfigExpander = (*baiduProvider)(nil)
)

// New returns the Baidu AI Cloud CDN provider.
func New() provider.Provider {
	return newBaiduProvider()
}

func newBaiduProvider() *baiduProvider {
	return &baiduProvider{newDoer: provider.NewHTTPDoer}
}

func (p *baiduProvider) Kind() string  { return Kind }
func (p *baiduProvider) Label() string { return Label }

func (p *baiduProvider) ParseConfig(values map[string]string) (provider.Config, error) {
	cfg, err := parseBaiduConfig(values)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func (p *baiduProvider) client(cfg baiduConfig) *baiduClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = provider.NewHTTPDoer
	}
	return newBaiduClient(cfg.AccessKeyID, cfg.SecretAccessKey, newDoer())
}

// clientFor reuses the client created by ExpandConfig when the config was
// expanded, so one wildcard deploy operation owns one HTTP client.
func (p *baiduProvider) clientFor(cfg baiduConfig) *baiduClient {
	if cfg.client != nil {
		return cfg.client
	}
	return p.client(cfg)
}

// ExpandConfig replaces "*.base" entries with the account's actual RUNNING
// Baidu AI Cloud CDN domains that match them. Exact entries stay in place,
// wildcard matches are sorted lexicographically, and every entry is
// de-duplicated in first-seen order. A config without any wildcard is returned
// unchanged and never calls QueryDomainList, so an AccessKey with only
// certificate permissions keeps working.
func (p *baiduProvider) ExpandConfig(ctx context.Context, cfg provider.Config) (provider.Config, error) {
	c, ok := cfg.(baiduConfig)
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
	actual, err := client.listRunningDomains(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, provider.ErrDeployCanceled
		}
		return nil, baiduListDomainsFailure(err, c.AccessKeyID)
	}
	if ctx.Err() != nil {
		return nil, provider.ErrDeployCanceled
	}

	expanded, expansion, err := provider.ExpandWildcardDomains(ctx, c.CDNDomains, actual, baiduZeroMatchMessage)
	if err != nil {
		return nil, err
	}
	c.CDNDomains = expanded
	c.expansion = expansion
	c.client = client
	return c, nil
}

// baiduZeroMatchMessage explains an unmatched wildcard without echoing any
// domain value. Only RUNNING domains are listed, so stopped or operating
// domains must be fixed in the console before they can participate.
func baiduZeroMatchMessage(entry, total int) string {
	return fmt.Sprintf("wildcard entry %d of %d matched no CDN domains in this account; only RUNNING Baidu AI Cloud CDN domains participate in matching, and stopped or operating domains must be enabled or fixed in the Baidu AI Cloud CDN console first", entry, total)
}

func (p *baiduProvider) DryRun(ctx context.Context, cfg provider.Config) (provider.Result, error) {
	c, ok := cfg.(baiduConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.clientFor(c)
	var result provider.Result
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		detail, err := client.listCertificates(ctx, domain)
		if err != nil {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			failure, annotate := baiduFailure(err, c.AccessKeyID)
			if annotate {
				failure = c.expansion.Annotate(failure, i)
				return provider.Result{}, &provider.DomainFailure{
					Entry:    i + 1,
					Expanded: c.expansion.Active(),
					Err:      failure,
				}
			}
			return provider.Result{}, failure
		}
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		if i == 0 {
			result.RequestID = detail.requestID
			result.SSLStatus = "no certificate"
			if detail.certificates > 0 {
				result.SSLStatus = "certificate configured"
			}
		}
	}
	return result, nil
}

func (p *baiduProvider) Push(ctx context.Context, cfg provider.Config, cert sdk.DeployCertificate) (provider.Result, error) {
	c, ok := cfg.(baiduConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.clientFor(c)
	certName := baiduCertName(cert.CertificatePEM)
	var result provider.Result
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		requestID, err := client.upsertCertificate(ctx, domain, certName,
			cert.CertificatePEM, cert.PrivateKeyPEM, cert.ChainPEM)
		if err != nil {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			failure, annotate := baiduFailure(err, c.AccessKeyID)
			if annotate {
				failure = c.expansion.Annotate(failure, i)
				return provider.Result{}, &provider.DomainFailure{
					Entry:    i + 1,
					Expanded: c.expansion.Active(),
					Err:      failure,
				}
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

type baiduCertificateList struct {
	requestID    string
	certificates int
}
