// Package qiniu implements the Qiniu CDN deploy target with the stdlib QBox
// and Qiniu request signing clients.
package qiniu

import (
	"context"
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
	Kind = "qiniu-cdn"
	// Label is the vendor name used in user-visible messages.
	Label = "Qiniu CDN"

	qiniuUploadEndpoint     = "https://fusion.qiniuapi.com"
	qiniuUploadEndpointHost = "fusion.qiniuapi.com"
	qiniuUploadPath         = "/sslcert"
	qiniuAPIEndpoint        = "https://api.qiniu.com"
	qiniuAPIEndpointHost    = "api.qiniu.com"
	qiniuDateLayout         = "20060102T150405Z"

	// qiniuQBoxUploadSignData is the exact QBox signing data for the
	// certificate upload endpoint; it has no host, date or body section.
	qiniuQBoxUploadSignData = "/sslcert\n"

	fieldQiniuAccessKey = "access_key"
	fieldQiniuSecretKey = "secret_key"
)

// qiniuConfig is the validated Qiniu CDN target.
type qiniuConfig struct {
	AccessKey  string
	SecretKey  string
	CDNDomains []string

	// expansion records the original config entry behind each domain after
	// wildcard expansion. It is inactive before expansion.
	expansion provider.Expansion
	// client caches the client created during expansion so Push and DryRun
	// for a wildcard config reuse it instead of building a second one.
	client *qiniuClient
}

func (c qiniuConfig) Domains() []string { return c.CDNDomains }

func parseQiniuConfig(values map[string]string) (qiniuConfig, error) {
	cfg := qiniuConfig{
		AccessKey: strings.TrimSpace(values[fieldQiniuAccessKey]),
		SecretKey: strings.TrimSpace(values[fieldQiniuSecretKey]),
	}
	if cfg.AccessKey == "" {
		return qiniuConfig{}, sdk.InvalidConfig(fieldQiniuAccessKey, "Access key is required")
	}
	if cfg.SecretKey == "" {
		return qiniuConfig{}, sdk.InvalidConfig(fieldQiniuSecretKey, "Secret key is required")
	}

	domains, err := target.ParseDomainsAllowWildcards(values[target.FieldCDNDomain])
	if err != nil {
		return qiniuConfig{}, err
	}
	cfg.CDNDomains = domains
	return cfg, nil
}

// qiniuProvider implements the provider interface with the stdlib QBox and
// Qiniu request signing clients. newDoer is a test seam.
type qiniuProvider struct {
	newDoer func() provider.HTTPDoer
}

var (
	_ provider.Provider       = (*qiniuProvider)(nil)
	_ provider.ConfigExpander = (*qiniuProvider)(nil)
)

// New returns the Qiniu CDN provider.
func New() provider.Provider {
	return newQiniuProvider()
}

func newQiniuProvider() *qiniuProvider {
	return &qiniuProvider{newDoer: provider.NewHTTPDoer}
}

func (p *qiniuProvider) Kind() string  { return Kind }
func (p *qiniuProvider) Label() string { return Label }

func (p *qiniuProvider) ParseConfig(values map[string]string) (provider.Config, error) {
	cfg, err := parseQiniuConfig(values)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func (p *qiniuProvider) newClient(cfg qiniuConfig) *qiniuClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = provider.NewHTTPDoer
	}
	return newQiniuClient(cfg.AccessKey, cfg.SecretKey, newDoer())
}

// clientFor reuses the client created by ExpandConfig when the config was
// expanded, so one wildcard deploy operation owns one HTTP client.
func (p *qiniuProvider) clientFor(cfg qiniuConfig) *qiniuClient {
	if cfg.client != nil {
		return cfg.client
	}
	return p.newClient(cfg)
}

// ExpandConfig replaces "*.base" entries with the account's actual Qiniu CDN
// domains whose operatingState is success. Exact entries stay in place,
// wildcard matches are sorted lexicographically, and every entry is
// de-duplicated in first-seen order. A config without any wildcard is returned
// unchanged and never calls the domain list API, so credentials with only
// certificate permissions keep working.
func (p *qiniuProvider) ExpandConfig(ctx context.Context, cfg provider.Config) (provider.Config, error) {
	c, ok := cfg.(qiniuConfig)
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
	list, err := client.listDomains(ctx)
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, provider.ErrDeployCanceled
		}
		return nil, listDomainsFailure(err)
	}
	if ctx.Err() != nil {
		return nil, provider.ErrDeployCanceled
	}
	// The request id and domain count are safe to log; the domain names
	// themselves are never logged or returned to the user.
	sdk.Infof("qiniu domain list provider=%s domains=%d request_id=%s", Kind, len(list.domains), list.requestID)

	expanded, expansion, err := provider.ExpandWildcardDomains(ctx, c.CDNDomains, list.domains, func(entry, total int) string {
		return fmt.Sprintf("wildcard entry %d of %d matched no CDN domains in this account; only Qiniu CDN domains with operatingState success participate in matching, and domains that are processing, failed, frozen, or offlined must be fixed in the Qiniu CDN console first", entry, total)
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

// qiniuDomainFailure wraps a mapped per-domain error for the expanded list
// index. It annotates a cdn_domain InvalidConfig error with the original config
// entry when wildcard expansion ran; other errors pass through unannotated.
func qiniuDomainFailure(c qiniuConfig, index int, failure error) *provider.DomainFailure {
	return &provider.DomainFailure{
		Entry:    index + 1,
		Expanded: c.expansion.Active(),
		Err:      c.expansion.Annotate(failure, index),
	}
}

func (p *qiniuProvider) DryRun(ctx context.Context, cfg provider.Config) (provider.Result, error) {
	c, ok := cfg.(qiniuConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.clientFor(c)
	var result provider.Result
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		detail, err := client.getDomain(ctx, domain)
		if err != nil {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			failure, annotate := qiniuFailure(err, c.AccessKey)
			if annotate {
				return provider.Result{}, qiniuDomainFailure(c, i, failure)
			}
			return provider.Result{}, failure
		}
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		if !detail.found {
			return provider.Result{}, qiniuDomainFailure(c, i, qiniuMissingDomainFailure())
		}
		if i == 0 {
			result.RequestID = detail.requestID
			result.SSLStatus = qiniuProtocolStatus(detail.protocol)
		}
	}
	return result, nil
}

func (p *qiniuProvider) Push(ctx context.Context, cfg provider.Config, cert sdk.DeployCertificate) (provider.Result, error) {
	c, ok := cfg.(qiniuConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.clientFor(c)
	chain := certificate.FullChainPEM(cert)
	certName := qiniuCertName(cert.CertificatePEM)
	var result provider.Result

	certID, uploadRequestID, err := client.uploadCertificate(ctx, certName, cert.PrivateKeyPEM, chain)
	if err != nil {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		// The upload happens before any domain loop, so a rejection there is
		// never one particular CDN domain's entry.
		failure, _ := qiniuFailure(err, c.AccessKey)
		return provider.Result{}, failure
	}
	if ctx.Err() != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}
	result.RequestID = uploadRequestID

	// The certificate is uploaded once; each domain is then bound to it in
	// order and the first failure stops the operation.
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		requestID, err := client.bindDomain(ctx, domain, certID)
		if err != nil {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			failure, annotate := qiniuFailure(err, c.AccessKey)
			if annotate {
				return provider.Result{}, qiniuDomainFailure(c, i, failure)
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

type qiniuDomainDetail struct {
	requestID string
	found     bool
	protocol  string
}
