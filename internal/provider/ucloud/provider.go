// Package ucloud implements the UCloud CDN deploy target with the stdlib form
// API client and SHA1 sorted-parameter signing.
package ucloud

import (
	"context"
	"fmt"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/cdn-cert/internal/certificate"
	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/target"
)

const (
	// Kind is the target code declared in the plugin manifest.
	Kind = "ucloud-cdn"
	// Label is the vendor name used in user-visible messages.
	Label = "UCloud CDN"

	ucloudEndpoint     = "https://api.ucloud.cn"
	ucloudEndpointHost = "api.ucloud.cn"

	ucloudDomainPageLimit = 100

	// ucloudDuplicateCertRetCode is returned by AddCertificate when a
	// certificate with the same name already exists.
	ucloudDuplicateCertRetCode = 8030

	fieldUCloudPublicKey  = "public_key"
	fieldUCloudPrivateKey = "private_key"
	fieldUCloudProjectID  = "project_id"
)

// ucloudConfig is the validated UCloud CDN target.
type ucloudConfig struct {
	PublicKey  string
	PrivateKey string
	ProjectID  string
	CDNDomains []string

	// expansion records how wildcard entries were replaced with actual account
	// domains, so a later Push or DryRun failure can name the original config
	// entry without echoing the domain. The zero value is inactive.
	expansion provider.Expansion
	// client caches the client created during wildcard expansion so Push and
	// DryRun reuse it instead of building a second HTTP client.
	client *ucloudClient
	// domainList caches the single GetUcdnDomainInfoList result fetched during
	// wildcard expansion so Push and DryRun reuse it without listing again.
	domainList *ucloudDomainList
}

func (c ucloudConfig) Domains() []string { return c.CDNDomains }

func parseUCloudConfig(values map[string]string) (ucloudConfig, error) {
	cfg := ucloudConfig{
		PublicKey:  strings.TrimSpace(values[fieldUCloudPublicKey]),
		PrivateKey: strings.TrimSpace(values[fieldUCloudPrivateKey]),
		ProjectID:  strings.TrimSpace(values[fieldUCloudProjectID]),
	}
	if cfg.PublicKey == "" {
		return ucloudConfig{}, sdk.InvalidConfig(fieldUCloudPublicKey, "Public Key is required")
	}
	if cfg.PrivateKey == "" {
		return ucloudConfig{}, sdk.InvalidConfig(fieldUCloudPrivateKey, "Private Key is required")
	}

	// Wildcard entries are syntactic only: ExpandConfig lists the account's
	// CDN domains with GetUcdnDomainInfoList and replaces each wildcard with
	// the matching domains before deployment.
	domains, err := target.ParseDomainsAllowWildcards(values[target.FieldCDNDomain])
	if err != nil {
		return ucloudConfig{}, err
	}
	cfg.CDNDomains = domains
	return cfg, nil
}

// ucloudProvider implements the provider interface with the stdlib UCloud
// form API client and SHA1 sorted-parameter signing. newDoer is a test seam.
type ucloudProvider struct {
	newDoer func() provider.HTTPDoer
}

var _ provider.ConfigExpander = (*ucloudProvider)(nil)

// New returns the UCloud CDN provider.
func New() provider.Provider {
	return newUCloudProvider()
}

func newUCloudProvider() *ucloudProvider {
	return &ucloudProvider{newDoer: provider.NewHTTPDoer}
}

func (p *ucloudProvider) Kind() string  { return Kind }
func (p *ucloudProvider) Label() string { return Label }

func (p *ucloudProvider) ParseConfig(values map[string]string) (provider.Config, error) {
	cfg, err := parseUCloudConfig(values)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func (p *ucloudProvider) newClient(cfg ucloudConfig) *ucloudClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = provider.NewHTTPDoer
	}
	return newUCloudClient(cfg.PublicKey, cfg.PrivateKey, cfg.ProjectID, newDoer())
}

// clientFor reuses the client created by ExpandConfig when the config was
// expanded, so one wildcard deploy operation owns one HTTP client.
func (p *ucloudProvider) clientFor(cfg ucloudConfig) *ucloudClient {
	if cfg.client != nil {
		return cfg.client
	}
	return p.newClient(cfg)
}

// ExpandConfig replaces "*.base" entries with the UCloud CDN domains returned
// by GetUcdnDomainInfoList that match them. Exact entries stay in place,
// wildcard matches are sorted lexicographically, and every entry is
// de-duplicated in first-seen order. The list response has no status field, so
// every returned domain in the configured account and project participates in
// matching; literal wildcard and malformed remote names are skipped by the
// shared matcher. A config without any wildcard is returned unchanged and
// never calls GetUcdnDomainInfoList, so a key with only certificate
// permissions keeps working.
func (p *ucloudProvider) ExpandConfig(ctx context.Context, cfg provider.Config) (provider.Config, error) {
	c, ok := cfg.(ucloudConfig)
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
		if ctx.Err() != nil {
			return nil, provider.ErrDeployCanceled
		}
		// Expansion errors are ordinary errors, never DomainFailure: the
		// expanded list does not exist yet. The remote message was already
		// discarded by the client, and domain names are never added here.
		return nil, ucloudListFailure(err, c.PublicKey, true)
	}
	if ctx.Err() != nil {
		return nil, provider.ErrDeployCanceled
	}
	// The request id and domain count are safe to log; domain names never are.
	sdk.Infof("ucloud domain list provider=%s domains=%d request_id=%s", Kind, len(list.domainIDs), list.requestID)

	candidates := make([]string, 0, len(list.domainIDs))
	for domain := range list.domainIDs {
		candidates = append(candidates, domain)
	}
	expanded, expansion, err := provider.ExpandWildcardDomains(ctx, c.CDNDomains, candidates, func(entry, total int) string {
		return fmt.Sprintf("wildcard entry %d of %d matched no CDN domains in this UCloud CDN account; only domains in this UCloud account/project returned by GetUcdnDomainInfoList participate in matching, and matching domains must be added and enabled in the UCloud CDN console first", entry, total)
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
	c.domainList = list
	return c, nil
}

func (p *ucloudProvider) DryRun(ctx context.Context, cfg provider.Config) (provider.Result, error) {
	c, ok := cfg.(ucloudConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.clientFor(c)
	domains, requestID, err := resolveUCloudDomains(ctx, client, c)
	if err != nil {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		return provider.Result{}, err
	}
	if ctx.Err() != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}

	return provider.Result{
		RequestID:    requestID,
		DomainStatus: fmt.Sprintf("%d of %d target domains found", len(domains), len(c.CDNDomains)),
	}, nil
}

func (p *ucloudProvider) Push(ctx context.Context, cfg provider.Config, cert sdk.DeployCertificate) (provider.Result, error) {
	c, ok := cfg.(ucloudConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.clientFor(c)
	// The domain list is fetched at most once per deploy operation, during
	// ExpandConfig for a wildcard config or on demand otherwise, and each
	// target is mapped to its DomainId before the certificate is uploaded.
	domainIDs, requestID, err := resolveUCloudDomains(ctx, client, c)
	if err != nil {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		return provider.Result{}, err
	}
	if ctx.Err() != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}

	chain := certificate.FullChainPEM(cert)
	certName := ucloudCertName(chain)

	uploadRequestID, err := client.addCertificate(ctx, certName, chain, cert.PrivateKeyPEM, cert.ChainPEM)
	if err != nil {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		// The upload is one operation for the whole certificate, not a
		// per-domain entry, so it is never annotated with a domain index.
		failure, _ := ucloudFailure(err, c.PublicKey)
		return provider.Result{}, failure
	}
	if ctx.Err() != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}
	result := provider.Result{RequestID: requestID}
	if uploadRequestID != "" {
		result.RequestID = uploadRequestID
	}

	// The certificate is uploaded once; each domain is then bound to it in
	// order and the first failure stops the operation.
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		bindRequestID, err := client.bindDomain(ctx, domainIDs[domain], certName)
		if err != nil {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			failure, annotate := ucloudFailure(err, c.PublicKey)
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
		if result.RequestID == "" {
			result.RequestID = bindRequestID
		}
	}
	return result, nil
}

// resolveUCloudDomains maps every target domain to its DomainId using the
// cached list fetched during wildcard expansion when present; otherwise it
// pages through GetUcdnDomainInfoList once. A missing target is a cdn_domain
// failure with the entry index; after wildcard expansion it also names the
// original config entry. The domain value itself is never placed in the error.
func resolveUCloudDomains(ctx context.Context, client *ucloudClient, cfg ucloudConfig) (map[string]string, string, error) {
	list := cfg.domainList
	if list == nil {
		var err error
		list, err = client.listDomains(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil, "", provider.ErrDeployCanceled
			}
			return nil, "", ucloudListFailure(err, cfg.PublicKey, false)
		}
	}

	domainIDs := make(map[string]string, len(cfg.CDNDomains))
	for i, domain := range cfg.CDNDomains {
		id, ok := list.domainIDs[domain]
		if !ok {
			missing := cfg.expansion.Annotate(ucloudMissingDomainFailure(), i)
			return nil, "", &provider.DomainFailure{
				Entry:    i + 1,
				Expanded: cfg.expansion.Active(),
				Err:      missing,
			}
		}
		domainIDs[domain] = id
	}
	return domainIDs, list.requestID, nil
}

type ucloudDomainList struct {
	requestID string
	domainIDs map[string]string
}
