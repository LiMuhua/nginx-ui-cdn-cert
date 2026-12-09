// Package ucloud implements the UCloud CDN deploy target with the stdlib form
// API client and SHA1 sorted-parameter signing.
package ucloud

import (
	"context"
	"fmt"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/aliyun-cdn-cert/internal/certificate"
	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
	"github.com/limuhua/aliyun-cdn-cert/internal/target"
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

	domains, err := target.ParseDomains(values[target.FieldCDNDomain])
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

func (p *ucloudProvider) client(cfg ucloudConfig) *ucloudClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = provider.NewHTTPDoer
	}
	return newUCloudClient(cfg.PublicKey, cfg.PrivateKey, cfg.ProjectID, newDoer())
}

func (p *ucloudProvider) DryRun(ctx context.Context, cfg provider.Config) (provider.Result, error) {
	c, ok := cfg.(ucloudConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)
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

	client := p.client(c)
	// The domain list is fetched once and each target is mapped to its
	// DomainId before the certificate is uploaded.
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
				return provider.Result{}, &provider.DomainFailure{Entry: i + 1, Err: failure}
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

// resolveUCloudDomains pages through GetUcdnDomainInfoList once and maps every
// target domain to its DomainId. A missing target is a cdn_domain failure with
// the entry index; the domain value itself is never placed in the error.
func resolveUCloudDomains(ctx context.Context, client *ucloudClient, cfg ucloudConfig) (map[string]string, string, error) {
	list, err := client.listDomains(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, "", provider.ErrDeployCanceled
		}
		failure, _ := ucloudFailure(err, cfg.PublicKey)
		return nil, "", failure
	}

	domainIDs := make(map[string]string, len(cfg.CDNDomains))
	for i, domain := range cfg.CDNDomains {
		id, ok := list.domainIDs[domain]
		if !ok {
			return nil, "", &provider.DomainFailure{Entry: i + 1, Err: ucloudMissingDomainFailure()}
		}
		domainIDs[domain] = id
	}
	return domainIDs, list.requestID, nil
}

type ucloudDomainList struct {
	requestID string
	domainIDs map[string]string
}
