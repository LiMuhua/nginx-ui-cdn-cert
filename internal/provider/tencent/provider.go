// Package tencent implements the Tencent Cloud CDN deploy target with the
// stdlib TC3-HMAC-SHA256 client.
package tencent

import (
	"context"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/aliyun-cdn-cert/internal/certificate"
	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
	"github.com/limuhua/aliyun-cdn-cert/internal/target"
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
}

func (c tencentConfig) Domains() []string { return c.CDNDomains }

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

	domains, err := target.ParseDomains(values[target.FieldCDNDomain])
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

func (p *tencentProvider) client(cfg tencentConfig) *tencentClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = provider.NewHTTPDoer
	}
	return newTencentClient(cfg.SecretID, cfg.SecretKey, newDoer())
}

func (p *tencentProvider) DryRun(ctx context.Context, cfg provider.Config) (provider.Result, error) {
	c, ok := cfg.(tencentConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)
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
				return provider.Result{}, &provider.DomainFailure{Entry: i + 1, Err: failure}
			}
			return provider.Result{}, failure
		}
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		match, found := detail.find(domain)
		if !found {
			return provider.Result{}, &provider.DomainFailure{Entry: i + 1, Err: tencentMissingDomainFailure()}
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

	client := p.client(c)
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
				return provider.Result{}, &provider.DomainFailure{Entry: i + 1, Err: failure}
			}
			return provider.Result{}, failure
		}
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		match, found := detail.find(domain)
		if !found {
			return provider.Result{}, &provider.DomainFailure{Entry: i + 1, Err: tencentMissingDomainFailure()}
		}

		https, err := tencentHTTPSForUpdate(match.https, chain, cert.PrivateKeyPEM)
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
				return provider.Result{}, &provider.DomainFailure{Entry: i + 1, Err: failure}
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
