// Package aliyun implements the Aliyun CDN deploy target with the stdlib RPC
// client.
package aliyun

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
}

func (c aliyunConfig) Domains() []string { return c.CDNDomains }

// aliyunProvider implements the provider interface with the stdlib Aliyun RPC
// client. newDoer is a test seam; production uses a fresh HTTP client per
// deploy operation.
type aliyunProvider struct {
	newDoer func() provider.HTTPDoer
}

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

	domains, err := target.ParseDomains(values[target.FieldCDNDomain])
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

func (p *aliyunProvider) DryRun(ctx context.Context, cfg provider.Config) (provider.Result, error) {
	c, ok := cfg.(aliyunConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.newClient(c)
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
			return provider.Result{}, &provider.DomainFailure{Entry: i + 1, Err: aliyunFailure(err, c.AccessKeyID)}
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

	client := p.newClient(c)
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
			return provider.Result{}, &provider.DomainFailure{Entry: i + 1, Err: aliyunFailure(err, c.AccessKeyID)}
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
