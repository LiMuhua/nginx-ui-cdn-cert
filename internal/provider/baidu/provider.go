// Package baidu implements the Baidu AI Cloud CDN deploy target with the
// stdlib BCE-HMAC-SHA256 client.
package baidu

import (
	"context"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
	"github.com/limuhua/aliyun-cdn-cert/internal/target"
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

	domains, err := target.ParseDomains(values[target.FieldCDNDomain])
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

func (p *baiduProvider) DryRun(ctx context.Context, cfg provider.Config) (provider.Result, error) {
	c, ok := cfg.(baiduConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)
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
				return provider.Result{}, &provider.DomainFailure{Entry: i + 1, Err: failure}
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

	client := p.client(c)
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

type baiduCertificateList struct {
	requestID    string
	certificates int
}
