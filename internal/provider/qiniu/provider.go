// Package qiniu implements the Qiniu CDN deploy target with the stdlib QBox
// and Qiniu request signing clients.
package qiniu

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

	domains, err := target.ParseDomains(values[target.FieldCDNDomain])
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

func (p *qiniuProvider) client(cfg qiniuConfig) *qiniuClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = provider.NewHTTPDoer
	}
	return newQiniuClient(cfg.AccessKey, cfg.SecretKey, newDoer())
}

func (p *qiniuProvider) DryRun(ctx context.Context, cfg provider.Config) (provider.Result, error) {
	c, ok := cfg.(qiniuConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)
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
				return provider.Result{}, &provider.DomainFailure{Entry: i + 1, Err: failure}
			}
			return provider.Result{}, failure
		}
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		if !detail.found {
			return provider.Result{}, &provider.DomainFailure{Entry: i + 1, Err: qiniuMissingDomainFailure()}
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

	client := p.client(c)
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
				return provider.Result{}, &provider.DomainFailure{Entry: i + 1, Err: failure}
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
