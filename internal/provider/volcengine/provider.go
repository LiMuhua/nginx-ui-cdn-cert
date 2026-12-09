// Package volcengine implements the Volcengine CDN deploy target with the
// stdlib Signature V4 client.
package volcengine

import (
	"context"
	"regexp"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/aliyun-cdn-cert/internal/certificate"
	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
	"github.com/limuhua/aliyun-cdn-cert/internal/target"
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

	domains, err := target.ParseDomains(values[target.FieldCDNDomain])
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

func (p *volcengineProvider) client(cfg volcengineConfig) *volcengineClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = provider.NewHTTPDoer
	}
	return newVolcengineClient(cfg.AccessKeyID, cfg.SecretAccessKey, newDoer())
}

func (p *volcengineProvider) DryRun(ctx context.Context, cfg provider.Config) (provider.Result, error) {
	c, ok := cfg.(volcengineConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)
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
				return provider.Result{}, &provider.DomainFailure{Entry: i + 1, Err: failure}
			}
			return provider.Result{}, failure
		}
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		if !detail.found {
			return provider.Result{}, &provider.DomainFailure{Entry: i + 1, Err: volcengineMissingDomainFailure()}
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

	client := p.client(c)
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
				return provider.Result{}, &provider.DomainFailure{Entry: start + 1, Err: failure}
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
			return provider.Result{}, &provider.DomainFailure{
				Entry: start + index + 1,
				Err:   sdk.InvalidConfig(target.FieldCDNDomain, volcengineDomainMessage(outcome.failureCode)),
			}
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
