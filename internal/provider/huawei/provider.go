// Package huawei implements the Huawei Cloud CDN deploy target with the
// stdlib SDK-HMAC-SHA256 client.
package huawei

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
	Kind = "huawei-cdn"
	// Label is the vendor name used in user-visible messages.
	Label = "Huawei Cloud CDN"

	huaweiEndpoint     = "https://cdn.myhuaweicloud.com"
	huaweiEndpointHost = "cdn.myhuaweicloud.com"
	huaweiSDKDate      = "20060102T150405Z"
	huaweiBatchSize    = 50

	fieldEnterpriseProjectID = "enterprise_project_id"

	// The wire path has no trailing slash. The signature canonical URI adds
	// the trailing slash separately in huaweiCanonicalURI.
	huaweiUpdatePath = "/v1.0/cdn/domains/config-https-info"
	huaweiListPath   = "/v1.0/cdn/domains"

	huaweiDomainConfigPrefix = "/v1.1/cdn/configuration/domains/"
	huaweiDomainConfigSuffix = "/configs"

	// Huawei documents a 20 KB limit for the uploaded certificate chain.
	huaweiMaxChainBytes = 20 * 1024
)

// huaweiConfig is the validated Huawei Cloud CDN target.
type huaweiConfig struct {
	AccessKeyID         string
	AccessKeySecret     string
	EnterpriseProjectID string
	CDNDomains          []string
}

func (c huaweiConfig) Domains() []string { return c.CDNDomains }

func parseHuaweiConfig(values map[string]string) (huaweiConfig, error) {
	cfg := huaweiConfig{
		AccessKeyID:         strings.TrimSpace(values[target.FieldAccessKeyID]),
		AccessKeySecret:     strings.TrimSpace(values[target.FieldAccessKeySecret]),
		EnterpriseProjectID: strings.TrimSpace(values[fieldEnterpriseProjectID]),
	}
	if cfg.AccessKeyID == "" {
		return huaweiConfig{}, sdk.InvalidConfig(target.FieldAccessKeyID, "AccessKey ID is required")
	}
	if cfg.AccessKeySecret == "" {
		return huaweiConfig{}, sdk.InvalidConfig(target.FieldAccessKeySecret, "AccessKey Secret is required")
	}

	domains, err := target.ParseDomains(values[target.FieldCDNDomain])
	if err != nil {
		return huaweiConfig{}, err
	}
	cfg.CDNDomains = domains
	return cfg, nil
}

// huaweiProvider implements the provider interface with the stdlib
// SDK-HMAC-SHA256 client. newDoer is a test seam.
type huaweiProvider struct {
	newDoer func() provider.HTTPDoer
}

// New returns the Huawei Cloud CDN provider.
func New() provider.Provider {
	return newHuaweiProvider()
}

func newHuaweiProvider() *huaweiProvider {
	return &huaweiProvider{newDoer: provider.NewHTTPDoer}
}

func (p *huaweiProvider) Kind() string  { return Kind }
func (p *huaweiProvider) Label() string { return Label }

func (p *huaweiProvider) ParseConfig(values map[string]string) (provider.Config, error) {
	cfg, err := parseHuaweiConfig(values)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func (p *huaweiProvider) client(cfg huaweiConfig) *huaweiClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = provider.NewHTTPDoer
	}
	return newHuaweiClient(cfg.AccessKeyID, cfg.AccessKeySecret, newDoer())
}

func (p *huaweiProvider) DryRun(ctx context.Context, cfg provider.Config) (provider.Result, error) {
	c, ok := cfg.(huaweiConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)
	var result provider.Result
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		detail, err := client.describeDomain(ctx, domain, c.EnterpriseProjectID)
		if err != nil {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			failure, annotate := huaweiFailure(err, c.AccessKeyID)
			if annotate {
				return provider.Result{}, &provider.DomainFailure{Entry: i + 1, Err: failure}
			}
			return provider.Result{}, failure
		}
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		if !detail.found {
			return provider.Result{}, &provider.DomainFailure{Entry: i + 1, Err: huaweiMissingDomainFailure()}
		}
		if i == 0 {
			result.RequestID = detail.requestID
			result.SSLStatus = detail.httpsStatus
			result.DomainStatus = detail.domainStatus
		}
	}
	return result, nil
}

func (p *huaweiProvider) Push(ctx context.Context, cfg provider.Config, cert sdk.DeployCertificate) (provider.Result, error) {
	c, ok := cfg.(huaweiConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	chain := certificate.FullChainPEM(cert)
	if len(chain) > huaweiMaxChainBytes {
		return provider.Result{}, sdk.InvalidParams(fmt.Sprintf(
			"Huawei Cloud CDN accepts a certificate chain up to %d KB; shorten the chain and retry",
			huaweiMaxChainBytes/1024))
	}

	client := p.client(c)
	certName := huaweiCertName(chain)

	// UpdateDomainMultiCertificates replaces the whole HTTPS setting set. Read
	// the current settings per domain first, then group domains that share
	// identical settings so one batch cannot overwrite another domain's HTTP/2,
	// origin protocol or force-redirect value.
	groupsByKey := make(map[huaweiHTTPSKey]*huaweiHTTPSGroup, len(c.CDNDomains))
	var groups []*huaweiHTTPSGroup
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		settings, _, err := client.showDomainFullConfig(ctx, domain, c.EnterpriseProjectID)
		if err != nil {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			failure, _ := huaweiFailure(err, c.AccessKeyID)
			return provider.Result{}, &provider.DomainFailure{Entry: i + 1, Err: failure}
		}
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}

		key := settings.key()
		group := groupsByKey[key]
		if group == nil {
			group = &huaweiHTTPSGroup{settings: *settings}
			groupsByKey[key] = group
			groups = append(groups, group)
		}
		group.domains = append(group.domains, domain)
		group.entries = append(group.entries, i)
	}

	var result provider.Result
	firstBatch := true
	for _, group := range groups {
		for start := 0; start < len(group.domains); start += huaweiBatchSize {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			end := start + huaweiBatchSize
			if end > len(group.domains) {
				end = len(group.domains)
			}
			batch := group.domains[start:end]
			entries := group.entries[start:end]

			outcome, err := client.updateHTTPS(ctx, batch, group.settings, c.EnterpriseProjectID, certName, chain, cert.PrivateKeyPEM)
			if err != nil {
				if ctx.Err() != nil {
					return provider.Result{}, provider.ErrDeployCanceled
				}
				failure, _ := huaweiFailure(err, c.AccessKeyID)
				return provider.Result{}, &provider.DomainFailure{Entry: entries[0] + 1, Err: failure}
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
					Entry: entries[index] + 1,
					Err:   sdk.InvalidConfig(target.FieldCDNDomain, huaweiDomainMessage(outcome.failureCode)),
				}
			}
			if firstBatch {
				result.RequestID = outcome.requestID
				firstBatch = false
			}
		}
	}
	return result, nil
}

// huaweiHTTPSettings is the subset of the ShowDomainFullConfig result that
// UpdateDomainMultiCertificates must echo back.
type huaweiHTTPSettings struct {
	http2           int
	accessOriginWay int
	redirectSwitch  int
	redirectType    string
}

// huaweiHTTPSKey is comparable so matching settings collapse into one group.
type huaweiHTTPSKey struct {
	http2           int
	accessOriginWay int
	redirectSwitch  int
	redirectType    string
}

type huaweiHTTPSGroup struct {
	settings huaweiHTTPSettings
	domains  []string
	entries  []int
}

func (s huaweiHTTPSettings) key() huaweiHTTPSKey {
	return huaweiHTTPSKey{
		http2:           s.http2,
		accessOriginWay: s.accessOriginWay,
		redirectSwitch:  s.redirectSwitch,
		redirectType:    s.redirectType,
	}
}

func (s huaweiHTTPSettings) forceRedirectHTTPS() int {
	if s.redirectSwitch == 1 && s.redirectType == "https" {
		return 1
	}
	return 0
}
