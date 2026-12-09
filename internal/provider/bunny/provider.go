// Package bunny implements the Bunny CDN deploy target with the stdlib Bunny
// CDN client.
package bunny

import (
	"context"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/aliyun-cdn-cert/internal/certificate"
	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
	"github.com/limuhua/aliyun-cdn-cert/internal/target"
)

const (
	// Kind is the target code declared in the plugin manifest.
	Kind = "bunny-cdn"
	// Label is the vendor name used in user-visible messages.
	Label = "Bunny CDN"

	bunnyEndpoint     = "https://api.bunny.net"
	bunnyEndpointHost = "api.bunny.net"

	fieldBunnyAPIKey     = "api_key"
	fieldBunnyPullZoneID = "pull_zone_id"
)

// bunnyConfig is the validated Bunny CDN target.
type bunnyConfig struct {
	APIKey     string
	PullZoneID string
	CDNDomains []string
}

func (c bunnyConfig) Domains() []string { return c.CDNDomains }

func parseBunnyConfig(values map[string]string) (bunnyConfig, error) {
	cfg := bunnyConfig{
		APIKey:     strings.TrimSpace(values[fieldBunnyAPIKey]),
		PullZoneID: strings.TrimSpace(values[fieldBunnyPullZoneID]),
	}
	if cfg.APIKey == "" {
		return bunnyConfig{}, sdk.InvalidConfig(fieldBunnyAPIKey, "API key is required")
	}
	if cfg.PullZoneID == "" {
		return bunnyConfig{}, sdk.InvalidConfig(fieldBunnyPullZoneID, "Pull zone ID is required")
	}
	if !validBunnyPullZoneID(cfg.PullZoneID) {
		return bunnyConfig{}, sdk.InvalidConfig(fieldBunnyPullZoneID,
			"Pull zone ID must be a positive numeric ID, for example 123456")
	}

	domains, err := target.ParseDomains(values[target.FieldCDNDomain])
	if err != nil {
		return bunnyConfig{}, err
	}
	cfg.CDNDomains = domains
	return cfg, nil
}

// validBunnyPullZoneID accepts only a positive decimal integer. The value is
// placed in the request path, so signs, spaces and other shapes are rejected
// before any network access.
func validBunnyPullZoneID(value string) bool {
	if value == "" || len(value) > 19 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	id, err := strconv.ParseInt(value, 10, 64)
	return err == nil && id > 0
}

// bunnyProvider implements the provider interface with the stdlib Bunny CDN
// client. newDoer is a test seam.
type bunnyProvider struct {
	newDoer func() provider.HTTPDoer
}

// New returns the Bunny CDN provider.
func New() provider.Provider {
	return newBunnyProvider()
}

func newBunnyProvider() *bunnyProvider {
	return &bunnyProvider{newDoer: provider.NewHTTPDoer}
}

func (p *bunnyProvider) Kind() string  { return Kind }
func (p *bunnyProvider) Label() string { return Label }

func (p *bunnyProvider) ParseConfig(values map[string]string) (provider.Config, error) {
	cfg, err := parseBunnyConfig(values)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func (p *bunnyProvider) client(cfg bunnyConfig) *bunnyClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = provider.NewHTTPDoer
	}
	return newBunnyClient(cfg.APIKey, newDoer())
}

func (p *bunnyProvider) DryRun(ctx context.Context, cfg provider.Config) (provider.Result, error) {
	c, ok := cfg.(bunnyConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)
	if ctx.Err() != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}
	zone, err := client.getPullZone(ctx, c.PullZoneID)
	if err != nil {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		failure, annotate := bunnyFailure(err, c.APIKey)
		if annotate {
			return provider.Result{}, &provider.DomainFailure{Entry: 1, Err: failure}
		}
		return provider.Result{}, failure
	}
	if ctx.Err() != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}

	result := provider.Result{RequestID: zone.requestID}
	present := 0
	certified := 0
	for _, domain := range c.CDNDomains {
		hasCertificate, ok := zone.hostnames[domain]
		if !ok {
			continue
		}
		present++
		if hasCertificate {
			certified++
		}
	}
	result.SSLStatus = bunnyCertificateStatus(certified, len(c.CDNDomains))
	result.DomainStatus = fmt.Sprintf("%d of %d target hostnames present", present, len(c.CDNDomains))
	return result, nil
}

func (p *bunnyProvider) Push(ctx context.Context, cfg provider.Config, cert sdk.DeployCertificate) (provider.Result, error) {
	c, ok := cfg.(bunnyConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)

	// Refresh the hostname list once before the loop; local state is then
	// updated after each successful addHostname call.
	zone, err := client.getPullZone(ctx, c.PullZoneID)
	if err != nil {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		failure, annotate := bunnyFailure(err, c.APIKey)
		if annotate {
			return provider.Result{}, &provider.DomainFailure{Entry: 1, Err: failure}
		}
		return provider.Result{}, failure
	}
	if ctx.Err() != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}

	hostnames := zone.hostnames
	var result provider.Result
	result.RequestID = zone.requestID

	chain := certificate.FullChainPEM(cert)
	certificateB64 := base64.StdEncoding.EncodeToString([]byte(chain))
	certificateKey := base64.StdEncoding.EncodeToString([]byte(cert.PrivateKeyPEM))

	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		if _, ok := hostnames[domain]; !ok {
			requestID, err := client.addHostname(ctx, c.PullZoneID, domain)
			if err != nil {
				if ctx.Err() != nil {
					return provider.Result{}, provider.ErrDeployCanceled
				}
				failure, annotate := bunnyFailure(err, c.APIKey)
				if annotate {
					return provider.Result{}, &provider.DomainFailure{Entry: i + 1, Err: failure}
				}
				return provider.Result{}, failure
			}
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			hostnames[domain] = false
			if result.RequestID == "" {
				result.RequestID = requestID
			}
		}

		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		requestID, err := client.addCertificate(ctx, c.PullZoneID, domain, certificateB64, certificateKey)
		if err != nil {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			failure, annotate := bunnyFailure(err, c.APIKey)
			if annotate {
				return provider.Result{}, &provider.DomainFailure{Entry: i + 1, Err: failure}
			}
			return provider.Result{}, failure
		}
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		hostnames[domain] = true
		if result.RequestID == "" {
			result.RequestID = requestID
		}
	}
	return result, nil
}

type bunnyPullZone struct {
	requestID string
	// hostnames maps a normalized hostname to its HasCertificate flag.
	hostnames map[string]bool
}

// bunnyCertificateStatus describes certificate presence across the configured
// domains only: all, some, or none.
func bunnyCertificateStatus(certified, total int) string {
	switch {
	case certified == 0:
		return "no certificate"
	case certified == total:
		return "certificate configured on all target hostnames"
	default:
		return fmt.Sprintf("certificate configured on %d of %d target hostnames", certified, total)
	}
}
