// Package deploy implements the plugin's DeployHandler and DeployValidator.
// It dispatches to the provider registered for the request's target kind and
// owns the shared certificate validation, timeout, message and error mapping.
package deploy

import (
	"context"
	"errors"
	"fmt"
	"time"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/aliyun-cdn-cert/internal/certificate"
	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
)

var deployTotalTimeout = 4 * time.Minute

// Handler implements sdk.DeployHandler and sdk.DeployValidator by dispatching
// to the provider registered for the request's target kind.
type Handler struct {
	providers map[string]provider.Provider
}

// NewHandler returns a Handler with every vendor provider registered.
func NewHandler() *Handler {
	return &Handler{providers: defaultProviders()}
}

func (h *Handler) providerFor(kind string) (provider.Provider, error) {
	p, ok := h.providers[kind]
	if !ok {
		return nil, sdk.InvalidParams(fmt.Sprintf("unsupported deploy target kind %q", kind))
	}
	return p, nil
}

// Validate checks the target configuration without contacting any provider.
func (h *Handler) Validate(_ context.Context, kind string, values map[string]string) error {
	p, err := h.providerFor(kind)
	if err != nil {
		return err
	}
	cfg, err := p.ParseConfig(values)
	if err != nil {
		return err
	}
	return requireCDNDomains(cfg.Domains())
}

// Push uploads the certificate to the target, or only verifies it during a
// dry run. All user-visible text is built here from the provider label and a
// safe result, never from config values or the certificate.
func (h *Handler) Push(ctx context.Context, req sdk.DeployRequest) (string, error) {
	p, err := h.providerFor(req.Kind)
	if err != nil {
		return "", err
	}

	cfg, err := p.ParseConfig(req.Config)
	if err != nil {
		return "", err
	}
	if ctx.Err() != nil {
		return "", sdk.Internal("deploy request was canceled before contacting " + p.Label())
	}

	ctx, cancel := context.WithTimeout(ctx, deployTotalTimeout)
	defer cancel()

	if expander, ok := p.(provider.ConfigExpander); ok {
		expanded, err := expander.ExpandConfig(ctx, cfg)
		if err != nil {
			return "", mapProviderError(p, ctx, err, cfg.Domains())
		}
		if expanded == nil {
			return "", sdk.Internal("internal provider configuration mismatch")
		}
		cfg = expanded
	}
	domains := cfg.Domains()
	if err := requireCDNDomains(domains); err != nil {
		return "", err
	}
	leaf, err := certificate.Validate(req.Certificate, domains)
	if err != nil {
		return "", err
	}

	sdk.Infof("deploy provider=%s domains=%d", p.Kind(), len(domains))

	var result provider.Result
	if req.DryRun {
		result, err = p.DryRun(ctx, cfg)
	} else {
		result, err = p.Push(ctx, cfg, req.Certificate)
	}
	if err != nil {
		return "", mapProviderError(p, ctx, err, domains)
	}

	if req.DryRun {
		sdk.Infof("deploy dry run succeeded provider=%s domains=%d request_id=%s", p.Kind(), len(domains), result.RequestID)
		return dryRunMessage(p.Label(), len(domains), leaf.NotAfter, result.SSLStatus, result.DomainStatus, result.RequestID), nil
	}
	sdk.Infof("deploy push succeeded provider=%s domains=%d request_id=%s", p.Kind(), len(domains), result.RequestID)
	return successMessage(p.Label(), len(domains), leaf.NotAfter, result.RequestID), nil
}

// mapProviderError maps a cancellation or a per-domain failure from the
// expansion or deploy stage with the same rules. The total count comes from
// the domain list valid for that stage, never from remote or config text.
func mapProviderError(p provider.Provider, ctx context.Context, err error, domains []string) error {
	if ctx.Err() != nil || errors.Is(err, provider.ErrDeployCanceled) {
		return sdk.Internal("deploy request canceled or timed out while contacting " + p.Label())
	}
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		return withDomainEntry(failure.Err, failure.Entry, len(domains), failure.Expanded)
	}
	return err
}
