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
	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/cdn-cert/internal/certificate"
	"github.com/limuhua/cdn-cert/internal/provider"
)

var deployTotalTimeout = 4 * time.Minute

// Handler implements sdk.DeployHandler, sdk.DeployValidator and
// sdk.DeployValidatorWithCertificate by dispatching to the provider
// registered for the request's target kind.
type Handler struct {
	providers map[string]provider.Provider
}

var (
	_ sdk.DeployValidator                = (*Handler)(nil)
	_ sdk.DeployValidatorWithCertificate = (*Handler)(nil)
)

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
// It is the compatibility form for hosts that send no certificate context and
// no locale, so its details stay English.
func (h *Handler) Validate(ctx context.Context, kind string, values map[string]string) error {
	return h.validate(ctx, protocol.DeployValidateParams{Kind: kind, Config: values})
}

// ValidateWithCertificate checks the target configuration and, when the host
// sent a certificate context, that the configured CDN domains are covered by
// that certificate. It never contacts a provider and never checks the private
// key. The two fixed InvalidConfig details (a missing CDN domain and an
// uncovered certificate entry) use params.Locale; other errors stay as their
// producer returned them.
func (h *Handler) ValidateWithCertificate(ctx context.Context, params protocol.DeployValidateParams) error {
	return h.validate(ctx, params)
}

func (h *Handler) validate(ctx context.Context, params protocol.DeployValidateParams) error {
	p, err := h.providerFor(params.Kind)
	if err != nil {
		return err
	}
	cfg, err := p.ParseConfig(params.Config)
	if err != nil {
		return localizeError(err, params.Locale)
	}
	domains := cfg.Domains()
	if err := requireCDNDomains(domains, params.Locale); err != nil {
		return err
	}
	if params.Certificate != nil {
		if err := certificate.ValidateContext(ctx, *params.Certificate, domains); err != nil {
			return localizeError(err, params.Locale)
		}
	}
	return nil
}

// Push uploads the certificate to the target, or only verifies it during a
// dry run. All user-visible text is built here from the provider label and a
// safe result, never from config values or the certificate. The two fixed
// InvalidConfig details (a missing CDN domain and an uncovered certificate
// entry) use req.Locale; provider, network and other errors stay as their
// producer returned them.
func (h *Handler) Push(ctx context.Context, req sdk.DeployRequest) (string, error) {
	p, err := h.providerFor(req.Kind)
	if err != nil {
		return "", err
	}

	cfg, err := p.ParseConfig(req.Config)
	if err != nil {
		return "", localizeError(err, req.Locale)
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
	if err := requireCDNDomains(domains, req.Locale); err != nil {
		return "", err
	}
	leaf, err := certificate.Validate(req.Certificate, domains)
	if err != nil {
		return "", localizeError(err, req.Locale)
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
