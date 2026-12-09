package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"
)

var deployTotalTimeout = 4 * time.Minute

// providerConfig is the parsed and validated form values of one deploy
// target. Providers may carry vendor-specific settings in their concrete type.
type providerConfig interface {
	Domains() []string
}

// provider is one CDN vendor implementation. A new vendor registers a provider
// in providerRegistry; shared parsing, certificate validation, timeout,
// message building and error annotation then apply without further changes.
type provider interface {
	// Kind is the target code declared in the plugin manifest.
	Kind() string
	// Label is the vendor name used in user-visible messages.
	Label() string
	// ParseConfig validates the target form values without any network access.
	ParseConfig(values map[string]string) (providerConfig, error)
	// DryRun checks the target without changing anything.
	DryRun(ctx context.Context, cfg providerConfig) (deployResult, error)
	// Push deploys the certificate to every configured domain.
	Push(ctx context.Context, cfg providerConfig, cert sdk.DeployCertificate) (deployResult, error)
}

// providerRegistry maps a target kind code to its implementation.
type providerRegistry map[string]provider

// defaultProviders is the registry extension point for later vendors.
func defaultProviders() providerRegistry {
	aliyun := newAliyunProvider()
	tencent := newTencentProvider()
	huawei := newHuaweiProvider()
	cloudflare := newCloudflareProvider()
	baidu := newBaiduProvider()
	volcengine := newVolcengineProvider()
	qiniu := newQiniuProvider()
	bunny := newBunnyProvider()
	ucloud := newUCloudProvider()
	fastly := newFastlyProvider()

	return providerRegistry{
		aliyun.Kind():     aliyun,
		tencent.Kind():    tencent,
		huawei.Kind():     huawei,
		cloudflare.Kind(): cloudflare,
		baidu.Kind():      baidu,
		volcengine.Kind(): volcengine,
		qiniu.Kind():      qiniu,
		bunny.Kind():      bunny,
		ucloud.Kind():     ucloud,
		fastly.Kind():     fastly,
	}
}

// deployResult is the provider outcome the shared message builder may use.
type deployResult struct {
	requestID    string
	sslStatus    string
	domainStatus string
}

// domainFailure marks a provider error caused by one entry of the domain
// list. The handler adds "entry N of M" only when the mapped field is
// cdn_domain; credentials and other fields pass through unannotated.
type domainFailure struct {
	entry int
	err   error
}

func (f *domainFailure) Error() string { return f.err.Error() }
func (f *domainFailure) Unwrap() error { return f.err }

// errDeployCanceled reports that the request context or the total timeout
// stopped the operation.
var errDeployCanceled = errors.New("deploy request canceled")

// deployHandler implements sdk.DeployHandler and sdk.DeployValidator by
// dispatching to the provider registered for the request's target kind.
type deployHandler struct {
	providers providerRegistry
}

func newDeployHandler() *deployHandler {
	return &deployHandler{providers: defaultProviders()}
}

func (h *deployHandler) providerFor(kind string) (provider, error) {
	p, ok := h.providers[kind]
	if !ok {
		return nil, sdk.InvalidParams(fmt.Sprintf("unsupported deploy target kind %q", kind))
	}
	return p, nil
}

// Validate checks the target configuration without contacting any provider.
func (h *deployHandler) Validate(_ context.Context, kind string, values map[string]string) error {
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

// requireCDNDomains keeps the shared contract that every deploy target has at
// least one CDN domain, even if a provider's ParseConfig forgets to check.
func requireCDNDomains(domains []string) error {
	if len(domains) == 0 {
		return sdk.InvalidConfig(fieldCDNDomain, "at least one CDN domain is required")
	}
	return nil
}

// Push uploads the certificate to the target, or only verifies it during a
// dry run. All user-visible text is built here from the provider label and a
// safe result, never from config values or the certificate.
func (h *deployHandler) Push(ctx context.Context, req sdk.DeployRequest) (string, error) {
	p, err := h.providerFor(req.Kind)
	if err != nil {
		return "", err
	}

	cfg, err := p.ParseConfig(req.Config)
	if err != nil {
		return "", err
	}
	domains := cfg.Domains()
	if err := requireCDNDomains(domains); err != nil {
		return "", err
	}
	leaf, err := validateCertificate(req.Certificate, domains)
	if err != nil {
		return "", err
	}
	if ctx.Err() != nil {
		return "", sdk.Internal("deploy request was canceled before contacting " + p.Label())
	}

	ctx, cancel := context.WithTimeout(ctx, deployTotalTimeout)
	defer cancel()

	sdk.Infof("deploy provider=%s domains=%d", p.Kind(), len(domains))

	var result deployResult
	if req.DryRun {
		result, err = p.DryRun(ctx, cfg)
	} else {
		result, err = p.Push(ctx, cfg, req.Certificate)
	}
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, errDeployCanceled) {
			return "", sdk.Internal("deploy request canceled or timed out while contacting " + p.Label())
		}
		var failure *domainFailure
		if errors.As(err, &failure) {
			err = withDomainEntry(failure.err, failure.entry, len(domains))
		}
		return "", err
	}

	if req.DryRun {
		sdk.Infof("deploy dry run succeeded provider=%s domains=%d request_id=%s", p.Kind(), len(domains), result.requestID)
		return dryRunMessage(p.Label(), len(domains), leaf.NotAfter, result.sslStatus, result.domainStatus, result.requestID), nil
	}
	sdk.Infof("deploy push succeeded provider=%s domains=%d request_id=%s", p.Kind(), len(domains), result.requestID)
	return successMessage(p.Label(), len(domains), leaf.NotAfter, result.requestID), nil
}

// withDomainEntry annotates an InvalidConfig error for the cdn_domain field
// with the one-based entry index and total count. It never includes the
// domain value. Other errors pass through unchanged.
func withDomainEntry(err error, entry, total int) error {
	var rpcErr *protocol.Error
	if !errors.As(err, &rpcErr) || rpcErr.Code != protocol.CodeInvalidConfig {
		return err
	}
	data, ok := rpcErr.Data.(protocol.InvalidConfigData)
	if !ok || data.Field != fieldCDNDomain {
		return err
	}
	return &protocol.Error{
		Code:    rpcErr.Code,
		Message: fmt.Sprintf("%s (entry %d of %d)", rpcErr.Message, entry, total),
		Data:    rpcErr.Data,
	}
}

func dryRunMessage(label string, domainCount int, notAfter time.Time, sslStatus, domainStatus, requestID string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Dry run: %s credentials and %s verified; would upload the certificate", label, domainCountLabel(domainCount))
	fmt.Fprintf(&b, " (expires %s) with SSL enabled", notAfter.UTC().Format(time.RFC3339))
	if sslStatus != "" {
		fmt.Fprintf(&b, "; current SSL status is %s", sslStatus)
	}
	if domainStatus != "" {
		fmt.Fprintf(&b, "; current domain status is %s", domainStatus)
	}
	b.WriteString(". No changes were made")
	if requestID != "" {
		fmt.Fprintf(&b, " (RequestId: %s)", requestID)
	}
	b.WriteString(".")
	return b.String()
}

func successMessage(label string, domainCount int, notAfter time.Time, requestID string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Certificate deployed to %s on the %s target with SSL enabled; expires %s",
		domainCountLabel(domainCount), label, notAfter.UTC().Format(time.RFC3339))
	if requestID != "" {
		fmt.Fprintf(&b, "; RequestId: %s", requestID)
	}
	b.WriteString(".")
	return b.String()
}

func domainCountLabel(count int) string {
	if count == 1 {
		return "1 CDN domain"
	}
	return fmt.Sprintf("%d CDN domains", count)
}
