// Package fastly implements the Fastly CDN deploy target with the stdlib
// Fastly JSON:API client.
package fastly

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/cdn-cert/internal/certificate"
	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/target"
)

const (
	// Kind is the target code declared in the plugin manifest.
	Kind = "fastly-cdn"
	// Label is the vendor name used in user-visible messages.
	Label = "Fastly CDN"

	fastlyAPIBase      = "https://api.fastly.com"
	fastlyEndpointHost = "api.fastly.com"
	fastlyMediaType    = "application/vnd.api+json"

	fieldFastlyAPIToken           = "api_token"
	fieldFastlyTLSConfigurationID = "tls_configuration_id"
)

// fastlyConfig is the validated Fastly CDN target.
type fastlyConfig struct {
	APIToken      string
	Configuration string
	CDNDomains    []string

	// expansion records how wildcard entries were replaced with actual TLS
	// domains that already have activations in Fastly, so a later Push or
	// DryRun failure can name the original config entry without echoing the
	// domain. The zero value is inactive.
	expansion provider.Expansion
	// client caches the client created during wildcard expansion so Push and
	// DryRun reuse it instead of building a second HTTP client.
	client *fastlyClient
}

func (c fastlyConfig) Domains() []string { return c.CDNDomains }

func parseFastlyConfig(values map[string]string) (fastlyConfig, error) {
	cfg := fastlyConfig{
		APIToken:      strings.TrimSpace(values[fieldFastlyAPIToken]),
		Configuration: strings.TrimSpace(values[fieldFastlyTLSConfigurationID]),
	}
	if cfg.APIToken == "" {
		return fastlyConfig{}, sdk.InvalidConfig(fieldFastlyAPIToken, "API token is required")
	}
	for _, r := range cfg.APIToken {
		if r <= 0x20 || r == 0x7f {
			return fastlyConfig{}, sdk.InvalidConfig(fieldFastlyAPIToken,
				"API token must not contain whitespace or control characters")
		}
	}
	if cfg.Configuration != "" && !fastlySafeID(cfg.Configuration) {
		return fastlyConfig{}, sdk.InvalidConfig(fieldFastlyTLSConfigurationID,
			"TLS Configuration ID must be an alphanumeric identifier of at most 64 characters")
	}

	// Wildcard entries are syntactic only: ExpandConfig replaces each wildcard
	// with the TLS domains that already have activations in Fastly before
	// deployment.
	domains, err := target.ParseDomainsAllowWildcards(values[target.FieldCDNDomain])
	if err != nil {
		return fastlyConfig{}, err
	}
	cfg.CDNDomains = domains
	return cfg, nil
}

// fastlyProvider implements the provider interface with the stdlib Fastly
// JSON:API client. newDoer is a test seam.
type fastlyProvider struct {
	newDoer func() provider.HTTPDoer
}

var _ provider.ConfigExpander = (*fastlyProvider)(nil)

// New returns the Fastly CDN provider.
func New() provider.Provider {
	return newFastlyProvider()
}

func newFastlyProvider() *fastlyProvider {
	return &fastlyProvider{newDoer: provider.NewHTTPDoer}
}

func (p *fastlyProvider) Kind() string  { return Kind }
func (p *fastlyProvider) Label() string { return Label }

func (p *fastlyProvider) ParseConfig(values map[string]string) (provider.Config, error) {
	cfg, err := parseFastlyConfig(values)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func (p *fastlyProvider) client(cfg fastlyConfig) *fastlyClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = provider.NewHTTPDoer
	}
	return newFastlyClient(cfg.APIToken, newDoer())
}

// clientFor reuses the client created by ExpandConfig when the config was
// expanded, so one wildcard deploy operation owns one HTTP client.
func (p *fastlyProvider) clientFor(cfg fastlyConfig) *fastlyClient {
	if cfg.client != nil {
		return cfg.client
	}
	return p.client(cfg)
}

// ExpandConfig replaces "*.base" entries with the TLS domains that already
// have activations visible to the token, optionally scoped to the configured
// TLS configuration. Exact entries stay in place, wildcard matches are sorted
// lexicographically, and every entry is de-duplicated in first-seen order. A
// config without any wildcard is returned unchanged and never calls the API.
func (p *fastlyProvider) ExpandConfig(ctx context.Context, cfg provider.Config) (provider.Config, error) {
	c, ok := cfg.(fastlyConfig)
	if !ok {
		return nil, sdk.Internal("internal provider configuration mismatch")
	}

	if !provider.HasWildcard(c.CDNDomains) {
		return c, nil
	}

	if ctx.Err() != nil {
		return nil, provider.ErrDeployCanceled
	}
	client := p.client(c)
	configIDs, requestID, err := client.listConfigurations(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, provider.ErrDeployCanceled
		}
		// Expansion errors are ordinary errors, never DomainFailure: the
		// expanded list does not exist yet.
		failure, _ := fastlyFailure(err)
		return nil, failure
	}
	if c.Configuration != "" && !fastlyContainsID(configIDs, c.Configuration) {
		return nil, sdk.InvalidConfig(fieldFastlyTLSConfigurationID,
			"Fastly CDN did not find the configured TLS configuration. Check the TLS Configuration ID")
	}
	if ctx.Err() != nil {
		return nil, provider.ErrDeployCanceled
	}

	candidates, listRequestID, err := client.listActivationDomains(ctx, c.Configuration)
	if err != nil {
		if ctx.Err() != nil {
			return nil, provider.ErrDeployCanceled
		}
		failure, _ := fastlyFailure(err)
		return nil, failure
	}
	if requestID == "" {
		requestID = listRequestID
	}
	if ctx.Err() != nil {
		return nil, provider.ErrDeployCanceled
	}
	sdk.Infof("fastly TLS activation domain list provider=%s domains=%d request_id=%s",
		Kind, len(candidates), requestID)

	zeroMatchMessage := func(entry, total int) string {
		if c.Configuration != "" {
			return fmt.Sprintf("wildcard entry %d of %d matched no CDN domains: only domains with TLS activations visible to this token in the configured TLS configuration participate; ensure the domain has a TLS activation in Fastly first", entry, total)
		}
		return fmt.Sprintf("wildcard entry %d of %d matched no CDN domains: only domains with TLS activations visible to this token participate; ensure the domain has a TLS activation in Fastly first", entry, total)
	}
	expanded, expansion, err := provider.ExpandWildcardDomains(ctx, c.CDNDomains, candidates, zeroMatchMessage)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, provider.ErrDeployCanceled
	}

	c.CDNDomains = expanded
	c.expansion = expansion
	c.client = client
	return c, nil
}

func (p *fastlyProvider) DryRun(ctx context.Context, cfg provider.Config) (provider.Result, error) {
	c, ok := cfg.(fastlyConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}
	if ctx.Err() != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}

	client := p.clientFor(c)
	configIDs, requestID, err := client.listConfigurations(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		failure, _ := fastlyFailure(err)
		return provider.Result{}, failure
	}
	if c.Configuration != "" && !fastlyContainsID(configIDs, c.Configuration) {
		return provider.Result{}, sdk.InvalidConfig(fieldFastlyTLSConfigurationID,
			"Fastly CDN did not find the configured TLS configuration. Check the TLS Configuration ID")
	}
	if ctx.Err() != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}

	activated := 0
	certified := 0
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		activations, callRequestID, err := client.listActivations(ctx, domain)
		if err != nil {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			failure, annotate := fastlyFailure(err)
			if annotate {
				return provider.Result{}, &provider.DomainFailure{
					Entry:    i + 1,
					Expanded: c.expansion.Active(),
					Err:      c.expansion.Annotate(failure, i),
				}
			}
			return provider.Result{}, failure
		}
		if requestID == "" {
			requestID = callRequestID
		}
		if len(activations) == 0 {
			continue
		}
		activated++
		for _, activation := range activations {
			if activation.CertificateID != "" {
				certified++
				break
			}
			// One domain counts once even if Fastly lists several activations.
		}
	}
	if ctx.Err() != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}

	return provider.Result{
		RequestID:    requestID,
		SSLStatus:    fastlyActivationStatus(activated, len(c.CDNDomains)),
		DomainStatus: fastlyCertificateStatus(certified, len(c.CDNDomains)),
	}, nil
}

func (p *fastlyProvider) Push(ctx context.Context, cfg provider.Config, cert sdk.DeployCertificate) (provider.Result, error) {
	c, ok := cfg.(fastlyConfig)
	if !ok {
		return provider.Result{}, sdk.Internal("internal provider configuration mismatch")
	}
	if ctx.Err() != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}

	leaf, err := fastlyLeafCertificate(cert.CertificatePEM)
	if err != nil {
		return provider.Result{}, sdk.Internal("Fastly CDN could not parse the leaf certificate")
	}

	client := p.clientFor(c)
	configIDs, requestID, err := client.listConfigurations(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		failure, _ := fastlyFailure(err)
		return provider.Result{}, failure
	}
	if c.Configuration != "" && !fastlyContainsID(configIDs, c.Configuration) {
		return provider.Result{}, sdk.InvalidConfig(fieldFastlyTLSConfigurationID,
			"Fastly CDN did not find the configured TLS configuration. Check the TLS Configuration ID")
	}
	if ctx.Err() != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}

	selected := make([]*fastlyActivation, len(c.CDNDomains))
	allActivations := make([]fastlyActivation, 0, len(c.CDNDomains))
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		activations, callRequestID, err := client.listActivations(ctx, domain)
		if err != nil {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			failure, annotate := fastlyFailure(err)
			if annotate {
				return provider.Result{}, &provider.DomainFailure{
					Entry:    i + 1,
					Expanded: c.expansion.Active(),
					Err:      c.expansion.Annotate(failure, i),
				}
			}
			return provider.Result{}, failure
		}
		if requestID == "" {
			requestID = callRequestID
		}
		activation, err := fastlyActivationForConfig(activations, c.Configuration)
		if err != nil {
			return provider.Result{}, err
		}
		selected[i] = activation
		allActivations = append(allActivations, activations...)
	}
	if ctx.Err() != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}

	certificateID := fastlyReusableCertificate(allActivations, leaf)
	if certificateID == "" {
		name := fastlyMaterialName(cert)
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		if callRequestID, err := client.createPrivateKey(ctx, cert.PrivateKeyPEM, name); err != nil {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			failure, _ := fastlyFailure(err)
			return provider.Result{}, failure
		} else if requestID == "" {
			requestID = callRequestID
		}
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		newID, certificateDomains, callRequestID, err := client.createCertificate(ctx, certificate.FullChainPEM(cert), name)
		if err != nil {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			failure, _ := fastlyFailure(err)
			return provider.Result{}, failure
		}
		if requestID == "" {
			requestID = callRequestID
		}
		if entry := fastlyFirstMissingDomain(certificateDomains, c.CDNDomains); entry != 0 {
			missingErr := sdk.InvalidConfig(target.FieldCDNDomain,
				"Fastly CDN did not derive every configured CDN domain from the uploaded certificate. Ensure the certificate SAN covers each exact hostname and the chain is valid")
			return provider.Result{}, &provider.DomainFailure{
				Entry:    entry,
				Expanded: c.expansion.Active(),
				Err:      c.expansion.Annotate(missingErr, entry-1),
			}
		}
		certificateID = newID
	}
	if ctx.Err() != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}

	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return provider.Result{}, provider.ErrDeployCanceled
		}
		activation := selected[i]
		if activation != nil && activation.CertificateID == certificateID {
			continue
		}

		var callRequestID string
		if activation != nil {
			callRequestID, err = client.updateActivation(ctx, activation.ID, certificateID)
		} else {
			callRequestID, err = client.createActivation(ctx, domain, certificateID, c.Configuration)
		}
		if err != nil {
			if ctx.Err() != nil {
				return provider.Result{}, provider.ErrDeployCanceled
			}
			failure, annotate := fastlyFailure(err)
			if annotate {
				return provider.Result{}, &provider.DomainFailure{
					Entry:    i + 1,
					Expanded: c.expansion.Active(),
					Err:      c.expansion.Annotate(failure, i),
				}
			}
			return provider.Result{}, failure
		}
		if requestID == "" {
			requestID = callRequestID
		}
	}
	return provider.Result{RequestID: requestID}, nil
}

type fastlyActivation struct {
	ID                  string
	CertificateID       string
	ConfigurationID     string
	DomainID            string
	CertificateSerial   string
	CertificateNotAfter string
}

// fastlyActivationForConfig chooses the activation belonging to the requested
// TLS configuration. When several activations exist for one domain, only the
// matching configuration can be updated because PATCH cannot change the
// configuration relationship.
func fastlyActivationForConfig(activations []fastlyActivation, configID string) (*fastlyActivation, error) {
	if len(activations) == 0 {
		return nil, nil
	}
	if configID == "" {
		return &activations[0], nil
	}
	for i := range activations {
		if activations[i].ConfigurationID == configID {
			return &activations[i], nil
		}
	}
	return nil, sdk.InvalidConfig(fieldFastlyTLSConfigurationID,
		"Fastly CDN already has a TLS activation for this domain with a different TLS configuration. Use the matching TLS Configuration ID or activate the domain in Fastly first")
}

func fastlyReusableCertificate(activations []fastlyActivation, leaf *x509.Certificate) string {
	if leaf == nil || leaf.SerialNumber == nil {
		return ""
	}
	for _, activation := range activations {
		if activation.CertificateID == "" || !fastlySafeID(activation.CertificateID) ||
			activation.CertificateSerial == "" {
			continue
		}
		if !fastlySerialMatches(activation.CertificateSerial, leaf.SerialNumber) {
			continue
		}
		if activation.CertificateNotAfter != "" {
			notAfter, err := time.Parse(time.RFC3339, activation.CertificateNotAfter)
			if err == nil && !notAfter.UTC().Equal(leaf.NotAfter.UTC().Truncate(time.Second)) {
				continue
			}
		}
		return activation.CertificateID
	}
	return ""
}

func fastlySerialMatches(value string, serial *big.Int) bool {
	value = strings.TrimSpace(value)
	if value == "" || serial == nil {
		return false
	}
	parsed, ok := new(big.Int).SetString(value, 10)
	if !ok {
		return false
	}
	return parsed.Cmp(serial) == 0
}

// fastlyFirstMissingDomain returns the one-based position of the first wanted
// concrete domain that is not covered by the certificate domains Fastly
// derived. Fastly may derive the leaf certificate's wildcard SAN instead of
// every concrete hostname, so a derived single-level wildcard covers matching
// concrete hosts while exact derived names still match exactly.
func fastlyFirstMissingDomain(certificateDomains, wanted []string) int {
	for i, domain := range wanted {
		found := false
		for _, certificateDomain := range certificateDomains {
			if target.DNSNameMatches(certificateDomain, domain) {
				found = true
				break
			}
		}
		if !found {
			return i + 1
		}
	}
	return 0
}

func fastlyContainsID(ids []string, wanted string) bool {
	for _, id := range ids {
		if id == wanted {
			return true
		}
	}
	return false
}

func fastlyLeafCertificate(certPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return nil, errors.New("Fastly CDN could not parse the leaf certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// fastlyMaterialName builds a deterministic, length-bounded resource name
// from the exact chain bytes. Repeated pushes of the same material produce
// the same name.
func fastlyMaterialName(cert sdk.DeployCertificate) string {
	digest := provider.HexSHA256([]byte(certificate.FullChainPEM(cert)))
	if len(digest) > 20 {
		digest = digest[:20]
	}
	return "nginx-ui-" + digest
}

func fastlyActivationStatus(activated, total int) string {
	switch {
	case activated == 0:
		return "no TLS activation"
	case activated == total:
		return "TLS activation present on all target domains"
	default:
		return fmt.Sprintf("TLS activation present on %d of %d target domains", activated, total)
	}
}

func fastlyCertificateStatus(certified, total int) string {
	switch {
	case certified == 0:
		return "no certificate"
	case certified == total:
		return "certificate present on all target domains"
	default:
		return fmt.Sprintf("certificate present on %d of %d target domains", certified, total)
	}
}

func fastlySafeID(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}
