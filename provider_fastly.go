package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	sdk "github.com/nginxui/plugin-sdk-go"
)

const (
	fastlyTargetKind    = "fastly-cdn"
	fastlyProviderLabel = "Fastly CDN"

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

	domains, err := parseCDNDomains(values[fieldCDNDomain])
	if err != nil {
		return fastlyConfig{}, err
	}
	cfg.CDNDomains = domains
	return cfg, nil
}

// fastlyProvider implements the provider interface with the stdlib Fastly
// JSON:API client. newDoer is a test seam.
type fastlyProvider struct {
	newDoer func() httpDoer
}

func newFastlyProvider() *fastlyProvider {
	return &fastlyProvider{newDoer: newHTTPDoer}
}

func (p *fastlyProvider) Kind() string  { return fastlyTargetKind }
func (p *fastlyProvider) Label() string { return fastlyProviderLabel }

func (p *fastlyProvider) ParseConfig(values map[string]string) (providerConfig, error) {
	cfg, err := parseFastlyConfig(values)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func (p *fastlyProvider) client(cfg fastlyConfig) *fastlyClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = newHTTPDoer
	}
	return newFastlyClient(cfg.APIToken, newDoer())
}

func (p *fastlyProvider) DryRun(ctx context.Context, cfg providerConfig) (deployResult, error) {
	c, ok := cfg.(fastlyConfig)
	if !ok {
		return deployResult{}, sdk.Internal("internal provider configuration mismatch")
	}
	if ctx.Err() != nil {
		return deployResult{}, errDeployCanceled
	}

	client := p.client(c)
	configIDs, requestID, err := client.listConfigurations(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		failure, _ := fastlyFailure(err)
		return deployResult{}, failure
	}
	if c.Configuration != "" && !fastlyContainsID(configIDs, c.Configuration) {
		return deployResult{}, sdk.InvalidConfig(fieldFastlyTLSConfigurationID,
			"Fastly CDN did not find the configured TLS configuration. Check the TLS Configuration ID")
	}
	if ctx.Err() != nil {
		return deployResult{}, errDeployCanceled
	}

	activated := 0
	certified := 0
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		activations, callRequestID, err := client.listActivations(ctx, domain)
		if err != nil {
			if ctx.Err() != nil {
				return deployResult{}, errDeployCanceled
			}
			failure, annotate := fastlyFailure(err)
			if annotate {
				return deployResult{}, &domainFailure{entry: i + 1, err: failure}
			}
			return deployResult{}, failure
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
		return deployResult{}, errDeployCanceled
	}

	return deployResult{
		requestID:    requestID,
		sslStatus:    fastlyActivationStatus(activated, len(c.CDNDomains)),
		domainStatus: fastlyCertificateStatus(certified, len(c.CDNDomains)),
	}, nil
}

func (p *fastlyProvider) Push(ctx context.Context, cfg providerConfig, cert sdk.DeployCertificate) (deployResult, error) {
	c, ok := cfg.(fastlyConfig)
	if !ok {
		return deployResult{}, sdk.Internal("internal provider configuration mismatch")
	}
	if ctx.Err() != nil {
		return deployResult{}, errDeployCanceled
	}

	leaf, err := fastlyLeafCertificate(cert.CertificatePEM)
	if err != nil {
		return deployResult{}, sdk.Internal("Fastly CDN could not parse the leaf certificate")
	}

	client := p.client(c)
	configIDs, requestID, err := client.listConfigurations(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		failure, _ := fastlyFailure(err)
		return deployResult{}, failure
	}
	if c.Configuration != "" && !fastlyContainsID(configIDs, c.Configuration) {
		return deployResult{}, sdk.InvalidConfig(fieldFastlyTLSConfigurationID,
			"Fastly CDN did not find the configured TLS configuration. Check the TLS Configuration ID")
	}
	if ctx.Err() != nil {
		return deployResult{}, errDeployCanceled
	}

	selected := make([]*fastlyActivation, len(c.CDNDomains))
	allActivations := make([]fastlyActivation, 0, len(c.CDNDomains))
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		activations, callRequestID, err := client.listActivations(ctx, domain)
		if err != nil {
			if ctx.Err() != nil {
				return deployResult{}, errDeployCanceled
			}
			failure, annotate := fastlyFailure(err)
			if annotate {
				return deployResult{}, &domainFailure{entry: i + 1, err: failure}
			}
			return deployResult{}, failure
		}
		if requestID == "" {
			requestID = callRequestID
		}
		activation, err := fastlyActivationForConfig(activations, c.Configuration)
		if err != nil {
			return deployResult{}, err
		}
		selected[i] = activation
		allActivations = append(allActivations, activations...)
	}
	if ctx.Err() != nil {
		return deployResult{}, errDeployCanceled
	}

	certificateID := fastlyReusableCertificate(allActivations, leaf)
	if certificateID == "" {
		name := fastlyMaterialName(cert)
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		if callRequestID, err := client.createPrivateKey(ctx, cert.PrivateKeyPEM, name); err != nil {
			if ctx.Err() != nil {
				return deployResult{}, errDeployCanceled
			}
			failure, _ := fastlyFailure(err)
			return deployResult{}, failure
		} else if requestID == "" {
			requestID = callRequestID
		}
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		newID, certificateDomains, callRequestID, err := client.createCertificate(ctx, fullChainPEM(cert), name)
		if err != nil {
			if ctx.Err() != nil {
				return deployResult{}, errDeployCanceled
			}
			failure, _ := fastlyFailure(err)
			return deployResult{}, failure
		}
		if requestID == "" {
			requestID = callRequestID
		}
		if entry := fastlyFirstMissingDomain(certificateDomains, c.CDNDomains); entry != 0 {
			return deployResult{}, &domainFailure{entry: entry, err: sdk.InvalidConfig(fieldCDNDomain,
				"Fastly CDN did not derive every configured CDN domain from the uploaded certificate. Ensure the certificate SAN contains each exact hostname and the chain is valid")}
		}
		certificateID = newID
	}
	if ctx.Err() != nil {
		return deployResult{}, errDeployCanceled
	}

	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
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
				return deployResult{}, errDeployCanceled
			}
			failure, annotate := fastlyFailure(err)
			if annotate {
				return deployResult{}, &domainFailure{entry: i + 1, err: failure}
			}
			return deployResult{}, failure
		}
		if requestID == "" {
			requestID = callRequestID
		}
	}
	return deployResult{requestID: requestID}, nil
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

func fastlyFirstMissingDomain(certificateDomains, wanted []string) int {
	for i, domain := range wanted {
		found := false
		for _, certificateDomain := range certificateDomains {
			if normalizeDomain(certificateDomain) == normalizeDomain(domain) {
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
	digest := hexSHA256([]byte(fullChainPEM(cert)))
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

type fastlyOperation int

const (
	fastlyOpListConfigurations fastlyOperation = iota
	fastlyOpListActivations
	fastlyOpCreatePrivateKey
	fastlyOpCreateCertificate
	fastlyOpCreateActivation
	fastlyOpUpdateActivation
)

func (o fastlyOperation) domainOperation() bool {
	switch o {
	case fastlyOpListActivations, fastlyOpCreateActivation, fastlyOpUpdateActivation:
		return true
	}
	return false
}

// fastlyAPIError is the classified error state. Remote titles and details are
// consulted only to set the two relationship flags and are never retained.
type fastlyAPIError struct {
	Operation            fastlyOperation
	HTTPStatus           int
	RequestID            string
	ConfigurationRelated bool
	DomainRelated        bool
}

func (e *fastlyAPIError) Error() string {
	if e.HTTPStatus != 0 {
		return fmt.Sprintf("Fastly CDN request failed with HTTP %d", e.HTTPStatus)
	}
	return "Fastly CDN request failed"
}

type fastlyClient struct {
	baseURL  string
	apiToken string
	doer     httpDoer
}

func newFastlyClient(apiToken string, doer httpDoer) *fastlyClient {
	return &fastlyClient{
		baseURL:  fastlyAPIBase,
		apiToken: apiToken,
		doer:     doer,
	}
}

type fastlyResourceRef struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

type fastlyRelationship struct {
	Data fastlyResourceRef `json:"data"`
}

type fastlyActivationResource struct {
	ID            string `json:"id"`
	Type          string `json:"type"`
	Relationships struct {
		TLSCertificate   fastlyRelationship `json:"tls_certificate"`
		TLSConfiguration fastlyRelationship `json:"tls_configuration"`
		TLSDomain        fastlyRelationship `json:"tls_domain"`
	} `json:"relationships"`
}

type fastlyIncludedResource struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Attributes struct {
		SerialNumber string `json:"serial_number"`
		NotAfter     string `json:"not_after"`
	} `json:"attributes"`
}

// listConfigurations verifies the token and returns the visible TLS
// configuration IDs.
func (c *fastlyClient) listConfigurations(ctx context.Context) ([]string, string, error) {
	raw, requestID, err := c.call(ctx, http.MethodGet, "/tls/configurations", nil, nil, fastlyOpListConfigurations)
	if err != nil {
		return nil, "", err
	}
	var document struct {
		Data []fastlyResourceRef `json:"data"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		return nil, "", errProviderUnreadable
	}
	ids := make([]string, 0, len(document.Data))
	for _, resource := range document.Data {
		if resource.ID != "" {
			ids = append(ids, resource.ID)
		}
	}
	return ids, requestID, nil
}

func (c *fastlyClient) listActivations(ctx context.Context, domain string) ([]fastlyActivation, string, error) {
	query := url.Values{}
	query.Set("filter[tls_domain.id]", domain)
	query.Set("include", "tls_certificate,tls_configuration,tls_domain")
	raw, requestID, err := c.call(ctx, http.MethodGet, "/tls/activations", query, nil, fastlyOpListActivations)
	if err != nil {
		return nil, "", err
	}

	var document struct {
		Data     []fastlyActivationResource `json:"data"`
		Included []fastlyIncludedResource   `json:"included"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		return nil, "", errProviderUnreadable
	}

	certificates := make(map[string]fastlyIncludedResource, len(document.Included))
	for _, resource := range document.Included {
		if resource.Type == "tls_certificate" && resource.ID != "" {
			certificates[resource.ID] = resource
		}
	}

	activations := make([]fastlyActivation, 0, len(document.Data))
	for _, resource := range document.Data {
		if !fastlySafeID(resource.ID) {
			return nil, "", errProviderUnreadable
		}
		activation := fastlyActivation{
			ID:              resource.ID,
			CertificateID:   resource.Relationships.TLSCertificate.Data.ID,
			ConfigurationID: resource.Relationships.TLSConfiguration.Data.ID,
			DomainID:        resource.Relationships.TLSDomain.Data.ID,
		}
		if certificate, ok := certificates[activation.CertificateID]; ok {
			activation.CertificateSerial = certificate.Attributes.SerialNumber
			activation.CertificateNotAfter = certificate.Attributes.NotAfter
		}
		activations = append(activations, activation)
	}
	return activations, requestID, nil
}

func (c *fastlyClient) createPrivateKey(ctx context.Context, keyPEM, name string) (string, error) {
	payload := map[string]any{
		"data": map[string]any{
			"type": "tls_private_key",
			"attributes": map[string]any{
				"key":  keyPEM,
				"name": name,
			},
		},
	}
	_, requestID, err := c.call(ctx, http.MethodPost, "/tls/private_keys", nil, payload, fastlyOpCreatePrivateKey)
	if err != nil {
		return "", err
	}
	return requestID, nil
}

func (c *fastlyClient) createCertificate(ctx context.Context, chainPEM, name string) (string, []string, string, error) {
	payload := map[string]any{
		"data": map[string]any{
			"type": "tls_certificate",
			"attributes": map[string]any{
				"cert_blob": chainPEM,
				"name":      name,
			},
		},
	}
	raw, requestID, err := c.call(ctx, http.MethodPost, "/tls/certificates", nil, payload, fastlyOpCreateCertificate)
	if err != nil {
		return "", nil, "", err
	}

	var document struct {
		Data *struct {
			ID            string `json:"id"`
			Type          string `json:"type"`
			Relationships struct {
				TLSDomains struct {
					Data []fastlyResourceRef `json:"data"`
				} `json:"tls_domains"`
			} `json:"relationships"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		return "", nil, "", errProviderUnreadable
	}
	if document.Data == nil || !fastlySafeID(document.Data.ID) {
		return "", nil, "", errProviderUnreadable
	}

	domains := make([]string, 0, len(document.Data.Relationships.TLSDomains.Data))
	for _, resource := range document.Data.Relationships.TLSDomains.Data {
		if resource.ID != "" {
			domains = append(domains, resource.ID)
		}
	}
	return document.Data.ID, domains, requestID, nil
}

func (c *fastlyClient) createActivation(ctx context.Context, domain, certificateID, configurationID string) (string, error) {
	relationships := map[string]any{
		"tls_certificate": map[string]any{
			"data": map[string]string{"type": "tls_certificate", "id": certificateID},
		},
		"tls_domain": map[string]any{
			"data": map[string]string{"type": "tls_domain", "id": domain},
		},
	}
	if configurationID != "" {
		relationships["tls_configuration"] = map[string]any{
			"data": map[string]string{"type": "tls_configuration", "id": configurationID},
		}
	}
	payload := map[string]any{
		"data": map[string]any{
			"type":          "tls_activation",
			"relationships": relationships,
		},
	}
	_, requestID, err := c.call(ctx, http.MethodPost, "/tls/activations", nil, payload, fastlyOpCreateActivation)
	if err != nil {
		return "", err
	}
	return requestID, nil
}

func (c *fastlyClient) updateActivation(ctx context.Context, activationID, certificateID string) (string, error) {
	if !fastlySafeID(activationID) || !fastlySafeID(certificateID) {
		return "", errProviderUnreadable
	}
	payload := map[string]any{
		"data": map[string]any{
			"type": "tls_activation",
			"id":   activationID,
			"relationships": map[string]any{
				"tls_certificate": map[string]any{
					"data": map[string]string{"type": "tls_certificate", "id": certificateID},
				},
			},
		},
	}
	path := "/tls/activations/" + url.PathEscape(activationID)
	_, requestID, err := c.call(ctx, http.MethodPatch, path, nil, payload, fastlyOpUpdateActivation)
	if err != nil {
		return "", err
	}
	return requestID, nil
}

// call sends one JSON:API request with the Fastly-Key header. Remote error
// text is inspected only for classification flags and is discarded.
func (c *fastlyClient) call(ctx context.Context, method, path string, query url.Values, payload any, operation fastlyOperation) ([]byte, string, error) {
	if c.baseURL == "" {
		return nil, "", errors.New("Fastly CDN endpoint is not configured")
	}
	if c.doer == nil {
		return nil, "", errors.New("Fastly CDN HTTP client is not configured")
	}
	if c.apiToken == "" {
		return nil, "", errors.New("Fastly CDN API token is not configured")
	}

	var bodyReader io.Reader
	if payload != nil {
		body, err := json.Marshal(payload)
		if err != nil {
			return nil, "", errors.New("Fastly CDN request could not be encoded")
		}
		bodyReader = bytes.NewReader(body)
	}

	requestURL := c.baseURL + path
	if len(query) > 0 {
		requestURL += "?" + query.Encode()
	}

	callCtx, cancel := context.WithTimeout(ctx, providerAPITimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(callCtx, method, requestURL, bodyReader)
	if err != nil {
		return nil, "", errors.New("Fastly CDN request could not be created")
	}
	req.GetBody = nil
	req.Host = fastlyEndpointHost
	req.Header.Set("Fastly-Key", c.apiToken)
	req.Header.Set("Content-Type", fastlyMediaType)
	req.Header.Set("Accept", fastlyMediaType)
	req.Header.Set("User-Agent", providerUserAgent)

	resp, err := c.doer.Do(req)
	if err != nil {
		return nil, "", err
	}
	raw, err := readAPIResponse(resp)
	if err != nil {
		return nil, "", err
	}

	status := 0
	requestID := ""
	if resp != nil {
		status = resp.StatusCode
		if resp.Header != nil {
			requestID = fastlyResponseRequestID(resp.Header)
		}
	}

	if status < 200 || status >= 300 {
		configurationRelated := false
		domainRelated := false
		var envelope struct {
			Errors []struct {
				Title  string `json:"title"`
				Detail string `json:"detail"`
			} `json:"errors"`
		}
		if len(bytes.TrimSpace(raw)) > 0 && json.Unmarshal(raw, &envelope) == nil {
			for _, remoteError := range envelope.Errors {
				text := strings.ToLower(remoteError.Title + " " + remoteError.Detail)
				if strings.Contains(text, "configuration") {
					configurationRelated = true
				}
				if containsAny(text, "domain", "activation", "hostname") {
					domainRelated = true
				}
			}
		}
		return nil, "", &fastlyAPIError{
			Operation:            operation,
			HTTPStatus:           status,
			RequestID:            requestID,
			ConfigurationRelated: configurationRelated,
			DomainRelated:        domainRelated,
		}
	}
	return raw, requestID, nil
}

func fastlyResponseRequestID(header http.Header) string {
	for _, name := range []string{"Fastly-Request-Id", "X-Request-Id"} {
		if value := safeRequestID(header.Get(name)); value != "" {
			return value
		}
	}
	return ""
}

// fastlyFailure turns a client error into a JSON-RPC error and reports
// whether the handler should annotate it with the domain entry index. Remote
// text, domains, credentials and certificate material never enter the
// returned text or the log line.
func fastlyFailure(err error) (error, bool) {
	if err == nil {
		return nil, false
	}

	info := fastlyAPIError{}
	var apiErr *fastlyAPIError
	if errors.As(err, &apiErr) {
		info = *apiErr
	}

	sdk.Warnf("Fastly CDN request failed provider=%s status=%d request_id=%s",
		fastlyTargetKind, info.HTTPStatus, info.RequestID)

	switch {
	case info.HTTPStatus == 401 || info.HTTPStatus == 403:
		return sdk.InvalidConfig(fieldFastlyAPIToken,
			"Fastly CDN rejected the API token. Check that it is valid and has TLS management permission"), false
	case info.HTTPStatus == 404:
		switch {
		case info.ConfigurationRelated:
			return sdk.InvalidConfig(fieldFastlyTLSConfigurationID,
				"Fastly CDN did not find the configured TLS configuration. Check the TLS Configuration ID"), false
		case info.Operation.domainOperation() || info.DomainRelated:
			return sdk.InvalidConfig(fieldCDNDomain,
				"Fastly CDN did not find the CDN domain or its TLS activation. Check that the domain exists in Fastly with TLS enabled"), true
		default:
			return sdk.Internal(remoteFailureText(fastlyProviderLabel, "", info.HTTPStatus)), false
		}
	case info.HTTPStatus == 400 || info.HTTPStatus == 422:
		switch {
		case info.ConfigurationRelated:
			return sdk.InvalidConfig(fieldFastlyTLSConfigurationID,
				"Fastly CDN rejected the TLS configuration. Check the TLS Configuration ID"), false
		case info.Operation.domainOperation() || info.DomainRelated:
			return sdk.InvalidConfig(fieldCDNDomain,
				"Fastly CDN rejected the CDN domain or TLS activation. Check that the domain is configured for TLS in Fastly"), true
		case info.Operation == fastlyOpCreatePrivateKey || info.Operation == fastlyOpCreateCertificate:
			return sdk.InvalidParams("Fastly CDN rejected the certificate or private key. Check that the PEM data is valid, the key matches the certificate, and the chain is complete"), false
		}
		return sdk.Internal(remoteFailureText(fastlyProviderLabel, "", info.HTTPStatus)), false
	case info.HTTPStatus == 429 || info.HTTPStatus >= 500:
		return sdk.Internal(remoteFailureText(fastlyProviderLabel, "", info.HTTPStatus)), false
	default:
		return sdk.Internal(remoteFailureText(fastlyProviderLabel, "", info.HTTPStatus)), false
	}
}
