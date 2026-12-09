package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"
)

const (
	bunnyTargetKind    = "bunny-cdn"
	bunnyProviderLabel = "Bunny CDN"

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

	domains, err := parseCDNDomains(values[fieldCDNDomain])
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
	newDoer func() httpDoer
}

func newBunnyProvider() *bunnyProvider {
	return &bunnyProvider{newDoer: newHTTPDoer}
}

func (p *bunnyProvider) Kind() string  { return bunnyTargetKind }
func (p *bunnyProvider) Label() string { return bunnyProviderLabel }

func (p *bunnyProvider) ParseConfig(values map[string]string) (providerConfig, error) {
	cfg, err := parseBunnyConfig(values)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func (p *bunnyProvider) client(cfg bunnyConfig) *bunnyClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = newHTTPDoer
	}
	return newBunnyClient(cfg.APIKey, newDoer())
}

func (p *bunnyProvider) DryRun(ctx context.Context, cfg providerConfig) (deployResult, error) {
	c, ok := cfg.(bunnyConfig)
	if !ok {
		return deployResult{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)
	if ctx.Err() != nil {
		return deployResult{}, errDeployCanceled
	}
	zone, err := client.getPullZone(ctx, c.PullZoneID)
	if err != nil {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		failure, annotate := bunnyFailure(err, c.APIKey)
		if annotate {
			return deployResult{}, &domainFailure{entry: 1, err: failure}
		}
		return deployResult{}, failure
	}
	if ctx.Err() != nil {
		return deployResult{}, errDeployCanceled
	}

	result := deployResult{requestID: zone.requestID}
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
	result.sslStatus = bunnyCertificateStatus(certified, len(c.CDNDomains))
	result.domainStatus = fmt.Sprintf("%d of %d target hostnames present", present, len(c.CDNDomains))
	return result, nil
}

func (p *bunnyProvider) Push(ctx context.Context, cfg providerConfig, cert sdk.DeployCertificate) (deployResult, error) {
	c, ok := cfg.(bunnyConfig)
	if !ok {
		return deployResult{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)

	// Refresh the hostname list once before the loop; local state is then
	// updated after each successful addHostname call.
	zone, err := client.getPullZone(ctx, c.PullZoneID)
	if err != nil {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		failure, annotate := bunnyFailure(err, c.APIKey)
		if annotate {
			return deployResult{}, &domainFailure{entry: 1, err: failure}
		}
		return deployResult{}, failure
	}
	if ctx.Err() != nil {
		return deployResult{}, errDeployCanceled
	}

	hostnames := zone.hostnames
	var result deployResult
	result.requestID = zone.requestID

	chain := fullChainPEM(cert)
	certificate := base64.StdEncoding.EncodeToString([]byte(chain))
	certificateKey := base64.StdEncoding.EncodeToString([]byte(cert.PrivateKeyPEM))

	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		if _, ok := hostnames[domain]; !ok {
			requestID, err := client.addHostname(ctx, c.PullZoneID, domain)
			if err != nil {
				if ctx.Err() != nil {
					return deployResult{}, errDeployCanceled
				}
				failure, annotate := bunnyFailure(err, c.APIKey)
				if annotate {
					return deployResult{}, &domainFailure{entry: i + 1, err: failure}
				}
				return deployResult{}, failure
			}
			if ctx.Err() != nil {
				return deployResult{}, errDeployCanceled
			}
			hostnames[domain] = false
			if result.requestID == "" {
				result.requestID = requestID
			}
		}

		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		requestID, err := client.addCertificate(ctx, c.PullZoneID, domain, certificate, certificateKey)
		if err != nil {
			if ctx.Err() != nil {
				return deployResult{}, errDeployCanceled
			}
			failure, annotate := bunnyFailure(err, c.APIKey)
			if annotate {
				return deployResult{}, &domainFailure{entry: i + 1, err: failure}
			}
			return deployResult{}, failure
		}
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		hostnames[domain] = true
		if result.requestID == "" {
			result.requestID = requestID
		}
	}
	return result, nil
}

type bunnyPullZone struct {
	requestID string
	// hostnames maps a normalized hostname to its HasCertificate flag.
	hostnames map[string]bool
}

// bunnyAPIError is the classified error body. ErrorKey and flags survive; the
// remote Message and Field text are consumed only for classification and are
// never retained.
type bunnyAPIError struct {
	Code              string
	RequestID         string
	HTTPStatus        int
	HostnameRelated   bool
	HostnameOperation bool
}

func (e *bunnyAPIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("Bunny CDN request failed: %s (HTTP %d)", safeCode(e.Code), e.HTTPStatus)
	}
	return fmt.Sprintf("Bunny CDN request failed with HTTP %d", e.HTTPStatus)
}

type bunnyClient struct {
	endpoint     string
	endpointHost string
	apiKey       string
	doer         httpDoer
}

func newBunnyClient(apiKey string, doer httpDoer) *bunnyClient {
	return &bunnyClient{
		endpoint:     bunnyEndpoint,
		endpointHost: bunnyEndpointHost,
		apiKey:       apiKey,
		doer:         doer,
	}
}

type bunnyAddHostnameRequest struct {
	Hostname string `json:"Hostname"`
}

type bunnyAddCertificateRequest struct {
	Hostname       string `json:"Hostname"`
	Certificate    string `json:"Certificate"`
	CertificateKey string `json:"CertificateKey"`
}

// getPullZone is the dry-run read and the push refresh. It requests the plain
// pull-zone response and reads certificate presence from each hostname's
// HasCertificate flag, so certificate material and keys are never downloaded.
func (c *bunnyClient) getPullZone(ctx context.Context, pullZoneID string) (*bunnyPullZone, error) {
	path := "/pullzone/" + url.PathEscape(pullZoneID)
	raw, requestID, err := c.call(ctx, http.MethodGet, path, nil, false)
	if err != nil {
		return nil, err
	}

	var body struct {
		Hostnames []struct {
			Value          string `json:"Value"`
			HasCertificate bool   `json:"HasCertificate"`
		} `json:"Hostnames"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, errProviderUnreadable
	}

	zone := &bunnyPullZone{
		requestID: requestID,
		hostnames: map[string]bool{},
	}
	for _, hostname := range body.Hostnames {
		if value := normalizeDomain(hostname.Value); value != "" {
			zone.hostnames[value] = hostname.HasCertificate
		}
	}
	return zone, nil
}

func (c *bunnyClient) addHostname(ctx context.Context, pullZoneID, domain string) (string, error) {
	path := "/pullzone/" + url.PathEscape(pullZoneID) + "/addHostname"
	payload := bunnyAddHostnameRequest{Hostname: domain}
	_, requestID, err := c.call(ctx, http.MethodPost, path, payload, true)
	if err != nil {
		return "", err
	}
	return requestID, nil
}

func (c *bunnyClient) addCertificate(ctx context.Context, pullZoneID, domain, certificate, certificateKey string) (string, error) {
	path := "/pullzone/" + url.PathEscape(pullZoneID) + "/addCertificate"
	payload := bunnyAddCertificateRequest{
		Hostname:       domain,
		Certificate:    certificate,
		CertificateKey: certificateKey,
	}
	_, requestID, err := c.call(ctx, http.MethodPost, path, payload, true)
	if err != nil {
		return "", err
	}
	return requestID, nil
}

// call sends one JSON request with the AccessKey header. A non-2xx response is
// classified from ErrorKey, Field and Message; the remote text is never
// returned or logged.
func (c *bunnyClient) call(ctx context.Context, method, path string, payload any, hostnameOperation bool) ([]byte, string, error) {
	if c.endpoint == "" {
		return nil, "", errors.New("Bunny CDN endpoint is not configured")
	}
	if c.doer == nil {
		return nil, "", errors.New("Bunny CDN HTTP client is not configured")
	}
	if c.apiKey == "" {
		return nil, "", errors.New("Bunny CDN credentials are not configured")
	}

	var bodyReader io.Reader
	if payload != nil {
		body, err := json.Marshal(payload)
		if err != nil {
			return nil, "", errors.New("Bunny CDN request could not be encoded")
		}
		bodyReader = bytes.NewReader(body)
	}

	callCtx, cancel := context.WithTimeout(ctx, providerAPITimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(callCtx, method, c.endpoint+path, bodyReader)
	if err != nil {
		return nil, "", errors.New("Bunny CDN request could not be created")
	}
	// Keep net/http from replaying the request body on a transport error.
	req.GetBody = nil
	req.Host = c.endpointHost
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("AccessKey", c.apiKey)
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
			requestID = bunnyResponseRequestID(resp.Header)
		}
	}

	if status < 200 || status >= 300 {
		var envelope struct {
			ErrorKey string          `json:"ErrorKey"`
			Message  json.RawMessage `json:"Message"`
			Field    json.RawMessage `json:"Field"`
		}
		message := ""
		field := ""
		if len(bytes.TrimSpace(raw)) > 0 && json.Unmarshal(raw, &envelope) == nil {
			message = jsonScalarText(envelope.Message)
			field = jsonScalarText(envelope.Field)
		}
		hostnameRelated := bunnyHostnameRelated(envelope.ErrorKey, message, field)
		return nil, "", &bunnyAPIError{
			Code:              envelope.ErrorKey,
			RequestID:         requestID,
			HTTPStatus:        status,
			HostnameRelated:   hostnameRelated,
			HostnameOperation: hostnameOperation,
		}
	}
	return raw, requestID, nil
}

func bunnyResponseRequestID(header http.Header) string {
	for _, name := range []string{"X-Bunny-Request-Id", "X-Request-Id"} {
		if value := safeRequestID(header.Get(name)); value != "" {
			return value
		}
	}
	return ""
}

// bunnyHostnameRelated reports whether the classified error body points at a
// hostname. The remote strings are only consulted here and are discarded.
func bunnyHostnameRelated(errorKey, message, field string) bool {
	if strings.EqualFold(strings.TrimSpace(field), "hostname") {
		return true
	}
	text := strings.ToLower(errorKey + " " + message)
	return containsAny(text, "hostname", "host name", "host_name", "domain name")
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

type bunnyErrorInfo struct {
	code              string
	statusCode        int
	requestID         string
	hostnameRelated   bool
	hostnameOperation bool
}

// bunnyFailure turns a client error into a JSON-RPC error and reports whether
// the handler should annotate it with the domain entry index. Remote
// messages, domains, credentials and certificate material never enter the
// returned text.
func bunnyFailure(err error, apiKey string) (error, bool) {
	if err == nil {
		return nil, false
	}

	info := bunnyErrorInfo{}
	var apiErr *bunnyAPIError
	if errors.As(err, &apiErr) {
		info.code = apiErr.Code
		info.statusCode = apiErr.HTTPStatus
		info.requestID = apiErr.RequestID
		info.hostnameRelated = apiErr.HostnameRelated
		info.hostnameOperation = apiErr.HostnameOperation
	}

	sdk.Warnf("Bunny CDN request failed provider=%s code=%s status=%d request_id=%s",
		bunnyTargetKind, safeCode(info.code), info.statusCode, info.requestID)

	switch {
	case info.statusCode == 401 || info.statusCode == 403:
		return sdk.InvalidConfig(fieldBunnyAPIKey,
			bunnyCredentialMessage(info.code)), false
	case info.statusCode == 404:
		// A pull-zone fetch 404 is always the pull zone. A hostname mutation
		// 404 is the domain only when the error body points at the hostname.
		if info.hostnameOperation && info.hostnameRelated {
			return sdk.InvalidConfig(fieldCDNDomain, bunnyDomainMessage(info.code)), true
		}
		return sdk.InvalidConfig(fieldBunnyPullZoneID,
			bunnyPullZoneMessage(info.code)), false
	case (info.statusCode == 400 || info.statusCode == 422) && info.hostnameRelated:
		return sdk.InvalidConfig(fieldCDNDomain, bunnyDomainMessage(info.code)), true
	case info.statusCode >= 500:
		return sdk.Internal(remoteFailureText(bunnyProviderLabel, info.code, info.statusCode)), false
	}
	return sdk.Internal(remoteFailureText(bunnyProviderLabel, info.code, info.statusCode)), false
}

func bunnyCredentialMessage(code string) string {
	message := "Bunny CDN rejected the API key. Check that it is valid, enabled, and allowed to update this pull zone"
	if safe := safeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

func bunnyPullZoneMessage(code string) string {
	message := "Bunny CDN did not find the configured pull zone. Check the numeric pull zone ID"
	if safe := safeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

func bunnyDomainMessage(code string) string {
	message := "Bunny CDN rejected the CDN domain. Check that the hostname is valid and not already attached to another pull zone"
	if safe := safeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}
