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
	"net/http"
	"net/url"
	"strconv"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"
)

const (
	cloudflareTargetKind    = "cloudflare-cdn"
	cloudflareProviderLabel = "Cloudflare CDN"

	cloudflareAPIBase      = "https://api.cloudflare.com/client/v4"
	cloudflareEndpointHost = "api.cloudflare.com"

	fieldAPIToken = "api_token"
	fieldZoneID   = "zone_id"

	cloudflareCertPageSize = 50
	cloudflareMaxCertPages = 20
)

// cloudflareConfig is the validated Cloudflare CDN target.
type cloudflareConfig struct {
	APIToken   string
	ZoneID     string
	CDNDomains []string
}

func (c cloudflareConfig) Domains() []string { return c.CDNDomains }

func parseCloudflareConfig(values map[string]string) (cloudflareConfig, error) {
	cfg := cloudflareConfig{
		APIToken: strings.TrimSpace(values[fieldAPIToken]),
		ZoneID:   strings.TrimSpace(values[fieldZoneID]),
	}
	if cfg.APIToken == "" {
		return cloudflareConfig{}, sdk.InvalidConfig(fieldAPIToken, "API token is required")
	}
	for _, r := range cfg.APIToken {
		if r <= 0x20 || r == 0x7f {
			return cloudflareConfig{}, sdk.InvalidConfig(fieldAPIToken,
				"API token must not contain whitespace or control characters")
		}
	}
	if cfg.ZoneID == "" {
		return cloudflareConfig{}, sdk.InvalidConfig(fieldZoneID, "Zone ID is required")
	}
	if len(cfg.ZoneID) > 64 {
		return cloudflareConfig{}, sdk.InvalidConfig(fieldZoneID, "Zone ID is longer than 64 characters")
	}
	for i := 0; i < len(cfg.ZoneID); i++ {
		c := cfg.ZoneID[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return cloudflareConfig{}, sdk.InvalidConfig(fieldZoneID,
			"Zone ID may contain only letters, digits, hyphens and underscores")
	}

	domains, err := parseCDNDomains(values[fieldCDNDomain])
	if err != nil {
		return cloudflareConfig{}, err
	}
	cfg.CDNDomains = domains
	return cfg, nil
}

// cloudflareProvider implements the provider interface with the stdlib
// Cloudflare API client. newDoer is a test seam.
type cloudflareProvider struct {
	newDoer func() httpDoer
}

func newCloudflareProvider() *cloudflareProvider {
	return &cloudflareProvider{newDoer: newHTTPDoer}
}

func (p *cloudflareProvider) Kind() string  { return cloudflareTargetKind }
func (p *cloudflareProvider) Label() string { return cloudflareProviderLabel }

func (p *cloudflareProvider) ParseConfig(values map[string]string) (providerConfig, error) {
	cfg, err := parseCloudflareConfig(values)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func (p *cloudflareProvider) client(cfg cloudflareConfig) *cloudflareClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = newHTTPDoer
	}
	return newCloudflareClient(cfg.APIToken, newDoer())
}

func (p *cloudflareProvider) DryRun(ctx context.Context, cfg providerConfig) (deployResult, error) {
	c, ok := cfg.(cloudflareConfig)
	if !ok {
		return deployResult{}, sdk.Internal("internal provider configuration mismatch")
	}
	if ctx.Err() != nil {
		return deployResult{}, errDeployCanceled
	}

	client := p.client(c)
	certs, requestID, err := client.listCustomCertificates(ctx, c.ZoneID)
	if err != nil {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		return deployResult{}, cloudflareFailure(err, c.APIToken)
	}
	if ctx.Err() != nil {
		return deployResult{}, errDeployCanceled
	}

	result := deployResult{requestID: requestID}
	if match := cloudflareMatchCertificate(certs, c.CDNDomains); match != nil {
		result.sslStatus = match.Status
	} else {
		result.sslStatus = "no custom certificate"
	}
	return result, nil
}

func (p *cloudflareProvider) Push(ctx context.Context, cfg providerConfig, cert sdk.DeployCertificate) (deployResult, error) {
	c, ok := cfg.(cloudflareConfig)
	if !ok {
		return deployResult{}, sdk.Internal("internal provider configuration mismatch")
	}
	if ctx.Err() != nil {
		return deployResult{}, errDeployCanceled
	}

	client := p.client(c)
	certs, _, err := client.listCustomCertificates(ctx, c.ZoneID)
	if err != nil {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		return deployResult{}, cloudflareFailure(err, c.APIToken)
	}
	if ctx.Err() != nil {
		return deployResult{}, errDeployCanceled
	}

	// Cloudflare builds the chain itself: upload the leaf only, never the
	// intermediate bundle.
	leafPEM := cert.CertificatePEM
	leafCert, err := cloudflareLeafCertificate(leafPEM)
	if err != nil {
		return deployResult{}, sdk.Internal("Cloudflare CDN could not use the leaf certificate")
	}

	// PATCH replaces the certificate's host list with the leaf's SANs. Only
	// reuse an existing certificate when its host set is exactly the configured
	// set, or when the new leaf covers every host it currently serves.
	match := cloudflareMatchCertificate(certs, c.CDNDomains)
	patch := match != nil && (cloudflareHostsEqual(match.Hosts, c.CDNDomains) ||
		cloudflareCertificateCoversHosts(leafCert, match.Hosts))

	var requestID string
	if patch {
		requestID, err = client.patchCustomCertificate(ctx, c.ZoneID, match.ID, leafPEM, cert.PrivateKeyPEM)
	} else {
		requestID, err = client.createCustomCertificate(ctx, c.ZoneID, leafPEM, cert.PrivateKeyPEM)
	}
	if err != nil {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		return deployResult{}, cloudflareFailure(err, c.APIToken)
	}
	if ctx.Err() != nil {
		return deployResult{}, errDeployCanceled
	}
	return deployResult{requestID: requestID}, nil
}

type cloudflareCertificate struct {
	ID     string   `json:"id"`
	Hosts  []string `json:"hosts"`
	Status string   `json:"status"`
}

func cloudflareMatchCertificate(certs []cloudflareCertificate, domains []string) *cloudflareCertificate {
	for i := range certs {
		covers := true
		for _, domain := range domains {
			matched := false
			for _, host := range certs[i].Hosts {
				if dnsNameMatches(host, domain) {
					matched = true
					break
				}
			}
			if !matched {
				covers = false
				break
			}
		}
		if covers {
			return &certs[i]
		}
	}
	return nil
}

// cloudflareHostsEqual reports whether the certificate covers exactly the
// configured domain set. Order and case are ignored.
func cloudflareHostsEqual(hosts, domains []string) bool {
	if len(hosts) != len(domains) {
		return false
	}
	wanted := make(map[string]struct{}, len(domains))
	for _, domain := range domains {
		wanted[normalizeDomain(domain)] = struct{}{}
	}
	for _, host := range hosts {
		normalized := normalizeDomain(host)
		if _, ok := wanted[normalized]; !ok {
			return false
		}
	}
	return true
}

// cloudflareCertificateCoversHosts reports whether the leaf certificate can
// replace a certificate whose hosts include every entry. A PATCH would replace
// that certificate's host coverage with the leaf's SANs, so every existing host
// must be covered before it is safe.
func cloudflareCertificateCoversHosts(leaf *x509.Certificate, hosts []string) bool {
	if leaf == nil {
		return false
	}
	for _, host := range hosts {
		normalized := normalizeDomain(host)
		if normalized == "" {
			continue
		}
		if !certificateCoversDomain(leaf, normalized) {
			return false
		}
	}
	return true
}

// cloudflareLeafCertificate parses the leaf from a PEM certificate.
func cloudflareLeafCertificate(certPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return nil, errors.New("Cloudflare CDN could not parse the leaf certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// cloudflareAPIError is the classified envelope error. Remote error messages
// are used only to decide whether the failure looks zone-related and are
// never stored.
type cloudflareAPIError struct {
	Codes       []string
	ZoneRelated bool
	RequestID   string
	HTTPStatus  int
}

func (e *cloudflareAPIError) Error() string {
	message := "Cloudflare CDN request failed"
	if codes := safeCode(strings.Join(e.Codes, ",")); codes != "" {
		message += ": " + codes
	}
	if e.HTTPStatus != 0 {
		message += fmt.Sprintf(" (HTTP %d)", e.HTTPStatus)
	}
	return message
}

type cloudflareClient struct {
	baseURL  string
	apiToken string
	doer     httpDoer
}

func newCloudflareClient(apiToken string, doer httpDoer) *cloudflareClient {
	return &cloudflareClient{
		baseURL:  cloudflareAPIBase,
		apiToken: apiToken,
		doer:     doer,
	}
}

type cloudflareCallResult struct {
	result     json.RawMessage
	requestID  string
	totalPages int
}

// call sends a JSON request and validates the Cloudflare envelope. A false
// success flag is an error even on HTTP 200.
func (c *cloudflareClient) call(ctx context.Context, method, path string, query url.Values, payload any) (*cloudflareCallResult, error) {
	if c.baseURL == "" {
		return nil, errors.New("Cloudflare CDN endpoint is not configured")
	}
	if c.doer == nil {
		return nil, errors.New("Cloudflare CDN HTTP client is not configured")
	}
	if c.apiToken == "" {
		return nil, errors.New("Cloudflare CDN API token is not configured")
	}

	var body []byte
	var bodyReader io.Reader
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			return nil, errors.New("Cloudflare CDN request could not be encoded")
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
		return nil, errors.New("Cloudflare CDN request could not be created")
	}
	req.GetBody = nil
	req.Host = cloudflareEndpointHost
	req.Header.Set("Authorization", "Bearer "+c.apiToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", providerUserAgent)

	resp, err := c.doer.Do(req)
	if err != nil {
		return nil, err
	}
	raw, err := readAPIResponse(resp)
	if err != nil {
		return nil, err
	}

	status := 0
	if resp != nil {
		status = resp.StatusCode
	}
	requestID := ""
	if resp != nil && resp.Header != nil {
		requestID = safeRequestID(resp.Header.Get("CF-Ray"))
	}

	var envelope struct {
		Success bool `json:"success"`
		Errors  []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
		Result     json.RawMessage `json:"result"`
		ResultInfo struct {
			TotalPages int `json:"total_pages"`
		} `json:"result_info"`
	}
	parsed := true
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &envelope); err != nil {
			parsed = false
		}
	} else {
		parsed = false
	}

	if status < 200 || status >= 300 || !envelope.Success {
		codes := make([]string, 0, len(envelope.Errors))
		zoneRelated := false
		for _, remoteError := range envelope.Errors {
			if remoteError.Code != 0 {
				codes = append(codes, strconv.Itoa(remoteError.Code))
			}
			if strings.Contains(strings.ToLower(remoteError.Message), "zone") {
				zoneRelated = true
			}
		}
		// A non-2xx response with an unparseable body is still classified by
		// status; a 2xx response with unparseable JSON is unreadable.
		if status >= 200 && status < 300 && !parsed {
			return nil, errProviderUnreadable
		}
		return nil, &cloudflareAPIError{
			Codes:       codes,
			ZoneRelated: zoneRelated,
			RequestID:   requestID,
			HTTPStatus:  status,
		}
	}
	if !parsed {
		return nil, errProviderUnreadable
	}
	return &cloudflareCallResult{
		result:     envelope.Result,
		requestID:  requestID,
		totalPages: envelope.ResultInfo.TotalPages,
	}, nil
}

func (c *cloudflareClient) listCustomCertificates(ctx context.Context, zoneID string) ([]cloudflareCertificate, string, error) {
	path := "/zones/" + url.PathEscape(zoneID) + "/custom_certificates"
	var certs []cloudflareCertificate
	requestID := ""
	for page := 1; ; page++ {
		if ctx.Err() != nil {
			return nil, "", errDeployCanceled
		}
		if page > cloudflareMaxCertPages {
			return nil, "", errors.New("Cloudflare CDN has too many custom certificates to scan safely")
		}
		query := url.Values{}
		query.Set("per_page", strconv.Itoa(cloudflareCertPageSize))
		query.Set("page", strconv.Itoa(page))
		callResult, err := c.call(ctx, http.MethodGet, path, query, nil)
		if err != nil {
			return nil, "", err
		}
		if requestID == "" {
			requestID = callResult.requestID
		}

		var pageCerts []cloudflareCertificate
		if len(callResult.result) > 0 && string(callResult.result) != "null" {
			if err := json.Unmarshal(callResult.result, &pageCerts); err != nil {
				return nil, "", errProviderUnreadable
			}
		}
		certs = append(certs, pageCerts...)
		if callResult.totalPages <= 0 || page >= callResult.totalPages {
			break
		}
	}
	return certs, requestID, nil
}

type cloudflarePatchCertificateRequest struct {
	Certificate  string `json:"certificate"`
	PrivateKey   string `json:"private_key"`
	BundleMethod string `json:"bundle_method"`
}

type cloudflareCreateCertificateRequest struct {
	Certificate string `json:"certificate"`
	PrivateKey  string `json:"private_key"`
	Type        string `json:"type"`
}

func (c *cloudflareClient) patchCustomCertificate(ctx context.Context, zoneID, certificateID, leaf, privateKey string) (string, error) {
	if !cloudflareSafeID(certificateID) {
		return "", errors.New("Cloudflare CDN returned an invalid custom certificate id")
	}
	path := "/zones/" + url.PathEscape(zoneID) + "/custom_certificates/" + url.PathEscape(certificateID)
	payload := cloudflarePatchCertificateRequest{
		Certificate:  leaf,
		PrivateKey:   privateKey,
		BundleMethod: "ubiquitous",
	}
	callResult, err := c.call(ctx, http.MethodPatch, path, nil, payload)
	if err != nil {
		return "", err
	}
	return callResult.requestID, nil
}

func (c *cloudflareClient) createCustomCertificate(ctx context.Context, zoneID, leaf, privateKey string) (string, error) {
	path := "/zones/" + url.PathEscape(zoneID) + "/custom_certificates"
	payload := cloudflareCreateCertificateRequest{
		Certificate: leaf,
		PrivateKey:  privateKey,
		Type:        "sni_custom",
	}
	callResult, err := c.call(ctx, http.MethodPost, path, nil, payload)
	if err != nil {
		return "", err
	}
	return callResult.requestID, nil
}

// cloudflareSafeID accepts the identifier shape Cloudflare uses before it is
// interpolated into a request path.
func cloudflareSafeID(value string) bool {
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

// cloudflareFailure turns a client error into a JSON-RPC error. Remote error
// messages, tokens, zone ids, domains and certificate material never enter
// the returned text.
func cloudflareFailure(err error, apiToken string) error {
	if err == nil {
		return nil
	}

	info := cloudflareAPIError{}
	var apiErr *cloudflareAPIError
	if errors.As(err, &apiErr) {
		info = *apiErr
	}

	sdk.Warnf("Cloudflare CDN request failed provider=%s code=%s status=%d request_id=%s",
		cloudflareTargetKind, safeCode(strings.Join(info.Codes, ",")), info.HTTPStatus,
		info.RequestID)

	if cloudflarePlanError(info.Codes) {
		return sdk.InvalidParams("Cloudflare CDN custom certificates require the Business or Enterprise plan. Upgrade the zone plan or use a different deploy target")
	}
	if info.HTTPStatus == 401 || info.HTTPStatus == 403 || cloudflareAuthCode(info.Codes) {
		return sdk.InvalidConfig(fieldAPIToken, cloudflareTokenMessage(info.Codes))
	}
	if (info.HTTPStatus == 400 || info.HTTPStatus == 404) && cloudflareZoneError(info.Codes, info.ZoneRelated) {
		return sdk.InvalidConfig(fieldZoneID, cloudflareZoneMessage(info.Codes))
	}
	if info.HTTPStatus >= 500 {
		return sdk.Internal(remoteFailureText(cloudflareProviderLabel, strings.Join(info.Codes, ","), info.HTTPStatus))
	}
	return sdk.Internal(remoteFailureText(cloudflareProviderLabel, strings.Join(info.Codes, ","), info.HTTPStatus))
}

// cloudflarePlanError reports API error 1011: the zone plan does not allow
// custom certificates.
func cloudflarePlanError(codes []string) bool {
	for _, code := range codes {
		if code == "1011" {
			return true
		}
	}
	return false
}

func cloudflareAuthCode(codes []string) bool {
	for _, code := range codes {
		switch code {
		case "9103", "9106", "9109", "10000", "10001":
			return true
		}
	}
	return false
}

func cloudflareZoneError(codes []string, zoneRelated bool) bool {
	if zoneRelated {
		return true
	}
	for _, code := range codes {
		number, err := strconv.Atoi(code)
		if err == nil && number >= 7000 && number <= 7004 {
			return true
		}
	}
	return false
}

func cloudflareTokenMessage(codes []string) string {
	message := "Cloudflare CDN rejected the API token. Check that it is valid and allowed to edit custom certificates for this zone"
	if safe := safeCode(strings.Join(codes, ",")); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

func cloudflareZoneMessage(codes []string) string {
	message := "Cloudflare CDN rejected the Zone ID. Check that the zone exists in this account and the token can manage custom certificates"
	if safe := safeCode(strings.Join(codes, ",")); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}
