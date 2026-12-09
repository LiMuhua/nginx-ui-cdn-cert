package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	sdk "github.com/nginxui/plugin-sdk-go"
)

const (
	tencentTargetKind    = "tencent-cdn"
	tencentProviderLabel = "Tencent Cloud CDN"

	tencentEndpoint       = "https://cdn.tencentcloudapi.com/"
	tencentEndpointHost   = "cdn.tencentcloudapi.com"
	tencentAPIVersion     = "2018-06-06"
	tencentSignatureScope = "cdn"

	fieldTencentSecretID  = "secret_id"
	fieldTencentSecretKey = "secret_key"
)

// tencentConfig is the validated Tencent Cloud CDN target.
type tencentConfig struct {
	SecretID   string
	SecretKey  string
	CDNDomains []string
}

func (c tencentConfig) Domains() []string { return c.CDNDomains }

func parseTencentConfig(values map[string]string) (tencentConfig, error) {
	cfg := tencentConfig{
		SecretID:  strings.TrimSpace(values[fieldTencentSecretID]),
		SecretKey: strings.TrimSpace(values[fieldTencentSecretKey]),
	}
	if cfg.SecretID == "" {
		return tencentConfig{}, sdk.InvalidConfig(fieldTencentSecretID, "SecretId is required")
	}
	if cfg.SecretKey == "" {
		return tencentConfig{}, sdk.InvalidConfig(fieldTencentSecretKey, "SecretKey is required")
	}

	domains, err := parseCDNDomains(values[fieldCDNDomain])
	if err != nil {
		return tencentConfig{}, err
	}
	cfg.CDNDomains = domains
	return cfg, nil
}

// tencentProvider implements the provider interface with the stdlib
// TC3-HMAC-SHA256 client. newDoer is a test seam; production uses a fresh
// HTTP client per deploy operation.
type tencentProvider struct {
	newDoer func() httpDoer
}

func newTencentProvider() *tencentProvider {
	return &tencentProvider{newDoer: newHTTPDoer}
}

func (p *tencentProvider) Kind() string  { return tencentTargetKind }
func (p *tencentProvider) Label() string { return tencentProviderLabel }

func (p *tencentProvider) ParseConfig(values map[string]string) (providerConfig, error) {
	cfg, err := parseTencentConfig(values)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func (p *tencentProvider) client(cfg tencentConfig) *tencentClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = newHTTPDoer
	}
	return newTencentClient(cfg.SecretID, cfg.SecretKey, newDoer())
}

func (p *tencentProvider) DryRun(ctx context.Context, cfg providerConfig) (deployResult, error) {
	c, ok := cfg.(tencentConfig)
	if !ok {
		return deployResult{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)
	var result deployResult
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		detail, err := client.describeDomainsConfig(ctx, domain)
		if err != nil {
			if ctx.Err() != nil {
				return deployResult{}, errDeployCanceled
			}
			failure, annotate := tencentFailure(err, c.SecretID)
			if annotate {
				return deployResult{}, &domainFailure{entry: i + 1, err: failure}
			}
			return deployResult{}, failure
		}
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		match, found := detail.find(domain)
		if !found {
			return deployResult{}, &domainFailure{entry: i + 1, err: tencentMissingDomainFailure()}
		}
		if i == 0 {
			result.requestID = detail.requestID
			result.sslStatus = tencentHTTPSStatus(match.https)
		}
	}
	return result, nil
}

func (p *tencentProvider) Push(ctx context.Context, cfg providerConfig, cert sdk.DeployCertificate) (deployResult, error) {
	c, ok := cfg.(tencentConfig)
	if !ok {
		return deployResult{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)
	chain := fullChainPEM(cert)
	var result deployResult
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		// Read the live HTTPS block first so every settable attribute
		// (HTTP/2, TLS versions, ...) survives the certificate update.
		detail, err := client.describeDomainsConfig(ctx, domain)
		if err != nil {
			if ctx.Err() != nil {
				return deployResult{}, errDeployCanceled
			}
			failure, annotate := tencentFailure(err, c.SecretID)
			if annotate {
				return deployResult{}, &domainFailure{entry: i + 1, err: failure}
			}
			return deployResult{}, failure
		}
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		match, found := detail.find(domain)
		if !found {
			return deployResult{}, &domainFailure{entry: i + 1, err: tencentMissingDomainFailure()}
		}

		https, err := tencentHTTPSForUpdate(match.https, chain, cert.PrivateKeyPEM)
		if err != nil {
			return deployResult{}, sdk.Internal("Tencent Cloud CDN returned an HTTPS configuration that could not be updated")
		}

		requestID, err := client.updateDomainConfig(ctx, domain, https)
		if err != nil {
			if ctx.Err() != nil {
				return deployResult{}, errDeployCanceled
			}
			failure, annotate := tencentFailure(err, c.SecretID)
			if annotate {
				return deployResult{}, &domainFailure{entry: i + 1, err: failure}
			}
			return deployResult{}, failure
		}
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		if i == 0 {
			result.requestID = requestID
		}
	}
	return result, nil
}

type tencentDomainDetail struct {
	requestID string
	domains   []tencentDomain
}

type tencentDomain struct {
	domain string
	https  json.RawMessage
}

// find returns the exact normalized domain from the API response. The first
// array entry can be a fuzzy match for a different domain, so it is not used
// blindly.
func (d *tencentDomainDetail) find(domain string) (*tencentDomain, bool) {
	normalized := normalizeDomain(domain)
	for i := range d.domains {
		if normalizeDomain(d.domains[i].domain) == normalized {
			return &d.domains[i], true
		}
	}
	return nil, false
}

// tencentAPIError is the classified envelope error. Remote Error.Message is
// never parsed into a retained field so it cannot be returned or logged.
type tencentAPIError struct {
	Code       string
	RequestID  string
	HTTPStatus int
}

func (e *tencentAPIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("Tencent Cloud CDN request failed: %s (HTTP %d)", safeCode(e.Code), e.HTTPStatus)
	}
	return fmt.Sprintf("Tencent Cloud CDN request failed with HTTP %d", e.HTTPStatus)
}

type tencentClient struct {
	endpoint  string
	secretID  string
	secretKey string
	doer      httpDoer
	now       func() time.Time
}

func newTencentClient(secretID, secretKey string, doer httpDoer) *tencentClient {
	return &tencentClient{
		endpoint:  tencentEndpoint,
		secretID:  secretID,
		secretKey: secretKey,
		doer:      doer,
		now:       time.Now,
	}
}

type tencentDomainFilter struct {
	Name  string   `json:"Name"`
	Value []string `json:"Value"`
	Fuzzy bool     `json:"Fuzzy"`
}

type tencentDescribeDomainsConfigRequest struct {
	Offset  int                   `json:"Offset"`
	Limit   int                   `json:"Limit"`
	Filters []tencentDomainFilter `json:"Filters"`
}

type tencentUpdateDomainConfigRequest struct {
	Domain string                     `json:"Domain"`
	HTTPS  map[string]json.RawMessage `json:"Https"`
}

func (c *tencentClient) describeDomainsConfig(ctx context.Context, domain string) (*tencentDomainDetail, error) {
	payload := tencentDescribeDomainsConfigRequest{
		Offset: 0,
		Limit:  100,
		Filters: []tencentDomainFilter{{
			Name:  "domain",
			Value: []string{domain},
			Fuzzy: false,
		}},
	}
	raw, requestID, err := c.call(ctx, "DescribeDomainsConfig", payload)
	if err != nil {
		return nil, err
	}

	var body struct {
		Response struct {
			Domains []struct {
				Domain string          `json:"Domain"`
				Https  json.RawMessage `json:"Https"`
			} `json:"Domains"`
		} `json:"Response"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, errProviderUnreadable
	}

	// requestID is the sanitized id returned by call. The raw
	// Response.RequestId must never reach a message or log line.
	detail := &tencentDomainDetail{requestID: requestID}
	for _, domainValue := range body.Response.Domains {
		detail.domains = append(detail.domains, tencentDomain{
			domain: domainValue.Domain,
			https:  domainValue.Https,
		})
	}
	return detail, nil
}

func (c *tencentClient) updateDomainConfig(ctx context.Context, domain string, https map[string]json.RawMessage) (string, error) {
	payload := tencentUpdateDomainConfigRequest{Domain: domain, HTTPS: https}
	_, requestID, err := c.call(ctx, "UpdateDomainConfig", payload)
	if err != nil {
		return "", err
	}
	return requestID, nil
}

// call serializes the body once, signs the exact bytes, and sends those bytes.
// Tencent API errors arrive with HTTP 200 as well, so the envelope is always
// inspected for Response.Error.
func (c *tencentClient) call(ctx context.Context, action string, payload any) ([]byte, string, error) {
	if c.endpoint == "" {
		return nil, "", errors.New("Tencent Cloud CDN endpoint is not configured")
	}
	if c.doer == nil {
		return nil, "", errors.New("Tencent Cloud CDN HTTP client is not configured")
	}
	if c.secretID == "" || c.secretKey == "" {
		return nil, "", errors.New("Tencent Cloud CDN credentials are not configured")
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, "", errors.New("Tencent Cloud CDN request could not be encoded")
	}
	now := c.now
	if now == nil {
		now = time.Now
	}
	timestamp := now().Unix()
	hashedPayload := hexSHA256(body)
	authorization := tencentTC3Authorization(c.secretID, c.secretKey, timestamp, hashedPayload)

	callCtx, cancel := context.WithTimeout(ctx, providerAPITimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, "", errors.New("Tencent Cloud CDN request could not be created")
	}
	// Keep net/http from replaying the signed body on a transport error.
	req.GetBody = nil
	req.Host = tencentEndpointHost
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-TC-Action", action)
	req.Header.Set("X-TC-Version", tencentAPIVersion)
	req.Header.Set("X-TC-Timestamp", strconv.FormatInt(timestamp, 10))
	req.Header.Set("Authorization", authorization)
	req.Header.Set("User-Agent", providerUserAgent)

	resp, err := c.doer.Do(req)
	if err != nil {
		return nil, "", err
	}
	raw, err := readAPIResponse(resp)
	if err != nil {
		return nil, "", err
	}

	var outer struct {
		Response json.RawMessage `json:"Response"`
	}
	parsed := true
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &outer); err != nil {
			parsed = false
		}
	} else {
		parsed = false
	}

	responseRaw := bytes.TrimSpace(outer.Response)
	responsePresent := len(responseRaw) > 0 && string(responseRaw) != "null" && string(responseRaw) != "{}"

	var response struct {
		RequestID string `json:"RequestId"`
		Error     *struct {
			Code string `json:"Code"`
		} `json:"Error"`
	}
	if responsePresent {
		if err := json.Unmarshal(responseRaw, &response); err != nil {
			parsed = false
		}
	}

	requestID := safeRequestID(response.RequestID)
	status := 0
	if resp != nil {
		status = resp.StatusCode
	}
	if status < 200 || status >= 300 || response.Error != nil {
		code := ""
		if response.Error != nil {
			code = response.Error.Code
		}
		return nil, "", &tencentAPIError{
			Code:       code,
			RequestID:  requestID,
			HTTPStatus: status,
		}
	}
	if !parsed {
		return nil, "", errProviderUnreadable
	}
	// A 2xx response without a non-empty Response object is not a success.
	if !responsePresent {
		return nil, "", errProviderUnreadable
	}
	return raw, requestID, nil
}

// tencentCanonicalRequest fixes the canonical URI, query line and signed
// headers used by every request this plugin sends.
func tencentCanonicalRequest(hashedPayload string) string {
	return "POST\n/\n\ncontent-type:application/json\nhost:" + tencentEndpointHost +
		"\n\ncontent-type;host\n" + hashedPayload
}

// tencentTC3Authorization implements TC3-HMAC-SHA256 with the cdn service.
// timestamp is Unix seconds; the credential scope date is its UTC calendar
// date.
func tencentTC3Authorization(secretID, secretKey string, timestamp int64, hashedPayload string) string {
	date := time.Unix(timestamp, 0).UTC().Format("2006-01-02")
	canonicalRequest := tencentCanonicalRequest(hashedPayload)
	stringToSign := "TC3-HMAC-SHA256\n" +
		strconv.FormatInt(timestamp, 10) + "\n" +
		date + "/" + tencentSignatureScope + "/tc3_request\n" +
		hexSHA256([]byte(canonicalRequest))

	secretDate := hmacSHA256([]byte("TC3"+secretKey), []byte(date))
	secretService := hmacSHA256(secretDate, []byte(tencentSignatureScope))
	secretSigning := hmacSHA256(secretService, []byte("tc3_request"))
	signature := hex.EncodeToString(hmacSHA256(secretSigning, []byte(stringToSign)))

	return "TC3-HMAC-SHA256 Credential=" + secretID + "/" + date + "/" +
		tencentSignatureScope + "/tc3_request, SignedHeaders=content-type;host, Signature=" + signature
}

// tencentHTTPSForUpdate keeps every existing Https attribute, forces the
// switch on, and replaces CertInfo with only the upload fields. Response-only
// fields must not be sent back in UpdateDomainConfig.
func tencentHTTPSForUpdate(raw json.RawMessage, chain, privateKey string) (map[string]json.RawMessage, error) {
	https := map[string]json.RawMessage{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &https); err != nil {
			return nil, errProviderUnreadable
		}
	}
	if https == nil {
		https = map[string]json.RawMessage{}
	}

	switchOn, err := json.Marshal("on")
	if err != nil {
		return nil, err
	}
	https["Switch"] = switchOn
	delete(https, "SslStatus")
	delete(https, "CertId")

	// ClientCertInfo carries response-only metadata. Strip it before echoing
	// the block back; the remaining client certificate fields are preserved.
	if rawInfo, ok := https["ClientCertInfo"]; ok {
		var info map[string]json.RawMessage
		if err := json.Unmarshal(rawInfo, &info); err == nil {
			if info != nil {
				for _, key := range []string{"ExpireTime", "DeployTime", "Message", "From"} {
					delete(info, key)
				}
				encoded, err := json.Marshal(info)
				if err != nil {
					return nil, err
				}
				https["ClientCertInfo"] = encoded
			}
		} else {
			// An unreadable shape cannot be safely echoed.
			delete(https, "ClientCertInfo")
		}
	}

	certInfo, err := json.Marshal(struct {
		Certificate string `json:"Certificate"`
		PrivateKey  string `json:"PrivateKey"`
	}{Certificate: chain, PrivateKey: privateKey})
	if err != nil {
		return nil, err
	}
	https["CertInfo"] = certInfo
	return https, nil
}

func tencentHTTPSStatus(raw json.RawMessage) string {
	https := map[string]json.RawMessage{}
	if len(bytes.TrimSpace(raw)) == 0 || json.Unmarshal(raw, &https) != nil {
		return ""
	}
	if status := jsonScalarText(https["SslStatus"]); status != "" {
		return status
	}
	return jsonScalarText(https["Switch"])
}

func tencentMissingDomainFailure() error {
	return sdk.InvalidConfig(fieldCDNDomain,
		"Tencent Cloud CDN did not return this CDN domain. Check that the domain is added to Tencent Cloud CDN and enabled")
}

type tencentErrorInfo struct {
	code       string
	statusCode int
	requestID  string
}

// tencentFailure turns a client error into a JSON-RPC error and reports
// whether the handler should annotate it with the domain entry index.
// Credential and internal errors are never annotated. The remote message,
// domain values and certificate material never enter the returned text.
func tencentFailure(err error, secretID string) (error, bool) {
	if err == nil {
		return nil, false
	}

	info := tencentErrorInfo{}
	var apiErr *tencentAPIError
	if errors.As(err, &apiErr) {
		info.code = apiErr.Code
		info.statusCode = apiErr.HTTPStatus
		info.requestID = apiErr.RequestID
	}

	sdk.Warnf("Tencent Cloud CDN request failed provider=%s code=%s status=%d request_id=%s",
		tencentTargetKind, safeCode(info.code), info.statusCode, info.requestID)

	code := strings.ToLower(safeCode(info.code))
	switch {
	case code == "authfailure.secretidnotfound":
		return sdk.InvalidConfig(fieldTencentSecretID,
			tencentCredentialMessage(fieldTencentSecretID, info.code)), false
	case containsAny(code, "authfailure.signaturefailure", "authfailure.signatureexpire", "authfailure.tokenfailure"):
		return sdk.InvalidConfig(fieldTencentSecretKey,
			tencentCredentialMessage(fieldTencentSecretKey, info.code)), false
	case strings.HasPrefix(code, "unauthorizedoperation.") || code == "cdncamunauthorized":
		return sdk.InvalidConfig(fieldTencentSecretID,
			tencentCredentialMessage(fieldTencentSecretID, info.code)), false
	case code == "resourcenotfound.cdnhostnotexists":
		return sdk.InvalidConfig(fieldCDNDomain, tencentDomainMessage(info.code)), true
	case strings.HasPrefix(code, "invalidparameter.") || code == "failedoperation.sslcertnotfound":
		return sdk.InvalidParams(tencentConfigurationMessage(info.code)), false
	case code == "cdnopinprogress":
		return sdk.Internal(remoteFailureText(tencentProviderLabel, info.code, info.statusCode)), false
	}

	if info.statusCode == 401 || info.statusCode == 403 {
		return sdk.InvalidConfig(fieldTencentSecretID,
			tencentCredentialMessage(fieldTencentSecretID, info.code)), false
	}
	if info.statusCode >= 500 {
		return sdk.Internal(remoteFailureText(tencentProviderLabel, info.code, info.statusCode)), false
	}
	return sdk.Internal(remoteFailureText(tencentProviderLabel, info.code, info.statusCode)), false
}

func tencentCredentialMessage(field, code string) string {
	what := "SecretId"
	hint := "Check that it is valid, enabled, and allowed to manage CDN certificates"
	if field == fieldTencentSecretKey {
		what = "SecretKey"
		hint = "Check the secret, and make sure the server clock is correct because signature failures also happen when the clock is off"
	}
	if safe := safeCode(code); safe != "" {
		return fmt.Sprintf("Tencent Cloud CDN rejected the %s (%s). %s", what, safe, hint)
	}
	return fmt.Sprintf("Tencent Cloud CDN rejected the %s. %s", what, hint)
}

func tencentDomainMessage(code string) string {
	message := "Tencent Cloud CDN rejected the CDN domain. Check that the domain is added to Tencent Cloud CDN and enabled for HTTPS"
	if safe := safeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

func tencentConfigurationMessage(code string) string {
	message := "Tencent Cloud CDN rejected the certificate or HTTPS configuration. Check the certificate chain, private key, and domain HTTPS settings"
	if safe := safeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}
