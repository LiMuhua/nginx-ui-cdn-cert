package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	sdk "github.com/nginxui/plugin-sdk-go"
)

const (
	huaweiTargetKind    = "huawei-cdn"
	huaweiProviderLabel = "Huawei Cloud CDN"

	huaweiEndpoint     = "https://cdn.myhuaweicloud.com"
	huaweiEndpointHost = "cdn.myhuaweicloud.com"
	huaweiSDKDate      = "20060102T150405Z"
	huaweiBatchSize    = 50

	fieldEnterpriseProjectID = "enterprise_project_id"

	huaweiUpdatePath = "/v1.0/cdn/domains/config-https-info/"
	huaweiListPath   = "/v1.0/cdn/domains"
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
		AccessKeyID:         strings.TrimSpace(values[fieldAccessKeyID]),
		AccessKeySecret:     strings.TrimSpace(values[fieldAccessKeySecret]),
		EnterpriseProjectID: strings.TrimSpace(values[fieldEnterpriseProjectID]),
	}
	if cfg.AccessKeyID == "" {
		return huaweiConfig{}, sdk.InvalidConfig(fieldAccessKeyID, "AccessKey ID is required")
	}
	if cfg.AccessKeySecret == "" {
		return huaweiConfig{}, sdk.InvalidConfig(fieldAccessKeySecret, "AccessKey Secret is required")
	}

	domains, err := parseCDNDomains(values[fieldCDNDomain])
	if err != nil {
		return huaweiConfig{}, err
	}
	cfg.CDNDomains = domains
	return cfg, nil
}

// huaweiProvider implements the provider interface with the stdlib
// SDK-HMAC-SHA256 client. newDoer is a test seam.
type huaweiProvider struct {
	newDoer func() httpDoer
}

func newHuaweiProvider() *huaweiProvider {
	return &huaweiProvider{newDoer: newHTTPDoer}
}

func (p *huaweiProvider) Kind() string  { return huaweiTargetKind }
func (p *huaweiProvider) Label() string { return huaweiProviderLabel }

func (p *huaweiProvider) ParseConfig(values map[string]string) (providerConfig, error) {
	cfg, err := parseHuaweiConfig(values)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func (p *huaweiProvider) client(cfg huaweiConfig) *huaweiClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = newHTTPDoer
	}
	return newHuaweiClient(cfg.AccessKeyID, cfg.AccessKeySecret, newDoer())
}

func (p *huaweiProvider) DryRun(ctx context.Context, cfg providerConfig) (deployResult, error) {
	c, ok := cfg.(huaweiConfig)
	if !ok {
		return deployResult{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)
	var result deployResult
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		detail, err := client.describeDomain(ctx, domain, c.EnterpriseProjectID)
		if err != nil {
			if ctx.Err() != nil {
				return deployResult{}, errDeployCanceled
			}
			failure, annotate := huaweiFailure(err, c.AccessKeyID)
			if annotate {
				return deployResult{}, &domainFailure{entry: i + 1, err: failure}
			}
			return deployResult{}, failure
		}
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		if !detail.found {
			return deployResult{}, &domainFailure{entry: i + 1, err: huaweiMissingDomainFailure()}
		}
		if i == 0 {
			result.requestID = detail.requestID
			result.sslStatus = detail.httpsStatus
			result.domainStatus = detail.domainStatus
		}
	}
	return result, nil
}

func (p *huaweiProvider) Push(ctx context.Context, cfg providerConfig, cert sdk.DeployCertificate) (deployResult, error) {
	c, ok := cfg.(huaweiConfig)
	if !ok {
		return deployResult{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)
	chain := fullChainPEM(cert)
	certName := huaweiCertName(chain)
	var result deployResult
	for start := 0; start < len(c.CDNDomains); start += huaweiBatchSize {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		end := start + huaweiBatchSize
		if end > len(c.CDNDomains) {
			end = len(c.CDNDomains)
		}
		batch := c.CDNDomains[start:end]

		outcome, err := client.updateHTTPS(ctx, batch, c.EnterpriseProjectID, certName, chain, cert.PrivateKeyPEM)
		if err != nil {
			if ctx.Err() != nil {
				return deployResult{}, errDeployCanceled
			}
			failure, annotate := huaweiFailure(err, c.AccessKeyID)
			if annotate {
				return deployResult{}, &domainFailure{entry: start + 1, err: failure}
			}
			return deployResult{}, failure
		}
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		if outcome.failureIndex >= 0 {
			index := outcome.failureIndex
			if index >= len(batch) {
				index = 0
			}
			return deployResult{}, &domainFailure{
				entry: start + index + 1,
				err:   sdk.InvalidConfig(fieldCDNDomain, huaweiDomainMessage(outcome.failureCode)),
			}
		}
		if start == 0 {
			result.requestID = outcome.requestID
		}
	}
	return result, nil
}

type huaweiDomainDetail struct {
	requestID    string
	found        bool
	domainStatus string
	httpsStatus  string
}

// huaweiAPIError is the classified error body. error_msg is never retained.
type huaweiAPIError struct {
	Code       string
	RequestID  string
	HTTPStatus int
}

func (e *huaweiAPIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("Huawei Cloud CDN request failed: %s (HTTP %d)", safeCode(e.Code), e.HTTPStatus)
	}
	return fmt.Sprintf("Huawei Cloud CDN request failed with HTTP %d", e.HTTPStatus)
}

type huaweiClient struct {
	endpoint  string
	accessKey string
	secretKey string
	doer      httpDoer
	now       func() time.Time
}

func newHuaweiClient(accessKey, secretKey string, doer httpDoer) *huaweiClient {
	return &huaweiClient{
		endpoint:  huaweiEndpoint,
		accessKey: accessKey,
		secretKey: secretKey,
		doer:      doer,
		now:       time.Now,
	}
}

type huaweiHTTPSPayload struct {
	HTTPS struct {
		DomainName      string `json:"domain_name"`
		HTTPSwitch      int    `json:"https_switch"`
		CertName        string `json:"cert_name"`
		Certificate     string `json:"certificate"`
		PrivateKey      string `json:"private_key"`
		CertificateType int    `json:"certificate_type"`
	} `json:"https"`
}

type huaweiBatchOutcome struct {
	requestID    string
	failureIndex int // 0-based within the batch; -1 means every domain succeeded.
	failureCode  string
}

func (c *huaweiClient) updateHTTPS(ctx context.Context, domains []string, enterpriseProjectID, certName, chain, privateKey string) (huaweiBatchOutcome, error) {
	payload := huaweiHTTPSPayload{}
	payload.HTTPS.DomainName = strings.Join(domains, ",")
	payload.HTTPS.HTTPSwitch = 1
	payload.HTTPS.CertName = certName
	payload.HTTPS.Certificate = chain
	payload.HTTPS.PrivateKey = privateKey
	payload.HTTPS.CertificateType = 0

	query := url.Values{}
	if enterpriseProjectID != "" {
		query.Set(fieldEnterpriseProjectID, enterpriseProjectID)
	}

	raw, requestID, err := c.call(ctx, http.MethodPut, huaweiUpdatePath, query, payload)
	if err != nil {
		return huaweiBatchOutcome{}, err
	}

	var response struct {
		Status    string `json:"status"`
		RequestID string `json:"request_id"`
		Result    []struct {
			DomainName string `json:"domain_name"`
			Status     string `json:"status"`
			ErrorCode  string `json:"error_code"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return huaweiBatchOutcome{}, errProviderUnreadable
	}
	if response.RequestID != "" && requestID == "" {
		requestID = safeRequestID(response.RequestID)
	}

	outcome := huaweiBatchOutcome{requestID: requestID, failureIndex: -1}
	if status := strings.ToLower(strings.TrimSpace(response.Status)); status != "" && status != "success" {
		outcome.failureIndex = 0
		return outcome, nil
	}
	for j, item := range response.Result {
		if strings.ToLower(strings.TrimSpace(item.Status)) == "success" {
			continue
		}
		index := j
		if item.DomainName != "" {
			for k, domain := range domains {
				if normalizeDomain(item.DomainName) == domain {
					index = k
					break
				}
			}
		}
		outcome.failureIndex = index
		outcome.failureCode = item.ErrorCode
		return outcome, nil
	}
	return outcome, nil
}

func (c *huaweiClient) describeDomain(ctx context.Context, domain, enterpriseProjectID string) (*huaweiDomainDetail, error) {
	query := url.Values{}
	query.Set("domain_name", domain)
	query.Set("exact_match", "true")
	query.Set("page_size", "10")
	query.Set("page_number", "1")
	if enterpriseProjectID != "" {
		query.Set(fieldEnterpriseProjectID, enterpriseProjectID)
	}

	raw, requestID, err := c.call(ctx, http.MethodGet, huaweiListPath, query, nil)
	if err != nil {
		return nil, err
	}

	var response struct {
		RequestID string `json:"request_id"`
		Domains   []struct {
			DomainName   string          `json:"domain_name"`
			DomainStatus string          `json:"domain_status"`
			HTTPSStatus  json.RawMessage `json:"https_status"`
		} `json:"domains"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return nil, errProviderUnreadable
	}
	if response.RequestID != "" && requestID == "" {
		requestID = safeRequestID(response.RequestID)
	}

	detail := &huaweiDomainDetail{requestID: requestID}
	for _, item := range response.Domains {
		if normalizeDomain(item.DomainName) != domain {
			continue
		}
		detail.found = true
		detail.domainStatus = item.DomainStatus
		detail.httpsStatus = huaweiHTTPSStatusText(item.HTTPSStatus)
		break
	}
	return detail, nil
}

// call signs the exact method, path, query and body bytes with
// SDK-HMAC-SHA256, then sends those same bytes. Content-Type is sent but is
// deliberately not a signed header.
func (c *huaweiClient) call(ctx context.Context, method, path string, query url.Values, payload any) ([]byte, string, error) {
	if c.endpoint == "" {
		return nil, "", errors.New("Huawei Cloud CDN endpoint is not configured")
	}
	if c.doer == nil {
		return nil, "", errors.New("Huawei Cloud CDN HTTP client is not configured")
	}
	if c.accessKey == "" || c.secretKey == "" {
		return nil, "", errors.New("Huawei Cloud CDN credentials are not configured")
	}

	var body []byte
	var requestBody io.Reader
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			return nil, "", errors.New("Huawei Cloud CDN request could not be encoded")
		}
		requestBody = bytes.NewReader(body)
	}

	now := c.now
	if now == nil {
		now = time.Now
	}
	sdkDate := now().UTC().Format(huaweiSDKDate)
	authorization := huaweiAuthorization(c.accessKey, c.secretKey, sdkDate, method, path, query, body)

	requestURL := c.endpoint + path
	if len(query) > 0 {
		requestURL += "?" + huaweiCanonicalQuery(query)
	}

	callCtx, cancel := context.WithTimeout(ctx, providerAPITimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(callCtx, method, requestURL, requestBody)
	if err != nil {
		return nil, "", errors.New("Huawei Cloud CDN request could not be created")
	}
	req.GetBody = nil
	req.Host = huaweiEndpointHost
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Sdk-Date", sdkDate)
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

	status := 0
	if resp != nil {
		status = resp.StatusCode
	}
	var envelope struct {
		ErrorCode string `json:"error_code"`
		RequestID string `json:"request_id"`
	}
	parsed := true
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &envelope); err != nil {
			parsed = false
		}
	} else {
		parsed = false
	}

	requestID := ""
	if resp != nil && resp.Header != nil {
		requestID = safeRequestID(resp.Header.Get("X-Request-Id"))
	}
	if requestID == "" {
		requestID = safeRequestID(envelope.RequestID)
	}

	if status < 200 || status >= 300 || envelope.ErrorCode != "" {
		return nil, "", &huaweiAPIError{
			Code:       envelope.ErrorCode,
			RequestID:  requestID,
			HTTPStatus: status,
		}
	}
	if !parsed {
		return nil, "", errProviderUnreadable
	}
	return raw, requestID, nil
}

// huaweiCanonicalURI percent-encodes path segments and appends the trailing
// slash required by the Huawei canonical request.
func huaweiCanonicalURI(path string) string {
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	segments := strings.Split(path, "/")
	for i := 1; i < len(segments); i++ {
		segments[i] = percentEncode(segments[i])
	}
	uri := strings.Join(segments, "/")
	if !strings.HasSuffix(uri, "/") {
		uri += "/"
	}
	return uri
}

// huaweiCanonicalQuery sorts keys and values and percent-encodes them with
// RFC 3986 rules.
func huaweiCanonicalQuery(values url.Values) string {
	if len(values) == 0 {
		return ""
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	var pairs []string
	for _, key := range keys {
		vals := append([]string(nil), values[key]...)
		sort.Strings(vals)
		for _, value := range vals {
			pairs = append(pairs, percentEncode(key)+"="+percentEncode(value))
		}
	}
	return strings.Join(pairs, "&")
}

func huaweiCanonicalRequest(method, path string, query url.Values, sdkDate string, payload []byte) string {
	canonicalHeaders := "host:" + huaweiEndpointHost + "\nx-sdk-date:" + sdkDate + "\n"
	return method + "\n" +
		huaweiCanonicalURI(path) + "\n" +
		huaweiCanonicalQuery(query) + "\n" +
		canonicalHeaders + "\n" +
		"host;x-sdk-date\n" +
		hexSHA256(payload)
}

func huaweiAuthorization(accessKey, secretKey, sdkDate, method, path string, query url.Values, payload []byte) string {
	canonicalRequest := huaweiCanonicalRequest(method, path, query, sdkDate, payload)
	stringToSign := "SDK-HMAC-SHA256\n" + sdkDate + "\n" + hexSHA256([]byte(canonicalRequest))
	signature := hex.EncodeToString(hmacSHA256([]byte(secretKey), []byte(stringToSign)))
	return "SDK-HMAC-SHA256 Access=" + accessKey +
		", SignedHeaders=host;x-sdk-date, Signature=" + signature
}

// huaweiCertName derives a deterministic, valid certificate name from the
// uploaded chain so a retry reuses the same name.
func huaweiCertName(chain string) string {
	return "nginx-ui-" + hexSHA256([]byte(chain))[:24]
}

func huaweiHTTPSStatusText(raw json.RawMessage) string {
	status := jsonScalarText(raw)
	switch status {
	case "0":
		return "off"
	case "1":
		return "on"
	case "2":
		return "configuring"
	}
	return status
}

func huaweiMissingDomainFailure() error {
	return sdk.InvalidConfig(fieldCDNDomain,
		"Huawei Cloud CDN did not return this CDN domain. Check that the domain is added to Huawei Cloud CDN and enabled")
}

type huaweiErrorInfo struct {
	code       string
	statusCode int
	requestID  string
}

// huaweiFailure turns a client error into a JSON-RPC error and reports
// whether the handler should annotate it with the domain entry index.
// error_msg, domain values, the enterprise project id and certificate
// material never enter the returned text.
func huaweiFailure(err error, accessKeyID string) (error, bool) {
	if err == nil {
		return nil, false
	}

	info := huaweiErrorInfo{}
	var apiErr *huaweiAPIError
	if errors.As(err, &apiErr) {
		info.code = apiErr.Code
		info.statusCode = apiErr.HTTPStatus
		info.requestID = apiErr.RequestID
	}

	sdk.Warnf("Huawei Cloud CDN request failed provider=%s code=%s status=%d ak_id=%s request_id=%s",
		huaweiTargetKind, safeCode(info.code), info.statusCode, sdk.Redact(accessKeyID), info.requestID)

	code := strings.ToLower(safeCode(info.code))
	switch {
	case code == "apigw.0301":
		return sdk.InvalidConfig(fieldAccessKeyID,
			huaweiCredentialMessage(fieldAccessKeyID, info.code)), false
	case code == "cdn.0002":
		return sdk.InvalidConfig(fieldAccessKeySecret,
			huaweiCredentialMessage(fieldAccessKeySecret, info.code)), false
	case code == "cdn.0004" || code == "cdn.0020" || code == "cdn.0021":
		return sdk.InvalidConfig(fieldAccessKeyID,
			huaweiCredentialMessage(fieldAccessKeyID, info.code)), false
	case code == "cdn.0105" || code == "cdn.0003":
		return sdk.InvalidConfig(fieldCDNDomain, huaweiDomainMessage(info.code)), true
	case huaweiCertificateErrorCode(code):
		return sdk.InvalidParams(huaweiConfigurationMessage(info.code)), false
	}

	if info.statusCode == 401 || info.statusCode == 403 {
		return sdk.InvalidConfig(fieldAccessKeyID,
			huaweiCredentialMessage(fieldAccessKeyID, info.code)), false
	}
	if info.statusCode >= 500 {
		return sdk.Internal(remoteFailureText(huaweiProviderLabel, info.code, info.statusCode)), false
	}
	return sdk.Internal(remoteFailureText(huaweiProviderLabel, info.code, info.statusCode)), false
}

// huaweiCertificateErrorCode matches CDN.0402 through CDN.0414, the
// certificate and HTTPS configuration family.
func huaweiCertificateErrorCode(code string) bool {
	if !strings.HasPrefix(code, "cdn.") {
		return false
	}
	number, err := strconv.Atoi(code[len("cdn."):])
	if err != nil {
		return false
	}
	return number >= 402 && number <= 414
}

func huaweiCredentialMessage(field, code string) string {
	what := "AccessKey ID"
	hint := "Check that it is valid, enabled, and allowed to manage CDN domains"
	if field == fieldAccessKeySecret {
		what = "AccessKey Secret"
		hint = "Check the secret, and make sure the server clock is correct because signature failures also happen when the clock is off"
	}
	if safe := safeCode(code); safe != "" {
		return fmt.Sprintf("Huawei Cloud CDN rejected the %s (%s). %s", what, safe, hint)
	}
	return fmt.Sprintf("Huawei Cloud CDN rejected the %s. %s", what, hint)
}

func huaweiDomainMessage(code string) string {
	message := "Huawei Cloud CDN rejected the CDN domain. Check that the domain is added to Huawei Cloud CDN and enabled for HTTPS"
	if safe := safeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

func huaweiConfigurationMessage(code string) string {
	message := "Huawei Cloud CDN rejected the certificate or HTTPS configuration. Check the certificate chain, private key, and domain HTTPS settings"
	if safe := safeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}
