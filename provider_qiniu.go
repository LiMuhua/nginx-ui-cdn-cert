package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	sdk "github.com/nginxui/plugin-sdk-go"
)

const (
	qiniuTargetKind    = "qiniu-cdn"
	qiniuProviderLabel = "Qiniu CDN"

	qiniuUploadEndpoint     = "https://fusion.qiniuapi.com"
	qiniuUploadEndpointHost = "fusion.qiniuapi.com"
	qiniuUploadPath         = "/sslcert"
	qiniuAPIEndpoint        = "https://api.qiniu.com"
	qiniuAPIEndpointHost    = "api.qiniu.com"
	qiniuDateLayout         = "20060102T150405Z"

	// qiniuQBoxUploadSignData is the exact QBox signing data for the
	// certificate upload endpoint; it has no host, date or body section.
	qiniuQBoxUploadSignData = "/sslcert\n"

	fieldQiniuAccessKey = "access_key"
	fieldQiniuSecretKey = "secret_key"
)

var errQiniuMissingCertID = errors.New("Qiniu CDN did not return a usable certificate id")

// qiniuConfig is the validated Qiniu CDN target.
type qiniuConfig struct {
	AccessKey  string
	SecretKey  string
	CDNDomains []string
}

func (c qiniuConfig) Domains() []string { return c.CDNDomains }

func parseQiniuConfig(values map[string]string) (qiniuConfig, error) {
	cfg := qiniuConfig{
		AccessKey: strings.TrimSpace(values[fieldQiniuAccessKey]),
		SecretKey: strings.TrimSpace(values[fieldQiniuSecretKey]),
	}
	if cfg.AccessKey == "" {
		return qiniuConfig{}, sdk.InvalidConfig(fieldQiniuAccessKey, "Access key is required")
	}
	if cfg.SecretKey == "" {
		return qiniuConfig{}, sdk.InvalidConfig(fieldQiniuSecretKey, "Secret key is required")
	}

	domains, err := parseCDNDomains(values[fieldCDNDomain])
	if err != nil {
		return qiniuConfig{}, err
	}
	cfg.CDNDomains = domains
	return cfg, nil
}

// qiniuProvider implements the provider interface with the stdlib QBox and
// Qiniu request signing clients. newDoer is a test seam.
type qiniuProvider struct {
	newDoer func() httpDoer
}

func newQiniuProvider() *qiniuProvider {
	return &qiniuProvider{newDoer: newHTTPDoer}
}

func (p *qiniuProvider) Kind() string  { return qiniuTargetKind }
func (p *qiniuProvider) Label() string { return qiniuProviderLabel }

func (p *qiniuProvider) ParseConfig(values map[string]string) (providerConfig, error) {
	cfg, err := parseQiniuConfig(values)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func (p *qiniuProvider) client(cfg qiniuConfig) *qiniuClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = newHTTPDoer
	}
	return newQiniuClient(cfg.AccessKey, cfg.SecretKey, newDoer())
}

func (p *qiniuProvider) DryRun(ctx context.Context, cfg providerConfig) (deployResult, error) {
	c, ok := cfg.(qiniuConfig)
	if !ok {
		return deployResult{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)
	var result deployResult
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		detail, err := client.getDomain(ctx, domain)
		if err != nil {
			if ctx.Err() != nil {
				return deployResult{}, errDeployCanceled
			}
			failure, annotate := qiniuFailure(err, c.AccessKey)
			if annotate {
				return deployResult{}, &domainFailure{entry: i + 1, err: failure}
			}
			return deployResult{}, failure
		}
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		if !detail.found {
			return deployResult{}, &domainFailure{entry: i + 1, err: qiniuMissingDomainFailure()}
		}
		if i == 0 {
			result.requestID = detail.requestID
			result.sslStatus = qiniuProtocolStatus(detail.protocol)
		}
	}
	return result, nil
}

func (p *qiniuProvider) Push(ctx context.Context, cfg providerConfig, cert sdk.DeployCertificate) (deployResult, error) {
	c, ok := cfg.(qiniuConfig)
	if !ok {
		return deployResult{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)
	chain := fullChainPEM(cert)
	certName := qiniuCertName(cert.CertificatePEM)
	var result deployResult

	certID, uploadRequestID, err := client.uploadCertificate(ctx, certName, cert.PrivateKeyPEM, chain)
	if err != nil {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		// The upload happens before any domain loop, so a rejection there is
		// never one particular CDN domain's entry.
		failure, _ := qiniuFailure(err, c.AccessKey)
		return deployResult{}, failure
	}
	if ctx.Err() != nil {
		return deployResult{}, errDeployCanceled
	}
	result.requestID = uploadRequestID

	// The certificate is uploaded once; each domain is then bound to it in
	// order and the first failure stops the operation.
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		requestID, err := client.bindDomain(ctx, domain, certID)
		if err != nil {
			if ctx.Err() != nil {
				return deployResult{}, errDeployCanceled
			}
			failure, annotate := qiniuFailure(err, c.AccessKey)
			if annotate {
				return deployResult{}, &domainFailure{entry: i + 1, err: failure}
			}
			return deployResult{}, failure
		}
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		if result.requestID == "" {
			result.requestID = requestID
		}
	}
	return result, nil
}

type qiniuDomainDetail struct {
	requestID string
	found     bool
	protocol  string
}

type qiniuErrorKind int

const (
	qiniuErrorUnknown qiniuErrorKind = iota
	qiniuErrorAccessKey
	qiniuErrorSecretKey
	qiniuErrorDomain
	qiniuErrorCertificate
)

// qiniuAPIError is the classified error body. The remote error text is used
// only to pick a kind and is never retained.
type qiniuAPIError struct {
	Code       string
	Kind       qiniuErrorKind
	RequestID  string
	HTTPStatus int
}

func (e *qiniuAPIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("Qiniu CDN request failed: %s (HTTP %d)", safeCode(e.Code), e.HTTPStatus)
	}
	return fmt.Sprintf("Qiniu CDN request failed with HTTP %d", e.HTTPStatus)
}

type qiniuClient struct {
	uploadEndpoint     string
	uploadEndpointHost string
	apiEndpoint        string
	apiEndpointHost    string
	accessKey          string
	secretKey          string
	doer               httpDoer
	now                func() time.Time
}

func newQiniuClient(accessKey, secretKey string, doer httpDoer) *qiniuClient {
	return &qiniuClient{
		uploadEndpoint:     qiniuUploadEndpoint,
		uploadEndpointHost: qiniuUploadEndpointHost,
		apiEndpoint:        qiniuAPIEndpoint,
		apiEndpointHost:    qiniuAPIEndpointHost,
		accessKey:          accessKey,
		secretKey:          secretKey,
		doer:               doer,
		now:                time.Now,
	}
}

type qiniuUploadRequest struct {
	Name string `json:"name"`
	Pri  string `json:"pri"`
	Ca   string `json:"ca"`
}

type qiniuBindRequest struct {
	CertID      string `json:"certId"`
	ForceHTTPS  bool   `json:"forceHttps"`
	HTTP2Enable bool   `json:"http2Enable"`
}

func (c *qiniuClient) uploadCertificate(ctx context.Context, name, privateKey, chain string) (string, string, error) {
	payload := qiniuUploadRequest{Name: name, Pri: privateKey, Ca: chain}
	raw, requestID, err := c.uploadCall(ctx, payload)
	if err != nil {
		return "", "", err
	}

	var response struct {
		CertID string `json:"certID"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return "", "", errProviderUnreadable
	}
	if !qiniuSafeID(response.CertID) {
		return "", "", errQiniuMissingCertID
	}
	return response.CertID, requestID, nil
}

func (c *qiniuClient) bindDomain(ctx context.Context, domain, certID string) (string, error) {
	path := "/domain/" + url.PathEscape(domain) + "/sslize"
	payload := qiniuBindRequest{CertID: certID, ForceHTTPS: true, HTTP2Enable: true}
	_, requestID, err := c.apiCall(ctx, http.MethodPut, path, payload)
	if err != nil {
		return "", err
	}
	return requestID, nil
}

func (c *qiniuClient) getDomain(ctx context.Context, domain string) (*qiniuDomainDetail, error) {
	path := "/domain/" + url.PathEscape(domain)
	raw, requestID, err := c.apiCall(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var response struct {
		Name     string `json:"name"`
		Domain   string `json:"domain"`
		Protocol string `json:"protocol"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return nil, errProviderUnreadable
	}

	// The domain detail API names the domain "name"; older fixtures used
	// "domain", so accept that only as a fallback.
	name := response.Name
	if name == "" {
		name = response.Domain
	}
	detail := &qiniuDomainDetail{requestID: requestID, found: true, protocol: response.Protocol}
	if name != "" && normalizeDomain(name) != domain {
		detail.found = false
	}
	return detail, nil
}

// uploadCall signs the fixed QBox upload data exactly and sends the JSON body.
func (c *qiniuClient) uploadCall(ctx context.Context, payload any) ([]byte, string, error) {
	if c.uploadEndpoint == "" {
		return nil, "", errors.New("Qiniu CDN upload endpoint is not configured")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, "", errors.New("Qiniu CDN request could not be encoded")
	}
	authorization := func(string) string {
		return qiniuQBoxAuthorization(c.accessKey, c.secretKey, qiniuQBoxUploadSignData)
	}
	return c.send(ctx, c.uploadEndpoint, c.uploadEndpointHost, http.MethodPost, qiniuUploadPath, body, false, authorization)
}

// apiCall signs the exact method, path, date and body bytes with Qiniu
// authorization and sends those same bytes.
func (c *qiniuClient) apiCall(ctx context.Context, method, path string, payload any) ([]byte, string, error) {
	if c.apiEndpoint == "" {
		return nil, "", errors.New("Qiniu CDN API endpoint is not configured")
	}
	var body []byte
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			return nil, "", errors.New("Qiniu CDN request could not be encoded")
		}
	}
	authorization := func(date string) string {
		return qiniuAPIAuthorization(c.accessKey, c.secretKey, method, path, date, body)
	}
	return c.send(ctx, c.apiEndpoint, c.apiEndpointHost, method, path, body, true, authorization)
}

// send performs one HTTP exchange. The authorization callback receives the
// X-Qiniu-Date value when the call is date-signed. The response envelope is
// inspected even on HTTP 200 because Qiniu can report errors in the body.
func (c *qiniuClient) send(ctx context.Context, endpoint, endpointHost, method, path string, body []byte, withDate bool, authorization func(date string) string) ([]byte, string, error) {
	if c.doer == nil {
		return nil, "", errors.New("Qiniu CDN HTTP client is not configured")
	}
	if c.accessKey == "" || c.secretKey == "" {
		return nil, "", errors.New("Qiniu CDN credentials are not configured")
	}

	now := c.now
	if now == nil {
		now = time.Now
	}
	date := now().UTC().Format(qiniuDateLayout)
	authorizationHeader := authorization(date)

	callCtx, cancel := context.WithTimeout(ctx, providerAPITimeout)
	defer cancel()

	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(callCtx, method, endpoint+path, bodyReader)
	if err != nil {
		return nil, "", errors.New("Qiniu CDN request could not be created")
	}
	// Keep net/http from replaying the signed body on a transport error.
	req.GetBody = nil
	req.Host = endpointHost
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", authorizationHeader)
	if withDate {
		req.Header.Set("X-Qiniu-Date", date)
	}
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
	requestID := ""
	if resp != nil && resp.Header != nil {
		requestID = safeRequestID(resp.Header.Get("X-Reqid"))
	}

	var envelope struct {
		Code      json.RawMessage `json:"code"`
		Error     json.RawMessage `json:"error"`
		ErrorCode json.RawMessage `json:"error_code"`
	}
	parsed := true
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &envelope); err != nil {
			parsed = false
		}
	} else {
		parsed = false
	}
	// Qiniu returns a numeric "code" (for example 400324) plus a Chinese
	// "error" message; "error_code" is normally empty. The code wins.
	codeText := jsonScalarText(envelope.Code)
	if codeText == "" {
		codeText = jsonScalarText(envelope.ErrorCode)
	}
	errorText := jsonScalarText(envelope.Error)

	success := status >= 200 && status < 300
	if codeText != "" && codeText != "200" {
		success = false
	}
	if codeText == "" && errorText != "" {
		success = false
	}
	if !success {
		return nil, "", &qiniuAPIError{
			Code:       qiniuSafeErrorCode(codeText),
			Kind:       qiniuClassifyError(errorText, codeText, status),
			RequestID:  requestID,
			HTTPStatus: status,
		}
	}
	if !parsed {
		return nil, "", errProviderUnreadable
	}
	return raw, requestID, nil
}

func qiniuHMACSHA1(secretKey, data string) string {
	mac := hmac.New(sha1.New, []byte(secretKey))
	mac.Write([]byte(data))
	// URL-safe base64 with padding, as Qiniu expects.
	return base64.URLEncoding.EncodeToString(mac.Sum(nil))
}

func qiniuQBoxAuthorization(accessKey, secretKey, signData string) string {
	return "QBox " + accessKey + ":" + qiniuHMACSHA1(secretKey, signData)
}

func qiniuSignData(method, path, date string, body []byte) string {
	return method + " " + path + "\n" +
		"Host: " + qiniuAPIEndpointHost + "\n" +
		"Content-Type: application/json\n" +
		"X-Qiniu-Date: " + date + "\n\n" +
		string(body)
}

func qiniuAPIAuthorization(accessKey, secretKey, method, path, date string, body []byte) string {
	return "Qiniu " + accessKey + ":" + qiniuHMACSHA1(secretKey, qiniuSignData(method, path, date, body))
}

// qiniuCertName derives a deterministic certificate name from the leaf so a
// retry reuses the same certificate entry.
func qiniuCertName(leaf string) string {
	return "nginx-ui-" + hexSHA256([]byte(leaf))[:24]
}

func qiniuProtocolStatus(protocol string) string {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "https":
		return "HTTPS enabled"
	case "http":
		return "HTTP only"
	}
	return ""
}

// qiniuClassifyError maps the remote error to a safe kind. The numeric code is
// authoritative; the text (English, Chinese, or a non-numeric code) is only
// consulted here and is discarded by the caller.
func qiniuClassifyError(errorText, code string, status int) qiniuErrorKind {
	if n, ok := qiniuNumericErrorCode(code); ok {
		switch {
		case n == 401001:
			return qiniuErrorSecretKey
		case n == 401002:
			return qiniuErrorAccessKey
		case n == 404001, n == 400095, n == 400412:
			return qiniuErrorDomain
		case (n >= 400300 && n <= 400399) || n == 400401:
			return qiniuErrorCertificate
		}
	}

	text := strings.ToLower(strings.TrimSpace(errorText + " " + code))
	switch {
	case containsAny(text, "签名", "signature", "signaturemismatch", "badsign", "signmismatch",
		"verifysign", "signerror", "incorrectsign"):
		return qiniuErrorSecretKey
	case containsAny(text, "私钥", "证书", "cert"):
		return qiniuErrorCertificate
	case containsAny(text, "域名", "no such domain", "nosuchdomain", "domain not exist", "domainnotexist",
		"domain does not exist", "domain not found", "domainnotfound", "invalid domain", "invaliddomain"):
		return qiniuErrorDomain
	case strings.Contains(text, "domain") && containsAny(text, "not found", "notfound", "not exist",
		"notexist", "no such", "nosuch", "invalid"):
		return qiniuErrorDomain
	case containsAny(text, "bad token", "badtoken", "invalid token", "invalidtoken", "token mismatch",
		"tokenmismatch", "access key", "accesskey", "unknown access"):
		return qiniuErrorAccessKey
	}

	if status == 404 {
		return qiniuErrorDomain
	}
	if status == 401 || status == 403 {
		return qiniuErrorAccessKey
	}
	return qiniuErrorUnknown
}

// qiniuNumericErrorCode reports whether the code is the numeric form Qiniu
// actually returns and converts it for classification.
func qiniuNumericErrorCode(code string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(code))
	if err != nil {
		return 0, false
	}
	return n, true
}

// qiniuSafeErrorCode keeps an error code only when it has a short,
// identifier-safe shape, because the code is included in user messages. A dot
// is rejected so a remote hostname-shaped value can never survive as a code.
func qiniuSafeErrorCode(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 64 {
		return ""
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return ""
	}
	return value
}

func qiniuSafeID(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func qiniuMissingDomainFailure() error {
	return sdk.InvalidConfig(fieldCDNDomain,
		"Qiniu CDN did not return this CDN domain. Check that the domain is bound to Qiniu CDN and enabled")
}

type qiniuErrorInfo struct {
	code       string
	kind       qiniuErrorKind
	statusCode int
	requestID  string
}

// qiniuFailure turns a client error into a JSON-RPC error and reports whether
// the handler should annotate it with the domain entry index. Remote error
// text, domains, credentials and certificate material never enter the
// returned text.
func qiniuFailure(err error, accessKey string) (error, bool) {
	if err == nil {
		return nil, false
	}

	info := qiniuErrorInfo{}
	var apiErr *qiniuAPIError
	if errors.As(err, &apiErr) {
		info.code = apiErr.Code
		info.kind = apiErr.Kind
		info.statusCode = apiErr.HTTPStatus
		info.requestID = apiErr.RequestID
	}
	if errors.Is(err, errQiniuMissingCertID) {
		info.kind = qiniuErrorCertificate
	}

	sdk.Warnf("Qiniu CDN request failed provider=%s code=%s status=%d request_id=%s",
		qiniuTargetKind, safeCode(info.code), info.statusCode, info.requestID)

	if errors.Is(err, errQiniuMissingCertID) {
		return sdk.Internal("Qiniu CDN did not return a usable certificate id after the upload"), false
	}

	switch info.kind {
	case qiniuErrorSecretKey:
		return sdk.InvalidConfig(fieldQiniuSecretKey,
			qiniuCredentialMessage(fieldQiniuSecretKey, info.code)), false
	case qiniuErrorAccessKey:
		return sdk.InvalidConfig(fieldQiniuAccessKey,
			qiniuCredentialMessage(fieldQiniuAccessKey, info.code)), false
	case qiniuErrorDomain:
		return sdk.InvalidConfig(fieldCDNDomain, qiniuDomainMessage(info.code)), true
	case qiniuErrorCertificate:
		return sdk.InvalidParams(qiniuConfigurationMessage(info.code)), false
	}

	if info.statusCode == 401 || info.statusCode == 403 {
		return sdk.InvalidConfig(fieldQiniuAccessKey,
			qiniuCredentialMessage(fieldQiniuAccessKey, info.code)), false
	}
	return sdk.Internal(remoteFailureText(qiniuProviderLabel, info.code, info.statusCode)), false
}

func qiniuCredentialMessage(field, code string) string {
	what := "access key"
	hint := "Check that it is valid, enabled, and allowed to manage CDN certificates"
	if field == fieldQiniuSecretKey {
		what = "secret key"
		hint = "Check the secret, and make sure the server clock is correct because signature failures also happen when the clock is off"
	}
	if safe := safeCode(code); safe != "" {
		return fmt.Sprintf("Qiniu CDN rejected the %s (%s). %s", what, safe, hint)
	}
	return fmt.Sprintf("Qiniu CDN rejected the %s. %s", what, hint)
}

func qiniuDomainMessage(code string) string {
	message := "Qiniu CDN rejected the CDN domain. Check that the domain is bound to Qiniu CDN and belongs to this account"
	if safe := safeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

func qiniuConfigurationMessage(code string) string {
	message := "Qiniu CDN rejected the certificate. Check that the certificate chain and private key are valid and the domain allows HTTPS"
	if safe := safeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}
