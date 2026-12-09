package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	sdk "github.com/nginxui/plugin-sdk-go"
)

const (
	volcengineTargetKind    = "volcengine-cdn"
	volcengineProviderLabel = "Volcengine CDN"

	volcengineEndpoint      = "https://cdn.volcengineapi.com/"
	volcengineEndpointHost  = "cdn.volcengineapi.com"
	volcengineAPIVersion    = "2021-03-01"
	volcengineRegion        = "cn-north-1"
	volcengineService       = "CDN"
	volcengineRequestType   = "request"
	volcengineSignatureAlg  = "HMAC-SHA256"
	volcengineDateLayout    = "20060102T150405Z"
	volcengineDayLayout     = "20060102"
	volcengineSignedHeaders = "content-type;host;x-content-sha256;x-date"
	volcengineBatchSize     = 50
	volcengineDuplicateCert = "InvalidParameter.Certificate.Duplicated"

	fieldVolcengineSecretAccessKey = "secret_access_key"
)

var (
	// errVolcengineDuplicateUnresolved reports that the vendor flagged a
	// duplicate certificate but no existing certificate id could be
	// recovered from the remote message. The message itself is discarded.
	errVolcengineDuplicateUnresolved = errors.New("Volcengine CDN reported a duplicate certificate but no existing certificate id could be recovered")

	// volcengineCertIDPattern extracts an existing certificate id from a
	// duplicate-certificate message. The match must start and end with an
	// alphanumeric so trailing punctuation is not captured.
	volcengineCertIDPattern = regexp.MustCompile(`cert[_-][A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?`)
)

// volcengineConfig is the validated Volcengine CDN target.
type volcengineConfig struct {
	AccessKeyID     string
	SecretAccessKey string
	CDNDomains      []string
}

func (c volcengineConfig) Domains() []string { return c.CDNDomains }

func parseVolcengineConfig(values map[string]string) (volcengineConfig, error) {
	cfg := volcengineConfig{
		AccessKeyID:     strings.TrimSpace(values[fieldAccessKeyID]),
		SecretAccessKey: strings.TrimSpace(values[fieldVolcengineSecretAccessKey]),
	}
	if cfg.AccessKeyID == "" {
		return volcengineConfig{}, sdk.InvalidConfig(fieldAccessKeyID, "AccessKey ID is required")
	}
	if cfg.SecretAccessKey == "" {
		return volcengineConfig{}, sdk.InvalidConfig(fieldVolcengineSecretAccessKey, "Secret Access Key is required")
	}

	domains, err := parseCDNDomains(values[fieldCDNDomain])
	if err != nil {
		return volcengineConfig{}, err
	}
	cfg.CDNDomains = domains
	return cfg, nil
}

// volcengineProvider implements the provider interface with the stdlib
// Signature V4 client. newDoer is a test seam.
type volcengineProvider struct {
	newDoer func() httpDoer
}

func newVolcengineProvider() *volcengineProvider {
	return &volcengineProvider{newDoer: newHTTPDoer}
}

func (p *volcengineProvider) Kind() string  { return volcengineTargetKind }
func (p *volcengineProvider) Label() string { return volcengineProviderLabel }

func (p *volcengineProvider) ParseConfig(values map[string]string) (providerConfig, error) {
	cfg, err := parseVolcengineConfig(values)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func (p *volcengineProvider) client(cfg volcengineConfig) *volcengineClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = newHTTPDoer
	}
	return newVolcengineClient(cfg.AccessKeyID, cfg.SecretAccessKey, newDoer())
}

func (p *volcengineProvider) DryRun(ctx context.Context, cfg providerConfig) (deployResult, error) {
	c, ok := cfg.(volcengineConfig)
	if !ok {
		return deployResult{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)
	var result deployResult
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		detail, err := client.listDomain(ctx, domain)
		if err != nil {
			if ctx.Err() != nil {
				return deployResult{}, errDeployCanceled
			}
			failure, annotate := volcengineFailure(err, c.AccessKeyID)
			if annotate {
				return deployResult{}, &domainFailure{entry: i + 1, err: failure}
			}
			return deployResult{}, failure
		}
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		if !detail.found {
			return deployResult{}, &domainFailure{entry: i + 1, err: volcengineMissingDomainFailure()}
		}
		if i == 0 {
			result.requestID = detail.requestID
		}
	}
	return result, nil
}

func (p *volcengineProvider) Push(ctx context.Context, cfg providerConfig, cert sdk.DeployCertificate) (deployResult, error) {
	c, ok := cfg.(volcengineConfig)
	if !ok {
		return deployResult{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)
	chain := volcengineCRLF(fullChainPEM(cert))
	privateKey := volcengineCRLF(cert.PrivateKeyPEM)
	var result deployResult

	certID, uploadRequestID, err := client.addCertificate(ctx, chain, privateKey)
	if err != nil {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		// AddCertificate runs before the batch domain loop, so a rejection
		// there is not one particular CDN domain's entry.
		failure, _ := volcengineFailure(err, c.AccessKeyID)
		return deployResult{}, failure
	}
	if ctx.Err() != nil {
		return deployResult{}, errDeployCanceled
	}
	result.requestID = uploadRequestID

	start := 0
	for _, batch := range volcengineDomainBatches(c.CDNDomains) {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}

		outcome, err := client.batchDeployCert(ctx, certID, batch)
		if err != nil {
			if ctx.Err() != nil {
				return deployResult{}, errDeployCanceled
			}
			failure, annotate := volcengineFailure(err, c.AccessKeyID)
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
				err:   sdk.InvalidConfig(fieldCDNDomain, volcengineDomainMessage(outcome.failureCode)),
			}
		}
		if result.requestID == "" {
			result.requestID = outcome.requestID
		}
		start += len(batch)
	}
	return result, nil
}

type volcengineDomainDetail struct {
	requestID string
	found     bool
}

// volcengineAPIError is the classified envelope error. Remote Code is
// retained for classification; Message is parsed only to recover a duplicate
// certificate id and is never stored.
type volcengineAPIError struct {
	Code            string
	RequestID       string
	HTTPStatus      int
	duplicateCertID string
}

func (e *volcengineAPIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("Volcengine CDN request failed: %s (HTTP %d)", safeCode(e.Code), e.HTTPStatus)
	}
	return fmt.Sprintf("Volcengine CDN request failed with HTTP %d", e.HTTPStatus)
}

// volcengineDuplicateUnresolvedError keeps the original API error reachable
// with errors.As so the redacted failure log can still report its request id,
// code and status even though the user-facing error is generic.
type volcengineDuplicateUnresolvedError struct {
	apiErr *volcengineAPIError
}

func (e *volcengineDuplicateUnresolvedError) Error() string {
	return errVolcengineDuplicateUnresolved.Error()
}

func (e *volcengineDuplicateUnresolvedError) Unwrap() error { return e.apiErr }

func (e *volcengineDuplicateUnresolvedError) Is(target error) bool {
	return target == errVolcengineDuplicateUnresolved
}

type volcengineClient struct {
	endpoint        string
	accessKeyID     string
	secretAccessKey string
	doer            httpDoer
	now             func() time.Time
}

func newVolcengineClient(accessKeyID, secretAccessKey string, doer httpDoer) *volcengineClient {
	return &volcengineClient{
		endpoint:        volcengineEndpoint,
		accessKeyID:     accessKeyID,
		secretAccessKey: secretAccessKey,
		doer:            doer,
		now:             time.Now,
	}
}

type volcengineAddCertificateRequest struct {
	Source      string `json:"Source"`
	CertType    string `json:"CertType"`
	Certificate string `json:"Certificate"`
	PrivateKey  string `json:"PrivateKey"`
	EncryType   string `json:"EncryType"`
	Repeatable  bool   `json:"Repeatable"`
}

type volcengineBatchDeployRequest struct {
	CertID string `json:"CertId"`
	Domain string `json:"Domain"`
}

type volcengineBatchOutcome struct {
	requestID    string
	failureIndex int // 0-based within the batch; -1 means every domain succeeded.
	failureCode  string
}

func (c *volcengineClient) addCertificate(ctx context.Context, chain, privateKey string) (string, string, error) {
	payload := volcengineAddCertificateRequest{
		Source:      "cdn_cert_hosting",
		CertType:    "server_cert",
		Certificate: chain,
		PrivateKey:  privateKey,
		EncryType:   "inter_cert",
		Repeatable:  false,
	}
	raw, requestID, err := c.call(ctx, "AddCertificate", payload)
	if err != nil {
		var apiErr *volcengineAPIError
		if errors.As(err, &apiErr) && strings.EqualFold(apiErr.Code, volcengineDuplicateCert) {
			if apiErr.duplicateCertID != "" {
				return apiErr.duplicateCertID, apiErr.RequestID, nil
			}
			return "", apiErr.RequestID, &volcengineDuplicateUnresolvedError{apiErr: apiErr}
		}
		return "", "", err
	}

	var response struct {
		Result struct {
			CertID string `json:"CertId"`
		} `json:"Result"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return "", "", errProviderUnreadable
	}
	if !volcengineSafeID(response.Result.CertID) {
		return "", "", errors.New("Volcengine CDN did not return a usable certificate id")
	}
	return response.Result.CertID, requestID, nil
}

func (c *volcengineClient) batchDeployCert(ctx context.Context, certID string, domains []string) (volcengineBatchOutcome, error) {
	payload := volcengineBatchDeployRequest{
		CertID: certID,
		Domain: strings.Join(domains, ","),
	}
	raw, requestID, err := c.call(ctx, "BatchDeployCert", payload)
	if err != nil {
		return volcengineBatchOutcome{}, err
	}

	var response struct {
		Result struct {
			DeployResult []struct {
				Domain   string          `json:"Domain"`
				Status   string          `json:"Status"`
				ErrorMsg json.RawMessage `json:"ErrorMsg"`
			} `json:"DeployResult"`
		} `json:"Result"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return volcengineBatchOutcome{}, errProviderUnreadable
	}

	outcome := volcengineBatchOutcome{requestID: requestID, failureIndex: -1}
	for j, item := range response.Result.DeployResult {
		if strings.EqualFold(strings.TrimSpace(item.Status), "success") {
			continue
		}
		index := j
		if item.Domain != "" {
			for k, domain := range domains {
				if normalizeDomain(item.Domain) == domain {
					index = k
					break
				}
			}
		}
		outcome.failureIndex = index
		outcome.failureCode = volcengineStatusToken(item.Status)
		return outcome, nil
	}
	return outcome, nil
}

func (c *volcengineClient) listDomain(ctx context.Context, domain string) (*volcengineDomainDetail, error) {
	payload := struct {
		Domain     string `json:"Domain"`
		ExactMatch bool   `json:"ExactMatch"`
	}{Domain: domain, ExactMatch: true}

	raw, requestID, err := c.call(ctx, "ListCdnDomains", payload)
	if err != nil {
		return nil, err
	}

	var response struct {
		Result struct {
			Total int `json:"Total"`
			Data  []struct {
				Domain string `json:"Domain"`
			} `json:"Data"`
		} `json:"Result"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return nil, errProviderUnreadable
	}

	detail := &volcengineDomainDetail{requestID: requestID}
	if response.Result.Total < 1 {
		return detail, nil
	}
	for _, item := range response.Result.Data {
		if normalizeDomain(item.Domain) == domain {
			detail.found = true
			break
		}
	}
	return detail, nil
}

// call signs the exact body with Volcengine Signature V4 and sends those
// bytes. Every action is a POST whose canonical URI is the root path.
func (c *volcengineClient) call(ctx context.Context, action string, payload any) ([]byte, string, error) {
	if c.endpoint == "" {
		return nil, "", errors.New("Volcengine CDN endpoint is not configured")
	}
	if c.doer == nil {
		return nil, "", errors.New("Volcengine CDN HTTP client is not configured")
	}
	if c.accessKeyID == "" || c.secretAccessKey == "" {
		return nil, "", errors.New("Volcengine CDN credentials are not configured")
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, "", errors.New("Volcengine CDN request could not be encoded")
	}

	now := c.now
	if now == nil {
		now = time.Now
	}
	nowUTC := now().UTC()
	xDate := nowUTC.Format(volcengineDateLayout)
	date := nowUTC.Format(volcengineDayLayout)
	query := volcengineActionQuery(action)
	authorization := volcengineAuthorization(c.accessKeyID, c.secretAccessKey, xDate, date, query, body)

	callCtx, cancel := context.WithTimeout(ctx, providerAPITimeout)
	defer cancel()

	requestURL := c.endpoint + "?" + query
	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, requestURL, bytes.NewReader(body))
	if err != nil {
		return nil, "", errors.New("Volcengine CDN request could not be created")
	}
	// Keep net/http from replaying the signed body on a transport error.
	req.GetBody = nil
	req.Host = volcengineEndpointHost
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Date", xDate)
	req.Header.Set("X-Content-Sha256", hexSHA256(body))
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
		ResponseMetadata struct {
			RequestID string `json:"RequestId"`
			Error     *struct {
				Code    string          `json:"Code"`
				Message json.RawMessage `json:"Message"`
			} `json:"Error"`
		} `json:"ResponseMetadata"`
	}
	parsed := true
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &envelope); err != nil {
			parsed = false
		}
	} else {
		parsed = false
	}

	requestID := safeRequestID(envelope.ResponseMetadata.RequestID)
	if status < 200 || status >= 300 || envelope.ResponseMetadata.Error != nil {
		code := ""
		duplicateID := ""
		if envelope.ResponseMetadata.Error != nil {
			code = envelope.ResponseMetadata.Error.Code
			if strings.EqualFold(code, volcengineDuplicateCert) {
				// The message is consulted only here, and only to recover the
				// existing certificate id. It is never retained.
				duplicateID = volcengineDuplicateCertID(jsonScalarText(envelope.ResponseMetadata.Error.Message))
			}
		}
		return nil, "", &volcengineAPIError{
			Code:            code,
			RequestID:       requestID,
			HTTPStatus:      status,
			duplicateCertID: duplicateID,
		}
	}
	if !parsed {
		return nil, "", errProviderUnreadable
	}
	return raw, requestID, nil
}

func volcengineActionQuery(action string) string {
	values := url.Values{}
	values.Set("Action", action)
	values.Set("Version", volcengineAPIVersion)
	return values.Encode()
}

func volcengineCanonicalRequest(query string, xDate string, payload []byte) string {
	hashedPayload := hexSHA256(payload)
	canonicalHeaders := "content-type:application/json\n" +
		"host:" + volcengineEndpointHost + "\n" +
		"x-content-sha256:" + hashedPayload + "\n" +
		"x-date:" + xDate + "\n"
	return http.MethodPost + "\n/\n" + query + "\n" +
		canonicalHeaders + "\n" +
		volcengineSignedHeaders + "\n" + hashedPayload
}

func volcengineAuthorization(accessKeyID, secretAccessKey, xDate, date, query string, payload []byte) string {
	scope := date + "/" + volcengineRegion + "/" + volcengineService + "/" + volcengineRequestType
	canonicalRequest := volcengineCanonicalRequest(query, xDate, payload)
	stringToSign := volcengineSignatureAlg + "\n" + xDate + "\n" + scope + "\n" +
		hexSHA256([]byte(canonicalRequest))

	kDate := hmacSHA256([]byte(secretAccessKey), []byte(date))
	kRegion := hmacSHA256(kDate, []byte(volcengineRegion))
	kService := hmacSHA256(kRegion, []byte(volcengineService))
	kSigning := hmacSHA256(kService, []byte(volcengineRequestType))
	signature := hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))

	return volcengineSignatureAlg + " Credential=" + accessKeyID + "/" + scope +
		", SignedHeaders=" + volcengineSignedHeaders + ", Signature=" + signature
}

// volcengineCRLF renders PEM text with the CRLF line endings the certificate
// upload API expects, regardless of the original line endings.
func volcengineCRLF(value string) string {
	value = strings.ReplaceAll(value, "\r\n", "\n")
	value = strings.ReplaceAll(value, "\r", "\n")
	return strings.ReplaceAll(value, "\n", "\r\n")
}

// volcengineDomainBatches splits the validated 1-100 domain list into
// BatchDeployCert groups of at most 50 domains.
func volcengineDomainBatches(domains []string) [][]string {
	var batches [][]string
	for start := 0; start < len(domains); start += volcengineBatchSize {
		end := start + volcengineBatchSize
		if end > len(domains) {
			end = len(domains)
		}
		batches = append(batches, domains[start:end])
	}
	return batches
}

// volcengineDuplicateCertID scans a duplicate-certificate message for an
// existing certificate id. The message itself is discarded by the caller.
func volcengineDuplicateCertID(message string) string {
	match := volcengineCertIDPattern.FindString(message)
	if !volcengineSafeID(match) {
		return ""
	}
	return match
}

// volcengineSafeID accepts the identifier shape used before a certificate id
// is placed in a request body.
func volcengineSafeID(value string) bool {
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

// volcengineStatusToken keeps a deploy status only when it has a short,
// identifier-safe shape. Anything else collapses to an empty code.
func volcengineStatusToken(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 32 {
		return ""
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return ""
	}
	return value
}

func volcengineMissingDomainFailure() error {
	return sdk.InvalidConfig(fieldCDNDomain,
		"Volcengine CDN did not return this CDN domain. Check that the domain is added to Volcengine CDN and enabled")
}

type volcengineErrorInfo struct {
	code       string
	statusCode int
	requestID  string
}

// volcengineFailure turns a client error into a JSON-RPC error and reports
// whether the handler should annotate it with the domain entry index. Remote
// messages, deploy error messages, domains, credentials and certificate
// material never enter the returned text.
func volcengineFailure(err error, accessKeyID string) (error, bool) {
	if err == nil {
		return nil, false
	}

	info := volcengineErrorInfo{}
	var apiErr *volcengineAPIError
	if errors.As(err, &apiErr) {
		info.code = apiErr.Code
		info.statusCode = apiErr.HTTPStatus
		info.requestID = apiErr.RequestID
	}
	if errors.Is(err, errVolcengineDuplicateUnresolved) {
		info.code = volcengineDuplicateCert
	}

	sdk.Warnf("Volcengine CDN request failed provider=%s code=%s status=%d request_id=%s",
		volcengineTargetKind, safeCode(info.code), info.statusCode, info.requestID)

	if errors.Is(err, errVolcengineDuplicateUnresolved) {
		return sdk.Internal("Volcengine CDN reported a duplicate certificate but did not return the existing certificate id. Check existing certificates in the Volcengine CDN console"), false
	}

	code := strings.ToLower(safeCode(info.code))
	switch {
	case containsAny(code, "invalidaccesskey", "unknownaccesskey", "accesskeynotfound"):
		return sdk.InvalidConfig(fieldAccessKeyID,
			volcengineCredentialMessage(fieldAccessKeyID, info.code)), false
	case containsAny(code, "signaturedoesnotmatch", "invalidsignature", "signaturemismatch", "signatureexception"):
		return sdk.InvalidConfig(fieldVolcengineSecretAccessKey,
			volcengineCredentialMessage(fieldVolcengineSecretAccessKey, info.code)), false
	case strings.HasPrefix(code, "invalidparameter.certificate."):
		return sdk.InvalidParams(volcengineConfigurationMessage(info.code)), false
	case strings.Contains(code, "domain"):
		return sdk.InvalidConfig(fieldCDNDomain, volcengineDomainMessage(info.code)), true
	case strings.HasPrefix(code, "invalidparameter."):
		return sdk.InvalidParams(volcengineConfigurationMessage(info.code)), false
	}

	if info.statusCode == 401 || info.statusCode == 403 {
		return sdk.InvalidConfig(fieldAccessKeyID,
			volcengineCredentialMessage(fieldAccessKeyID, info.code)), false
	}
	return sdk.Internal(remoteFailureText(volcengineProviderLabel, info.code, info.statusCode)), false
}

func volcengineCredentialMessage(field, code string) string {
	what := "AccessKey ID"
	hint := "Check that it is valid, enabled, and allowed to manage CDN certificates"
	if field == fieldVolcengineSecretAccessKey {
		what = "Secret Access Key"
		hint = "Check the secret, and make sure the server clock is correct because signature failures also happen when the clock is off"
	}
	if safe := safeCode(code); safe != "" {
		return fmt.Sprintf("Volcengine CDN rejected the %s (%s). %s", what, safe, hint)
	}
	return fmt.Sprintf("Volcengine CDN rejected the %s. %s", what, hint)
}

func volcengineDomainMessage(code string) string {
	message := "Volcengine CDN rejected the CDN domain. Check that the domain is added to Volcengine CDN and enabled for HTTPS"
	if safe := safeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

func volcengineConfigurationMessage(code string) string {
	message := "Volcengine CDN rejected the certificate. Check the certificate chain, private key, and domain HTTPS settings"
	if safe := safeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}
