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
	"strings"
	"time"

	sdk "github.com/nginxui/plugin-sdk-go"
)

const (
	baiduTargetKind    = "baidu-cdn"
	baiduProviderLabel = "Baidu AI Cloud CDN"

	baiduEndpoint      = "https://cdn.baidubce.com"
	baiduEndpointHost  = "cdn.baidubce.com"
	baiduDateLayout    = "2006-01-02T15:04:05Z"
	baiduAuthVersion   = "bce-auth-v1"
	baiduAuthExpiry    = "1800"
	baiduContentType   = "application/json"
	baiduSignedHeaders = "content-type;host;x-bce-date"

	fieldBaiduSecretAccessKey = "secret_access_key"
)

// baiduConfig is the validated Baidu AI Cloud CDN target.
type baiduConfig struct {
	AccessKeyID     string
	SecretAccessKey string
	CDNDomains      []string
}

func (c baiduConfig) Domains() []string { return c.CDNDomains }

func parseBaiduConfig(values map[string]string) (baiduConfig, error) {
	cfg := baiduConfig{
		AccessKeyID:     strings.TrimSpace(values[fieldAccessKeyID]),
		SecretAccessKey: strings.TrimSpace(values[fieldBaiduSecretAccessKey]),
	}
	if cfg.AccessKeyID == "" {
		return baiduConfig{}, sdk.InvalidConfig(fieldAccessKeyID, "AccessKey ID is required")
	}
	if cfg.SecretAccessKey == "" {
		return baiduConfig{}, sdk.InvalidConfig(fieldBaiduSecretAccessKey, "Secret Access Key is required")
	}

	domains, err := parseCDNDomains(values[fieldCDNDomain])
	if err != nil {
		return baiduConfig{}, err
	}
	cfg.CDNDomains = domains
	return cfg, nil
}

// baiduProvider implements the provider interface with the stdlib
// BCE-HMAC-SHA256 client. newDoer is a test seam.
type baiduProvider struct {
	newDoer func() httpDoer
}

func newBaiduProvider() *baiduProvider {
	return &baiduProvider{newDoer: newHTTPDoer}
}

func (p *baiduProvider) Kind() string  { return baiduTargetKind }
func (p *baiduProvider) Label() string { return baiduProviderLabel }

func (p *baiduProvider) ParseConfig(values map[string]string) (providerConfig, error) {
	cfg, err := parseBaiduConfig(values)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func (p *baiduProvider) client(cfg baiduConfig) *baiduClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = newHTTPDoer
	}
	return newBaiduClient(cfg.AccessKeyID, cfg.SecretAccessKey, newDoer())
}

func (p *baiduProvider) DryRun(ctx context.Context, cfg providerConfig) (deployResult, error) {
	c, ok := cfg.(baiduConfig)
	if !ok {
		return deployResult{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)
	var result deployResult
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		detail, err := client.listCertificates(ctx, domain)
		if err != nil {
			if ctx.Err() != nil {
				return deployResult{}, errDeployCanceled
			}
			failure, annotate := baiduFailure(err, c.AccessKeyID)
			if annotate {
				return deployResult{}, &domainFailure{entry: i + 1, err: failure}
			}
			return deployResult{}, failure
		}
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		if i == 0 {
			result.requestID = detail.requestID
			result.sslStatus = "no certificate"
			if detail.certificates > 0 {
				result.sslStatus = "certificate configured"
			}
		}
	}
	return result, nil
}

func (p *baiduProvider) Push(ctx context.Context, cfg providerConfig, cert sdk.DeployCertificate) (deployResult, error) {
	c, ok := cfg.(baiduConfig)
	if !ok {
		return deployResult{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)
	certName := baiduCertName(cert.CertificatePEM)
	var result deployResult
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		requestID, err := client.upsertCertificate(ctx, domain, certName,
			cert.CertificatePEM, cert.PrivateKeyPEM, cert.ChainPEM)
		if err != nil {
			if ctx.Err() != nil {
				return deployResult{}, errDeployCanceled
			}
			failure, annotate := baiduFailure(err, c.AccessKeyID)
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

type baiduCertificateList struct {
	requestID    string
	certificates int
}

// baiduAPIError is the classified error body. Remote message is never
// retained so it cannot be returned or logged.
type baiduAPIError struct {
	Code       string
	RequestID  string
	HTTPStatus int
}

func (e *baiduAPIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("Baidu AI Cloud CDN request failed: %s (HTTP %d)", safeCode(e.Code), e.HTTPStatus)
	}
	return fmt.Sprintf("Baidu AI Cloud CDN request failed with HTTP %d", e.HTTPStatus)
}

type baiduClient struct {
	endpoint        string
	accessKeyID     string
	secretAccessKey string
	doer            httpDoer
	now             func() time.Time
}

func newBaiduClient(accessKeyID, secretAccessKey string, doer httpDoer) *baiduClient {
	return &baiduClient{
		endpoint:        baiduEndpoint,
		accessKeyID:     accessKeyID,
		secretAccessKey: secretAccessKey,
		doer:            doer,
		now:             time.Now,
	}
}

type baiduUpsertRequest struct {
	HTTPSEnable string              `json:"httpsEnable"`
	Certificate baiduCertificateSet `json:"certificate"`
}

type baiduCertificateSet struct {
	CertName        string `json:"certName"`
	CertServerData  string `json:"certServerData"`
	CertPrivateData string `json:"certPrivateData"`
	CertLinkData    string `json:"certLinkData"`
}

// baiduCertificatesPath is the exact path that is signed: the domain is a
// validated hostname, so PathEscape leaves it unchanged.
func baiduCertificatesPath(domain string) string {
	return "/v2/" + url.PathEscape(domain) + "/certificates"
}

// listCertificates is the dry run: it proves the credentials, the CDN domain
// and read access without changing anything.
func (c *baiduClient) listCertificates(ctx context.Context, domain string) (*baiduCertificateList, error) {
	raw, requestID, err := c.call(ctx, http.MethodGet, baiduCertificatesPath(domain), nil)
	if err != nil {
		// A fresh CDN domain has no certificate yet and Baidu reports that as
		// a certificate-not-found 404. That is a successful dry run, not a
		// domain failure; a domain-coded 404 still fails below.
		var apiErr *baiduAPIError
		if errors.As(err, &apiErr) && baiduCertificateNotFound(apiErr) {
			return &baiduCertificateList{requestID: apiErr.RequestID}, nil
		}
		return nil, err
	}

	var body struct {
		CertID   string `json:"certId"`
		CertName string `json:"certName"`
		Status   string `json:"status"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, errProviderUnreadable
	}
	count := 0
	if body.CertID != "" || body.CertName != "" || body.Status != "" {
		count = 1
	}
	return &baiduCertificateList{requestID: requestID, certificates: count}, nil
}

// upsertCertificate uploads the leaf, the optional intermediate chain and the
// private key. Baidu PUT is an upsert keyed by the domain.
func (c *baiduClient) upsertCertificate(ctx context.Context, domain, certName, leaf, privateKey, chain string) (string, error) {
	payload := baiduUpsertRequest{
		HTTPSEnable: "ON",
		Certificate: baiduCertificateSet{
			CertName:        certName,
			CertServerData:  leaf,
			CertPrivateData: privateKey,
			CertLinkData:    chain,
		},
	}
	_, requestID, err := c.call(ctx, http.MethodPut, baiduCertificatesPath(domain), payload)
	if err != nil {
		return "", err
	}
	return requestID, nil
}

// call signs the exact method and path with BCE-HMAC-SHA256 and sends the
// signed JSON body. A non-2xx status or an error code is classified; the
// remote message is never read into a retained field.
func (c *baiduClient) call(ctx context.Context, method, path string, payload any) ([]byte, string, error) {
	if c.endpoint == "" {
		return nil, "", errors.New("Baidu AI Cloud CDN endpoint is not configured")
	}
	if c.doer == nil {
		return nil, "", errors.New("Baidu AI Cloud CDN HTTP client is not configured")
	}
	if c.accessKeyID == "" || c.secretAccessKey == "" {
		return nil, "", errors.New("Baidu AI Cloud CDN credentials are not configured")
	}

	var body []byte
	var bodyReader io.Reader
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			return nil, "", errors.New("Baidu AI Cloud CDN request could not be encoded")
		}
		bodyReader = bytes.NewReader(body)
	}

	now := c.now
	if now == nil {
		now = time.Now
	}
	timestamp := now().UTC().Format(baiduDateLayout)
	authorization := baiduAuthorization(c.accessKeyID, c.secretAccessKey, timestamp, method, path)

	callCtx, cancel := context.WithTimeout(ctx, providerAPITimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(callCtx, method, c.endpoint+path, bodyReader)
	if err != nil {
		return nil, "", errors.New("Baidu AI Cloud CDN request could not be created")
	}
	// Keep net/http from replaying the signed body on a transport error.
	req.GetBody = nil
	req.Host = baiduEndpointHost
	req.Header.Set("Content-Type", baiduContentType)
	req.Header.Set("X-Bce-Date", timestamp)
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
		Code      string `json:"code"`
		RequestID string `json:"requestId"`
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
		requestID = safeRequestID(resp.Header.Get("X-Bce-Request-Id"))
	}
	if requestID == "" {
		requestID = safeRequestID(envelope.RequestID)
	}

	if status < 200 || status >= 300 || envelope.Code != "" {
		return nil, "", &baiduAPIError{
			Code:       envelope.Code,
			RequestID:  requestID,
			HTTPStatus: status,
		}
	}
	if !parsed {
		return nil, "", errProviderUnreadable
	}
	return raw, requestID, nil
}

// baiduEncode is BCE's UriEncode(value, true): every byte outside the RFC3986
// unreserved set A-Za-z0-9-_.~ is percent-encoded, including "/" and ":".
func baiduEncode(value string) string {
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte("0123456789ABCDEF"[c>>4])
		b.WriteByte("0123456789ABCDEF"[c&0x0f])
	}
	return b.String()
}

// baiduCanonicalHeaders joins the sorted signed headers with "\n" and does
// not append a trailing newline, matching the official BCE signer.
func baiduCanonicalHeaders(timestamp string) string {
	return baiduEncode("content-type") + ":" + baiduEncode(baiduContentType) + "\n" +
		baiduEncode("host") + ":" + baiduEncode(baiduEndpointHost) + "\n" +
		baiduEncode("x-bce-date") + ":" + baiduEncode(timestamp)
}

func baiduCanonicalRequest(method, path, timestamp string) string {
	return method + "\n" + path + "\n" + "\n" + baiduCanonicalHeaders(timestamp)
}

func baiduAuthorization(accessKeyID, secretAccessKey, timestamp, method, path string) string {
	// The official BCE signer hex-encodes the first HMAC and uses that
	// lowercase hex string as the key of the second HMAC.
	signingKey := hex.EncodeToString(hmacSHA256([]byte(secretAccessKey),
		[]byte(baiduAuthVersion+"/"+accessKeyID+"/"+timestamp+"/"+baiduAuthExpiry)))
	canonicalRequest := baiduCanonicalRequest(method, path, timestamp)
	signature := hex.EncodeToString(hmacSHA256([]byte(signingKey), []byte(canonicalRequest)))
	return baiduAuthVersion + "/" + accessKeyID + "/" + timestamp + "/" + baiduAuthExpiry +
		"/" + baiduSignedHeaders + "/" + signature
}

// baiduCertName derives a deterministic, length-limited certificate name
// from the leaf so a retry replaces the same certificate entry.
func baiduCertName(leaf string) string {
	return "nginx-ui-" + hexSHA256([]byte(leaf))[:24]
}

// baiduCertificateNotFound reports whether a 404 means the domain simply has
// no certificate yet. Any other 404 (including a domain-coded one) is not a
// normal first deploy.
func baiduCertificateNotFound(err *baiduAPIError) bool {
	if err == nil || err.HTTPStatus != http.StatusNotFound {
		return false
	}
	code := strings.ToLower(safeCode(err.Code))
	if !strings.Contains(code, "cert") {
		return false
	}
	return containsAny(code, "notfound", "notexist", "not exist", "nosuch", "no such", "missing")
}

type baiduErrorInfo struct {
	code       string
	statusCode int
	requestID  string
}

// baiduFailure turns a client error into a JSON-RPC error and reports whether
// the handler should annotate it with the domain entry index. The remote
// message, domains, credentials and certificate material never enter the
// returned text.
func baiduFailure(err error, accessKeyID string) (error, bool) {
	if err == nil {
		return nil, false
	}

	info := baiduErrorInfo{}
	var apiErr *baiduAPIError
	if errors.As(err, &apiErr) {
		info.code = apiErr.Code
		info.statusCode = apiErr.HTTPStatus
		info.requestID = apiErr.RequestID
	}

	sdk.Warnf("Baidu AI Cloud CDN request failed provider=%s code=%s status=%d request_id=%s",
		baiduTargetKind, safeCode(info.code), info.statusCode, info.requestID)

	code := strings.ToLower(safeCode(info.code))
	switch {
	case containsAny(code, "invalidaccesskeyid", "unknownaccesskey", "accesskeyidnotfound"):
		return sdk.InvalidConfig(fieldAccessKeyID,
			baiduCredentialMessage(fieldAccessKeyID, info.code)), false
	case containsAny(code, "signaturedoesnotmatch", "signaturemismatch", "invalidsignature", "signatureerror"):
		return sdk.InvalidConfig(fieldBaiduSecretAccessKey,
			baiduCredentialMessage(fieldBaiduSecretAccessKey, info.code)), false
	case containsAny(code, "accessdenied", "permissiondenied", "forbidden"):
		return sdk.InvalidConfig(fieldAccessKeyID,
			baiduCredentialMessage(fieldAccessKeyID, info.code)), false
	case containsAny(code, "nosuchdomain", "domainnotexist", "domainnotfound", "invaliddomain"):
		return sdk.InvalidConfig(fieldCDNDomain, baiduDomainMessage(info.code)), true
	case strings.Contains(code, "certificate") || strings.Contains(code, "cert"):
		return sdk.InvalidParams(baiduConfigurationMessage(info.code)), false
	}

	if info.statusCode == 401 || info.statusCode == 403 {
		return sdk.InvalidConfig(fieldAccessKeyID,
			baiduCredentialMessage(fieldAccessKeyID, info.code)), false
	}
	return sdk.Internal(remoteFailureText(baiduProviderLabel, info.code, info.statusCode)), false
}

func baiduCredentialMessage(field, code string) string {
	what := "AccessKey ID"
	hint := "Check that it is valid, enabled, and allowed to manage CDN certificates"
	if field == fieldBaiduSecretAccessKey {
		what = "Secret Access Key"
		hint = "Check the secret, and make sure the server clock is correct because signature failures also happen when the clock is off"
	}
	if safe := safeCode(code); safe != "" {
		return fmt.Sprintf("Baidu AI Cloud CDN rejected the %s (%s). %s", what, safe, hint)
	}
	return fmt.Sprintf("Baidu AI Cloud CDN rejected the %s. %s", what, hint)
}

func baiduDomainMessage(code string) string {
	message := "Baidu AI Cloud CDN rejected the CDN domain. Check that the domain is added to Baidu AI Cloud CDN and belongs to this account"
	if safe := safeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

func baiduConfigurationMessage(code string) string {
	message := "Baidu AI Cloud CDN rejected the certificate. Check that the certificate chain and private key are valid and the domain allows HTTPS"
	if safe := safeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}
