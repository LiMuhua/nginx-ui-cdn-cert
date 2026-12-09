package main

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"
)

const (
	ucloudTargetKind    = "ucloud-cdn"
	ucloudProviderLabel = "UCloud CDN"

	ucloudEndpoint     = "https://api.ucloud.cn"
	ucloudEndpointHost = "api.ucloud.cn"

	ucloudDomainPageLimit = 100

	// ucloudDuplicateCertRetCode is returned by AddCertificate when a
	// certificate with the same name already exists.
	ucloudDuplicateCertRetCode = 8030

	fieldUCloudPublicKey  = "public_key"
	fieldUCloudPrivateKey = "private_key"
	fieldUCloudProjectID  = "project_id"
)

// ucloudConfig is the validated UCloud CDN target.
type ucloudConfig struct {
	PublicKey  string
	PrivateKey string
	ProjectID  string
	CDNDomains []string
}

func (c ucloudConfig) Domains() []string { return c.CDNDomains }

func parseUCloudConfig(values map[string]string) (ucloudConfig, error) {
	cfg := ucloudConfig{
		PublicKey:  strings.TrimSpace(values[fieldUCloudPublicKey]),
		PrivateKey: strings.TrimSpace(values[fieldUCloudPrivateKey]),
		ProjectID:  strings.TrimSpace(values[fieldUCloudProjectID]),
	}
	if cfg.PublicKey == "" {
		return ucloudConfig{}, sdk.InvalidConfig(fieldUCloudPublicKey, "Public Key is required")
	}
	if cfg.PrivateKey == "" {
		return ucloudConfig{}, sdk.InvalidConfig(fieldUCloudPrivateKey, "Private Key is required")
	}

	domains, err := parseCDNDomains(values[fieldCDNDomain])
	if err != nil {
		return ucloudConfig{}, err
	}
	cfg.CDNDomains = domains
	return cfg, nil
}

// ucloudProvider implements the provider interface with the stdlib UCloud
// form API client and SHA1 sorted-parameter signing. newDoer is a test seam.
type ucloudProvider struct {
	newDoer func() httpDoer
}

func newUCloudProvider() *ucloudProvider {
	return &ucloudProvider{newDoer: newHTTPDoer}
}

func (p *ucloudProvider) Kind() string  { return ucloudTargetKind }
func (p *ucloudProvider) Label() string { return ucloudProviderLabel }

func (p *ucloudProvider) ParseConfig(values map[string]string) (providerConfig, error) {
	cfg, err := parseUCloudConfig(values)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func (p *ucloudProvider) client(cfg ucloudConfig) *ucloudClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = newHTTPDoer
	}
	return newUCloudClient(cfg.PublicKey, cfg.PrivateKey, cfg.ProjectID, newDoer())
}

func (p *ucloudProvider) DryRun(ctx context.Context, cfg providerConfig) (deployResult, error) {
	c, ok := cfg.(ucloudConfig)
	if !ok {
		return deployResult{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)
	domains, requestID, err := resolveUCloudDomains(ctx, client, c)
	if err != nil {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		return deployResult{}, err
	}
	if ctx.Err() != nil {
		return deployResult{}, errDeployCanceled
	}

	return deployResult{
		requestID:    requestID,
		domainStatus: fmt.Sprintf("%d of %d target domains found", len(domains), len(c.CDNDomains)),
	}, nil
}

func (p *ucloudProvider) Push(ctx context.Context, cfg providerConfig, cert sdk.DeployCertificate) (deployResult, error) {
	c, ok := cfg.(ucloudConfig)
	if !ok {
		return deployResult{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.client(c)
	// The domain list is fetched once and each target is mapped to its
	// DomainId before the certificate is uploaded.
	domainIDs, requestID, err := resolveUCloudDomains(ctx, client, c)
	if err != nil {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		return deployResult{}, err
	}
	if ctx.Err() != nil {
		return deployResult{}, errDeployCanceled
	}

	chain := fullChainPEM(cert)
	certName := ucloudCertName(chain)

	uploadRequestID, err := client.addCertificate(ctx, certName, chain, cert.PrivateKeyPEM, cert.ChainPEM)
	if err != nil {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		// The upload is one operation for the whole certificate, not a
		// per-domain entry, so it is never annotated with a domain index.
		failure, _ := ucloudFailure(err, c.PublicKey)
		return deployResult{}, failure
	}
	if ctx.Err() != nil {
		return deployResult{}, errDeployCanceled
	}
	result := deployResult{requestID: requestID}
	if uploadRequestID != "" {
		result.requestID = uploadRequestID
	}

	// The certificate is uploaded once; each domain is then bound to it in
	// order and the first failure stops the operation.
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		bindRequestID, err := client.bindDomain(ctx, domainIDs[domain], certName)
		if err != nil {
			if ctx.Err() != nil {
				return deployResult{}, errDeployCanceled
			}
			failure, annotate := ucloudFailure(err, c.PublicKey)
			if annotate {
				return deployResult{}, &domainFailure{entry: i + 1, err: failure}
			}
			return deployResult{}, failure
		}
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		if result.requestID == "" {
			result.requestID = bindRequestID
		}
	}
	return result, nil
}

// resolveUCloudDomains pages through GetUcdnDomainInfoList once and maps every
// target domain to its DomainId. A missing target is a cdn_domain failure with
// the entry index; the domain value itself is never placed in the error.
func resolveUCloudDomains(ctx context.Context, client *ucloudClient, cfg ucloudConfig) (map[string]string, string, error) {
	list, err := client.listDomains(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, "", errDeployCanceled
		}
		failure, _ := ucloudFailure(err, cfg.PublicKey)
		return nil, "", failure
	}

	domainIDs := make(map[string]string, len(cfg.CDNDomains))
	for i, domain := range cfg.CDNDomains {
		id, ok := list.domainIDs[domain]
		if !ok {
			return nil, "", &domainFailure{entry: i + 1, err: ucloudMissingDomainFailure()}
		}
		domainIDs[domain] = id
	}
	return domainIDs, list.requestID, nil
}

type ucloudDomainList struct {
	requestID string
	domainIDs map[string]string
}

// ucloudAPIError is the classified API envelope error. The remote Message is
// consumed only for classification and is never retained.
type ucloudAPIError struct {
	RetCode            int
	RequestID          string
	HTTPStatus         int
	DomainRelated      bool
	CertificateRelated bool
	DuplicateCertName  bool
}

func (e *ucloudAPIError) Error() string {
	if e.RetCode != 0 {
		return fmt.Sprintf("UCloud CDN request failed: RetCode %d (HTTP %d)", e.RetCode, e.HTTPStatus)
	}
	return fmt.Sprintf("UCloud CDN request failed with HTTP %d", e.HTTPStatus)
}

type ucloudClient struct {
	endpoint   string
	publicKey  string
	privateKey string
	projectID  string
	doer       httpDoer
}

func newUCloudClient(publicKey, privateKey, projectID string, doer httpDoer) *ucloudClient {
	return &ucloudClient{
		endpoint:   ucloudEndpoint,
		publicKey:  publicKey,
		privateKey: privateKey,
		projectID:  projectID,
		doer:       doer,
	}
}

// ucloudSignature implements the UCloud signature algorithm: request
// parameters sorted by name, name+raw value concatenated without separators or
// URL escaping, then the Private Key appended and SHA1 hex encoded.
func ucloudSignature(params map[string]string, privateKey string) string {
	names := make([]string, 0, len(params))
	for name := range params {
		names = append(names, name)
	}
	sort.Strings(names)

	var b strings.Builder
	for _, name := range names {
		b.WriteString(name)
		b.WriteString(params[name])
	}
	b.WriteString(privateKey)

	sum := sha1.Sum([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// listDomains pages through GetUcdnDomainInfoList with the documented
// PageIndex (1-based) and PageSize parameters. The loop ends at a short or
// empty page, or once TotalCount records have been seen, so the whole domain
// list is read without an arbitrary page cap.
func (c *ucloudClient) listDomains(ctx context.Context) (*ucloudDomainList, error) {
	result := &ucloudDomainList{domainIDs: map[string]string{}}
	seen := 0

	for pageIndex := 1; ; pageIndex++ {
		params := map[string]string{
			"Action":    "GetUcdnDomainInfoList",
			"PageIndex": strconv.Itoa(pageIndex),
			"PageSize":  strconv.Itoa(ucloudDomainPageLimit),
		}
		if c.projectID != "" {
			params["ProjectId"] = c.projectID
		}

		raw, requestID, err := c.call(ctx, params)
		if err != nil {
			return nil, err
		}
		if result.requestID == "" {
			result.requestID = requestID
		}

		var body struct {
			TotalCount     int `json:"TotalCount"`
			DomainInfoList []struct {
				Domain   string `json:"Domain"`
				DomainID string `json:"DomainId"`
			} `json:"DomainInfoList"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			return nil, errProviderUnreadable
		}

		pageLength := len(body.DomainInfoList)
		for _, item := range body.DomainInfoList {
			seen++
			domain := normalizeDomain(item.Domain)
			if domain == "" {
				continue
			}
			if !ucloudSafeID(item.DomainID) {
				return nil, errors.New("UCloud CDN returned an unusable domain id")
			}
			result.domainIDs[domain] = item.DomainID
		}

		if pageLength < ucloudDomainPageLimit {
			break
		}
		if body.TotalCount > 0 && seen >= body.TotalCount {
			break
		}
	}
	return result, nil
}

func (c *ucloudClient) addCertificate(ctx context.Context, certName, chain, privateKey, caCert string) (string, error) {
	params := map[string]string{
		"Action":     "AddCertificate",
		"CertName":   certName,
		"UserCert":   chain,
		"PrivateKey": privateKey,
	}
	if strings.TrimSpace(caCert) != "" {
		params["CaCert"] = caCert
	}
	if c.projectID != "" {
		params["ProjectId"] = c.projectID
	}

	_, requestID, err := c.call(ctx, params)
	if err != nil {
		var apiErr *ucloudAPIError
		if errors.As(err, &apiErr) &&
			(apiErr.RetCode == ucloudDuplicateCertRetCode || apiErr.DuplicateCertName) &&
			apiErr.HTTPStatus >= 200 && apiErr.HTTPStatus < 500 &&
			!ucloudAuthRetCode(apiErr.RetCode) {
			// The deterministic name is derived from the full chain, so an
			// existing entry with the same name carries the same certificate.
			// It is safe to continue and bind the domains to that entry.
			return apiErr.RequestID, nil
		}
		return "", err
	}
	return requestID, nil
}

func (c *ucloudClient) bindDomain(ctx context.Context, domainID, certName string) (string, error) {
	params := map[string]string{
		"Action":            "UpdateUcdnDomainHttpsConfigV2",
		"DomainId":          domainID,
		"CertName":          certName,
		"CertType":          "ucdn",
		"HttpsStatusCn":     "enable",
		"HttpsStatusAbroad": "enable",
	}
	if c.projectID != "" {
		params["ProjectId"] = c.projectID
	}

	_, requestID, err := c.call(ctx, params)
	if err != nil {
		return "", err
	}
	return requestID, nil
}

// call signs every parameter, including PublicKey, over raw values, then sends
// the URL-encoded form. UCloud usually reports business errors with HTTP 200,
// so the RetCode envelope is always inspected.
func (c *ucloudClient) call(ctx context.Context, params map[string]string) ([]byte, string, error) {
	if c.endpoint == "" {
		return nil, "", errors.New("UCloud CDN endpoint is not configured")
	}
	if c.doer == nil {
		return nil, "", errors.New("UCloud CDN HTTP client is not configured")
	}
	if c.publicKey == "" || c.privateKey == "" {
		return nil, "", errors.New("UCloud CDN credentials are not configured")
	}

	signed := make(map[string]string, len(params)+2)
	for name, value := range params {
		signed[name] = value
	}
	signed["PublicKey"] = c.publicKey
	signature := ucloudSignature(signed, c.privateKey)
	signed["Signature"] = signature

	form := url.Values{}
	for name, value := range signed {
		form.Set(name, value)
	}
	body := form.Encode()

	callCtx, cancel := context.WithTimeout(ctx, providerAPITimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, c.endpoint, strings.NewReader(body))
	if err != nil {
		return nil, "", errors.New("UCloud CDN request could not be created")
	}
	// Keep net/http from replaying the signed body on a transport error.
	req.GetBody = nil
	req.Host = ucloudEndpointHost
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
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
		RetCode   int             `json:"RetCode"`
		Message   json.RawMessage `json:"Message"`
		RequestID string          `json:"RequestId"`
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
		requestID = ucloudResponseRequestID(resp.Header)
	}
	if requestID == "" {
		requestID = safeRequestID(envelope.RequestID)
	}

	if status < 200 || status >= 300 || envelope.RetCode != 0 {
		if !parsed {
			return nil, "", &ucloudAPIError{RequestID: requestID, HTTPStatus: status}
		}
		// The message text is consulted only for domain, certificate and
		// duplicate-name classification, then discarded.
		message := jsonScalarText(envelope.Message)
		domainRelated, certificateRelated, duplicateCertName := ucloudClassifyMessage(message)
		return nil, "", &ucloudAPIError{
			RetCode:            envelope.RetCode,
			RequestID:          requestID,
			HTTPStatus:         status,
			DomainRelated:      domainRelated,
			CertificateRelated: certificateRelated,
			DuplicateCertName:  duplicateCertName,
		}
	}
	if !parsed {
		return nil, "", errProviderUnreadable
	}
	return raw, requestID, nil
}

func ucloudResponseRequestID(header http.Header) string {
	for _, name := range []string{"X-UCLOUD-REQUEST-UUID", "X-Ucloud-Request-Id", "X-Request-Id", "RequestId"} {
		if value := safeRequestID(header.Get(name)); value != "" {
			return value
		}
	}
	return ""
}

// ucloudClassifyMessage extracts safe classification flags from a remote
// message. The message itself is never stored, returned or logged.
func ucloudClassifyMessage(message string) (domain, certificate, duplicateCertName bool) {
	text := strings.ToLower(message)
	domain = containsAny(text,
		"domain not exist", "domain does not exist", "domain not found", "no such domain",
		"invalid domain", "域名不存在", "域名未找到", "域名错误")
	certificate = containsAny(text, "certificate", "证书", "https")
	duplicateCertName = containsAny(text, "duplicate", "already exist", "already exists", "重复", "已存在", "已经存在") &&
		containsAny(text, "certname", "cert name", "certificate", "证书", "名称")
	return domain, certificate, duplicateCertName
}

// ucloudAuthRetCode reports whether a RetCode belongs to the documented
// authentication and permission group. Such a failure must not be treated as
// a safe duplicate-certificate outcome.
func ucloudAuthRetCode(code int) bool {
	switch code {
	case 170, 171, 172, 174, 293, 294, 295, 299:
		return true
	}
	return false
}

func ucloudCertName(chain string) string {
	return "nginx-ui-" + hexSHA256([]byte(chain))[:24]
}

func ucloudSafeID(value string) bool {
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

func ucloudMissingDomainFailure() error {
	return sdk.InvalidConfig(fieldCDNDomain,
		"UCloud CDN did not return this CDN domain. Check that the domain is added to UCloud CDN and enabled")
}

type ucloudErrorInfo struct {
	retCode            int
	statusCode         int
	requestID          string
	domainRelated      bool
	certificateRelated bool
}

func (i ucloudErrorInfo) code() string {
	if i.retCode != 0 {
		return fmt.Sprintf("RetCode %d", i.retCode)
	}
	return ""
}

// ucloudFailure turns a client error into a JSON-RPC error and reports whether
// the handler should annotate it with the domain entry index. Remote messages,
// domains, credentials, domain ids and certificate material never enter the
// returned text.
func ucloudFailure(err error, publicKey string) (error, bool) {
	if err == nil {
		return nil, false
	}

	info := ucloudErrorInfo{}
	var apiErr *ucloudAPIError
	if errors.As(err, &apiErr) {
		info.retCode = apiErr.RetCode
		info.statusCode = apiErr.HTTPStatus
		info.requestID = apiErr.RequestID
		info.domainRelated = apiErr.DomainRelated
		info.certificateRelated = apiErr.CertificateRelated
	}

	sdk.Warnf("UCloud CDN request failed provider=%s code=%s status=%d request_id=%s",
		ucloudTargetKind, safeCode(info.code()), info.statusCode, info.requestID)

	switch {
	case info.retCode == 170:
		// The client always signs the request, so a missing signature is a
		// plugin defect rather than a user credential problem.
		return sdk.Internal(ucloudMissingSignatureMessage(info.code())), false
	case info.retCode == 171:
		return sdk.InvalidConfig(fieldUCloudPrivateKey,
			ucloudCredentialMessage(fieldUCloudPrivateKey, info.code())), false
	case info.retCode == 172 || info.retCode == 293 || info.retCode == 299:
		return sdk.InvalidConfig(fieldUCloudPublicKey,
			ucloudCredentialMessage(fieldUCloudPublicKey, info.code())), false
	case info.retCode == 174:
		return sdk.InvalidConfig(fieldUCloudPublicKey,
			ucloudTokenMessage(info.code())), false
	case info.retCode == 294:
		return sdk.InvalidConfig(fieldUCloudPublicKey,
			ucloudSourceIPMessage(info.code())), false
	case info.retCode == 295:
		return sdk.InvalidConfig(fieldUCloudPublicKey,
			ucloudSecurityLockMessage(info.code())), false
	case info.retCode == 292:
		return sdk.InvalidConfig(fieldUCloudProjectID,
			ucloudProjectMessage(info.code())), false
	case info.statusCode == 401 || info.statusCode == 403:
		return sdk.InvalidConfig(fieldUCloudPublicKey,
			ucloudCredentialMessage(fieldUCloudPublicKey, info.code())), false
	case info.statusCode >= 500:
		return sdk.Internal(remoteFailureText(ucloudProviderLabel, info.code(), info.statusCode)), false
	case info.domainRelated:
		return sdk.InvalidConfig(fieldCDNDomain, ucloudDomainMessage(info.code())), true
	case info.certificateRelated:
		return sdk.InvalidParams(ucloudConfigurationMessage(info.code())), false
	}
	return sdk.Internal(remoteFailureText(ucloudProviderLabel, info.code(), info.statusCode)), false
}

func ucloudCredentialMessage(field, code string) string {
	what := "Public Key"
	hint := "Check that it is valid, enabled, and allowed to manage CDN certificates"
	if field == fieldUCloudPrivateKey {
		what = "Private Key"
		hint = "Check the secret, and make sure the server clock is correct because signature failures also happen when the clock is off"
	}
	if safe := safeCode(code); safe != "" {
		return fmt.Sprintf("UCloud CDN rejected the %s (%s). %s", what, safe, hint)
	}
	return fmt.Sprintf("UCloud CDN rejected the %s. %s", what, hint)
}

func ucloudMissingSignatureMessage(code string) string {
	message := "UCloud CDN rejected the request because the signature was missing. This is a plugin defect, not a credential problem; update the plugin"
	if safe := safeCode(code); safe != "" {
		message += fmt.Sprintf(" (%s)", safe)
	}
	return message
}

func ucloudTokenMessage(code string) string {
	message := "UCloud CDN did not receive a valid API token. Check that the Public Key is enabled and permitted to manage CDN certificates"
	if safe := safeCode(code); safe != "" {
		message += fmt.Sprintf(" (%s)", safe)
	}
	return message
}

func ucloudSourceIPMessage(code string) string {
	message := "UCloud CDN denied this server's IP address. Add the server's public IP to the API key's IP allowlist in the UCloud console"
	if safe := safeCode(code); safe != "" {
		message += fmt.Sprintf(" (%s)", safe)
	}
	return message
}

func ucloudSecurityLockMessage(code string) string {
	message := "UCloud CDN locked API access for this account after security checks. Unlock the account in the UCloud console or contact UCloud support"
	if safe := safeCode(code); safe != "" {
		message += fmt.Sprintf(" (%s)", safe)
	}
	return message
}

func ucloudProjectMessage(code string) string {
	message := "UCloud CDN did not find the configured project. Check the Project ID and that the API key can access it"
	if safe := safeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

func ucloudDomainMessage(code string) string {
	message := "UCloud CDN rejected the CDN domain. Check that the domain is added to UCloud CDN and enabled for HTTPS"
	if safe := safeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

func ucloudConfigurationMessage(code string) string {
	message := "UCloud CDN rejected the certificate or HTTPS configuration. Check the certificate chain, private key, and domain HTTPS settings"
	if safe := safeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}
