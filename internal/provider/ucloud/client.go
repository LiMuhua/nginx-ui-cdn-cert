package ucloud

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/target"
)

const (
	// ucloudDomainMaxPagesDefault caps GetUcdnDomainInfoList pagination so a
	// misbehaving endpoint cannot loop forever.
	ucloudDomainMaxPagesDefault = 1000
)

var (
	errUCloudPaginationLimit      = errors.New("UCloud CDN domain list exceeded the pagination limit")
	errUCloudPaginationRepeat     = errors.New("UCloud CDN domain list returned a page without new domains")
	errUCloudPaginationIncomplete = errors.New("UCloud CDN domain list ended before the reported total count")
	errUCloudTotalCountInvalid    = errors.New("UCloud CDN domain list reported an inconsistent total count")
	errUCloudUnusableDomainID     = errors.New("UCloud CDN domain list contained an unusable domain id")
)

type ucloudClient struct {
	endpoint   string
	publicKey  string
	privateKey string
	projectID  string
	doer       provider.HTTPDoer
	// maxPages caps GetUcdnDomainInfoList pagination; tests shrink it through
	// the field, so they do not mutate shared state. Production clients use
	// the 1000-page default.
	maxPages int
}

func newUCloudClient(publicKey, privateKey, projectID string, doer provider.HTTPDoer) *ucloudClient {
	return &ucloudClient{
		endpoint:   ucloudEndpoint,
		publicKey:  publicKey,
		privateKey: privateKey,
		projectID:  projectID,
		doer:       doer,
		maxPages:   ucloudDomainMaxPagesDefault,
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
// PageIndex (1-based) and PageSize parameters. Each page is checked for
// consistency: TotalCount must be non-negative, must stay the same across
// pages, and must not contradict the returned domains. A short but non-empty
// page is valid and pagination continues, so a wildcard scan never silently
// truncates when the service returns fewer than PageSize entries before
// TotalCount is reached. The call fails when an empty page arrives before
// TotalCount, when a page adds no new domains before TotalCount is reached,
// or when the page cap is reached with domains still missing.
func (c *ucloudClient) listDomains(ctx context.Context) (*ucloudDomainList, error) {
	result := &ucloudDomainList{domainIDs: map[string]string{}}
	reportedTotal := -1
	maxPages := c.maxPages
	if maxPages <= 0 {
		maxPages = ucloudDomainMaxPagesDefault
	}

	for pageIndex := 1; pageIndex <= maxPages; pageIndex++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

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
			return nil, provider.ErrUnreadable
		}

		// A missing TotalCount decodes as zero. A negative value is
		// inconsistent on any page, and the total must stay fixed while
		// paging so a shifting account list cannot produce a partial scan.
		total := body.TotalCount
		if total < 0 {
			return nil, errUCloudTotalCountInvalid
		}
		if reportedTotal < 0 {
			reportedTotal = total
		} else if total != reportedTotal {
			return nil, errUCloudTotalCountInvalid
		}

		pageLength := len(body.DomainInfoList)
		if pageLength == 0 {
			if pageIndex == 1 && reportedTotal == 0 {
				return result, nil
			}
			return nil, errUCloudPaginationIncomplete
		}
		if reportedTotal == 0 {
			// A non-empty page contradicts a zero or absent TotalCount. Fail
			// instead of guessing at the list size or truncating.
			return nil, errUCloudTotalCountInvalid
		}

		newDomains := 0
		for _, item := range body.DomainInfoList {
			domain := target.NormalizeDomain(item.Domain)
			if domain == "" {
				continue
			}
			if !ucloudSafeID(item.DomainID) {
				return nil, errUCloudUnusableDomainID
			}
			if _, ok := result.domainIDs[domain]; !ok {
				newDomains++
			}
			result.domainIDs[domain] = item.DomainID
		}

		if len(result.domainIDs) > reportedTotal {
			return nil, errUCloudTotalCountInvalid
		}
		if newDomains == 0 {
			// A non-empty page that adds nothing means the endpoint repeated a
			// page; fail instead of looping or returning a truncated list.
			if len(result.domainIDs) >= reportedTotal {
				return result, nil
			}
			return nil, errUCloudPaginationRepeat
		}
		if len(result.domainIDs) >= reportedTotal {
			return result, nil
		}
	}
	return nil, errUCloudPaginationLimit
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

	callCtx, cancel := context.WithTimeout(ctx, provider.APITimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, c.endpoint, strings.NewReader(body))
	if err != nil {
		return nil, "", errors.New("UCloud CDN request could not be created")
	}
	// Keep net/http from replaying the signed body on a transport error.
	req.GetBody = nil
	req.Host = ucloudEndpointHost
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", provider.UserAgent)

	resp, err := c.doer.Do(req)
	if err != nil {
		return nil, "", err
	}
	raw, err := provider.ReadAPIResponse(resp)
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
		requestID = provider.SafeRequestID(envelope.RequestID)
	}

	if status < 200 || status >= 300 || envelope.RetCode != 0 {
		if !parsed {
			return nil, "", &ucloudAPIError{RequestID: requestID, HTTPStatus: status}
		}
		// The message text is consulted only for domain, certificate and
		// duplicate-name classification, then discarded.
		message := provider.JSONScalarText(envelope.Message)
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
		return nil, "", provider.ErrUnreadable
	}
	return raw, requestID, nil
}

func ucloudResponseRequestID(header http.Header) string {
	for _, name := range []string{"X-UCLOUD-REQUEST-UUID", "X-Ucloud-Request-Id", "X-Request-Id", "RequestId"} {
		if value := provider.SafeRequestID(header.Get(name)); value != "" {
			return value
		}
	}
	return ""
}

// ucloudClassifyMessage extracts safe classification flags from a remote
// message. The message itself is never stored, returned or logged.
func ucloudClassifyMessage(message string) (domain, certificate, duplicateCertName bool) {
	text := strings.ToLower(message)
	domain = provider.ContainsAny(text,
		"domain not exist", "domain does not exist", "domain not found", "no such domain",
		"invalid domain", "域名不存在", "域名未找到", "域名错误")
	certificate = provider.ContainsAny(text, "certificate", "证书", "https")
	duplicateCertName = provider.ContainsAny(text, "duplicate", "already exist", "already exists", "重复", "已存在", "已经存在") &&
		provider.ContainsAny(text, "certname", "cert name", "certificate", "证书", "名称")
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
	return "nginx-ui-" + provider.HexSHA256([]byte(chain))[:24]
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
