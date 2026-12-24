package huawei

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/target"
)

const (
	huaweiListPageSize = 100

	// huaweiListMaxPagesDefault caps account domain pagination so a
	// misbehaving endpoint cannot loop forever.
	huaweiListMaxPagesDefault = 1000
)

var (
	errHuaweiListUnreadable           = errors.New("Huawei Cloud CDN domain list response was unreadable")
	errHuaweiListResponseTooLarge     = errors.New("Huawei Cloud CDN domain list response exceeded the size limit")
	errHuaweiListPaginationLimit      = errors.New("Huawei Cloud CDN domain list exceeded the pagination limit")
	errHuaweiListPaginationRepeat     = errors.New("Huawei Cloud CDN domain list returned a page without new domains")
	errHuaweiListPaginationIncomplete = errors.New("Huawei Cloud CDN domain list ended before the reported total number")
	errHuaweiListTotalInvalid         = errors.New("Huawei Cloud CDN domain list reported an inconsistent total count")
)

type huaweiDomainDetail struct {
	requestID    string
	found        bool
	domainStatus string
	httpsStatus  string
}

type huaweiClient struct {
	endpoint  string
	accessKey string
	secretKey string
	doer      provider.HTTPDoer
	now       func() time.Time
	// maxPages is the account domain pagination cap; tests shrink it through
	// the field, so they do not mutate shared state. Production clients use
	// the 1000-page default.
	maxPages int
}

func newHuaweiClient(accessKey, secretKey string, doer provider.HTTPDoer) *huaweiClient {
	return &huaweiClient{
		endpoint:  huaweiEndpoint,
		accessKey: accessKey,
		secretKey: secretKey,
		doer:      doer,
		now:       time.Now,
		maxPages:  huaweiListMaxPagesDefault,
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
		HTTP2           int    `json:"http2"`
		AccessOriginWay int    `json:"access_origin_way"`
		ForceRedirect   struct {
			Switch       int    `json:"switch"`
			RedirectType string `json:"redirect_type"`
		} `json:"force_redirect_config"`
		ForceRedirectHTTPS int `json:"force_redirect_https"`
	} `json:"https"`
}

type huaweiBatchOutcome struct {
	requestID    string
	failureIndex int // 0-based within the batch; -1 means every domain succeeded.
	failureCode  string
}

func (c *huaweiClient) updateHTTPS(ctx context.Context, domains []string, settings huaweiHTTPSettings, enterpriseProjectID, certName, chain, privateKey string) (huaweiBatchOutcome, error) {
	payload := huaweiHTTPSPayload{}
	payload.HTTPS.DomainName = strings.Join(domains, ",")
	payload.HTTPS.HTTPSwitch = 1
	payload.HTTPS.CertName = certName
	payload.HTTPS.Certificate = chain
	payload.HTTPS.PrivateKey = privateKey
	payload.HTTPS.CertificateType = 0
	payload.HTTPS.HTTP2 = settings.http2
	payload.HTTPS.AccessOriginWay = settings.accessOriginWay
	payload.HTTPS.ForceRedirect.Switch = settings.redirectSwitch
	payload.HTTPS.ForceRedirect.RedirectType = settings.redirectType
	payload.HTTPS.ForceRedirectHTTPS = settings.forceRedirectHTTPS()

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
			// reason is deliberately not retained: it is remote text.
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return huaweiBatchOutcome{}, provider.ErrUnreadable
	}
	if response.RequestID != "" && requestID == "" {
		requestID = provider.SafeRequestID(response.RequestID)
	}

	outcome := huaweiBatchOutcome{requestID: requestID, failureIndex: -1}
	// The per-domain result is authoritative; the top-level status only
	// selects the batch start when no per-domain entry exists.
	for j, item := range response.Result {
		if strings.EqualFold(strings.TrimSpace(item.Status), "success") {
			continue
		}
		index := j
		if normalized := target.NormalizeDomain(item.DomainName); normalized != "" {
			for k, domain := range domains {
				if normalized == domain {
					index = k
					break
				}
			}
		}
		outcome.failureIndex = index
		return outcome, nil
	}
	if status := strings.ToLower(strings.TrimSpace(response.Status)); status != "" && status != "success" {
		outcome.failureIndex = 0
	}
	return outcome, nil
}

// showDomainFullConfig reads the effective HTTPS settings with
// ShowDomainFullConfig. Only the fields the update must preserve are retained.
func (c *huaweiClient) showDomainFullConfig(ctx context.Context, domain, enterpriseProjectID string) (*huaweiHTTPSettings, string, error) {
	path := huaweiDomainConfigPrefix + url.PathEscape(domain) + huaweiDomainConfigSuffix
	query := url.Values{}
	if enterpriseProjectID != "" {
		query.Set(fieldEnterpriseProjectID, enterpriseProjectID)
	}

	raw, requestID, err := c.call(ctx, http.MethodGet, path, query, nil)
	if err != nil {
		return nil, "", err
	}

	var response struct {
		Status  string `json:"status"`
		Configs struct {
			HTTPS struct {
				HTTP2Status   string `json:"http2_status"`
				ForceRedirect struct {
					Status string `json:"status"`
					Type   string `json:"type"`
				} `json:"force_redirect"`
			} `json:"https"`
			OriginProtocol string `json:"origin_protocol"`
		} `json:"configs"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return nil, "", provider.ErrUnreadable
	}
	if status := strings.ToLower(strings.TrimSpace(response.Status)); status != "" && status != "success" {
		return nil, "", provider.ErrUnreadable
	}

	settings := huaweiSettingsFromConfig(
		response.Configs.HTTPS.HTTP2Status,
		response.Configs.OriginProtocol,
		response.Configs.HTTPS.ForceRedirect.Status,
		response.Configs.HTTPS.ForceRedirect.Type,
	)
	return &settings, requestID, nil
}

// huaweiSettingsFromConfig maps the documented read fields onto the update
// field values. certificate_type is deliberately not read: a self-managed
// certificate must be uploaded with certificate_type 0.
func huaweiSettingsFromConfig(http2Status, originProtocol, redirectStatus, redirectType string) huaweiHTTPSettings {
	return huaweiHTTPSettings{
		http2:           huaweiHTTP2Value(http2Status),
		accessOriginWay: huaweiOriginWayValue(originProtocol),
		redirectSwitch:  huaweiRedirectSwitchValue(redirectStatus),
		redirectType:    huaweiRedirectTypeValue(redirectType),
	}
}

func huaweiHTTP2Value(status string) int {
	if strings.EqualFold(strings.TrimSpace(status), "on") {
		return 1
	}
	return 0
}

func huaweiOriginWayValue(protocol string) int {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "http":
		return 2
	case "https":
		return 3
	default:
		return 1
	}
}

func huaweiRedirectSwitchValue(status string) int {
	if strings.EqualFold(strings.TrimSpace(status), "on") {
		return 1
	}
	return 0
}

func huaweiRedirectTypeValue(redirectType string) string {
	if strings.EqualFold(strings.TrimSpace(redirectType), "https") {
		return "https"
	}
	return "http"
}

type huaweiDomainListEntry struct {
	DomainName   string `json:"domain_name"`
	DomainStatus string `json:"domain_status"`
}

// huaweiDomains is the collected result of ListDomains. Only online domains
// are retained for wildcard matching; domains in other statuses are skipped
// until enabled or fixed in the Huawei Cloud CDN console. The domain names
// are used only for matching and are never logged or returned to the user.
// The list is normalized and de-duplicated once here so callers do not have
// to normalize the whole account again for each wildcard entry.
type huaweiDomains struct {
	requestID string
	domains   []string
}

// listDomains lists every CDN domain of the account with page_size/page_number
// pagination. Each page is checked for consistency: total must be
// non-negative, must be present when the page contains domains, must stay the
// same across pages, and must not contradict the returned entries. A short but
// non-empty page is valid and pagination continues; the call fails when an
// empty page arrives before total, when a page adds no new domains before
// total is reached, or when the page cap is reached with domains still
// missing. Pagination stops at total or the hard page cap that keeps a
// misbehaving endpoint from looping forever.
//
// Only domains whose domain_status is "online" (case-insensitive) participate
// in matching. Non-online domains are kept out of the match list and must be
// enabled or fixed in the console first.
func (c *huaweiClient) listDomains(ctx context.Context, enterpriseProjectID string) (huaweiDomains, error) {
	var list huaweiDomains
	seen := make(map[string]struct{})
	reportedTotal := -1
	maxPages := c.maxPages
	if maxPages <= 0 {
		maxPages = huaweiListMaxPagesDefault
	}
	for page := 1; page <= maxPages; page++ {
		if err := ctx.Err(); err != nil {
			return huaweiDomains{}, err
		}

		query := url.Values{}
		query.Set("page_size", strconv.Itoa(huaweiListPageSize))
		query.Set("page_number", strconv.Itoa(page))
		if enterpriseProjectID != "" {
			query.Set(fieldEnterpriseProjectID, enterpriseProjectID)
		}
		raw, requestID, err := c.call(ctx, http.MethodGet, huaweiListPath, query, nil)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return huaweiDomains{}, ctxErr
			}
			return huaweiDomains{}, mapHuaweiListClientError(err)
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			return huaweiDomains{}, errHuaweiListUnreadable
		}

		var body struct {
			Total   *int                     `json:"total"`
			Domains *[]huaweiDomainListEntry `json:"domains"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			return huaweiDomains{}, errHuaweiListUnreadable
		}
		if body.Total == nil && body.Domains == nil {
			return huaweiDomains{}, errHuaweiListUnreadable
		}
		if list.requestID == "" {
			list.requestID = requestID
		}

		var items []huaweiDomainListEntry
		if body.Domains != nil {
			items = *body.Domains
		}
		// total is the reported size of the account list. A negative value is
		// inconsistent on any page, so it never means an empty account. A
		// missing total is invalid when the page contains domains and is
		// otherwise treated as zero for an empty account.
		total := 0
		if body.Total != nil {
			total = *body.Total
		}
		if total < 0 {
			return huaweiDomains{}, errHuaweiListTotalInvalid
		}
		if body.Total == nil && len(items) > 0 {
			return huaweiDomains{}, errHuaweiListTotalInvalid
		}
		if reportedTotal < 0 {
			reportedTotal = total
		} else if total != reportedTotal {
			return huaweiDomains{}, errHuaweiListTotalInvalid
		}

		if body.Domains == nil {
			if page == 1 && total == 0 {
				return list, nil
			}
			return huaweiDomains{}, errHuaweiListUnreadable
		}
		if len(items) == 0 {
			if page == 1 && total == 0 {
				return list, nil
			}
			return huaweiDomains{}, errHuaweiListPaginationIncomplete
		}
		if total == 0 {
			return huaweiDomains{}, errHuaweiListTotalInvalid
		}

		newDomains := 0
		for _, item := range items {
			domain := target.NormalizeDomain(item.DomainName)
			if _, ok := seen[domain]; ok {
				continue
			}
			seen[domain] = struct{}{}
			newDomains++
			if domain != "" && strings.EqualFold(strings.TrimSpace(item.DomainStatus), "online") {
				list.domains = append(list.domains, domain)
			}
		}
		if len(seen) > reportedTotal {
			return huaweiDomains{}, errHuaweiListTotalInvalid
		}
		if newDomains == 0 {
			// A non-empty page that adds nothing means the endpoint is
			// repeating the same page; fail instead of looping or returning a
			// list shorter than total.
			if len(seen) >= reportedTotal {
				return list, nil
			}
			return huaweiDomains{}, errHuaweiListPaginationRepeat
		}
		if len(seen) >= reportedTotal {
			return list, nil
		}
	}
	return huaweiDomains{}, errHuaweiListPaginationLimit
}

// mapHuaweiListClientError maps transport-level response sentinels to the
// domain-list sentinels so list failures get explicit messages and log reason
// tokens instead of generic request errors.
func mapHuaweiListClientError(err error) error {
	switch {
	case errors.Is(err, provider.ErrResponseTooLarge):
		return errHuaweiListResponseTooLarge
	case errors.Is(err, provider.ErrUnreadable):
		return errHuaweiListUnreadable
	default:
		return err
	}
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
		return nil, provider.ErrUnreadable
	}
	if response.RequestID != "" && requestID == "" {
		requestID = provider.SafeRequestID(response.RequestID)
	}

	detail := &huaweiDomainDetail{requestID: requestID}
	for _, item := range response.Domains {
		if target.NormalizeDomain(item.DomainName) != domain {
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

	callCtx, cancel := context.WithTimeout(ctx, provider.APITimeout)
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
		Status    string          `json:"status"`
		ErrorCode string          `json:"error_code"`
		Code      json.RawMessage `json:"code"`
		RequestID string          `json:"request_id"`
		Error     json.RawMessage `json:"error"`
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
		requestID = provider.SafeRequestID(resp.Header.Get("X-Request-Id"))
	}
	if requestID == "" {
		requestID = provider.SafeRequestID(envelope.RequestID)
	}

	// Huawei returns some errors with HTTP 200. Accept both the flat
	// error_code shape and the nested error object (error_code/code).
	errorPresent := envelope.ErrorCode != ""
	code := envelope.ErrorCode
	if code == "" {
		code = provider.JSONScalarText(envelope.Code)
	}
	if trimmed := strings.TrimSpace(string(envelope.Error)); trimmed != "" && trimmed != "null" {
		errorPresent = true
		var nested struct {
			ErrorCode string          `json:"error_code"`
			Code      json.RawMessage `json:"code"`
		}
		if err := json.Unmarshal(envelope.Error, &nested); err == nil {
			if nested.ErrorCode != "" {
				code = nested.ErrorCode
			} else if nestedCode := provider.JSONScalarText(nested.Code); nestedCode != "" {
				code = nestedCode
			}
		}
	}
	if code != "" {
		errorPresent = true
	}

	if status < 200 || status >= 300 || errorPresent {
		return nil, "", &huaweiAPIError{
			Code:       code,
			RequestID:  requestID,
			HTTPStatus: status,
		}
	}
	if !parsed {
		return nil, "", provider.ErrUnreadable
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
		provider.HexSHA256(payload)
}

func huaweiAuthorization(accessKey, secretKey, sdkDate, method, path string, query url.Values, payload []byte) string {
	canonicalRequest := huaweiCanonicalRequest(method, path, query, sdkDate, payload)
	stringToSign := "SDK-HMAC-SHA256\n" + sdkDate + "\n" + provider.HexSHA256([]byte(canonicalRequest))
	signature := hex.EncodeToString(provider.HMACSHA256([]byte(secretKey), []byte(stringToSign)))
	return "SDK-HMAC-SHA256 Access=" + accessKey +
		", SignedHeaders=host;x-sdk-date, Signature=" + signature
}

// percentEncode follows RFC 3986 as required by the Huawei canonical request.
func percentEncode(value string) string {
	encoded := url.QueryEscape(value)
	encoded = strings.ReplaceAll(encoded, "+", "%20")
	encoded = strings.ReplaceAll(encoded, "*", "%2A")
	encoded = strings.ReplaceAll(encoded, "%7E", "~")
	return encoded
}

// huaweiCertName derives a deterministic, valid certificate name from the
// uploaded chain so a retry reuses the same name.
func huaweiCertName(chain string) string {
	return "nginx-ui-" + provider.HexSHA256([]byte(chain))[:24]
}

func huaweiHTTPSStatusText(raw json.RawMessage) string {
	status := provider.JSONScalarText(raw)
	switch status {
	case "0":
		return "off"
	case "1":
		return "on"
	case "2":
		return "configuring"
	case "3":
		return "https_origin"
	}
	return status
}
