package tencent

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/target"
)

const (
	tencentDescribeDomainsPageSize = 100

	// tencentDescribeDomainsMaxPagesDefault caps DescribeDomains pagination so
	// a misbehaving endpoint cannot loop forever.
	tencentDescribeDomainsMaxPagesDefault = 1000
)

var (
	errTencentUnreadable           = errors.New("Tencent Cloud CDN returned an unreadable response")
	errTencentResponseTooLarge     = errors.New("Tencent Cloud CDN response exceeded the size limit")
	errTencentPaginationLimit      = errors.New("Tencent Cloud CDN domain list exceeded the pagination limit")
	errTencentPaginationRepeat     = errors.New("Tencent Cloud CDN domain list returned a page without new domains")
	errTencentPaginationIncomplete = errors.New("Tencent Cloud CDN domain list ended before the reported total number")
	errTencentTotalNumberInvalid   = errors.New("Tencent Cloud CDN domain list reported an inconsistent total count")
)

type tencentDomainDetail struct {
	requestID string
	domains   []tencentDomain
}

type tencentDomain struct {
	domain  string
	advance json.RawMessage
	https   json.RawMessage
}

// find returns the exact normalized domain from the API response. The first
// array entry can be a fuzzy match for a different domain, so it is not used
// blindly.
func (d *tencentDomainDetail) find(domain string) (*tencentDomain, bool) {
	normalized := target.NormalizeDomain(domain)
	for i := range d.domains {
		if target.NormalizeDomain(d.domains[i].domain) == normalized {
			return &d.domains[i], true
		}
	}
	return nil, false
}

type tencentClient struct {
	endpoint  string
	secretID  string
	secretKey string
	doer      provider.HTTPDoer
	now       func() time.Time
	// maxPages is the DescribeDomains pagination cap; tests shrink it through
	// the field, so they do not mutate shared state. Production clients use
	// the 1000-page default.
	maxPages int
}

func newTencentClient(secretID, secretKey string, doer provider.HTTPDoer) *tencentClient {
	return &tencentClient{
		endpoint:  tencentEndpoint,
		secretID:  secretID,
		secretKey: secretKey,
		doer:      doer,
		now:       time.Now,
		maxPages:  tencentDescribeDomainsMaxPagesDefault,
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

// tencentDescribeDomainsRequest lists account domains without any filter so
// wildcard expansion sees the whole account and filters local status itself.
type tencentDescribeDomainsRequest struct {
	Offset int `json:"Offset"`
	Limit  int `json:"Limit"`
}

type tencentUpdateDomainConfigRequest struct {
	Domain string             `json:"Domain"`
	HTTPS  tencentHTTPSUpdate `json:"Https"`
}

// tencentHTTPSUpdate is the writable subset of the DescribeDomainsConfig Https
// block that UpdateDomainConfig accepts. Fields use omitempty (or are
// required) so the request never contains explicit JSON null, response-only
// members or unknown fields, which Tencent Cloud rejects with InvalidParameter.
type tencentHTTPSUpdate struct {
	Switch         string                       `json:"Switch"`
	HTTP2          string                       `json:"Http2,omitempty"`
	OCSPStapling   string                       `json:"OcspStapling,omitempty"`
	Spdy           string                       `json:"Spdy,omitempty"`
	VerifyClient   string                       `json:"VerifyClient,omitempty"`
	CertInfo       tencentCertInfoUpdate        `json:"CertInfo"`
	ClientCertInfo *tencentClientCertInfoUpdate `json:"ClientCertInfo,omitempty"`
	Hsts           *tencentHstsUpdate           `json:"Hsts,omitempty"`
	TLSVersion     []string                     `json:"TlsVersion,omitempty"`
}

type tencentCertInfoUpdate struct {
	Certificate string `json:"Certificate"`
	PrivateKey  string `json:"PrivateKey"`
}

type tencentClientCertInfoUpdate struct {
	Certificate string `json:"Certificate"`
	CertName    string `json:"CertName,omitempty"`
}

type tencentHstsUpdate struct {
	Switch            string `json:"Switch"`
	MaxAge            *int64 `json:"MaxAge,omitempty"`
	IncludeSubDomains string `json:"IncludeSubDomains,omitempty"`
}

// tencentDomains is the collected result of DescribeDomains. Only online
// domains are retained for wildcard matching; domains in other statuses are
// skipped until fixed in the Tencent Cloud CDN console. The domain names are
// used only for matching and are never logged or returned to the user. The
// list is normalized and de-duplicated once here so callers never have to
// normalize the whole account again for each wildcard entry.
type tencentDomains struct {
	requestID string
	domains   []string
}

// describeDomains lists every CDN domain of the account with Offset/Limit
// pagination. Each page is checked for consistency: TotalNumber must be
// non-negative, must stay the same across pages, and must not contradict the
// returned entries. Empty, malformed, IP literal and wildcard remote names are
// skipped without being echoed or matched, but they still count toward
// TotalNumber so pagination completion and repeated-page detection follow the
// reported account size. A short but non-empty page is valid and pagination
// continues; the call fails when an empty page arrives before TotalNumber,
// when a page adds no new entries before TotalNumber is reached, or when the
// page cap is reached with entries still missing. Pagination stops at
// TotalNumber or the hard page cap that keeps a misbehaving endpoint from
// looping forever.
//
// Only domains whose Status is exactly "online" participate in matching.
// Offline, processing, rejected and closing domains are kept out of the match
// list and must be fixed in the console first.
func (c *tencentClient) describeDomains(ctx context.Context) (tencentDomains, error) {
	var list tencentDomains
	seen := make(map[string]struct{})
	reportedTotal := int64(-1)
	for page := 1; page <= c.maxPages; page++ {
		if err := ctx.Err(); err != nil {
			return tencentDomains{}, err
		}

		raw, requestID, err := c.call(ctx, "DescribeDomains", tencentDescribeDomainsRequest{
			Offset: (page - 1) * tencentDescribeDomainsPageSize,
			Limit:  tencentDescribeDomainsPageSize,
		})
		if err != nil {
			return tencentDomains{}, mapTencentListClientError(err)
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			return tencentDomains{}, errTencentUnreadable
		}

		var body struct {
			Response struct {
				Domains *[]struct {
					Domain string `json:"Domain"`
					Status string `json:"Status"`
				} `json:"Domains"`
				TotalNumber *int64 `json:"TotalNumber"`
			} `json:"Response"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			return tencentDomains{}, errTencentUnreadable
		}
		if list.requestID == "" {
			list.requestID = requestID
		}

		// TotalNumber is the reported size of the account list. A negative
		// value is inconsistent on any page, so it never means an empty
		// account. A missing value is treated as zero, which is only valid
		// for an empty account.
		total := int64(0)
		if body.Response.TotalNumber != nil {
			total = *body.Response.TotalNumber
		}
		if total < 0 {
			return tencentDomains{}, errTencentTotalNumberInvalid
		}
		if reportedTotal < 0 {
			reportedTotal = total
		} else if total != reportedTotal {
			return tencentDomains{}, errTencentTotalNumberInvalid
		}

		var items []struct {
			Domain string `json:"Domain"`
			Status string `json:"Status"`
		}
		if body.Response.Domains == nil {
			// An account with zero domains may omit the Domains field.
			if page == 1 && total == 0 {
				return list, nil
			}
			return tencentDomains{}, errTencentUnreadable
		}
		items = *body.Response.Domains
		if len(items) == 0 {
			if page == 1 && total == 0 {
				return list, nil
			}
			return tencentDomains{}, errTencentPaginationIncomplete
		}
		if total == 0 {
			return tencentDomains{}, errTencentTotalNumberInvalid
		}

		newDomains := 0
		for _, item := range items {
			domain := target.NormalizeDomain(item.Domain)
			if _, ok := seen[domain]; ok {
				continue
			}
			// The remote name is validated with the same strict hostname
			// rules as the config field. A wildcard, IP literal, non-ASCII
			// or malformed name is never echoed and never matched, but it
			// still occupies an account entry and counts toward TotalNumber.
			seen[domain] = struct{}{}
			newDomains++
			if target.ValidateHostname(domain) != nil {
				continue
			}
			if item.Status == "online" {
				list.domains = append(list.domains, domain)
			}
		}
		if int64(len(seen)) > reportedTotal {
			return tencentDomains{}, errTencentTotalNumberInvalid
		}
		if newDomains == 0 {
			// A non-empty page that adds nothing means the endpoint is
			// repeating the same page; fail instead of looping or returning a
			// list shorter than TotalNumber.
			if int64(len(seen)) >= reportedTotal {
				return list, nil
			}
			return tencentDomains{}, errTencentPaginationRepeat
		}
		if int64(len(seen)) >= reportedTotal {
			return list, nil
		}
	}
	return tencentDomains{}, errTencentPaginationLimit
}

// mapTencentListClientError maps transport-level response sentinels to the
// domain-list sentinels so list failures get explicit messages and log reason
// tokens instead of generic request errors.
func mapTencentListClientError(err error) error {
	switch {
	case errors.Is(err, provider.ErrResponseTooLarge):
		return errTencentResponseTooLarge
	case errors.Is(err, provider.ErrUnreadable):
		return errTencentUnreadable
	default:
		return err
	}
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
				Domain  string          `json:"Domain"`
				Advance json.RawMessage `json:"Advance"`
				Https   json.RawMessage `json:"Https"`
			} `json:"Domains"`
		} `json:"Response"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, provider.ErrUnreadable
	}

	// requestID is the sanitized id returned by call. The raw
	// Response.RequestId must never reach a message or log line.
	detail := &tencentDomainDetail{requestID: requestID}
	for _, domainValue := range body.Response.Domains {
		detail.domains = append(detail.domains, tencentDomain{
			domain:  domainValue.Domain,
			advance: domainValue.Advance,
			https:   domainValue.Https,
		})
	}
	return detail, nil
}

func (c *tencentClient) updateDomainConfig(ctx context.Context, domain string, https tencentHTTPSUpdate) (string, error) {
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
	hashedPayload := provider.HexSHA256(body)
	authorization := tencentTC3Authorization(c.secretID, c.secretKey, timestamp, hashedPayload)

	callCtx, cancel := context.WithTimeout(ctx, provider.APITimeout)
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
	req.Header.Set("User-Agent", provider.UserAgent)

	resp, err := c.doer.Do(req)
	if err != nil {
		return nil, "", err
	}
	raw, err := provider.ReadAPIResponse(resp)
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

	requestID := provider.SafeRequestID(response.RequestID)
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
		return nil, "", provider.ErrUnreadable
	}
	// A 2xx response without a non-empty Response object is not a success.
	if !responsePresent {
		return nil, "", provider.ErrUnreadable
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
		provider.HexSHA256([]byte(canonicalRequest))

	secretDate := provider.HMACSHA256([]byte("TC3"+secretKey), []byte(date))
	secretService := provider.HMACSHA256(secretDate, []byte(tencentSignatureScope))
	secretSigning := provider.HMACSHA256(secretService, []byte("tc3_request"))
	signature := hex.EncodeToString(provider.HMACSHA256(secretSigning, []byte(stringToSign)))

	return "TC3-HMAC-SHA256 Credential=" + secretID + "/" + date + "/" +
		tencentSignatureScope + "/tc3_request, SignedHeaders=content-type;host, Signature=" + signature
}

// errTencentHTTPSIncomplete reports a DescribeDomainsConfig Https block that
// lacks data required to rebuild a valid UpdateDomainConfig request, such as
// certificate material or a client certificate while mTLS is enabled.
var errTencentHTTPSIncomplete = errors.New("Tencent Cloud CDN HTTPS configuration is incomplete")

// tencentTLSVersionOrder is the fixed ascending order of Tencent Cloud CDN
// TLS versions. A TlsVersion array is emitted in this order.
var tencentTLSVersionOrder = []string{"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}

// tencentHTTPSForUpdate rebuilds the Https block for UpdateDomainConfig from
// the DescribeDomainsConfig response using only whitelisted writable fields.
// Response-only members (SslStatus, CertId, ExpireTime, ...), unknown fields,
// invalid values and explicit JSON null are dropped: Tencent Cloud rejects
// them with a bare InvalidParameter error, and its own SDKs never send null.
// CertInfo is always rebuilt from the new certificate. ClientCertInfo is only
// sent when VerifyClient is "on". TlsVersion is omitted when DetailDomain
// Advance is explicitly "off".
func tencentHTTPSForUpdate(raw json.RawMessage, advance json.RawMessage, chain, privateKey string) (tencentHTTPSUpdate, error) {
	source, err := tencentHTTPSObject(raw)
	if err != nil {
		return tencentHTTPSUpdate{}, err
	}
	if chain == "" || privateKey == "" {
		return tencentHTTPSUpdate{}, errTencentHTTPSIncomplete
	}

	update := tencentHTTPSUpdate{
		Switch: "on",
		CertInfo: tencentCertInfoUpdate{
			Certificate: chain,
			PrivateKey:  privateKey,
		},
	}
	if value, ok := tencentOnOff(source["Http2"]); ok {
		update.HTTP2 = value
	}
	if value, ok := tencentOnOff(source["OcspStapling"]); ok {
		update.OCSPStapling = value
	}
	if value, ok := tencentOnOff(source["Spdy"]); ok {
		update.Spdy = value
	}
	if value, ok := tencentOnOff(source["VerifyClient"]); ok {
		update.VerifyClient = value
	}
	if update.VerifyClient == "on" {
		clientInfo, err := tencentClientCertInfoForUpdate(source["ClientCertInfo"])
		if err != nil {
			return tencentHTTPSUpdate{}, err
		}
		update.ClientCertInfo = clientInfo
	}
	if hsts, ok := tencentHstsForUpdate(source["Hsts"]); ok {
		update.Hsts = &hsts
	}
	if !tencentAdvanceDisabled(advance) {
		if versions, ok := tencentTLSVersionsForUpdate(source["TlsVersion"]); ok {
			update.TLSVersion = versions
		}
	}
	return update, nil
}

// tencentHTTPSObject decodes the response Https value. Null, an empty object
// and a missing value all become an empty object so the rebuilt request keeps
// the minimum valid shape; any other non-object JSON shape is unreadable.
func tencentHTTPSObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return map[string]json.RawMessage{}, nil
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &object); err != nil {
		return nil, provider.ErrUnreadable
	}
	if object == nil {
		return map[string]json.RawMessage{}, nil
	}
	return object, nil
}

// tencentJSONString accepts only a JSON string literal. Null, numbers,
// booleans, objects and arrays are rejected so no invalid value is echoed.
func tencentJSONString(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return "", false
	}
	var value string
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return "", false
	}
	return value, true
}

// tencentOnOff returns value only when raw is exactly "on" or "off".
func tencentOnOff(raw json.RawMessage) (string, bool) {
	value, ok := tencentJSONString(raw)
	if !ok || (value != "on" && value != "off") {
		return "", false
	}
	return value, true
}

// tencentAdvanceDisabled reports whether DetailDomain.Advance explicitly
// disables advanced configuration items. Only the exact string "off" disables
// TlsVersion; "on", a missing value or another shape keeps the normal rules.
func tencentAdvanceDisabled(raw json.RawMessage) bool {
	value, ok := tencentJSONString(raw)
	return ok && value == "off"
}

// tencentClientCertInfoForUpdate rebuilds the mTLS client certificate block.
// VerifyClient is "on", so a valid client certificate is required; silently
// dropping it would disable client verification on the domain.
func tencentClientCertInfoForUpdate(raw json.RawMessage) (*tencentClientCertInfoUpdate, error) {
	object, err := tencentHTTPSObject(raw)
	if err != nil {
		return nil, errTencentHTTPSIncomplete
	}
	certificate, ok := tencentJSONString(object["Certificate"])
	if !ok || strings.TrimSpace(certificate) == "" {
		return nil, errTencentHTTPSIncomplete
	}
	update := &tencentClientCertInfoUpdate{Certificate: certificate}
	if name, ok := tencentJSONString(object["CertName"]); ok && strings.TrimSpace(name) != "" {
		update.CertName = name
	}
	return update, nil
}

// tencentHstsForUpdate rebuilds the HSTS block. A missing or invalid Switch
// means the whole block cannot be sent; optional members are kept only when
// they carry valid values, and MaxAge keeps 0 as a legal value.
func tencentHstsForUpdate(raw json.RawMessage) (tencentHstsUpdate, bool) {
	object, err := tencentHTTPSObject(raw)
	if err != nil {
		return tencentHstsUpdate{}, false
	}
	switchValue, ok := tencentOnOff(object["Switch"])
	if !ok {
		return tencentHstsUpdate{}, false
	}
	update := tencentHstsUpdate{Switch: switchValue}
	if maxAge, ok := tencentNonNegativeInt(object["MaxAge"]); ok {
		update.MaxAge = &maxAge
	}
	if include, ok := tencentOnOff(object["IncludeSubDomains"]); ok {
		update.IncludeSubDomains = include
	}
	return update, true
}

// tencentNonNegativeInt accepts only a JSON integer >= 0. Fractional numbers,
// exponents, negative values, strings, booleans and null are rejected. Zero
// is preserved.
func tencentNonNegativeInt(raw json.RawMessage) (int64, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return 0, false
	}
	for _, c := range trimmed {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	value, err := strconv.ParseInt(string(trimmed), 10, 64)
	if err != nil || value < 0 {
		return 0, false
	}
	return value, true
}

// tencentTLSVersionsForUpdate normalizes a TlsVersion array. Every element
// must be a known version string; after deduplication the versions must form
// a contiguous range, which is emitted in fixed ascending order. Any null,
// non-string, unknown or non-contiguous input omits TlsVersion entirely.
func tencentTLSVersionsForUpdate(raw json.RawMessage) ([]string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, false
	}
	var items []json.RawMessage
	if err := json.Unmarshal(trimmed, &items); err != nil {
		return nil, false
	}
	if len(items) == 0 {
		return nil, false
	}
	seen := make([]bool, len(tencentTLSVersionOrder))
	for _, item := range items {
		value, ok := tencentJSONString(item)
		if !ok {
			return nil, false
		}
		rank := -1
		for i, allowed := range tencentTLSVersionOrder {
			if value == allowed {
				rank = i
				break
			}
		}
		if rank < 0 {
			return nil, false
		}
		seen[rank] = true
	}
	first, last, count := -1, -1, 0
	for i, present := range seen {
		if !present {
			continue
		}
		if first < 0 {
			first = i
		}
		last = i
		count++
	}
	if first < 0 || last-first+1 != count {
		return nil, false
	}
	versions := make([]string, 0, count)
	for i := first; i <= last; i++ {
		versions = append(versions, tencentTLSVersionOrder[i])
	}
	return versions, true
}

func tencentHTTPSStatus(raw json.RawMessage) string {
	https := map[string]json.RawMessage{}
	if len(bytes.TrimSpace(raw)) == 0 || json.Unmarshal(raw, &https) != nil {
		return ""
	}
	if status := provider.JSONScalarText(https["SslStatus"]); status != "" {
		return status
	}
	return provider.JSONScalarText(https["Switch"])
}
