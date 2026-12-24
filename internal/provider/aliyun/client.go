package aliyun

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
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

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/target"
)

const (
	aliyunAPIVersion       = "2018-05-10"
	aliyunAPITimeout       = 30 * time.Second
	aliyunMaxResponseBytes = 4 << 20
	aliyunUserAgent        = "nginx-ui-cdn-cert/1.1.5"
	aliyunTimestampLayout  = "2006-01-02T15:04:05Z"
	aliyunConnectTimeout   = 10 * time.Second
	aliyunIdleConnTimeout  = 90 * time.Second
	aliyunIdleConnsPerHost = 2
	aliyunTotalIdleConns   = 4

	aliyunUserDomainsPageSize = 500

	// aliyunUserDomainsMaxPagesDefault caps DescribeUserDomains pagination so
	// a misbehaving endpoint cannot loop forever.
	aliyunUserDomainsMaxPagesDefault = 1000
)

// aliyunClient is a minimal RPC client for the two Aliyun CDN actions the
// plugin uses. It signs every request with RPC signature version 1.0 and
// sends all parameters in the form body, never the URL query.
type aliyunClient struct {
	endpoint        string
	accessKeyID     string
	accessKeySecret string
	certRegion      string
	doer            provider.HTTPDoer
	// maxPages is the pagination cap; tests shrink it through the field, so
	// they do not mutate shared state. Production clients use the 1000-page
	// default.
	maxPages int
}

func newAliyunClient(accessKeyID, accessKeySecret, certRegion string, doer provider.HTTPDoer) *aliyunClient {
	return &aliyunClient{
		endpoint:        "https://" + endpointForRegion(certRegion) + "/",
		accessKeyID:     accessKeyID,
		accessKeySecret: accessKeySecret,
		certRegion:      certRegion,
		doer:            doer,
		maxPages:        aliyunUserDomainsMaxPagesDefault,
	}
}

func endpointForRegion(region string) string {
	if region == regionInternational {
		return endpointInternational
	}
	return endpointDomestic
}

type domainDetail struct {
	requestID string
	model     *domainDetailModel
}

type domainDetailModel struct {
	serverCertificateStatus string
	domainStatus            string
}

// aliyunAPIError is the classified top-level error response. The remote
// Message and HostId are deliberately not retained so they cannot be
// returned or logged by accident.
type aliyunAPIError struct {
	Code       string
	RequestID  string
	HTTPStatus int
}

func (e *aliyunAPIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("Aliyun CDN request failed: %s (HTTP %d)", provider.SafeCode(e.Code), e.HTTPStatus)
	}
	return fmt.Sprintf("Aliyun CDN request failed with HTTP %d", e.HTTPStatus)
}

var (
	errAliyunUnreadable           = errors.New("Aliyun CDN returned an unreadable response")
	errAliyunResponseTooLarge     = errors.New("Aliyun CDN response exceeded the size limit")
	errAliyunPaginationLimit      = errors.New("Aliyun CDN domain list exceeded the pagination limit")
	errAliyunPageNumberMismatch   = errors.New("Aliyun CDN domain list returned an unexpected page number")
	errAliyunPaginationRepeat     = errors.New("Aliyun CDN domain list returned a page without new domains")
	errAliyunPaginationIncomplete = errors.New("Aliyun CDN domain list ended before the reported total count")
	errAliyunTotalCountInvalid    = errors.New("Aliyun CDN domain list reported an inconsistent total count")
)

func (c *aliyunClient) setCdnDomainSSLCertificate(ctx context.Context, domain, chain, privateKey string) (string, error) {
	raw, err := c.call(ctx, "SetCdnDomainSSLCertificate", map[string]string{
		"DomainName":  domain,
		"CertType":    "upload",
		"SSLProtocol": "on",
		"SSLPub":      chain,
		"SSLPri":      privateKey,
	})
	if err != nil {
		return "", err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return "", nil
	}

	var body struct {
		RequestID string `json:"RequestId"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return "", errAliyunUnreadable
	}
	return provider.SafeRequestID(body.RequestID), nil
}

func (c *aliyunClient) describeCdnDomainDetail(ctx context.Context, domain string) (*domainDetail, error) {
	raw, err := c.call(ctx, "DescribeCdnDomainDetail", map[string]string{
		"DomainName": domain,
	})
	if err != nil {
		return nil, err
	}

	detail := &domainDetail{}
	if len(bytes.TrimSpace(raw)) == 0 {
		return detail, nil
	}

	var body struct {
		RequestID            string `json:"RequestId"`
		GetDomainDetailModel *struct {
			ServerCertificateStatus string `json:"ServerCertificateStatus"`
			DomainStatus            string `json:"DomainStatus"`
		} `json:"GetDomainDetailModel"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, errAliyunUnreadable
	}
	detail.requestID = provider.SafeRequestID(body.RequestID)
	if body.GetDomainDetailModel != nil {
		detail.model = &domainDetailModel{
			serverCertificateStatus: body.GetDomainDetailModel.ServerCertificateStatus,
			domainStatus:            body.GetDomainDetailModel.DomainStatus,
		}
	}
	return detail, nil
}

// userDomains is the collected result of DescribeUserDomains. The domain
// names are used only for matching; they are never logged or returned to the
// user. The list is normalized and de-duplicated once here so callers never
// have to normalize the whole account again for each wildcard entry.
type userDomains struct {
	requestID string
	domains   []string
}

// describeUserDomains lists every CDN domain of the account. It requests
// desensitized entries without a name filter so wildcard expansion sees the
// whole account. Each page is checked for consistency: the page number must
// match the request and the reported total count must be sane. Empty,
// malformed, IP literal and wildcard remote names are skipped without being
// echoed or matched, but they still count toward TotalCount so pagination
// completion and repeated-page detection follow the reported account size.
// A short but non-empty page is still valid and pagination continues with the
// next page; the call fails only when an empty page arrives before TotalCount,
// when a page adds no new entries before TotalCount is reached, or when the
// page cap is reached with entries still missing. Pagination stops at
// TotalCount or the hard page cap that keeps a misbehaving endpoint from
// looping forever.
//
// CheckDomainShow is sent explicitly as false. It lists only normal-status
// (deployable) domains. Passing true would also bring in domains whose status
// is checking, check_failed or configure_failed; those must be fixed in the
// console before a certificate deploy can reach them.
func (c *aliyunClient) describeUserDomains(ctx context.Context) (userDomains, error) {
	var list userDomains
	seen := make(map[string]struct{})
	for page := 1; page <= c.maxPages; page++ {
		if err := ctx.Err(); err != nil {
			return userDomains{}, err
		}

		raw, err := c.call(ctx, "DescribeUserDomains", map[string]string{
			"PageNumber":      strconv.Itoa(page),
			"PageSize":        strconv.Itoa(aliyunUserDomainsPageSize),
			"CheckDomainShow": "false",
		})
		if err != nil {
			return userDomains{}, err
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			return userDomains{}, errAliyunUnreadable
		}

		var body struct {
			RequestID  string `json:"RequestId"`
			PageNumber int    `json:"PageNumber"`
			TotalCount int    `json:"TotalCount"`
			Domains    *struct {
				PageData []struct {
					DomainName string `json:"DomainName"`
				} `json:"PageData"`
			} `json:"Domains"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			return userDomains{}, errAliyunUnreadable
		}
		// A zero PageNumber is tolerated because some responses omit it, but
		// a non-zero value that names another page means the endpoint is not
		// serving the requested page and the list cannot be trusted.
		if body.PageNumber != 0 && body.PageNumber != page {
			return userDomains{}, errAliyunPageNumberMismatch
		}
		if list.requestID == "" {
			list.requestID = provider.SafeRequestID(body.RequestID)
		}

		// TotalCount is the reported size of the account list. A negative
		// value is inconsistent on any page, so it never means an empty
		// account.
		if body.TotalCount < 0 {
			return userDomains{}, errAliyunTotalCountInvalid
		}
		if body.Domains == nil {
			// An account with zero domains may omit the Domains object.
			if page == 1 && body.TotalCount == 0 {
				return list, nil
			}
			return userDomains{}, errAliyunUnreadable
		}
		pageData := body.Domains.PageData
		if len(pageData) == 0 {
			if page == 1 && body.TotalCount == 0 {
				return list, nil
			}
			return userDomains{}, errAliyunPaginationIncomplete
		}
		if body.TotalCount == 0 {
			return userDomains{}, errAliyunTotalCountInvalid
		}

		newEntries := 0
		for _, item := range pageData {
			domain := target.NormalizeDomain(item.DomainName)
			if _, ok := seen[domain]; ok {
				continue
			}
			// The remote name is validated with the same strict hostname
			// rules as the config field. A wildcard, IP literal, non-ASCII
			// or malformed name is never echoed and never matched, but it
			// still occupies an account entry and counts toward TotalCount.
			seen[domain] = struct{}{}
			newEntries++
			if target.ValidateHostname(domain) != nil {
				continue
			}
			list.domains = append(list.domains, domain)
		}
		if len(seen) > body.TotalCount {
			return userDomains{}, errAliyunTotalCountInvalid
		}
		if newEntries == 0 {
			// A non-empty page that adds nothing means the endpoint is
			// repeating the same page; fail instead of looping or
			// returning a list shorter than TotalCount.
			if len(seen) >= body.TotalCount {
				return list, nil
			}
			return userDomains{}, errAliyunPaginationRepeat
		}
		if len(seen) >= body.TotalCount {
			return list, nil
		}
	}
	return userDomains{}, errAliyunPaginationLimit
}

func (c *aliyunClient) call(ctx context.Context, action string, actionParams map[string]string) ([]byte, error) {
	if c.endpoint == "" {
		return nil, errors.New("Aliyun CDN endpoint is not configured")
	}
	if c.doer == nil {
		return nil, errors.New("Aliyun CDN HTTP client is not configured")
	}

	params := make(map[string]string, len(actionParams)+10)
	for key, value := range actionParams {
		if key == "" || value == "" {
			continue
		}
		params[key] = value
	}
	params["Action"] = action
	params["Version"] = aliyunAPIVersion
	params["Format"] = "JSON"
	params["AccessKeyId"] = c.accessKeyID
	params["SignatureMethod"] = "HMAC-SHA1"
	params["SignatureVersion"] = "1.0"
	signatureNonce, err := nonce()
	if err != nil {
		return nil, errors.New("Aliyun CDN request could not be signed")
	}
	params["SignatureNonce"] = signatureNonce
	params["Timestamp"] = time.Now().UTC().Format(aliyunTimestampLayout)
	// CertRegion only selects the endpoint. Aliyun rejects CertRegion on the
	// CDN RPC actions used here, so it must never enter the signed parameter
	// map.
	params["Signature"] = rpcSignature(http.MethodPost, params, c.accessKeySecret)

	form := make(url.Values, len(params))
	for key, value := range params {
		form.Set(key, value)
	}
	body := form.Encode()

	callCtx, cancel := context.WithTimeout(ctx, aliyunAPITimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, c.endpoint, strings.NewReader(body))
	if err != nil {
		return nil, errors.New("Aliyun CDN request could not be created")
	}
	// Keep net/http from replaying a POST on a transport error.
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", aliyunUserAgent)
	req.Header.Set("x-acs-action", action)
	req.Header.Set("x-acs-version", aliyunAPIVersion)

	resp, err := c.doer.Do(req)
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, errors.New("Aliyun CDN returned an empty HTTP response")
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}

	var raw []byte
	if resp.Body != nil {
		raw, err = io.ReadAll(io.LimitReader(resp.Body, aliyunMaxResponseBytes+1))
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, err
			}
			return nil, errors.New("Aliyun CDN response could not be read")
		}
		if len(raw) > aliyunMaxResponseBytes {
			return nil, errAliyunResponseTooLarge
		}
	}

	var envelope struct {
		RequestID string `json:"RequestId"`
		Code      string `json:"Code"`
		// Message and HostId are part of the Aliyun envelope but are never
		// returned or logged; Message may echo request values.
		Message string `json:"Message"`
		HostID  string `json:"HostId"`
	}
	parsed := true
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &envelope); err != nil {
			parsed = false
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || envelope.Code != "" {
		return nil, &aliyunAPIError{
			Code:       envelope.Code,
			RequestID:  provider.SafeRequestID(envelope.RequestID),
			HTTPStatus: resp.StatusCode,
		}
	}
	if !parsed {
		return nil, errAliyunUnreadable
	}
	return raw, nil
}

// nonce returns a 128-bit hex signature nonce. A crypto/rand failure propagates
// so the caller can fail the request instead of falling back to a predictable
// timestamp.
func nonce() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", errors.New("crypto/rand failed")
	}
	return hex.EncodeToString(b), nil
}

// rpcSignature implements Aliyun RPC signature version 1.0:
// StringToSign = POST&%2F&percentEncode(canonicalizedQueryString),
// Signature = Base64(HMAC-SHA1(AccessKeySecret + "&", StringToSign)).
// percentEncode follows RFC 3986, matching the official SDK.
func rpcSignature(method string, params map[string]string, secret string) string {
	keys := make([]string, 0, len(params))
	for key := range params {
		if key == "Signature" {
			continue
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)

	var canonical strings.Builder
	for i, key := range keys {
		if i > 0 {
			canonical.WriteByte('&')
		}
		canonical.WriteString(percentEncode(key))
		canonical.WriteByte('=')
		canonical.WriteString(percentEncode(params[key]))
	}

	stringToSign := method + "&%2F&" + percentEncode(canonical.String())
	mac := hmac.New(sha1.New, []byte(secret+"&"))
	mac.Write([]byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func percentEncode(value string) string {
	encoded := url.QueryEscape(value)
	encoded = strings.ReplaceAll(encoded, "+", "%20")
	encoded = strings.ReplaceAll(encoded, "*", "%2A")
	encoded = strings.ReplaceAll(encoded, "%7E", "~")
	return encoded
}
