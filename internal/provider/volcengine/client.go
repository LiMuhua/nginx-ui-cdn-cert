package volcengine

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/target"
)

const (
	volcengineListDomainsPageSize = 100

	// volcengineListDomainsMaxPagesDefault caps ListCdnDomains pagination so
	// a misbehaving endpoint cannot loop forever.
	volcengineListDomainsMaxPagesDefault = 1000
)

var (
	errVolcengineUnreadable           = errors.New("Volcengine CDN returned an unreadable response")
	errVolcengineResponseTooLarge     = errors.New("Volcengine CDN response exceeded the size limit")
	errVolcenginePaginationLimit      = errors.New("Volcengine CDN domain list exceeded the pagination limit")
	errVolcenginePageNumberMismatch   = errors.New("Volcengine CDN domain list returned an unexpected page number")
	errVolcenginePageSizeMismatch     = errors.New("Volcengine CDN domain list returned an unexpected page size")
	errVolcenginePaginationRepeat     = errors.New("Volcengine CDN domain list returned a page without new domains")
	errVolcenginePaginationIncomplete = errors.New("Volcengine CDN domain list ended before the reported total count")
	errVolcengineTotalCountInvalid    = errors.New("Volcengine CDN domain list reported an inconsistent total count")
)

type volcengineClient struct {
	endpoint        string
	accessKeyID     string
	secretAccessKey string
	doer            provider.HTTPDoer
	now             func() time.Time
	// maxPages is the ListCdnDomains pagination cap; tests shrink it through
	// the field, so they do not mutate shared state. Production clients use
	// the 1000-page default.
	maxPages int
}

func newVolcengineClient(accessKeyID, secretAccessKey string, doer provider.HTTPDoer) *volcengineClient {
	return &volcengineClient{
		endpoint:        volcengineEndpoint,
		accessKeyID:     accessKeyID,
		secretAccessKey: secretAccessKey,
		doer:            doer,
		now:             time.Now,
		maxPages:        volcengineListDomainsMaxPagesDefault,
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
		return "", "", provider.ErrUnreadable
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
		return volcengineBatchOutcome{}, provider.ErrUnreadable
	}

	outcome := volcengineBatchOutcome{requestID: requestID, failureIndex: -1}
	for j, item := range response.Result.DeployResult {
		if strings.EqualFold(strings.TrimSpace(item.Status), "success") {
			continue
		}
		index := j
		if item.Domain != "" {
			for k, domain := range domains {
				if target.NormalizeDomain(item.Domain) == domain {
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
		return nil, provider.ErrUnreadable
	}

	detail := &volcengineDomainDetail{requestID: requestID}
	if response.Result.Total < 1 {
		return detail, nil
	}
	for _, item := range response.Result.Data {
		if target.NormalizeDomain(item.Domain) == domain {
			detail.found = true
			break
		}
	}
	return detail, nil
}

// volcengineListAllDomainsRequest lists account domains without a name or
// status filter so wildcard expansion sees the whole account and filters local
// status itself. PageSize must not exceed the API maximum of 100.
type volcengineListAllDomainsRequest struct {
	PageNum  int `json:"PageNum"`
	PageSize int `json:"PageSize"`
}

// volcengineDomainList is the collected result of ListCdnDomains. Only online
// domains are retained for wildcard matching; domains in other statuses are
// skipped until fixed in the Volcengine CDN console. Domain names are used
// only for matching and are never logged or returned to the user.
type volcengineDomainList struct {
	requestID string
	domains   []string
}

// listAllDomains lists every CDN domain of the account with PageNum/PageSize
// pagination. Each page is checked for consistency: a present PageNum must
// match the requested page, a present PageSize must match the requested size,
// Total must be present, non-negative, stay the same across pages, and never
// contradict the returned entries. Empty, malformed, IP literal and wildcard
// remote names are skipped without being echoed or matched, but they still
// count toward Total so pagination completion and repeated-page detection
// follow the reported account size. A short but non-empty page is valid and
// pagination continues; the call fails when an empty page arrives before
// Total, when a page adds no new entries before Total is reached, or when the
// page cap is reached with entries still missing. Pagination stops at Total or
// the hard page cap that keeps a misbehaving endpoint from looping forever.
//
// Only domains whose Status equals "online" (case-insensitive) participate in
// matching. Other statuses are kept out of the match list and must be fixed in
// the console first.
func (c *volcengineClient) listAllDomains(ctx context.Context) (volcengineDomainList, error) {
	var list volcengineDomainList
	seen := make(map[string]struct{})
	reportedTotal := -1
	maxPages := c.maxPages
	if maxPages <= 0 {
		maxPages = volcengineListDomainsMaxPagesDefault
	}
	for page := 1; page <= maxPages; page++ {
		if err := ctx.Err(); err != nil {
			return volcengineDomainList{}, err
		}

		raw, requestID, err := c.call(ctx, "ListCdnDomains", volcengineListAllDomainsRequest{
			PageNum:  page,
			PageSize: volcengineListDomainsPageSize,
		})
		if err != nil {
			return volcengineDomainList{}, mapVolcengineListClientError(err)
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			return volcengineDomainList{}, errVolcengineUnreadable
		}

		var body struct {
			Result *struct {
				PageNum  *int `json:"PageNum"`
				PageSize *int `json:"PageSize"`
				Total    *int `json:"Total"`
				Data     *[]struct {
					Domain string `json:"Domain"`
					Status string `json:"Status"`
				} `json:"Data"`
			} `json:"Result"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			return volcengineDomainList{}, errVolcengineUnreadable
		}
		if body.Result == nil {
			return volcengineDomainList{}, errVolcengineUnreadable
		}
		if body.Result.PageNum != nil && *body.Result.PageNum != page {
			return volcengineDomainList{}, errVolcenginePageNumberMismatch
		}
		if body.Result.PageSize != nil && *body.Result.PageSize != volcengineListDomainsPageSize {
			return volcengineDomainList{}, errVolcenginePageSizeMismatch
		}
		if list.requestID == "" {
			list.requestID = requestID
		}

		if body.Result.Total == nil || *body.Result.Total < 0 {
			return volcengineDomainList{}, errVolcengineTotalCountInvalid
		}
		total := *body.Result.Total
		if reportedTotal < 0 {
			reportedTotal = total
		} else if total != reportedTotal {
			return volcengineDomainList{}, errVolcengineTotalCountInvalid
		}

		if body.Result.Data == nil {
			// An account with zero domains may omit or null the Data field.
			if page == 1 && total == 0 {
				return list, nil
			}
			return volcengineDomainList{}, errVolcengineUnreadable
		}
		items := *body.Result.Data
		if len(items) == 0 {
			if page == 1 && total == 0 {
				return list, nil
			}
			return volcengineDomainList{}, errVolcenginePaginationIncomplete
		}
		if total == 0 {
			return volcengineDomainList{}, errVolcengineTotalCountInvalid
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
			// still occupies an account entry and counts toward Total.
			seen[domain] = struct{}{}
			newDomains++
			if target.ValidateHostname(domain) != nil {
				continue
			}
			if strings.EqualFold(item.Status, "online") {
				list.domains = append(list.domains, domain)
			}
		}
		if len(seen) > reportedTotal {
			return volcengineDomainList{}, errVolcengineTotalCountInvalid
		}
		if newDomains == 0 {
			// A non-empty page that adds nothing means the endpoint is
			// repeating the same page; fail instead of looping or returning a
			// list shorter than Total.
			if len(seen) >= reportedTotal {
				return list, nil
			}
			return volcengineDomainList{}, errVolcenginePaginationRepeat
		}
		if len(seen) >= reportedTotal {
			return list, nil
		}
	}
	return volcengineDomainList{}, errVolcenginePaginationLimit
}

// mapVolcengineListClientError maps transport-level response sentinels to the
// domain-list sentinels so list failures get explicit messages instead of
// generic request errors.
func mapVolcengineListClientError(err error) error {
	switch {
	case errors.Is(err, provider.ErrResponseTooLarge):
		return errVolcengineResponseTooLarge
	case errors.Is(err, provider.ErrUnreadable):
		return errVolcengineUnreadable
	default:
		return err
	}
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

	callCtx, cancel := context.WithTimeout(ctx, provider.APITimeout)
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
	req.Header.Set("X-Content-Sha256", provider.HexSHA256(body))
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

	requestID := provider.SafeRequestID(envelope.ResponseMetadata.RequestID)
	if status < 200 || status >= 300 || envelope.ResponseMetadata.Error != nil {
		code := ""
		duplicateID := ""
		if envelope.ResponseMetadata.Error != nil {
			code = envelope.ResponseMetadata.Error.Code
			if strings.EqualFold(code, volcengineDuplicateCert) {
				// The message is consulted only here, and only to recover the
				// existing certificate id. It is never retained.
				duplicateID = volcengineDuplicateCertID(provider.JSONScalarText(envelope.ResponseMetadata.Error.Message))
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
		return nil, "", provider.ErrUnreadable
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
	hashedPayload := provider.HexSHA256(payload)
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
		provider.HexSHA256([]byte(canonicalRequest))

	kDate := provider.HMACSHA256([]byte(secretAccessKey), []byte(date))
	kRegion := provider.HMACSHA256(kDate, []byte(volcengineRegion))
	kService := provider.HMACSHA256(kRegion, []byte(volcengineService))
	kSigning := provider.HMACSHA256(kService, []byte(volcengineRequestType))
	signature := hex.EncodeToString(provider.HMACSHA256(kSigning, []byte(stringToSign)))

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
