package baidu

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
	"strings"
	"time"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/target"
)

const (
	baiduDomainListPath      = "/v2/user/domains"
	baiduDomainStatusRunning = "RUNNING"
)

type baiduClient struct {
	endpoint        string
	accessKeyID     string
	secretAccessKey string
	doer            provider.HTTPDoer
	now             func() time.Time
}

func newBaiduClient(accessKeyID, secretAccessKey string, doer provider.HTTPDoer) *baiduClient {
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

// listRunningDomains returns the account's RUNNING CDN domains in response
// order, normalized. The endpoint has no pagination. Non-RUNNING domains, such
// as stopped or operating domains, are omitted so wildcard expansion never
// targets them; provider.ExpandWildcardDomains skips empty, malformed, IP
// literal and wildcard names. A missing or unreadable domains list is an
// invalid response rather than an empty account.
func (c *baiduClient) listRunningDomains(ctx context.Context) ([]string, error) {
	raw, requestID, err := c.callWithQuery(ctx, http.MethodGet, baiduDomainListPath,
		url.Values{"status": {baiduDomainStatusRunning}}, nil)
	if err != nil {
		return nil, err
	}

	var body struct {
		Domains *[]struct {
			Domain string `json:"domain"`
			Status string `json:"status"`
		} `json:"domains"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, provider.ErrUnreadable
	}
	if body.Domains == nil {
		return nil, provider.ErrUnreadable
	}
	domains := make([]string, 0, len(*body.Domains))
	for _, item := range *body.Domains {
		if item.Status != baiduDomainStatusRunning {
			continue
		}
		domains = append(domains, target.NormalizeDomain(item.Domain))
	}
	// The request id and domain count are safe to log; the domain names never
	// are.
	sdk.Infof("baidu domain list provider=%s domains=%d request_id=%s", Kind, len(domains), requestID)
	return domains, nil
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
		return nil, provider.ErrUnreadable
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
	return c.callWithQuery(ctx, method, path, nil, payload)
}

// callWithQuery is call with an optional URL query. The query is encoded with
// baiduEncode, sorted and joined into the canonical query line that is both
// signed and sent on the wire, so the authenticated bytes and wire bytes are
// always identical.
func (c *baiduClient) callWithQuery(ctx context.Context, method, path string, query url.Values, payload any) ([]byte, string, error) {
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
	canonicalQuery := baiduCanonicalQuery(query)
	authorization := baiduAuthorizationWithQuery(c.accessKeyID, c.secretAccessKey, timestamp, method, path, canonicalQuery)

	callCtx, cancel := context.WithTimeout(ctx, provider.APITimeout)
	defer cancel()

	requestURL := c.endpoint + path
	if canonicalQuery != "" {
		requestURL += "?" + canonicalQuery
	}
	req, err := http.NewRequestWithContext(callCtx, method, requestURL, bodyReader)
	if err != nil {
		return nil, "", errors.New("Baidu AI Cloud CDN request could not be created")
	}
	// Keep net/http from replaying the signed body on a transport error.
	req.GetBody = nil
	req.Host = baiduEndpointHost
	req.Header.Set("Content-Type", baiduContentType)
	req.Header.Set("X-Bce-Date", timestamp)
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
		requestID = provider.SafeRequestID(resp.Header.Get("X-Bce-Request-Id"))
	}
	if requestID == "" {
		requestID = provider.SafeRequestID(envelope.RequestID)
	}

	if status < 200 || status >= 300 || envelope.Code != "" {
		return nil, "", &baiduAPIError{
			Code:       envelope.Code,
			RequestID:  requestID,
			HTTPStatus: status,
		}
	}
	if !parsed {
		return nil, "", provider.ErrUnreadable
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

// baiduCanonicalQuery encodes every query key and value with baiduEncode,
// sorts the encoded "key=value" pairs and joins them with "&", matching the
// official BCE signer.
func baiduCanonicalQuery(query url.Values) string {
	if len(query) == 0 {
		return ""
	}
	pairs := make([]string, 0, len(query))
	for key, values := range query {
		encodedKey := baiduEncode(key)
		if len(values) == 0 {
			pairs = append(pairs, encodedKey+"=")
			continue
		}
		for _, value := range values {
			pairs = append(pairs, encodedKey+"="+baiduEncode(value))
		}
	}
	sort.Strings(pairs)
	return strings.Join(pairs, "&")
}

func baiduCanonicalRequest(method, path, timestamp string) string {
	return baiduCanonicalRequestWithQuery(method, path, "", timestamp)
}

func baiduCanonicalRequestWithQuery(method, path, query, timestamp string) string {
	return method + "\n" + path + "\n" + query + "\n" + baiduCanonicalHeaders(timestamp)
}

func baiduAuthorization(accessKeyID, secretAccessKey, timestamp, method, path string) string {
	return baiduAuthorizationWithQuery(accessKeyID, secretAccessKey, timestamp, method, path, "")
}

func baiduAuthorizationWithQuery(accessKeyID, secretAccessKey, timestamp, method, path, query string) string {
	// The official BCE signer hex-encodes the first HMAC and uses that
	// lowercase hex string as the key of the second HMAC.
	signingKey := hex.EncodeToString(provider.HMACSHA256([]byte(secretAccessKey),
		[]byte(baiduAuthVersion+"/"+accessKeyID+"/"+timestamp+"/"+baiduAuthExpiry)))
	canonicalRequest := baiduCanonicalRequestWithQuery(method, path, query, timestamp)
	signature := hex.EncodeToString(provider.HMACSHA256([]byte(signingKey), []byte(canonicalRequest)))
	return baiduAuthVersion + "/" + accessKeyID + "/" + timestamp + "/" + baiduAuthExpiry +
		"/" + baiduSignedHeaders + "/" + signature
}

// baiduCertName derives a deterministic, length-limited certificate name
// from the leaf so a retry replaces the same certificate entry.
func baiduCertName(leaf string) string {
	return "nginx-ui-" + provider.HexSHA256([]byte(leaf))[:24]
}
