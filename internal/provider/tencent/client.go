package tencent

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
	"github.com/limuhua/aliyun-cdn-cert/internal/target"
)

type tencentDomainDetail struct {
	requestID string
	domains   []tencentDomain
}

type tencentDomain struct {
	domain string
	https  json.RawMessage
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
}

func newTencentClient(secretID, secretKey string, doer provider.HTTPDoer) *tencentClient {
	return &tencentClient{
		endpoint:  tencentEndpoint,
		secretID:  secretID,
		secretKey: secretKey,
		doer:      doer,
		now:       time.Now,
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

type tencentUpdateDomainConfigRequest struct {
	Domain string                     `json:"Domain"`
	HTTPS  map[string]json.RawMessage `json:"Https"`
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
				Domain string          `json:"Domain"`
				Https  json.RawMessage `json:"Https"`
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
			domain: domainValue.Domain,
			https:  domainValue.Https,
		})
	}
	return detail, nil
}

func (c *tencentClient) updateDomainConfig(ctx context.Context, domain string, https map[string]json.RawMessage) (string, error) {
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

// tencentHTTPSForUpdate keeps every existing Https attribute, forces the
// switch on, and replaces CertInfo with only the upload fields. Response-only
// fields must not be sent back in UpdateDomainConfig.
func tencentHTTPSForUpdate(raw json.RawMessage, chain, privateKey string) (map[string]json.RawMessage, error) {
	https := map[string]json.RawMessage{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &https); err != nil {
			return nil, provider.ErrUnreadable
		}
	}
	if https == nil {
		https = map[string]json.RawMessage{}
	}

	switchOn, err := json.Marshal("on")
	if err != nil {
		return nil, err
	}
	https["Switch"] = switchOn
	delete(https, "SslStatus")
	delete(https, "CertId")

	// ClientCertInfo carries response-only metadata. Strip it before echoing
	// the block back; the remaining client certificate fields are preserved.
	if rawInfo, ok := https["ClientCertInfo"]; ok {
		var info map[string]json.RawMessage
		if err := json.Unmarshal(rawInfo, &info); err == nil {
			if info != nil {
				for _, key := range []string{"ExpireTime", "DeployTime", "Message", "From"} {
					delete(info, key)
				}
				encoded, err := json.Marshal(info)
				if err != nil {
					return nil, err
				}
				https["ClientCertInfo"] = encoded
			}
		} else {
			// An unreadable shape cannot be safely echoed.
			delete(https, "ClientCertInfo")
		}
	}

	certInfo, err := json.Marshal(struct {
		Certificate string `json:"Certificate"`
		PrivateKey  string `json:"PrivateKey"`
	}{Certificate: chain, PrivateKey: privateKey})
	if err != nil {
		return nil, err
	}
	https["CertInfo"] = certInfo
	return https, nil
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
