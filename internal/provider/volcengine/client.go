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

	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
	"github.com/limuhua/aliyun-cdn-cert/internal/target"
)

type volcengineClient struct {
	endpoint        string
	accessKeyID     string
	secretAccessKey string
	doer            provider.HTTPDoer
	now             func() time.Time
}

func newVolcengineClient(accessKeyID, secretAccessKey string, doer provider.HTTPDoer) *volcengineClient {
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
