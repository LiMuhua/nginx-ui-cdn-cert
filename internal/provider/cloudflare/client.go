package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
)

type cloudflareClient struct {
	baseURL  string
	apiToken string
	doer     provider.HTTPDoer
}

func newCloudflareClient(apiToken string, doer provider.HTTPDoer) *cloudflareClient {
	return &cloudflareClient{
		baseURL:  cloudflareAPIBase,
		apiToken: apiToken,
		doer:     doer,
	}
}

type cloudflareCallResult struct {
	result     json.RawMessage
	requestID  string
	totalPages int
}

// call sends a JSON request and validates the Cloudflare envelope. A false
// success flag is an error even on HTTP 200.
func (c *cloudflareClient) call(ctx context.Context, method, path string, query url.Values, payload any) (*cloudflareCallResult, error) {
	if c.baseURL == "" {
		return nil, errors.New("Cloudflare CDN endpoint is not configured")
	}
	if c.doer == nil {
		return nil, errors.New("Cloudflare CDN HTTP client is not configured")
	}
	if c.apiToken == "" {
		return nil, errors.New("Cloudflare CDN API token is not configured")
	}

	var body []byte
	var bodyReader io.Reader
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			return nil, errors.New("Cloudflare CDN request could not be encoded")
		}
		bodyReader = bytes.NewReader(body)
	}

	requestURL := c.baseURL + path
	if len(query) > 0 {
		requestURL += "?" + query.Encode()
	}

	callCtx, cancel := context.WithTimeout(ctx, provider.APITimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(callCtx, method, requestURL, bodyReader)
	if err != nil {
		return nil, errors.New("Cloudflare CDN request could not be created")
	}
	req.GetBody = nil
	req.Host = cloudflareEndpointHost
	req.Header.Set("Authorization", "Bearer "+c.apiToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", provider.UserAgent)

	resp, err := c.doer.Do(req)
	if err != nil {
		return nil, err
	}
	raw, err := provider.ReadAPIResponse(resp)
	if err != nil {
		return nil, err
	}

	status := 0
	if resp != nil {
		status = resp.StatusCode
	}
	requestID := ""
	if resp != nil && resp.Header != nil {
		requestID = provider.SafeRequestID(resp.Header.Get("CF-Ray"))
	}

	var envelope struct {
		Success bool `json:"success"`
		Errors  []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
		Result     json.RawMessage `json:"result"`
		ResultInfo struct {
			TotalPages int `json:"total_pages"`
		} `json:"result_info"`
	}
	parsed := true
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &envelope); err != nil {
			parsed = false
		}
	} else {
		parsed = false
	}

	if status < 200 || status >= 300 || !envelope.Success {
		codes := make([]string, 0, len(envelope.Errors))
		zoneRelated := false
		for _, remoteError := range envelope.Errors {
			if remoteError.Code != 0 {
				codes = append(codes, strconv.Itoa(remoteError.Code))
			}
			if strings.Contains(strings.ToLower(remoteError.Message), "zone") {
				zoneRelated = true
			}
		}
		// A non-2xx response with an unparseable body is still classified by
		// status; a 2xx response with unparseable JSON is unreadable.
		if status >= 200 && status < 300 && !parsed {
			return nil, provider.ErrUnreadable
		}
		return nil, &cloudflareAPIError{
			Codes:       codes,
			ZoneRelated: zoneRelated,
			RequestID:   requestID,
			HTTPStatus:  status,
		}
	}
	if !parsed {
		return nil, provider.ErrUnreadable
	}
	return &cloudflareCallResult{
		result:     envelope.Result,
		requestID:  requestID,
		totalPages: envelope.ResultInfo.TotalPages,
	}, nil
}

func (c *cloudflareClient) listCustomCertificates(ctx context.Context, zoneID string) ([]cloudflareCertificate, string, error) {
	path := "/zones/" + url.PathEscape(zoneID) + "/custom_certificates"
	var certs []cloudflareCertificate
	requestID := ""
	for page := 1; ; page++ {
		if ctx.Err() != nil {
			return nil, "", provider.ErrDeployCanceled
		}
		if page > cloudflareMaxCertPages {
			return nil, "", errors.New("Cloudflare CDN has too many custom certificates to scan safely")
		}
		query := url.Values{}
		query.Set("per_page", strconv.Itoa(cloudflareCertPageSize))
		query.Set("page", strconv.Itoa(page))
		callResult, err := c.call(ctx, http.MethodGet, path, query, nil)
		if err != nil {
			return nil, "", err
		}
		if requestID == "" {
			requestID = callResult.requestID
		}

		var pageCerts []cloudflareCertificate
		if len(callResult.result) > 0 && string(callResult.result) != "null" {
			if err := json.Unmarshal(callResult.result, &pageCerts); err != nil {
				return nil, "", provider.ErrUnreadable
			}
		}
		certs = append(certs, pageCerts...)
		if callResult.totalPages <= 0 || page >= callResult.totalPages {
			break
		}
	}
	return certs, requestID, nil
}

type cloudflarePatchCertificateRequest struct {
	Certificate  string `json:"certificate"`
	PrivateKey   string `json:"private_key"`
	BundleMethod string `json:"bundle_method"`
}

type cloudflareCreateCertificateRequest struct {
	Certificate string `json:"certificate"`
	PrivateKey  string `json:"private_key"`
	Type        string `json:"type"`
}

func (c *cloudflareClient) patchCustomCertificate(ctx context.Context, zoneID, certificateID, leaf, privateKey string) (string, error) {
	if !cloudflareSafeID(certificateID) {
		return "", errors.New("Cloudflare CDN returned an invalid custom certificate id")
	}
	path := "/zones/" + url.PathEscape(zoneID) + "/custom_certificates/" + url.PathEscape(certificateID)
	payload := cloudflarePatchCertificateRequest{
		Certificate:  leaf,
		PrivateKey:   privateKey,
		BundleMethod: "ubiquitous",
	}
	callResult, err := c.call(ctx, http.MethodPatch, path, nil, payload)
	if err != nil {
		return "", err
	}
	return callResult.requestID, nil
}

func (c *cloudflareClient) createCustomCertificate(ctx context.Context, zoneID, leaf, privateKey string) (string, error) {
	path := "/zones/" + url.PathEscape(zoneID) + "/custom_certificates"
	payload := cloudflareCreateCertificateRequest{
		Certificate: leaf,
		PrivateKey:  privateKey,
		Type:        "sni_custom",
	}
	callResult, err := c.call(ctx, http.MethodPost, path, nil, payload)
	if err != nil {
		return "", err
	}
	return callResult.requestID, nil
}

// cloudflareSafeID accepts the identifier shape Cloudflare uses before it is
// interpolated into a request path.
func cloudflareSafeID(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}
