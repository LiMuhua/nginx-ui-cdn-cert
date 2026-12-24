package bunny

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/target"
)

type bunnyClient struct {
	endpoint     string
	endpointHost string
	apiKey       string
	doer         provider.HTTPDoer
}

func newBunnyClient(apiKey string, doer provider.HTTPDoer) *bunnyClient {
	return &bunnyClient{
		endpoint:     bunnyEndpoint,
		endpointHost: bunnyEndpointHost,
		apiKey:       apiKey,
		doer:         doer,
	}
}

type bunnyAddCertificateRequest struct {
	Hostname       string `json:"Hostname"`
	Certificate    string `json:"Certificate"`
	CertificateKey string `json:"CertificateKey"`
}

// getPullZone is the dry-run read and the push refresh. It requests the plain
// pull-zone response and reads certificate presence from each hostname's
// HasCertificate flag, so certificate material and keys are never downloaded.
func (c *bunnyClient) getPullZone(ctx context.Context, pullZoneID string) (*bunnyPullZone, error) {
	path := "/pullzone/" + url.PathEscape(pullZoneID)
	raw, requestID, err := c.call(ctx, http.MethodGet, path, nil, false)
	if err != nil {
		return nil, err
	}

	var body struct {
		Hostnames []struct {
			Value             string `json:"Value"`
			HasCertificate    bool   `json:"HasCertificate"`
			IsSystemHostname  bool   `json:"IsSystemHostname"`
			IsManagedHostname bool   `json:"IsManagedHostname"`
		} `json:"Hostnames"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, provider.ErrUnreadable
	}

	zone := &bunnyPullZone{
		requestID: requestID,
		hostnames: map[string]bool{},
	}
	seenMatchable := make(map[string]struct{}, len(body.Hostnames))
	for _, hostname := range body.Hostnames {
		value := target.NormalizeDomain(hostname.Value)
		if value == "" {
			continue
		}
		zone.hostnames[value] = hostname.HasCertificate
		if hostname.IsSystemHostname || hostname.IsManagedHostname {
			continue
		}
		if target.ValidateHostname(value) != nil {
			continue
		}
		if _, ok := seenMatchable[value]; ok {
			continue
		}
		seenMatchable[value] = struct{}{}
		zone.matchable = append(zone.matchable, value)
	}
	return zone, nil
}

func (c *bunnyClient) addCertificate(ctx context.Context, pullZoneID, domain, certificate, certificateKey string) (string, error) {
	path := "/pullzone/" + url.PathEscape(pullZoneID) + "/addCertificate"
	payload := bunnyAddCertificateRequest{
		Hostname:       domain,
		Certificate:    certificate,
		CertificateKey: certificateKey,
	}
	_, requestID, err := c.call(ctx, http.MethodPost, path, payload, true)
	if err != nil {
		return "", err
	}
	return requestID, nil
}

// call sends one JSON request with the AccessKey header. A non-2xx response is
// classified from ErrorKey, Field and Message; the remote text is never
// returned or logged.
func (c *bunnyClient) call(ctx context.Context, method, path string, payload any, hostnameOperation bool) ([]byte, string, error) {
	if c.endpoint == "" {
		return nil, "", errors.New("Bunny CDN endpoint is not configured")
	}
	if c.doer == nil {
		return nil, "", errors.New("Bunny CDN HTTP client is not configured")
	}
	if c.apiKey == "" {
		return nil, "", errors.New("Bunny CDN credentials are not configured")
	}

	var bodyReader io.Reader
	if payload != nil {
		body, err := json.Marshal(payload)
		if err != nil {
			return nil, "", errors.New("Bunny CDN request could not be encoded")
		}
		bodyReader = bytes.NewReader(body)
	}

	callCtx, cancel := context.WithTimeout(ctx, provider.APITimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(callCtx, method, c.endpoint+path, bodyReader)
	if err != nil {
		return nil, "", errors.New("Bunny CDN request could not be created")
	}
	// Keep net/http from replaying the request body on a transport error.
	req.GetBody = nil
	req.Host = c.endpointHost
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("AccessKey", c.apiKey)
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
	requestID := ""
	if resp != nil {
		status = resp.StatusCode
		if resp.Header != nil {
			requestID = bunnyResponseRequestID(resp.Header)
		}
	}

	if status < 200 || status >= 300 {
		var envelope struct {
			ErrorKey string          `json:"ErrorKey"`
			Message  json.RawMessage `json:"Message"`
			Field    json.RawMessage `json:"Field"`
		}
		message := ""
		field := ""
		if len(bytes.TrimSpace(raw)) > 0 && json.Unmarshal(raw, &envelope) == nil {
			message = provider.JSONScalarText(envelope.Message)
			field = provider.JSONScalarText(envelope.Field)
		}
		hostnameRelated := bunnyHostnameRelated(envelope.ErrorKey, message, field)
		return nil, "", &bunnyAPIError{
			Code:              envelope.ErrorKey,
			RequestID:         requestID,
			HTTPStatus:        status,
			HostnameRelated:   hostnameRelated,
			HostnameOperation: hostnameOperation,
		}
	}
	return raw, requestID, nil
}

func bunnyResponseRequestID(header http.Header) string {
	for _, name := range []string{"X-Bunny-Request-Id", "X-Request-Id"} {
		if value := provider.SafeRequestID(header.Get(name)); value != "" {
			return value
		}
	}
	return ""
}
