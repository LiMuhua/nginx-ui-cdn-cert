package fastly

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/target"
)

const (
	fastlyActivationPageSize    = 100
	fastlyConfigurationPageSize = 100

	// fastlyActivationMaxPagesDefault caps TLS list pagination so a
	// misbehaving endpoint cannot loop forever.
	fastlyActivationMaxPagesDefault = 1000
)

var (
	errFastlyPaginationLimit              = errors.New("Fastly CDN TLS activation list exceeded the pagination limit")
	errFastlyPaginationIncomplete         = errors.New("Fastly CDN TLS activation list ended before all pages were listed")
	errFastlyConfigurationPaginationLimit = fmt.Errorf("Fastly CDN TLS configuration list: %w", errFastlyPaginationLimit)
)

type fastlyClient struct {
	baseURL  string
	apiToken string
	doer     provider.HTTPDoer
	// maxPages is the TLS activation pagination cap; tests shrink it through
	// the field, so they do not mutate shared state.
	maxPages int
}

func newFastlyClient(apiToken string, doer provider.HTTPDoer) *fastlyClient {
	return &fastlyClient{
		baseURL:  fastlyAPIBase,
		apiToken: apiToken,
		doer:     doer,
		maxPages: fastlyActivationMaxPagesDefault,
	}
}

type fastlyResourceRef struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

type fastlyRelationship struct {
	Data fastlyResourceRef `json:"data"`
}

type fastlyActivationResource struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Attributes struct {
		DeletedAt string `json:"deleted_at"`
	} `json:"attributes"`
	Relationships struct {
		TLSCertificate   fastlyRelationship `json:"tls_certificate"`
		TLSConfiguration fastlyRelationship `json:"tls_configuration"`
		TLSDomain        fastlyRelationship `json:"tls_domain"`
	} `json:"relationships"`
}

type fastlyIncludedResource struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Attributes struct {
		SerialNumber string `json:"serial_number"`
		NotAfter     string `json:"not_after"`
	} `json:"attributes"`
}

// listConfigurations verifies the token and returns the visible TLS
// configuration IDs. It paginates GET /tls/configurations with page[number]
// and page[size]=100. Pagination stops when meta.total_pages is reached, when
// a short page arrives without total_pages, or at the client page cap. A
// first-page fixture without meta remains compatible because a short first
// page stops immediately.
func (c *fastlyClient) listConfigurations(ctx context.Context) ([]string, string, error) {
	maxPages := c.maxPages
	if maxPages <= 0 {
		maxPages = fastlyActivationMaxPagesDefault
	}
	var ids []string
	requestID := ""
	for page := 1; page <= maxPages; page++ {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}

		query := url.Values{}
		query.Set("page[number]", strconv.Itoa(page))
		query.Set("page[size]", strconv.Itoa(fastlyConfigurationPageSize))
		raw, callRequestID, err := c.call(ctx, http.MethodGet, "/tls/configurations", query, nil, fastlyOpListConfigurations)
		if err != nil {
			return nil, "", err
		}
		if requestID == "" {
			requestID = callRequestID
		}

		var document struct {
			Data []fastlyResourceRef `json:"data"`
			Meta *struct {
				TotalPages *int `json:"total_pages"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(raw, &document); err != nil {
			return nil, "", provider.ErrUnreadable
		}
		for _, resource := range document.Data {
			if resource.ID != "" {
				ids = append(ids, resource.ID)
			}
		}
		if document.Meta != nil && document.Meta.TotalPages != nil {
			if page >= *document.Meta.TotalPages {
				return ids, requestID, nil
			}
			continue
		}
		if len(document.Data) < fastlyConfigurationPageSize {
			return ids, requestID, nil
		}
	}
	return nil, "", errFastlyConfigurationPaginationLimit
}

// listActivationDomains lists every non-deleted TLS activation visible to the
// token, optionally scoped to one TLS configuration, and returns the unique
// normalized TLS domain IDs. It sends no domain filter so wildcard expansion
// can see every activation in scope. Pagination stops when the reported
// total_pages is reached, when total_pages is absent and an empty page arrives,
// or at the client page cap; an empty page before total_pages fails with an
// incomplete-list sentinel. Remote names are normalized and de-duplicated
// here; the shared expansion helper skips literal wildcard and invalid remote
// names.
func (c *fastlyClient) listActivationDomains(ctx context.Context, configurationID string) ([]string, string, error) {
	maxPages := c.maxPages
	if maxPages <= 0 {
		maxPages = fastlyActivationMaxPagesDefault
	}
	var domains []string
	seen := make(map[string]struct{})
	requestID := ""
	for page := 1; page <= maxPages; page++ {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}

		query := url.Values{}
		query.Set("page[number]", strconv.Itoa(page))
		query.Set("page[size]", strconv.Itoa(fastlyActivationPageSize))
		query.Set("include", "tls_certificate,tls_configuration,tls_domain")
		if configurationID != "" {
			query.Set("filter[tls_configuration.id]", configurationID)
		}
		raw, callRequestID, err := c.call(ctx, http.MethodGet, "/tls/activations", query, nil, fastlyOpListActivationDomains)
		if err != nil {
			return nil, "", err
		}
		if requestID == "" {
			requestID = callRequestID
		}

		var document struct {
			Data []fastlyActivationResource `json:"data"`
			Meta *struct {
				TotalPages *int `json:"total_pages"`
			} `json:"meta"`
		}
		if err := json.Unmarshal(raw, &document); err != nil {
			return nil, "", provider.ErrUnreadable
		}
		totalPages := 0
		hasTotalPages := document.Meta != nil && document.Meta.TotalPages != nil
		if hasTotalPages {
			totalPages = *document.Meta.TotalPages
		}
		if len(document.Data) == 0 {
			if hasTotalPages && page < totalPages {
				return nil, "", errFastlyPaginationIncomplete
			}
			return domains, requestID, nil
		}
		for _, resource := range document.Data {
			if strings.TrimSpace(resource.Attributes.DeletedAt) != "" {
				continue
			}
			domain := target.NormalizeDomain(resource.Relationships.TLSDomain.Data.ID)
			if domain == "" {
				continue
			}
			if _, ok := seen[domain]; ok {
				continue
			}
			seen[domain] = struct{}{}
			domains = append(domains, domain)
		}
		if hasTotalPages && page >= totalPages {
			return domains, requestID, nil
		}
	}
	return nil, "", errFastlyPaginationLimit
}

func (c *fastlyClient) listActivations(ctx context.Context, domain string) ([]fastlyActivation, string, error) {
	query := url.Values{}
	query.Set("filter[tls_domain.id]", domain)
	query.Set("include", "tls_certificate,tls_configuration,tls_domain")
	raw, requestID, err := c.call(ctx, http.MethodGet, "/tls/activations", query, nil, fastlyOpListActivations)
	if err != nil {
		return nil, "", err
	}

	var document struct {
		Data     []fastlyActivationResource `json:"data"`
		Included []fastlyIncludedResource   `json:"included"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		return nil, "", provider.ErrUnreadable
	}

	certificates := make(map[string]fastlyIncludedResource, len(document.Included))
	for _, resource := range document.Included {
		if resource.Type == "tls_certificate" && resource.ID != "" {
			certificates[resource.ID] = resource
		}
	}

	activations := make([]fastlyActivation, 0, len(document.Data))
	for _, resource := range document.Data {
		if !fastlySafeID(resource.ID) {
			return nil, "", provider.ErrUnreadable
		}
		activation := fastlyActivation{
			ID:              resource.ID,
			CertificateID:   resource.Relationships.TLSCertificate.Data.ID,
			ConfigurationID: resource.Relationships.TLSConfiguration.Data.ID,
			DomainID:        resource.Relationships.TLSDomain.Data.ID,
		}
		if certificate, ok := certificates[activation.CertificateID]; ok {
			activation.CertificateSerial = certificate.Attributes.SerialNumber
			activation.CertificateNotAfter = certificate.Attributes.NotAfter
		}
		activations = append(activations, activation)
	}
	return activations, requestID, nil
}

func (c *fastlyClient) createPrivateKey(ctx context.Context, keyPEM, name string) (string, error) {
	payload := map[string]any{
		"data": map[string]any{
			"type": "tls_private_key",
			"attributes": map[string]any{
				"key":  keyPEM,
				"name": name,
			},
		},
	}
	_, requestID, err := c.call(ctx, http.MethodPost, "/tls/private_keys", nil, payload, fastlyOpCreatePrivateKey)
	if err != nil {
		return "", err
	}
	return requestID, nil
}

func (c *fastlyClient) createCertificate(ctx context.Context, chainPEM, name string) (string, []string, string, error) {
	payload := map[string]any{
		"data": map[string]any{
			"type": "tls_certificate",
			"attributes": map[string]any{
				"cert_blob": chainPEM,
				"name":      name,
			},
		},
	}
	raw, requestID, err := c.call(ctx, http.MethodPost, "/tls/certificates", nil, payload, fastlyOpCreateCertificate)
	if err != nil {
		return "", nil, "", err
	}

	var document struct {
		Data *struct {
			ID            string `json:"id"`
			Type          string `json:"type"`
			Relationships struct {
				TLSDomains struct {
					Data []fastlyResourceRef `json:"data"`
				} `json:"tls_domains"`
			} `json:"relationships"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		return "", nil, "", provider.ErrUnreadable
	}
	if document.Data == nil || !fastlySafeID(document.Data.ID) {
		return "", nil, "", provider.ErrUnreadable
	}

	domains := make([]string, 0, len(document.Data.Relationships.TLSDomains.Data))
	for _, resource := range document.Data.Relationships.TLSDomains.Data {
		if resource.ID != "" {
			domains = append(domains, resource.ID)
		}
	}
	return document.Data.ID, domains, requestID, nil
}

func (c *fastlyClient) createActivation(ctx context.Context, domain, certificateID, configurationID string) (string, error) {
	relationships := map[string]any{
		"tls_certificate": map[string]any{
			"data": map[string]string{"type": "tls_certificate", "id": certificateID},
		},
		"tls_domain": map[string]any{
			"data": map[string]string{"type": "tls_domain", "id": domain},
		},
	}
	if configurationID != "" {
		relationships["tls_configuration"] = map[string]any{
			"data": map[string]string{"type": "tls_configuration", "id": configurationID},
		}
	}
	payload := map[string]any{
		"data": map[string]any{
			"type":          "tls_activation",
			"relationships": relationships,
		},
	}
	_, requestID, err := c.call(ctx, http.MethodPost, "/tls/activations", nil, payload, fastlyOpCreateActivation)
	if err != nil {
		return "", err
	}
	return requestID, nil
}

func (c *fastlyClient) updateActivation(ctx context.Context, activationID, certificateID string) (string, error) {
	if !fastlySafeID(activationID) || !fastlySafeID(certificateID) {
		return "", provider.ErrUnreadable
	}
	payload := map[string]any{
		"data": map[string]any{
			"type": "tls_activation",
			"id":   activationID,
			"relationships": map[string]any{
				"tls_certificate": map[string]any{
					"data": map[string]string{"type": "tls_certificate", "id": certificateID},
				},
			},
		},
	}
	path := "/tls/activations/" + url.PathEscape(activationID)
	_, requestID, err := c.call(ctx, http.MethodPatch, path, nil, payload, fastlyOpUpdateActivation)
	if err != nil {
		return "", err
	}
	return requestID, nil
}

// call sends one JSON:API request with the Fastly-Key header. Remote error
// text is inspected only for classification flags and is discarded.
func (c *fastlyClient) call(ctx context.Context, method, path string, query url.Values, payload any, operation fastlyOperation) ([]byte, string, error) {
	if c.baseURL == "" {
		return nil, "", errors.New("Fastly CDN endpoint is not configured")
	}
	if c.doer == nil {
		return nil, "", errors.New("Fastly CDN HTTP client is not configured")
	}
	if c.apiToken == "" {
		return nil, "", errors.New("Fastly CDN API token is not configured")
	}

	var bodyReader io.Reader
	if payload != nil {
		body, err := json.Marshal(payload)
		if err != nil {
			return nil, "", errors.New("Fastly CDN request could not be encoded")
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
		return nil, "", errors.New("Fastly CDN request could not be created")
	}
	req.GetBody = nil
	req.Host = fastlyEndpointHost
	req.Header.Set("Fastly-Key", c.apiToken)
	req.Header.Set("Content-Type", fastlyMediaType)
	req.Header.Set("Accept", fastlyMediaType)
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
			requestID = fastlyResponseRequestID(resp.Header)
		}
	}

	if status < 200 || status >= 300 {
		configurationRelated := false
		domainRelated := false
		var envelope struct {
			Errors []struct {
				Title  string `json:"title"`
				Detail string `json:"detail"`
			} `json:"errors"`
		}
		if len(bytes.TrimSpace(raw)) > 0 && json.Unmarshal(raw, &envelope) == nil {
			for _, remoteError := range envelope.Errors {
				text := strings.ToLower(remoteError.Title + " " + remoteError.Detail)
				if strings.Contains(text, "configuration") {
					configurationRelated = true
				}
				if provider.ContainsAny(text, "domain", "activation", "hostname") {
					domainRelated = true
				}
			}
		}
		return nil, "", &fastlyAPIError{
			Operation:            operation,
			HTTPStatus:           status,
			RequestID:            requestID,
			ConfigurationRelated: configurationRelated,
			DomainRelated:        domainRelated,
		}
	}
	return raw, requestID, nil
}

func fastlyResponseRequestID(header http.Header) string {
	for _, name := range []string{"Fastly-Request-Id", "X-Request-Id"} {
		if value := provider.SafeRequestID(header.Get(name)); value != "" {
			return value
		}
	}
	return ""
}
