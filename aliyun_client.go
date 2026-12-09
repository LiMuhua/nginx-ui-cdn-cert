package main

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
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	aliyunAPIVersion       = "2018-05-10"
	aliyunAPITimeout       = 30 * time.Second
	aliyunMaxResponseBytes = 4 << 20
	aliyunUserAgent        = "nginx-ui-cdn-cert/2.1.0"
	aliyunTimestampLayout  = "2006-01-02T15:04:05Z"
	aliyunConnectTimeout   = 10 * time.Second
	aliyunIdleConnTimeout  = 90 * time.Second
	aliyunIdleConnsPerHost = 2
	aliyunTotalIdleConns   = 4
)

// httpDoer is the seam tests use to exercise the RPC client without a
// network or the Alibaba Cloud SDK.
type httpDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

func newHTTPDoer() httpDoer {
	dialer := &net.Dialer{Timeout: aliyunConnectTimeout, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		MaxIdleConns:          aliyunTotalIdleConns,
		MaxIdleConnsPerHost:   aliyunIdleConnsPerHost,
		IdleConnTimeout:       aliyunIdleConnTimeout,
		TLSHandshakeTimeout:   aliyunConnectTimeout,
		ResponseHeaderTimeout: aliyunAPITimeout,
		ExpectContinueTimeout: time.Second,
	}
	return &http.Client{
		Transport: transport,
		// A redirect could move the signed form, including the private key,
		// to another host. Treat 3xx as a failed RPC instead of following it.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// aliyunClient is a minimal RPC client for the two Aliyun CDN actions the
// plugin uses. It signs every request with RPC signature version 1.0 and
// sends all parameters in the form body, never the URL query.
type aliyunClient struct {
	endpoint        string
	accessKeyID     string
	accessKeySecret string
	certRegion      string
	doer            httpDoer
}

func newAliyunClient(accessKeyID, accessKeySecret, certRegion string, doer httpDoer) *aliyunClient {
	return &aliyunClient{
		endpoint:        "https://" + endpointForRegion(certRegion) + "/",
		accessKeyID:     accessKeyID,
		accessKeySecret: accessKeySecret,
		certRegion:      certRegion,
		doer:            doer,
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
		return fmt.Sprintf("Aliyun CDN request failed: %s (HTTP %d)", safeCode(e.Code), e.HTTPStatus)
	}
	return fmt.Sprintf("Aliyun CDN request failed with HTTP %d", e.HTTPStatus)
}

var (
	errAliyunUnreadable       = errors.New("Aliyun CDN returned an unreadable response")
	errAliyunResponseTooLarge = errors.New("Aliyun CDN response exceeded the size limit")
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
	return safeRequestID(body.RequestID), nil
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
	detail.requestID = safeRequestID(body.RequestID)
	if body.GetDomainDetailModel != nil {
		detail.model = &domainDetailModel{
			serverCertificateStatus: body.GetDomainDetailModel.ServerCertificateStatus,
			domainStatus:            body.GetDomainDetailModel.DomainStatus,
		}
	}
	return detail, nil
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
			RequestID:  safeRequestID(envelope.RequestID),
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
