package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"
)

const (
	targetKind    = "aliyun-cdn"
	providerLabel = "Aliyun CDN"

	fieldCertRegion = "cert_region"

	regionDefault         = "cn-hangzhou"
	regionInternational   = "ap-southeast-1"
	endpointDomestic      = "cdn.aliyuncs.com"
	endpointInternational = "cdn.ap-southeast-1.aliyuncs.com"
)

// aliyunConfig is the validated Aliyun CDN target.
type aliyunConfig struct {
	AccessKeyID     string
	AccessKeySecret string
	CDNDomains      []string
	CertRegion      string
}

func (c aliyunConfig) Domains() []string { return c.CDNDomains }

// aliyunProvider implements the provider interface with the stdlib Aliyun RPC
// client. newDoer is a test seam; production uses a fresh HTTP client per
// deploy operation.
type aliyunProvider struct {
	newDoer func() httpDoer
}

func newAliyunProvider() *aliyunProvider {
	return &aliyunProvider{newDoer: newHTTPDoer}
}

func (p *aliyunProvider) Kind() string  { return targetKind }
func (p *aliyunProvider) Label() string { return providerLabel }

func (p *aliyunProvider) ParseConfig(values map[string]string) (providerConfig, error) {
	cfg, err := parseConfig(values)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

// parseConfig reads the Aliyun target form values, applies defaults, and
// rejects bad input with sdk.InvalidConfig naming the offending field.
func parseConfig(values map[string]string) (aliyunConfig, error) {
	cfg := aliyunConfig{
		AccessKeyID:     strings.TrimSpace(values[fieldAccessKeyID]),
		AccessKeySecret: strings.TrimSpace(values[fieldAccessKeySecret]),
		CertRegion:      strings.TrimSpace(values[fieldCertRegion]),
	}

	if cfg.AccessKeyID == "" {
		return aliyunConfig{}, sdk.InvalidConfig(fieldAccessKeyID, "AccessKey ID is required")
	}
	if cfg.AccessKeySecret == "" {
		return aliyunConfig{}, sdk.InvalidConfig(fieldAccessKeySecret, "AccessKey Secret is required")
	}

	domains, err := parseCDNDomains(values[fieldCDNDomain])
	if err != nil {
		return aliyunConfig{}, err
	}
	cfg.CDNDomains = domains

	if cfg.CertRegion == "" {
		cfg.CertRegion = regionDefault
	}
	switch cfg.CertRegion {
	case regionDefault, regionInternational:
	default:
		return aliyunConfig{}, sdk.InvalidConfig(fieldCertRegion,
			"Certificate region must be empty, cn-hangzhou or ap-southeast-1")
	}

	return cfg, nil
}

func (p *aliyunProvider) newClient(cfg aliyunConfig) *aliyunClient {
	newDoer := p.newDoer
	if newDoer == nil {
		newDoer = newHTTPDoer
	}
	return newAliyunClient(cfg.AccessKeyID, cfg.AccessKeySecret, cfg.CertRegion, newDoer())
}

func (p *aliyunProvider) DryRun(ctx context.Context, cfg providerConfig) (deployResult, error) {
	c, ok := cfg.(aliyunConfig)
	if !ok {
		return deployResult{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.newClient(c)
	var result deployResult
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		detail, err := client.describeCdnDomainDetail(ctx, domain)
		if err != nil {
			if ctx.Err() != nil {
				return deployResult{}, errDeployCanceled
			}
			return deployResult{}, &domainFailure{entry: i + 1, err: aliyunFailure(err, c.AccessKeyID)}
		}
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		if detail == nil || detail.model == nil {
			return deployResult{}, sdk.Internal("Aliyun CDN returned an empty domain detail response")
		}
		if i == 0 {
			result.requestID = detail.requestID
			result.sslStatus = aliyunStatusText(detail.model.serverCertificateStatus)
			result.domainStatus = aliyunStatusText(detail.model.domainStatus)
		}
	}
	return result, nil
}

func (p *aliyunProvider) Push(ctx context.Context, cfg providerConfig, cert sdk.DeployCertificate) (deployResult, error) {
	c, ok := cfg.(aliyunConfig)
	if !ok {
		return deployResult{}, sdk.Internal("internal provider configuration mismatch")
	}

	client := p.newClient(c)
	chain := fullChainPEM(cert)
	var result deployResult
	for i, domain := range c.CDNDomains {
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		requestID, err := client.setCdnDomainSSLCertificate(ctx, domain, chain, cert.PrivateKeyPEM)
		if err != nil {
			if ctx.Err() != nil {
				return deployResult{}, errDeployCanceled
			}
			return deployResult{}, &domainFailure{entry: i + 1, err: aliyunFailure(err, c.AccessKeyID)}
		}
		if ctx.Err() != nil {
			return deployResult{}, errDeployCanceled
		}
		if i == 0 {
			result.requestID = requestID
		}
	}
	return result, nil
}

type aliyunErrorInfo struct {
	code       string
	statusCode int
}

// aliyunFailure turns a client error into a JSON-RPC error. It never copies
// the remote message, a credential, the private key, a certificate, a domain
// or any other config value into the text it returns. A per-call context
// deadline or cancellation is reported as a canceled deploy even when the
// outer deploy timeout is still alive.
func aliyunFailure(err error, accessKeyID string) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return errDeployCanceled
	}

	info := aliyunErrorInfo{}
	var apiErr *aliyunAPIError
	if errors.As(err, &apiErr) {
		info.code = apiErr.Code
		info.statusCode = apiErr.HTTPStatus
	}

	code := strings.ToLower(safeCode(info.code))
	// The AccessKey ID is never logged, not even a masked suffix.
	sdk.Warnf("Aliyun CDN request failed provider=%s code=%s status=%d",
		targetKind, safeCode(info.code), info.statusCode)

	switch {
	case containsAny(code, "invalidaccesskeysecret", "accesskeysecret", "accesskeysecretnotfound"):
		return sdk.InvalidConfig(fieldAccessKeySecret, credentialErrorMessage(fieldAccessKeySecret, info.code))
	case containsAny(code, "invalidaccesskeyid", "accesskeyidnotfound", "invalidaccesskey"):
		return sdk.InvalidConfig(fieldAccessKeyID, credentialErrorMessage(fieldAccessKeyID, info.code))
	case containsAny(code, "signaturedoesnotmatch", "signaturemismatch", "securitytoken"):
		return sdk.InvalidConfig(fieldAccessKeySecret, credentialErrorMessage(fieldAccessKeySecret, info.code))
	case containsAny(code, "nopermission", "forbidden") || codeHasRAMToken(info.code):
		return sdk.InvalidConfig(fieldAccessKeyID, credentialErrorMessage(fieldAccessKeyID, info.code))
	}

	// A server-side failure is retryable and is never reclassified from the
	// remote message text.
	if info.statusCode >= 500 {
		return sdk.Internal(remoteFailureMessage(info))
	}

	if strings.Contains(code, "domain") {
		return sdk.InvalidConfig(fieldCDNDomain, domainErrorMessage(info.code))
	}

	switch {
	case info.statusCode == 401 || info.statusCode == 403:
		return sdk.InvalidConfig(fieldAccessKeyID, credentialErrorMessage(fieldAccessKeyID, info.code))
	case info.statusCode >= 400 && info.statusCode < 500:
		return sdk.Internal(remoteFailureMessage(info))
	}

	return sdk.Internal(remoteFailureMessage(info))
}

// codeHasRAMToken matches "Ram" as a whole code token so that unrelated codes
// such as InvalidParameter are not mistaken for a RAM permission error.
func codeHasRAMToken(code string) bool {
	for _, token := range strings.FieldsFunc(strings.ToLower(code), func(r rune) bool {
		return r == '.' || r == '_' || r == '-' || r == ' ' || r == ':'
	}) {
		if token == "ram" {
			return true
		}
	}
	return false
}

func containsAny(s string, parts ...string) bool {
	for _, part := range parts {
		if strings.Contains(s, part) {
			return true
		}
	}
	return false
}

func credentialErrorMessage(field, code string) string {
	what := "AccessKey ID"
	hint := "Check that it is valid, enabled, and allowed to manage CDN certificates"
	if field == fieldAccessKeySecret {
		what = "AccessKey Secret"
		hint = "Check the secret, and make sure the server clock is correct because SignatureDoesNotMatch also happens when the clock is off"
	}
	if safe := safeCode(code); safe != "" {
		return fmt.Sprintf("Aliyun CDN rejected the %s (%s). %s", what, safe, hint)
	}
	return fmt.Sprintf("Aliyun CDN rejected the %s. %s", what, hint)
}

func domainErrorMessage(code string) string {
	message := "Aliyun CDN rejected the CDN domain. Check that the domain is added to Aliyun CDN, enabled for HTTPS, and belongs to this account"
	if safe := safeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

// remoteFailureMessage reports the classified Aliyun error without echoing the
// remote message, which may contain request values or credentials in any
// casing or encoding.
func remoteFailureMessage(info aliyunErrorInfo) string {
	var b strings.Builder
	b.WriteString("Aliyun CDN request failed")
	if code := safeCode(info.code); code != "" {
		b.WriteString(": " + code)
	}
	if info.statusCode != 0 {
		fmt.Fprintf(&b, " (HTTP %d)", info.statusCode)
	}
	b.WriteString(". The remote message is omitted because it may contain sensitive values")
	return b.String()
}

// safeCode keeps only identifier characters from a remote error code, so a
// server cannot inject control characters, newlines or message text into a log
// line or user message. The result is capped at 64 characters.
func safeCode(code string) string {
	var b strings.Builder
	b.Grow(len(code))
	for i := 0; i < len(code); i++ {
		c := code[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	code = b.String()
	if len(code) > 64 {
		code = code[:64]
	}
	return code
}

// aliyunAllowedStatuses is the complete set of status values the Aliyun CDN
// detail API may report. Any other value is dropped before it reaches a
// message or log line.
var aliyunAllowedStatuses = map[string]struct{}{
	"on":               {},
	"off":              {},
	"online":           {},
	"offline":          {},
	"configuring":      {},
	"configure_failed": {},
	"checking":         {},
	"check_failed":     {},
	"stopping":         {},
	"deleting":         {},
}

// aliyunStatusText maps a remote SSL or domain status to a known safe status.
// Unknown values are omitted instead of echoed.
func aliyunStatusText(value string) string {
	status := strings.ToLower(strings.TrimSpace(value))
	if _, ok := aliyunAllowedStatuses[status]; !ok {
		return ""
	}
	return status
}
