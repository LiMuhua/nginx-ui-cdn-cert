package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	cdn "github.com/alibabacloud-go/cdn-20180510/v10/client"
	openapiutil "github.com/alibabacloud-go/darabonba-openapi/v2/utils"
	"github.com/alibabacloud-go/tea/dara"
	"github.com/alibabacloud-go/tea/tea"
	sdk "github.com/nginxui/plugin-sdk-go"
)

// cdnAPI is the part of the Aliyun CDN client the plugin uses. Tests inject a
// fake implementation.
type cdnAPI interface {
	SetCdnDomainSSLCertificate(ctx context.Context, req *cdn.SetCdnDomainSSLCertificateRequest) (*cdn.SetCdnDomainSSLCertificateResponse, error)
	DescribeCdnDomainDetail(ctx context.Context, req *cdn.DescribeCdnDomainDetailRequest) (*cdn.DescribeCdnDomainDetailResponse, error)
}

// cdnClient adapts the Alibaba Cloud SDK client to the context-aware cdnAPI
// interface. Both calls are bounded by the configured connect and read
// timeouts and abort when the deploy request is canceled.
type cdnClient struct {
	client *cdn.Client
}

func (c cdnClient) SetCdnDomainSSLCertificate(ctx context.Context, req *cdn.SetCdnDomainSSLCertificateRequest) (*cdn.SetCdnDomainSSLCertificateResponse, error) {
	return c.client.SetCdnDomainSSLCertificateWithContext(ctx, req, &dara.RuntimeOptions{})
}

func (c cdnClient) DescribeCdnDomainDetail(ctx context.Context, req *cdn.DescribeCdnDomainDetailRequest) (*cdn.DescribeCdnDomainDetailResponse, error) {
	return c.client.DescribeCdnDomainDetailWithContext(ctx, req, &dara.RuntimeOptions{})
}

func newCDNClient(cfg config) (cdnAPI, error) {
	client, err := cdn.NewClient(&openapiutil.Config{
		AccessKeyId:     tea.String(cfg.AccessKeyID),
		AccessKeySecret: tea.String(cfg.AccessKeySecret),
		Endpoint:        tea.String(endpointForRegion(cfg.CertRegion)),
		ConnectTimeout:  tea.Int(10000),
		ReadTimeout:     tea.Int(120000),
	})
	if err != nil {
		return nil, err
	}
	return cdnClient{client: client}, nil
}

type aliyunErrorInfo struct {
	code       string
	message    string
	statusCode int
}

// describeAliyunError extracts the fields of the two error types the Aliyun
// SDK can return without calling Error(), whose text spans several lines.
func describeAliyunError(err error) aliyunErrorInfo {
	var daraErr *dara.SDKError
	if errors.As(err, &daraErr) {
		message := tea.StringValue(daraErr.Message)
		if message == "" {
			message = tea.StringValue(daraErr.Description)
		}
		code := tea.StringValue(daraErr.Code)
		if code == "" {
			code = tea.StringValue(daraErr.Name)
		}
		if message == "" {
			message = err.Error()
		}
		return aliyunErrorInfo{
			code:       code,
			message:    message,
			statusCode: tea.IntValue(daraErr.StatusCode),
		}
	}

	var teaErr *tea.SDKError
	if errors.As(err, &teaErr) {
		message := tea.StringValue(teaErr.Message)
		if message == "" {
			message = tea.StringValue(teaErr.Description)
		}
		if message == "" {
			message = err.Error()
		}
		return aliyunErrorInfo{
			code:       tea.StringValue(teaErr.Code),
			message:    message,
			statusCode: tea.IntValue(teaErr.StatusCode),
		}
	}

	return aliyunErrorInfo{message: err.Error()}
}

// aliyunFailure turns an SDK or transport error into a JSON-RPC error. It
// never copies the remote message, a credential, the private key or the
// certificate into the message it returns: the remote text may echo request
// values, and every config value of a cert.deploy target is a secret.
func aliyunFailure(err error, cfg config) error {
	if err == nil {
		return nil
	}

	info := describeAliyunError(err)
	code := strings.ToLower(safeCode(info.code))
	remoteText := strings.ToLower(strings.TrimSpace(info.message))
	sdk.Warnf("Aliyun CDN request failed code=%s status=%d ak_id=%s",
		safeCode(info.code), info.statusCode, sdk.Redact(cfg.AccessKeyID))

	switch {
	case containsAny(code, "invalidaccesskeysecret", "accesskeysecret", "accesskeysecretnotfound"):
		return sdk.InvalidConfig(fieldAccessKeySecret, credentialErrorMessage(fieldAccessKeySecret, info.code))
	case containsAny(code, "invalidaccesskeyid", "accesskeyidnotfound", "invalidaccesskey"):
		return sdk.InvalidConfig(fieldAccessKeyID, credentialErrorMessage(fieldAccessKeyID, info.code))
	case containsAny(code, "signaturedoesnotmatch", "signaturemismatch", "invalidsecuritytoken"):
		return sdk.InvalidConfig(fieldAccessKeySecret, credentialErrorMessage(fieldAccessKeySecret, info.code))
	case containsAny(code, "nopermission", "forbidden") || codeHasRAMToken(info.code):
		return sdk.InvalidConfig(fieldAccessKeyID, credentialErrorMessage(fieldAccessKeyID, info.code))
	case strings.Contains(code, "domain"):
		return sdk.InvalidConfig(fieldCDNDomain, domainErrorMessage(info.code))
	}

	// A server-side failure is retryable. Do not reclassify it from remote text.
	if info.statusCode >= 500 {
		return sdk.Internal(remoteFailureMessage(info))
	}

	// The error code did not identify the field. Fall back to the HTTP status
	// and, for client errors only, the remote text. The text is inspected only
	// to choose a field and is never returned or logged.
	status := info.statusCode
	switch {
	case status == 401 || status == 403:
		return sdk.InvalidConfig(fieldAccessKeyID, credentialErrorMessage(fieldAccessKeyID, info.code))
	case status >= 400 && status < 500:
		switch {
		case signatureLike(remoteText):
			return sdk.InvalidConfig(fieldAccessKeySecret, credentialErrorMessage(fieldAccessKeySecret, info.code))
		case containsAny(remoteText, "accesskey", "access key"):
			return sdk.InvalidConfig(fieldAccessKeyID, credentialErrorMessage(fieldAccessKeyID, info.code))
		case strings.Contains(remoteText, "domain") || strings.Contains(info.message, "加速域名"):
			return sdk.InvalidConfig(fieldCDNDomain, domainErrorMessage(info.code))
		}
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

func signatureLike(haystack string) bool {
	return containsAny(haystack,
		"signature",
		"accesskeysecret",
		"access key secret",
		"invalidsecuritytoken",
		"securitytoken",
		"security token",
	)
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

func safeCode(code string) string {
	code = strings.Join(strings.Fields(code), " ")
	const maxRunes = 64
	if utf8.RuneCountInString(code) > maxRunes {
		code = string([]rune(code)[:maxRunes]) + "..."
	}
	return code
}
