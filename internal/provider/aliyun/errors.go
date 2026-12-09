package aliyun

import (
	"context"
	"errors"
	"fmt"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
	"github.com/limuhua/aliyun-cdn-cert/internal/target"
)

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
		return provider.ErrDeployCanceled
	}

	info := aliyunErrorInfo{}
	var apiErr *aliyunAPIError
	if errors.As(err, &apiErr) {
		info.code = apiErr.Code
		info.statusCode = apiErr.HTTPStatus
	}

	code := strings.ToLower(provider.SafeCode(info.code))
	// The AccessKey ID is never logged, not even a masked suffix.
	sdk.Warnf("Aliyun CDN request failed provider=%s code=%s status=%d",
		Kind, provider.SafeCode(info.code), info.statusCode)

	switch {
	case provider.ContainsAny(code, "invalidaccesskeysecret", "accesskeysecret", "accesskeysecretnotfound"):
		return sdk.InvalidConfig(target.FieldAccessKeySecret, credentialErrorMessage(target.FieldAccessKeySecret, info.code))
	case provider.ContainsAny(code, "invalidaccesskeyid", "accesskeyidnotfound", "invalidaccesskey"):
		return sdk.InvalidConfig(target.FieldAccessKeyID, credentialErrorMessage(target.FieldAccessKeyID, info.code))
	case provider.ContainsAny(code, "signaturedoesnotmatch", "signaturemismatch", "securitytoken"):
		return sdk.InvalidConfig(target.FieldAccessKeySecret, credentialErrorMessage(target.FieldAccessKeySecret, info.code))
	case provider.ContainsAny(code, "nopermission", "forbidden") || codeHasRAMToken(info.code):
		return sdk.InvalidConfig(target.FieldAccessKeyID, credentialErrorMessage(target.FieldAccessKeyID, info.code))
	}

	// A server-side failure is retryable and is never reclassified from the
	// remote message text.
	if info.statusCode >= 500 {
		return sdk.Internal(provider.RemoteFailureText(Label, info.code, info.statusCode))
	}

	if strings.Contains(code, "domain") {
		return sdk.InvalidConfig(target.FieldCDNDomain, domainErrorMessage(info.code))
	}

	switch {
	case info.statusCode == 401 || info.statusCode == 403:
		return sdk.InvalidConfig(target.FieldAccessKeyID, credentialErrorMessage(target.FieldAccessKeyID, info.code))
	case info.statusCode >= 400 && info.statusCode < 500:
		return sdk.Internal(provider.RemoteFailureText(Label, info.code, info.statusCode))
	}

	return sdk.Internal(provider.RemoteFailureText(Label, info.code, info.statusCode))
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

func credentialErrorMessage(field, code string) string {
	what := "AccessKey ID"
	hint := "Check that it is valid, enabled, and allowed to manage CDN certificates"
	if field == target.FieldAccessKeySecret {
		what = "AccessKey Secret"
		hint = "Check the secret, and make sure the server clock is correct because SignatureDoesNotMatch also happens when the clock is off"
	}
	if safe := provider.SafeCode(code); safe != "" {
		return fmt.Sprintf("Aliyun CDN rejected the %s (%s). %s", what, safe, hint)
	}
	return fmt.Sprintf("Aliyun CDN rejected the %s. %s", what, hint)
}

func domainErrorMessage(code string) string {
	message := "Aliyun CDN rejected the CDN domain. Check that the domain is added to Aliyun CDN, enabled for HTTPS, and belongs to this account"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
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
