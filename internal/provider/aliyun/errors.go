package aliyun

import (
	"context"
	"errors"
	"fmt"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"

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
func aliyunFailure(err error) error {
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
		// The AccessKey ID is never logged, not even a masked suffix.
		sdk.Warnf("Aliyun CDN request failed provider=%s code=%s status=%d",
			Kind, provider.SafeCode(info.code), info.statusCode)
	} else {
		// A sentinel or transport error has no remote code or HTTP status;
		// logging "code= status=0" would be misleading.
		sdk.Warnf("Aliyun CDN request failed provider=%s reason=%s",
			Kind, aliyunFailureReason(err))
	}

	code := strings.ToLower(provider.SafeCode(info.code))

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

// aliyunFailureReason returns a fixed, non-sensitive reason token for a
// client error that is not a classified aliyunAPIError. Unknown errors,
// including transport failures, collapse to request_error so no remote
// message, domain or credential can reach the log.
func aliyunFailureReason(err error) string {
	switch {
	case errors.Is(err, errAliyunPaginationLimit):
		return "pagination_limit"
	case errors.Is(err, errAliyunPageNumberMismatch):
		return "page_number_mismatch"
	case errors.Is(err, errAliyunPaginationRepeat):
		return "pagination_repeat"
	case errors.Is(err, errAliyunPaginationIncomplete):
		return "pagination_incomplete"
	case errors.Is(err, errAliyunTotalCountInvalid):
		return "total_count_invalid"
	case errors.Is(err, errAliyunInvalidDomainName):
		return "invalid_domain_name"
	case errors.Is(err, errAliyunResponseTooLarge):
		return "response_too_large"
	case errors.Is(err, errAliyunUnreadable):
		return "unreadable_response"
	default:
		return "request_error"
	}
}

// describeUserDomainsInternalMessage maps the list-specific client sentinels
// to explicit Internal texts. The messages never include a remote message,
// request value, AccessKey or domain.
func describeUserDomainsInternalMessage(err error) (string, bool) {
	switch {
	case errors.Is(err, errAliyunPaginationLimit):
		return "Aliyun CDN domain list exceeded the pagination limit; wildcard expansion cannot continue", true
	case errors.Is(err, errAliyunPageNumberMismatch):
		return "Aliyun CDN domain list returned an unexpected page number; wildcard expansion cannot continue", true
	case errors.Is(err, errAliyunPaginationRepeat):
		return "Aliyun CDN domain list returned a repeated page; wildcard expansion cannot continue", true
	case errors.Is(err, errAliyunPaginationIncomplete):
		return "Aliyun CDN domain list ended before all domains were listed; wildcard expansion cannot continue", true
	case errors.Is(err, errAliyunTotalCountInvalid):
		return "Aliyun CDN domain list reported an inconsistent total count; wildcard expansion cannot continue", true
	case errors.Is(err, errAliyunInvalidDomainName):
		return "Aliyun CDN domain list contained an invalid domain name; wildcard expansion cannot continue", true
	case errors.Is(err, errAliyunResponseTooLarge):
		return "Aliyun CDN domain list response exceeded the size limit; wildcard expansion cannot continue", true
	case errors.Is(err, errAliyunUnreadable):
		return "Aliyun CDN domain list response was unreadable; wildcard expansion cannot continue", true
	}
	return "", false
}

// describeUserDomainsFailure maps a DescribeUserDomains client error. A
// credential or permission failure still names the access_key field, and its
// hint mentions the extra RAM permission the list call needs. The text never
// includes the AccessKey or any domain.
func describeUserDomainsFailure(err error) error {
	if message, ok := describeUserDomainsInternalMessage(err); ok {
		sdk.Warnf("Aliyun CDN domain list failed provider=%s reason=%s", Kind, aliyunFailureReason(err))
		return sdk.Internal(message)
	}
	mapped := aliyunFailure(err)
	var rpcErr *protocol.Error
	if !errors.As(mapped, &rpcErr) || rpcErr.Code != protocol.CodeInvalidConfig {
		return mapped
	}
	data, ok := rpcErr.Data.(protocol.InvalidConfigData)
	if !ok || data.Field != target.FieldAccessKeyID {
		return mapped
	}
	return &protocol.Error{
		Code:    rpcErr.Code,
		Message: rpcErr.Message + ". Expanding wildcard CDN domains also requires the cdn:DescribeUserDomains permission.",
		Data:    rpcErr.Data,
	}
}

// annotateDomainOrigin appends the original config entry that produced an
// expanded domain, without echoing the domain value. Only an InvalidConfig
// error for the cdn_domain field is annotated; credential and Internal
// errors pass through unchanged. A wildcard match is named as "expanded from
// wildcard entry N of M" (M is the number of original config entries), while
// an exact entry in a mixed config is named as "config entry N of M" because
// wildcard expansion may have shifted its position in the expanded list. The
// handler still adds the position in the expanded list.
func annotateDomainOrigin(err error, origin domainOrigin, entryTotal int) error {
	if entryTotal <= 0 || origin.entry <= 0 {
		return err
	}
	var rpcErr *protocol.Error
	if !errors.As(err, &rpcErr) || rpcErr.Code != protocol.CodeInvalidConfig {
		return err
	}
	data, ok := rpcErr.Data.(protocol.InvalidConfigData)
	if !ok || data.Field != target.FieldCDNDomain {
		return err
	}
	suffix := fmt.Sprintf("config entry %d of %d", origin.entry, entryTotal)
	if origin.wildcard {
		suffix = fmt.Sprintf("expanded from wildcard entry %d of %d", origin.entry, entryTotal)
	}
	return &protocol.Error{
		Code:    rpcErr.Code,
		Message: rpcErr.Message + " (" + suffix + ")",
		Data:    rpcErr.Data,
	}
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
