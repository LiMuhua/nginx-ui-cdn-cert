package huawei

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/target"
)

// huaweiAPIError is the classified error body. error_msg is never retained.
type huaweiAPIError struct {
	Code       string
	RequestID  string
	HTTPStatus int
}

func (e *huaweiAPIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("Huawei Cloud CDN request failed: %s (HTTP %d)", provider.SafeCode(e.Code), e.HTTPStatus)
	}
	return fmt.Sprintf("Huawei Cloud CDN request failed with HTTP %d", e.HTTPStatus)
}

func huaweiMissingDomainFailure() error {
	return sdk.InvalidConfig(target.FieldCDNDomain,
		"Huawei Cloud CDN did not return this CDN domain. Check that the domain is added to Huawei Cloud CDN and enabled")
}

type huaweiErrorInfo struct {
	code       string
	statusCode int
	requestID  string
}

// huaweiFailure turns a client error into a JSON-RPC error and reports
// whether the handler should annotate it with the domain entry index.
// error_msg, domain values, the enterprise project id and certificate
// material never enter the returned text.
func huaweiFailure(err error, accessKeyID string) (error, bool) {
	if err == nil {
		return nil, false
	}
	// A per-call context deadline or cancellation is reported as a canceled
	// deploy even when the outer deploy timeout is still alive.
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return provider.ErrDeployCanceled, false
	}

	info := huaweiErrorInfo{}
	var apiErr *huaweiAPIError
	if errors.As(err, &apiErr) {
		info.code = apiErr.Code
		info.statusCode = apiErr.HTTPStatus
		info.requestID = apiErr.RequestID
	}

	// The AccessKey ID is never logged, not even a masked suffix.
	sdk.Warnf("Huawei Cloud CDN request failed provider=%s code=%s status=%d request_id=%s",
		Kind, provider.SafeCode(info.code), info.statusCode, info.requestID)

	code := strings.ToLower(provider.SafeCode(info.code))
	switch {
	case code == "apigw.0301":
		return sdk.InvalidConfig(target.FieldAccessKeyID,
			huaweiCredentialMessage(target.FieldAccessKeyID, info.code)), false
	case code == "cdn.0002":
		return sdk.InvalidConfig(target.FieldAccessKeySecret,
			huaweiCredentialMessage(target.FieldAccessKeySecret, info.code)), false
	case code == "cdn.0020":
		return sdk.InvalidConfig(fieldEnterpriseProjectID,
			huaweiEnterpriseProjectMessage(info.code)), false
	case code == "cdn.0004" || code == "cdn.0021":
		return sdk.InvalidConfig(target.FieldAccessKeyID,
			huaweiCredentialMessage(target.FieldAccessKeyID, info.code)), false
	case code == "cdn.0105" || code == "cdn.0003":
		return sdk.InvalidConfig(target.FieldCDNDomain, huaweiDomainMessage(info.code)), true
	case huaweiCertificateErrorCode(code):
		return sdk.InvalidParams(huaweiConfigurationMessage(info.code)), false
	}

	if info.statusCode == 401 || info.statusCode == 403 {
		return sdk.InvalidConfig(target.FieldAccessKeyID,
			huaweiCredentialMessage(target.FieldAccessKeyID, info.code)), false
	}
	if info.statusCode >= 500 {
		return sdk.Internal(provider.RemoteFailureText(Label, info.code, info.statusCode)), false
	}
	return sdk.Internal(provider.RemoteFailureText(Label, info.code, info.statusCode)), false
}

// huaweiCertificateErrorCode matches CDN.0402 through CDN.0414, the
// certificate and HTTPS configuration family.
func huaweiCertificateErrorCode(code string) bool {
	if !strings.HasPrefix(code, "cdn.") {
		return false
	}
	number, err := strconv.Atoi(code[len("cdn."):])
	if err != nil {
		return false
	}
	return number >= 402 && number <= 414
}

func huaweiCredentialMessage(field, code string) string {
	what := "AccessKey ID"
	hint := "Check that it is valid, enabled, and allowed to manage CDN domains"
	if field == target.FieldAccessKeySecret {
		what = "AccessKey Secret"
		hint = "Check the secret, and make sure the server clock is correct because signature failures also happen when the clock is off"
	}
	if safe := provider.SafeCode(code); safe != "" {
		return fmt.Sprintf("Huawei Cloud CDN rejected the %s (%s). %s", what, safe, hint)
	}
	return fmt.Sprintf("Huawei Cloud CDN rejected the %s. %s", what, hint)
}

func huaweiEnterpriseProjectMessage(code string) string {
	message := "Huawei Cloud CDN denied access to the enterprise project. Check the Enterprise Project ID and that this account is authorized for it"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

func huaweiDomainMessage(code string) string {
	message := "Huawei Cloud CDN rejected the CDN domain. Check that the domain is added to Huawei Cloud CDN and enabled for HTTPS"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

// huaweiListInternalMessage maps list-specific client sentinels to explicit
// Internal texts. The messages never include a remote message, request value,
// AccessKey or domain.
func huaweiListInternalMessage(err error) (string, bool) {
	switch {
	case errors.Is(err, errHuaweiListPaginationLimit):
		return "Huawei Cloud CDN domain list exceeded the pagination limit; wildcard expansion cannot continue", true
	case errors.Is(err, errHuaweiListPaginationRepeat):
		return "Huawei Cloud CDN domain list returned a repeated page; wildcard expansion cannot continue", true
	case errors.Is(err, errHuaweiListPaginationIncomplete):
		return "Huawei Cloud CDN domain list ended before all domains were listed; wildcard expansion cannot continue", true
	case errors.Is(err, errHuaweiListTotalInvalid):
		return "Huawei Cloud CDN domain list reported an inconsistent total count; wildcard expansion cannot continue", true
	case errors.Is(err, errHuaweiListResponseTooLarge), errors.Is(err, provider.ErrResponseTooLarge):
		return "Huawei Cloud CDN domain list response exceeded the size limit; wildcard expansion cannot continue", true
	case errors.Is(err, errHuaweiListUnreadable), errors.Is(err, provider.ErrUnreadable):
		return "Huawei Cloud CDN domain list response was unreadable; wildcard expansion cannot continue", true
	}
	return "", false
}

// huaweiListFailureReason returns a fixed, non-sensitive reason token for a
// list client sentinel so log lines stay clear without echoing remote text.
func huaweiListFailureReason(err error) string {
	switch {
	case errors.Is(err, errHuaweiListPaginationLimit):
		return "pagination_limit"
	case errors.Is(err, errHuaweiListPaginationRepeat):
		return "pagination_repeat"
	case errors.Is(err, errHuaweiListPaginationIncomplete):
		return "pagination_incomplete"
	case errors.Is(err, errHuaweiListTotalInvalid):
		return "total_count_invalid"
	case errors.Is(err, errHuaweiListResponseTooLarge), errors.Is(err, provider.ErrResponseTooLarge):
		return "response_too_large"
	case errors.Is(err, errHuaweiListUnreadable), errors.Is(err, provider.ErrUnreadable):
		return "unreadable_response"
	default:
		return "request_error"
	}
}

// huaweiListFailure maps a domain-list client error to an ordinary JSON-RPC
// error, never a DomainFailure. A credential or permission InvalidConfig error
// keeps naming its field and gains a hint about the extra CDN permission that
// listing domains requires. The text never includes a credential or a domain.
func huaweiListFailure(err error) error {
	if message, ok := huaweiListInternalMessage(err); ok {
		sdk.Warnf("Huawei Cloud CDN domain list failed provider=%s reason=%s", Kind, huaweiListFailureReason(err))
		return sdk.Internal(message)
	}
	mapped, _ := huaweiFailure(err, "")
	var rpcErr *protocol.Error
	if !errors.As(mapped, &rpcErr) || rpcErr.Code != protocol.CodeInvalidConfig {
		return mapped
	}
	data, ok := rpcErr.Data.(protocol.InvalidConfigData)
	if !ok {
		return mapped
	}
	switch data.Field {
	case target.FieldAccessKeyID, target.FieldAccessKeySecret, fieldEnterpriseProjectID:
	default:
		return mapped
	}
	return &protocol.Error{
		Code:    rpcErr.Code,
		Message: rpcErr.Message + ". Expanding wildcard CDN domains also requires the cdn:configuration:queryDomainList permission.",
		Data:    rpcErr.Data,
	}
}

func huaweiConfigurationMessage(code string) string {
	message := "Huawei Cloud CDN rejected the certificate or HTTPS configuration. Check the certificate chain, private key, and domain HTTPS settings"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}
