package tencent

import (
	"context"
	"errors"
	"fmt"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/target"
)

// tencentAPIError is the classified envelope error. Remote Error.Message is
// never parsed into a retained field so it cannot be returned or logged.
type tencentAPIError struct {
	Code       string
	RequestID  string
	HTTPStatus int
}

func (e *tencentAPIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("Tencent Cloud CDN request failed: %s (HTTP %d)", provider.SafeCode(e.Code), e.HTTPStatus)
	}
	return fmt.Sprintf("Tencent Cloud CDN request failed with HTTP %d", e.HTTPStatus)
}

func tencentMissingDomainFailure() error {
	return sdk.InvalidConfig(target.FieldCDNDomain,
		"Tencent Cloud CDN did not return this CDN domain. Check that the domain is added to Tencent Cloud CDN and enabled")
}

type tencentErrorInfo struct {
	code       string
	statusCode int
	requestID  string
}

// tencentFailure turns a client error into a JSON-RPC error and reports
// whether the handler should annotate it with the domain entry index.
// Credential and internal errors are never annotated. The remote message,
// domain values and certificate material never enter the returned text.
func tencentFailure(err error, secretID string) (error, bool) {
	if err == nil {
		return nil, false
	}
	// A per-call context deadline or cancellation is reported as a canceled
	// deploy even when the outer deploy timeout is still alive.
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return provider.ErrDeployCanceled, false
	}

	info := tencentErrorInfo{}
	var apiErr *tencentAPIError
	if errors.As(err, &apiErr) {
		info.code = apiErr.Code
		info.statusCode = apiErr.HTTPStatus
		info.requestID = apiErr.RequestID
		sdk.Warnf("Tencent Cloud CDN request failed provider=%s code=%s status=%d request_id=%s",
			Kind, provider.SafeCode(info.code), info.statusCode, info.requestID)
	} else {
		// A sentinel or transport error has no remote code or HTTP status;
		// logging "code= status=0" would be misleading.
		sdk.Warnf("Tencent Cloud CDN request failed provider=%s reason=%s",
			Kind, tencentFailureReason(err))
	}

	code := strings.ToLower(provider.SafeCode(info.code))
	switch {
	case code == "authfailure.secretidnotfound":
		return sdk.InvalidConfig(fieldTencentSecretID,
			tencentCredentialMessage(fieldTencentSecretID, info.code)), false
	case provider.ContainsAny(code, "authfailure.signaturefailure", "authfailure.signatureexpire", "authfailure.tokenfailure"):
		return sdk.InvalidConfig(fieldTencentSecretKey,
			tencentCredentialMessage(fieldTencentSecretKey, info.code)), false
	case strings.HasPrefix(code, "unauthorizedoperation.") || code == "cdncamunauthorized":
		return sdk.InvalidConfig(fieldTencentSecretID,
			tencentCredentialMessage(fieldTencentSecretID, info.code)), false
	case code == "resourcenotfound.cdnhostnotexists":
		return sdk.InvalidConfig(target.FieldCDNDomain, tencentDomainMessage(info.code)), true
	// Tencent Cloud returns bare InvalidParameter or InvalidParameterValue for
	// generic request-schema errors, including explicit JSON null or read-only
	// fields in UpdateDomainConfig. Classify them with the subcoded parameter
	// errors; the remote message is still never echoed.
	case code == "invalidparameter" || code == "invalidparametervalue" ||
		strings.HasPrefix(code, "invalidparameter.") || strings.HasPrefix(code, "invalidparametervalue.") ||
		code == "failedoperation.sslcertnotfound":
		return sdk.InvalidParams(tencentConfigurationMessage(info.code)), false
	case code == "cdnopinprogress":
		return sdk.Internal(provider.RemoteFailureText(Label, info.code, info.statusCode)), false
	}

	if info.statusCode == 401 || info.statusCode == 403 {
		return sdk.InvalidConfig(fieldTencentSecretID,
			tencentCredentialMessage(fieldTencentSecretID, info.code)), false
	}
	if info.statusCode >= 500 {
		return sdk.Internal(provider.RemoteFailureText(Label, info.code, info.statusCode)), false
	}
	return sdk.Internal(provider.RemoteFailureText(Label, info.code, info.statusCode)), false
}

// tencentFailureReason returns a fixed, non-sensitive reason token for a
// client error that is not a classified tencentAPIError. Unknown errors,
// including transport failures, collapse to request_error so no remote
// message, domain or credential can reach the log.
func tencentFailureReason(err error) string {
	switch {
	case errors.Is(err, errTencentPaginationLimit):
		return "pagination_limit"
	case errors.Is(err, errTencentPaginationRepeat):
		return "pagination_repeat"
	case errors.Is(err, errTencentPaginationIncomplete):
		return "pagination_incomplete"
	case errors.Is(err, errTencentTotalNumberInvalid):
		return "total_count_invalid"
	case errors.Is(err, errTencentResponseTooLarge), errors.Is(err, provider.ErrResponseTooLarge):
		return "response_too_large"
	case errors.Is(err, errTencentUnreadable), errors.Is(err, provider.ErrUnreadable):
		return "unreadable_response"
	default:
		return "request_error"
	}
}

// describeDomainsInternalMessage maps the list-specific client sentinels to
// explicit Internal texts. The messages never include a remote message,
// request value, SecretId, SecretKey or domain.
func describeDomainsInternalMessage(err error) (string, bool) {
	switch {
	case errors.Is(err, errTencentPaginationLimit):
		return "Tencent Cloud CDN domain list exceeded the pagination limit; wildcard expansion cannot continue", true
	case errors.Is(err, errTencentPaginationRepeat):
		return "Tencent Cloud CDN domain list returned a repeated page; wildcard expansion cannot continue", true
	case errors.Is(err, errTencentPaginationIncomplete):
		return "Tencent Cloud CDN domain list ended before all domains were listed; wildcard expansion cannot continue", true
	case errors.Is(err, errTencentTotalNumberInvalid):
		return "Tencent Cloud CDN domain list reported an inconsistent total count; wildcard expansion cannot continue", true
	case errors.Is(err, errTencentResponseTooLarge):
		return "Tencent Cloud CDN domain list response exceeded the size limit; wildcard expansion cannot continue", true
	case errors.Is(err, errTencentUnreadable):
		return "Tencent Cloud CDN domain list response was unreadable; wildcard expansion cannot continue", true
	}
	return "", false
}

// describeDomainsFailure maps a DescribeDomains client error. A credential or
// permission failure still names the credential field, and its hint mentions
// the extra CAM permission the list call needs. The text never includes a
// credential or any domain.
func describeDomainsFailure(err error) error {
	if message, ok := describeDomainsInternalMessage(err); ok {
		sdk.Warnf("Tencent Cloud CDN domain list failed provider=%s reason=%s", Kind, tencentFailureReason(err))
		return sdk.Internal(message)
	}
	mapped, _ := tencentFailure(err, "")
	var rpcErr *protocol.Error
	if !errors.As(mapped, &rpcErr) || rpcErr.Code != protocol.CodeInvalidConfig {
		return mapped
	}
	data, ok := rpcErr.Data.(protocol.InvalidConfigData)
	if !ok || (data.Field != fieldTencentSecretID && data.Field != fieldTencentSecretKey) {
		return mapped
	}
	return &protocol.Error{
		Code:    rpcErr.Code,
		Message: rpcErr.Message + ". Expanding wildcard CDN domains also requires the cdn:DescribeDomains permission.",
		Data:    rpcErr.Data,
	}
}

// annotateTencentDomainOrigin appends the original config entry that produced
// an expanded domain, without echoing the domain value. Only an InvalidConfig
// error for the cdn_domain field is annotated; credential and Internal errors
// pass through unchanged. A wildcard match is named as "expanded from
// wildcard entry N of M" (M is the number of original config entries), while
// an exact entry in a mixed config is named as "config entry N of M" because
// wildcard expansion may have shifted its position in the expanded list. The
// handler still adds the position in the expanded list.
func annotateTencentDomainOrigin(err error, origin domainOrigin, entryTotal int) error {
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

func tencentCredentialMessage(field, code string) string {
	what := "SecretId"
	hint := "Check that it is valid, enabled, and allowed to manage CDN certificates"
	if field == fieldTencentSecretKey {
		what = "SecretKey"
		hint = "Check the secret, and make sure the server clock is correct because signature failures also happen when the clock is off"
	}
	if safe := provider.SafeCode(code); safe != "" {
		return fmt.Sprintf("Tencent Cloud CDN rejected the %s (%s). %s", what, safe, hint)
	}
	return fmt.Sprintf("Tencent Cloud CDN rejected the %s. %s", what, hint)
}

func tencentDomainMessage(code string) string {
	message := "Tencent Cloud CDN rejected the CDN domain. Check that the domain is added to Tencent Cloud CDN and enabled for HTTPS"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

func tencentConfigurationMessage(code string) string {
	message := "Tencent Cloud CDN rejected the certificate or HTTPS configuration. Check the certificate chain, private key, and domain HTTPS settings"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}
