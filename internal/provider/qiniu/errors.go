package qiniu

import (
	"context"
	"errors"
	"fmt"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/target"
)

var errQiniuMissingCertID = errors.New("Qiniu CDN did not return a usable certificate id")

type qiniuErrorKind int

const (
	qiniuErrorUnknown qiniuErrorKind = iota
	qiniuErrorAccessKey
	qiniuErrorSecretKey
	qiniuErrorDomain
	qiniuErrorCertificate
)

// qiniuAPIError is the classified error body. The remote error text is used
// only to pick a kind and is never retained.
type qiniuAPIError struct {
	Code       string
	Kind       qiniuErrorKind
	RequestID  string
	HTTPStatus int
}

func (e *qiniuAPIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("Qiniu CDN request failed: %s (HTTP %d)", provider.SafeCode(e.Code), e.HTTPStatus)
	}
	return fmt.Sprintf("Qiniu CDN request failed with HTTP %d", e.HTTPStatus)
}

func qiniuMissingDomainFailure() error {
	return sdk.InvalidConfig(target.FieldCDNDomain,
		"Qiniu CDN did not return this CDN domain. Check that the domain is bound to Qiniu CDN and enabled")
}

type qiniuErrorInfo struct {
	code       string
	kind       qiniuErrorKind
	statusCode int
	requestID  string
}

// listDomainsFailureReason returns a fixed, non-sensitive reason token for a
// client error that is not a classified qiniuAPIError. Unknown errors,
// including transport failures, collapse to request_error so no remote
// message, domain or credential can reach the log.
func listDomainsFailureReason(err error) string {
	switch {
	case errors.Is(err, errQiniuPaginationLimit):
		return "pagination_limit"
	case errors.Is(err, errQiniuPaginationRepeat):
		return "pagination_repeat"
	case errors.Is(err, provider.ErrResponseTooLarge):
		return "response_too_large"
	case errors.Is(err, provider.ErrUnreadable):
		return "unreadable_response"
	default:
		return "request_error"
	}
}

// listDomainsInternalMessage maps the list-specific client sentinels to
// explicit Internal texts. The messages never include a remote message,
// request value, access key or domain.
func listDomainsInternalMessage(err error) (string, bool) {
	switch {
	case errors.Is(err, errQiniuPaginationLimit):
		return "Qiniu CDN domain list exceeded the pagination limit; wildcard expansion cannot continue", true
	case errors.Is(err, errQiniuPaginationRepeat):
		return "Qiniu CDN domain list returned a repeated page; wildcard expansion cannot continue", true
	case errors.Is(err, provider.ErrResponseTooLarge):
		return "Qiniu CDN domain list response exceeded the size limit; wildcard expansion cannot continue", true
	case errors.Is(err, provider.ErrUnreadable):
		return "Qiniu CDN domain list response was unreadable; wildcard expansion cannot continue", true
	}
	return "", false
}

// listDomainsFailure maps a GET /domain client error. The qiniuFailure mapping
// is used for API and transport errors and its annotate bool is ignored because
// expansion happens before any expanded domain list exists. A credential
// InvalidConfig error gains a hint naming the extra cdn/GetDomainList
// permission the list call needs. No domain or credential is included.
func listDomainsFailure(err error) error {
	if message, ok := listDomainsInternalMessage(err); ok {
		sdk.Warnf("Qiniu CDN domain list failed provider=%s reason=%s", Kind, listDomainsFailureReason(err))
		return sdk.Internal(message)
	}
	mapped, _ := qiniuFailure(err, "")
	var rpcErr *protocol.Error
	if !errors.As(mapped, &rpcErr) || rpcErr.Code != protocol.CodeInvalidConfig {
		return mapped
	}
	data, ok := rpcErr.Data.(protocol.InvalidConfigData)
	if !ok || (data.Field != fieldQiniuAccessKey && data.Field != fieldQiniuSecretKey) {
		return mapped
	}
	return &protocol.Error{
		Code:    rpcErr.Code,
		Message: rpcErr.Message + ". Expanding wildcard CDN domains also requires the cdn/GetDomainList permission.",
		Data:    rpcErr.Data,
	}
}

// qiniuFailure turns a client error into a JSON-RPC error and reports whether
// the handler should annotate it with the domain entry index. Remote error
// text, domains, credentials and certificate material never enter the
// returned text.
func qiniuFailure(err error, accessKey string) (error, bool) {
	if err == nil {
		return nil, false
	}
	// A per-call context deadline or cancellation is reported as a canceled
	// deploy even when the outer deploy timeout is still alive.
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return provider.ErrDeployCanceled, false
	}

	info := qiniuErrorInfo{}
	var apiErr *qiniuAPIError
	if errors.As(err, &apiErr) {
		info.code = apiErr.Code
		info.kind = apiErr.Kind
		info.statusCode = apiErr.HTTPStatus
		info.requestID = apiErr.RequestID
	}
	if errors.Is(err, errQiniuMissingCertID) {
		info.kind = qiniuErrorCertificate
	}

	sdk.Warnf("Qiniu CDN request failed provider=%s code=%s status=%d request_id=%s",
		Kind, provider.SafeCode(info.code), info.statusCode, info.requestID)

	if errors.Is(err, errQiniuMissingCertID) {
		return sdk.Internal("Qiniu CDN did not return a usable certificate id after the upload"), false
	}

	switch info.kind {
	case qiniuErrorSecretKey:
		return sdk.InvalidConfig(fieldQiniuSecretKey,
			qiniuCredentialMessage(fieldQiniuSecretKey, info.code)), false
	case qiniuErrorAccessKey:
		return sdk.InvalidConfig(fieldQiniuAccessKey,
			qiniuCredentialMessage(fieldQiniuAccessKey, info.code)), false
	case qiniuErrorDomain:
		return sdk.InvalidConfig(target.FieldCDNDomain, qiniuDomainMessage(info.code)), true
	case qiniuErrorCertificate:
		return sdk.InvalidParams(qiniuConfigurationMessage(info.code)), false
	}

	if info.statusCode == 401 || info.statusCode == 403 {
		return sdk.InvalidConfig(fieldQiniuAccessKey,
			qiniuCredentialMessage(fieldQiniuAccessKey, info.code)), false
	}
	return sdk.Internal(provider.RemoteFailureText(Label, info.code, info.statusCode)), false
}

func qiniuCredentialMessage(field, code string) string {
	what := "access key"
	hint := "Check that it is valid, enabled, and allowed to manage CDN certificates"
	if field == fieldQiniuSecretKey {
		what = "secret key"
		hint = "Check the secret, and make sure the server clock is correct because signature failures also happen when the clock is off"
	}
	if safe := provider.SafeCode(code); safe != "" {
		return fmt.Sprintf("Qiniu CDN rejected the %s (%s). %s", what, safe, hint)
	}
	return fmt.Sprintf("Qiniu CDN rejected the %s. %s", what, hint)
}

func qiniuDomainMessage(code string) string {
	message := "Qiniu CDN rejected the CDN domain. Check that the domain is bound to Qiniu CDN and belongs to this account"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

func qiniuConfigurationMessage(code string) string {
	message := "Qiniu CDN rejected the certificate. Check that the certificate chain and private key are valid and the domain allows HTTPS"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}
