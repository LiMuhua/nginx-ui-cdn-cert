package ucloud

import (
	"context"
	"errors"
	"fmt"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/target"
)

// ucloudAPIError is the classified API envelope error. The remote Message is
// consumed only for classification and is never retained.
type ucloudAPIError struct {
	RetCode            int
	RequestID          string
	HTTPStatus         int
	DomainRelated      bool
	CertificateRelated bool
	DuplicateCertName  bool
}

func (e *ucloudAPIError) Error() string {
	if e.RetCode != 0 {
		return fmt.Sprintf("UCloud CDN request failed: RetCode %d (HTTP %d)", e.RetCode, e.HTTPStatus)
	}
	return fmt.Sprintf("UCloud CDN request failed with HTTP %d", e.HTTPStatus)
}

func ucloudMissingDomainFailure() error {
	return sdk.InvalidConfig(target.FieldCDNDomain,
		"UCloud CDN did not return this CDN domain. Check that the domain is added to UCloud CDN and enabled")
}

type ucloudErrorInfo struct {
	retCode            int
	statusCode         int
	requestID          string
	domainRelated      bool
	certificateRelated bool
}

func (i ucloudErrorInfo) code() string {
	if i.retCode != 0 {
		return fmt.Sprintf("RetCode %d", i.retCode)
	}
	return ""
}

// ucloudListFailureReason returns a fixed, non-sensitive reason token for a
// domain-list client sentinel so log lines stay clear without echoing remote
// text.
func ucloudListFailureReason(err error) string {
	switch {
	case errors.Is(err, errUCloudPaginationLimit):
		return "pagination_limit"
	case errors.Is(err, errUCloudPaginationRepeat):
		return "pagination_repeat"
	case errors.Is(err, errUCloudPaginationIncomplete):
		return "pagination_incomplete"
	case errors.Is(err, errUCloudTotalCountInvalid):
		return "total_count_invalid"
	case errors.Is(err, errUCloudUnusableDomainID):
		return "unusable_domain_id"
	case errors.Is(err, provider.ErrResponseTooLarge):
		return "response_too_large"
	case errors.Is(err, provider.ErrUnreadable):
		return "unreadable_response"
	default:
		return "request_error"
	}
}

// ucloudListInternalMessage maps list-specific client sentinels to explicit
// Internal texts. The messages never include a remote message, request value,
// credential, domain id or domain. When wildcard is true the text also states
// that wildcard expansion cannot continue; the exact-only lookup stays neutral
// because no wildcard is being expanded.
func ucloudListInternalMessage(err error, wildcard bool) (string, bool) {
	var message string
	switch {
	case errors.Is(err, errUCloudPaginationLimit):
		message = "UCloud CDN domain list exceeded the pagination limit"
	case errors.Is(err, errUCloudPaginationRepeat):
		message = "UCloud CDN domain list returned a repeated page"
	case errors.Is(err, errUCloudPaginationIncomplete):
		message = "UCloud CDN domain list ended before all domains were listed"
	case errors.Is(err, errUCloudTotalCountInvalid):
		message = "UCloud CDN domain list reported an inconsistent total count"
	case errors.Is(err, errUCloudUnusableDomainID):
		message = "UCloud CDN domain list contained an unusable domain id"
	case errors.Is(err, provider.ErrResponseTooLarge):
		message = "UCloud CDN domain list response exceeded the size limit"
	case errors.Is(err, provider.ErrUnreadable):
		message = "UCloud CDN domain list response was unreadable"
	default:
		return "", false
	}
	if wildcard {
		message += "; wildcard expansion cannot continue"
	}
	return message, true
}

// ucloudListFailure maps a GetUcdnDomainInfoList client error. List-specific
// sentinels become explicit Internal errors. Other errors use the shared
// mapper; when wildcard is true a credential InvalidConfig error gains a hint
// naming the GetUcdnDomainInfoList permission wildcard expansion needs, while
// an exact-only lookup keeps the shared credential text. The text never
// includes a credential, domain id or domain.
func ucloudListFailure(err error, publicKey string, wildcard bool) error {
	if err == nil {
		return nil
	}
	if message, ok := ucloudListInternalMessage(err, wildcard); ok {
		sdk.Warnf("UCloud CDN domain list failed provider=%s reason=%s", Kind, ucloudListFailureReason(err))
		return sdk.Internal(message)
	}
	mapped, _ := ucloudFailure(err, publicKey)
	if !wildcard {
		return mapped
	}
	var rpcErr *protocol.Error
	if !errors.As(mapped, &rpcErr) || rpcErr.Code != protocol.CodeInvalidConfig {
		return mapped
	}
	data, ok := rpcErr.Data.(protocol.InvalidConfigData)
	if !ok || (data.Field != fieldUCloudPublicKey && data.Field != fieldUCloudPrivateKey) {
		return mapped
	}
	return &protocol.Error{
		Code:    rpcErr.Code,
		Message: rpcErr.Message + ". Expanding wildcard CDN domains also requires the GetUcdnDomainInfoList permission.",
		Data:    rpcErr.Data,
	}
}

// ucloudFailure turns a client error into a JSON-RPC error and reports whether
// the handler should annotate it with the domain entry index. Remote messages,
// domains, credentials, domain ids and certificate material never enter the
// returned text.
func ucloudFailure(err error, publicKey string) (error, bool) {
	if err == nil {
		return nil, false
	}
	// A per-call context deadline or cancellation is reported as a canceled
	// deploy even when the outer deploy timeout is still alive.
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return provider.ErrDeployCanceled, false
	}

	info := ucloudErrorInfo{}
	var apiErr *ucloudAPIError
	if errors.As(err, &apiErr) {
		info.retCode = apiErr.RetCode
		info.statusCode = apiErr.HTTPStatus
		info.requestID = apiErr.RequestID
		info.domainRelated = apiErr.DomainRelated
		info.certificateRelated = apiErr.CertificateRelated
	}

	sdk.Warnf("UCloud CDN request failed provider=%s code=%s status=%d request_id=%s",
		Kind, provider.SafeCode(info.code()), info.statusCode, info.requestID)

	switch {
	case info.retCode == 170:
		// The client always signs the request, so a missing signature is a
		// plugin defect rather than a user credential problem.
		return sdk.Internal(ucloudMissingSignatureMessage(info.code())), false
	case info.retCode == 171:
		return sdk.InvalidConfig(fieldUCloudPrivateKey,
			ucloudCredentialMessage(fieldUCloudPrivateKey, info.code())), false
	case info.retCode == 172 || info.retCode == 293 || info.retCode == 299:
		return sdk.InvalidConfig(fieldUCloudPublicKey,
			ucloudCredentialMessage(fieldUCloudPublicKey, info.code())), false
	case info.retCode == 174:
		return sdk.InvalidConfig(fieldUCloudPublicKey,
			ucloudTokenMessage(info.code())), false
	case info.retCode == 294:
		return sdk.InvalidConfig(fieldUCloudPublicKey,
			ucloudSourceIPMessage(info.code())), false
	case info.retCode == 295:
		return sdk.InvalidConfig(fieldUCloudPublicKey,
			ucloudSecurityLockMessage(info.code())), false
	case info.retCode == 292:
		return sdk.InvalidConfig(fieldUCloudProjectID,
			ucloudProjectMessage(info.code())), false
	case info.statusCode == 401 || info.statusCode == 403:
		return sdk.InvalidConfig(fieldUCloudPublicKey,
			ucloudCredentialMessage(fieldUCloudPublicKey, info.code())), false
	case info.statusCode >= 500:
		return sdk.Internal(provider.RemoteFailureText(Label, info.code(), info.statusCode)), false
	case info.domainRelated:
		return sdk.InvalidConfig(target.FieldCDNDomain, ucloudDomainMessage(info.code())), true
	case info.certificateRelated:
		return sdk.InvalidParams(ucloudConfigurationMessage(info.code())), false
	}
	return sdk.Internal(provider.RemoteFailureText(Label, info.code(), info.statusCode)), false
}

func ucloudCredentialMessage(field, code string) string {
	what := "Public Key"
	hint := "Check that it is valid, enabled, and allowed to manage CDN certificates"
	if field == fieldUCloudPrivateKey {
		what = "Private Key"
		hint = "Check the secret, and make sure the server clock is correct because signature failures also happen when the clock is off"
	}
	if safe := provider.SafeCode(code); safe != "" {
		return fmt.Sprintf("UCloud CDN rejected the %s (%s). %s", what, safe, hint)
	}
	return fmt.Sprintf("UCloud CDN rejected the %s. %s", what, hint)
}

func ucloudMissingSignatureMessage(code string) string {
	message := "UCloud CDN rejected the request because the signature was missing. This is a plugin defect, not a credential problem; update the plugin"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (%s)", safe)
	}
	return message
}

func ucloudTokenMessage(code string) string {
	message := "UCloud CDN did not receive a valid API token. Check that the Public Key is enabled and permitted to manage CDN certificates"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (%s)", safe)
	}
	return message
}

func ucloudSourceIPMessage(code string) string {
	message := "UCloud CDN denied this server's IP address. Add the server's public IP to the API key's IP allowlist in the UCloud console"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (%s)", safe)
	}
	return message
}

func ucloudSecurityLockMessage(code string) string {
	message := "UCloud CDN locked API access for this account after security checks. Unlock the account in the UCloud console or contact UCloud support"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (%s)", safe)
	}
	return message
}

func ucloudProjectMessage(code string) string {
	message := "UCloud CDN did not find the configured project. Check the Project ID and that the API key can access it"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

func ucloudDomainMessage(code string) string {
	message := "UCloud CDN rejected the CDN domain. Check that the domain is added to UCloud CDN and enabled for HTTPS"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

func ucloudConfigurationMessage(code string) string {
	message := "UCloud CDN rejected the certificate or HTTPS configuration. Check the certificate chain, private key, and domain HTTPS settings"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}
