package qiniu

import (
	"errors"
	"fmt"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
	"github.com/limuhua/aliyun-cdn-cert/internal/target"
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

// qiniuFailure turns a client error into a JSON-RPC error and reports whether
// the handler should annotate it with the domain entry index. Remote error
// text, domains, credentials and certificate material never enter the
// returned text.
func qiniuFailure(err error, accessKey string) (error, bool) {
	if err == nil {
		return nil, false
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
