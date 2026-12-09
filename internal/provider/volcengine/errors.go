package volcengine

import (
	"errors"
	"fmt"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
	"github.com/limuhua/aliyun-cdn-cert/internal/target"
)

// errVolcengineDuplicateUnresolved reports that the vendor flagged a
// duplicate certificate but no existing certificate id could be recovered
// from the remote message. The message itself is discarded.
var errVolcengineDuplicateUnresolved = errors.New("Volcengine CDN reported a duplicate certificate but no existing certificate id could be recovered")

// volcengineAPIError is the classified envelope error. Remote Code is
// retained for classification; Message is parsed only to recover a duplicate
// certificate id and is never stored.
type volcengineAPIError struct {
	Code            string
	RequestID       string
	HTTPStatus      int
	duplicateCertID string
}

func (e *volcengineAPIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("Volcengine CDN request failed: %s (HTTP %d)", provider.SafeCode(e.Code), e.HTTPStatus)
	}
	return fmt.Sprintf("Volcengine CDN request failed with HTTP %d", e.HTTPStatus)
}

// volcengineDuplicateUnresolvedError keeps the original API error reachable
// with errors.As so the redacted failure log can still report its request id,
// code and status even though the user-facing error is generic.
type volcengineDuplicateUnresolvedError struct {
	apiErr *volcengineAPIError
}

func (e *volcengineDuplicateUnresolvedError) Error() string {
	return errVolcengineDuplicateUnresolved.Error()
}

func (e *volcengineDuplicateUnresolvedError) Unwrap() error { return e.apiErr }

func (e *volcengineDuplicateUnresolvedError) Is(target error) bool {
	return target == errVolcengineDuplicateUnresolved
}

// volcengineDuplicateCertID scans a duplicate-certificate message for an
// existing certificate id. The message itself is discarded by the caller.
func volcengineDuplicateCertID(message string) string {
	match := volcengineCertIDPattern.FindString(message)
	if !volcengineSafeID(match) {
		return ""
	}
	return match
}

func volcengineMissingDomainFailure() error {
	return sdk.InvalidConfig(target.FieldCDNDomain,
		"Volcengine CDN did not return this CDN domain. Check that the domain is added to Volcengine CDN and enabled")
}

type volcengineErrorInfo struct {
	code       string
	statusCode int
	requestID  string
}

// volcengineFailure turns a client error into a JSON-RPC error and reports
// whether the handler should annotate it with the domain entry index. Remote
// messages, deploy error messages, domains, credentials and certificate
// material never enter the returned text.
func volcengineFailure(err error, accessKeyID string) (error, bool) {
	if err == nil {
		return nil, false
	}

	info := volcengineErrorInfo{}
	var apiErr *volcengineAPIError
	if errors.As(err, &apiErr) {
		info.code = apiErr.Code
		info.statusCode = apiErr.HTTPStatus
		info.requestID = apiErr.RequestID
	}
	if errors.Is(err, errVolcengineDuplicateUnresolved) {
		info.code = volcengineDuplicateCert
	}

	sdk.Warnf("Volcengine CDN request failed provider=%s code=%s status=%d request_id=%s",
		Kind, provider.SafeCode(info.code), info.statusCode, info.requestID)

	if errors.Is(err, errVolcengineDuplicateUnresolved) {
		return sdk.Internal("Volcengine CDN reported a duplicate certificate but did not return the existing certificate id. Check existing certificates in the Volcengine CDN console"), false
	}

	code := strings.ToLower(provider.SafeCode(info.code))
	switch {
	case provider.ContainsAny(code, "invalidaccesskey", "unknownaccesskey", "accesskeynotfound"):
		return sdk.InvalidConfig(target.FieldAccessKeyID,
			volcengineCredentialMessage(target.FieldAccessKeyID, info.code)), false
	case provider.ContainsAny(code, "signaturedoesnotmatch", "invalidsignature", "signaturemismatch", "signatureexception"):
		return sdk.InvalidConfig(fieldVolcengineSecretAccessKey,
			volcengineCredentialMessage(fieldVolcengineSecretAccessKey, info.code)), false
	case strings.HasPrefix(code, "invalidparameter.certificate."):
		return sdk.InvalidParams(volcengineConfigurationMessage(info.code)), false
	case strings.Contains(code, "domain"):
		return sdk.InvalidConfig(target.FieldCDNDomain, volcengineDomainMessage(info.code)), true
	case strings.HasPrefix(code, "invalidparameter."):
		return sdk.InvalidParams(volcengineConfigurationMessage(info.code)), false
	}

	if info.statusCode == 401 || info.statusCode == 403 {
		return sdk.InvalidConfig(target.FieldAccessKeyID,
			volcengineCredentialMessage(target.FieldAccessKeyID, info.code)), false
	}
	return sdk.Internal(provider.RemoteFailureText(Label, info.code, info.statusCode)), false
}

func volcengineCredentialMessage(field, code string) string {
	what := "AccessKey ID"
	hint := "Check that it is valid, enabled, and allowed to manage CDN certificates"
	if field == fieldVolcengineSecretAccessKey {
		what = "Secret Access Key"
		hint = "Check the secret, and make sure the server clock is correct because signature failures also happen when the clock is off"
	}
	if safe := provider.SafeCode(code); safe != "" {
		return fmt.Sprintf("Volcengine CDN rejected the %s (%s). %s", what, safe, hint)
	}
	return fmt.Sprintf("Volcengine CDN rejected the %s. %s", what, hint)
}

func volcengineDomainMessage(code string) string {
	message := "Volcengine CDN rejected the CDN domain. Check that the domain is added to Volcengine CDN and enabled for HTTPS"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

func volcengineConfigurationMessage(code string) string {
	message := "Volcengine CDN rejected the certificate. Check the certificate chain, private key, and domain HTTPS settings"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}
