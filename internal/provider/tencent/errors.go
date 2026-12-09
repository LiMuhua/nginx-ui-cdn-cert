package tencent

import (
	"errors"
	"fmt"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
	"github.com/limuhua/aliyun-cdn-cert/internal/target"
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

	info := tencentErrorInfo{}
	var apiErr *tencentAPIError
	if errors.As(err, &apiErr) {
		info.code = apiErr.Code
		info.statusCode = apiErr.HTTPStatus
		info.requestID = apiErr.RequestID
	}

	sdk.Warnf("Tencent Cloud CDN request failed provider=%s code=%s status=%d request_id=%s",
		Kind, provider.SafeCode(info.code), info.statusCode, info.requestID)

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
	case strings.HasPrefix(code, "invalidparameter.") || code == "failedoperation.sslcertnotfound":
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
