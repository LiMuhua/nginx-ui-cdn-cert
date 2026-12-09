package huawei

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
	"github.com/limuhua/aliyun-cdn-cert/internal/target"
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

func huaweiConfigurationMessage(code string) string {
	message := "Huawei Cloud CDN rejected the certificate or HTTPS configuration. Check the certificate chain, private key, and domain HTTPS settings"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}
