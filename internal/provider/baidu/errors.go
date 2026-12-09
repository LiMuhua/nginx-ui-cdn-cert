package baidu

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
	"github.com/limuhua/aliyun-cdn-cert/internal/target"
)

// baiduAPIError is the classified error body. Remote message is never
// retained so it cannot be returned or logged.
type baiduAPIError struct {
	Code       string
	RequestID  string
	HTTPStatus int
}

func (e *baiduAPIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("Baidu AI Cloud CDN request failed: %s (HTTP %d)", provider.SafeCode(e.Code), e.HTTPStatus)
	}
	return fmt.Sprintf("Baidu AI Cloud CDN request failed with HTTP %d", e.HTTPStatus)
}

// baiduCertificateNotFound reports whether a 404 means the domain simply has
// no certificate yet. Any other 404 (including a domain-coded one) is not a
// normal first deploy.
func baiduCertificateNotFound(err *baiduAPIError) bool {
	if err == nil || err.HTTPStatus != http.StatusNotFound {
		return false
	}
	code := strings.ToLower(provider.SafeCode(err.Code))
	if !strings.Contains(code, "cert") {
		return false
	}
	return provider.ContainsAny(code, "notfound", "notexist", "not exist", "nosuch", "no such", "missing")
}

type baiduErrorInfo struct {
	code       string
	statusCode int
	requestID  string
}

// baiduFailure turns a client error into a JSON-RPC error and reports whether
// the handler should annotate it with the domain entry index. The remote
// message, domains, credentials and certificate material never enter the
// returned text.
func baiduFailure(err error, accessKeyID string) (error, bool) {
	if err == nil {
		return nil, false
	}

	info := baiduErrorInfo{}
	var apiErr *baiduAPIError
	if errors.As(err, &apiErr) {
		info.code = apiErr.Code
		info.statusCode = apiErr.HTTPStatus
		info.requestID = apiErr.RequestID
	}

	sdk.Warnf("Baidu AI Cloud CDN request failed provider=%s code=%s status=%d request_id=%s",
		Kind, provider.SafeCode(info.code), info.statusCode, info.requestID)

	code := strings.ToLower(provider.SafeCode(info.code))
	switch {
	case provider.ContainsAny(code, "invalidaccesskeyid", "unknownaccesskey", "accesskeyidnotfound"):
		return sdk.InvalidConfig(target.FieldAccessKeyID,
			baiduCredentialMessage(target.FieldAccessKeyID, info.code)), false
	case provider.ContainsAny(code, "signaturedoesnotmatch", "signaturemismatch", "invalidsignature", "signatureerror"):
		return sdk.InvalidConfig(fieldBaiduSecretAccessKey,
			baiduCredentialMessage(fieldBaiduSecretAccessKey, info.code)), false
	case provider.ContainsAny(code, "accessdenied", "permissiondenied", "forbidden"):
		return sdk.InvalidConfig(target.FieldAccessKeyID,
			baiduCredentialMessage(target.FieldAccessKeyID, info.code)), false
	case provider.ContainsAny(code, "nosuchdomain", "domainnotexist", "domainnotfound", "invaliddomain"):
		return sdk.InvalidConfig(target.FieldCDNDomain, baiduDomainMessage(info.code)), true
	case strings.Contains(code, "certificate") || strings.Contains(code, "cert"):
		return sdk.InvalidParams(baiduConfigurationMessage(info.code)), false
	}

	if info.statusCode == 401 || info.statusCode == 403 {
		return sdk.InvalidConfig(target.FieldAccessKeyID,
			baiduCredentialMessage(target.FieldAccessKeyID, info.code)), false
	}
	return sdk.Internal(provider.RemoteFailureText(Label, info.code, info.statusCode)), false
}

func baiduCredentialMessage(field, code string) string {
	what := "AccessKey ID"
	hint := "Check that it is valid, enabled, and allowed to manage CDN certificates"
	if field == fieldBaiduSecretAccessKey {
		what = "Secret Access Key"
		hint = "Check the secret, and make sure the server clock is correct because signature failures also happen when the clock is off"
	}
	if safe := provider.SafeCode(code); safe != "" {
		return fmt.Sprintf("Baidu AI Cloud CDN rejected the %s (%s). %s", what, safe, hint)
	}
	return fmt.Sprintf("Baidu AI Cloud CDN rejected the %s. %s", what, hint)
}

func baiduDomainMessage(code string) string {
	message := "Baidu AI Cloud CDN rejected the CDN domain. Check that the domain is added to Baidu AI Cloud CDN and belongs to this account"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

func baiduConfigurationMessage(code string) string {
	message := "Baidu AI Cloud CDN rejected the certificate. Check that the certificate chain and private key are valid and the domain allows HTTPS"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}
