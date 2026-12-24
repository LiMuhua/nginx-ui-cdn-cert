package bunny

import (
	"context"
	"errors"
	"fmt"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/target"
)

// bunnyAPIError is the classified error body. ErrorKey and flags survive; the
// remote Message and Field text are consumed only for classification and are
// never retained.
type bunnyAPIError struct {
	Code              string
	RequestID         string
	HTTPStatus        int
	HostnameRelated   bool
	HostnameOperation bool
}

func (e *bunnyAPIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("Bunny CDN request failed: %s (HTTP %d)", provider.SafeCode(e.Code), e.HTTPStatus)
	}
	return fmt.Sprintf("Bunny CDN request failed with HTTP %d", e.HTTPStatus)
}

// bunnyHostnameRelated reports whether the classified error body points at a
// hostname. The remote strings are only consulted here and are discarded.
func bunnyHostnameRelated(errorKey, message, field string) bool {
	if strings.EqualFold(strings.TrimSpace(field), "hostname") {
		return true
	}
	text := strings.ToLower(errorKey + " " + message)
	return provider.ContainsAny(text, "hostname", "host name", "host_name", "domain name")
}

type bunnyErrorInfo struct {
	code              string
	statusCode        int
	requestID         string
	hostnameRelated   bool
	hostnameOperation bool
}

// bunnyFailure turns a client error into a JSON-RPC error and reports whether
// the handler should annotate it with the domain entry index. Remote
// messages, domains, credentials and certificate material never enter the
// returned text.
func bunnyFailure(err error, apiKey string) (error, bool) {
	if err == nil {
		return nil, false
	}
	// A per-call context deadline or cancellation is reported as a canceled
	// deploy even when the outer deploy timeout is still alive.
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return provider.ErrDeployCanceled, false
	}

	info := bunnyErrorInfo{}
	var apiErr *bunnyAPIError
	if errors.As(err, &apiErr) {
		info.code = apiErr.Code
		info.statusCode = apiErr.HTTPStatus
		info.requestID = apiErr.RequestID
		info.hostnameRelated = apiErr.HostnameRelated
		info.hostnameOperation = apiErr.HostnameOperation
	}

	sdk.Warnf("Bunny CDN request failed provider=%s code=%s status=%d request_id=%s",
		Kind, provider.SafeCode(info.code), info.statusCode, info.requestID)

	switch {
	case info.statusCode == 401 || info.statusCode == 403:
		return sdk.InvalidConfig(fieldBunnyAPIKey,
			bunnyCredentialMessage(info.code)), false
	case info.statusCode == 404:
		// A pull-zone fetch 404 is always the pull zone. A hostname mutation
		// 404 is the domain only when the error body points at the hostname.
		if info.hostnameOperation && info.hostnameRelated {
			return sdk.InvalidConfig(target.FieldCDNDomain, bunnyDomainMessage(info.code)), true
		}
		return sdk.InvalidConfig(fieldBunnyPullZoneID,
			bunnyPullZoneMessage(info.code)), false
	case (info.statusCode == 400 || info.statusCode == 422) && info.hostnameRelated:
		return sdk.InvalidConfig(target.FieldCDNDomain, bunnyDomainMessage(info.code)), true
	case info.statusCode >= 500:
		return sdk.Internal(provider.RemoteFailureText(Label, info.code, info.statusCode)), false
	}
	return sdk.Internal(provider.RemoteFailureText(Label, info.code, info.statusCode)), false
}

func bunnyCredentialMessage(code string) string {
	message := "Bunny CDN rejected the API key. Check that it is valid, enabled, and allowed to update this pull zone"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

func bunnyPullZoneMessage(code string) string {
	message := "Bunny CDN did not find the configured pull zone. Check the numeric pull zone ID"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

func bunnyDomainMessage(code string) string {
	message := "Bunny CDN rejected the CDN domain. Check that the hostname is valid and not already attached to another pull zone"
	if safe := provider.SafeCode(code); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}
