package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/cdn-cert/internal/provider"
)

// cloudflareAPIError is the classified envelope error. Remote error messages
// are used only to decide whether the failure looks zone-related and are
// never stored.
type cloudflareAPIError struct {
	Codes       []string
	ZoneRelated bool
	RequestID   string
	HTTPStatus  int
}

func (e *cloudflareAPIError) Error() string {
	message := "Cloudflare CDN request failed"
	if codes := provider.SafeCode(strings.Join(e.Codes, ",")); codes != "" {
		message += ": " + codes
	}
	if e.HTTPStatus != 0 {
		message += fmt.Sprintf(" (HTTP %d)", e.HTTPStatus)
	}
	return message
}

// cloudflareFailure turns a client error into a JSON-RPC error. Remote error
// messages, tokens, zone ids, domains and certificate material never enter
// the returned text.
func cloudflareFailure(err error, apiToken string) error {
	if err == nil {
		return nil
	}
	// A per-call context deadline or cancellation is reported as a canceled
	// deploy even when the outer deploy timeout is still alive.
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return provider.ErrDeployCanceled
	}

	info := cloudflareAPIError{}
	var apiErr *cloudflareAPIError
	if errors.As(err, &apiErr) {
		info = *apiErr
	}

	sdk.Warnf("Cloudflare CDN request failed provider=%s code=%s status=%d request_id=%s",
		Kind, provider.SafeCode(strings.Join(info.Codes, ",")), info.HTTPStatus,
		info.RequestID)

	if cloudflarePlanError(info.Codes) {
		return sdk.InvalidParams("Cloudflare CDN custom certificates require the Business or Enterprise plan. Upgrade the zone plan or use a different deploy target")
	}
	if info.HTTPStatus == 401 || info.HTTPStatus == 403 || cloudflareAuthCode(info.Codes) {
		return sdk.InvalidConfig(fieldAPIToken, cloudflareTokenMessage(info.Codes))
	}
	if (info.HTTPStatus == 400 || info.HTTPStatus == 404) && cloudflareZoneError(info.Codes, info.ZoneRelated) {
		return sdk.InvalidConfig(fieldZoneID, cloudflareZoneMessage(info.Codes))
	}
	if info.HTTPStatus >= 500 {
		return sdk.Internal(provider.RemoteFailureText(Label, strings.Join(info.Codes, ","), info.HTTPStatus))
	}
	return sdk.Internal(provider.RemoteFailureText(Label, strings.Join(info.Codes, ","), info.HTTPStatus))
}

// cloudflarePlanError reports API error 1011: the zone plan does not allow
// custom certificates.
func cloudflarePlanError(codes []string) bool {
	for _, code := range codes {
		if code == "1011" {
			return true
		}
	}
	return false
}

func cloudflareAuthCode(codes []string) bool {
	for _, code := range codes {
		switch code {
		case "9103", "9106", "9109", "10000", "10001":
			return true
		}
	}
	return false
}

func cloudflareZoneError(codes []string, zoneRelated bool) bool {
	if zoneRelated {
		return true
	}
	for _, code := range codes {
		number, err := strconv.Atoi(code)
		if err == nil && number >= 7000 && number <= 7004 {
			return true
		}
	}
	return false
}

// cloudflareDNSRecordFailureReason returns a fixed, non-sensitive reason token
// for a DNS record list error that is not a classified cloudflareAPIError.
func cloudflareDNSRecordFailureReason(err error) string {
	switch {
	case errors.Is(err, errCloudflareDNSRecordPaginationLimit):
		return "pagination_limit"
	case errors.Is(err, errCloudflareDNSRecordPaginationIncomplete):
		return "pagination_incomplete"
	case errors.Is(err, provider.ErrResponseTooLarge):
		return "response_too_large"
	case errors.Is(err, provider.ErrUnreadable):
		return "unreadable_response"
	default:
		return "request_error"
	}
}

// dnsRecordsFailure maps a zone DNS record list error for wildcard expansion.
// List-specific failures become clear Internal errors. A credential or
// permission failure still names the api_token field, and its hint mentions
// the extra Zone DNS Read permission the DNS list call needs. The text never
// includes a token, zone id, domain or remote message.
func dnsRecordsFailure(err error, apiToken string) error {
	if err == nil {
		return nil
	}
	// A per-call context deadline or cancellation is reported as a canceled
	// deploy even when the outer deploy timeout is still alive.
	if errors.Is(err, provider.ErrDeployCanceled) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return provider.ErrDeployCanceled
	}
	switch {
	case errors.Is(err, errCloudflareDNSRecordPaginationLimit):
		sdk.Warnf("Cloudflare CDN DNS record list failed provider=%s reason=%s",
			Kind, cloudflareDNSRecordFailureReason(err))
		return sdk.Internal("Cloudflare CDN DNS record list exceeded the pagination limit; wildcard expansion cannot continue")
	case errors.Is(err, errCloudflareDNSRecordPaginationIncomplete):
		sdk.Warnf("Cloudflare CDN DNS record list failed provider=%s reason=%s",
			Kind, cloudflareDNSRecordFailureReason(err))
		return sdk.Internal("Cloudflare CDN DNS record list was incomplete because it ended before all pages were listed; wildcard expansion cannot continue")
	case errors.Is(err, provider.ErrResponseTooLarge):
		sdk.Warnf("Cloudflare CDN DNS record list failed provider=%s reason=%s",
			Kind, cloudflareDNSRecordFailureReason(err))
		return sdk.Internal("Cloudflare CDN DNS record list response exceeded the size limit; wildcard expansion cannot continue")
	case errors.Is(err, provider.ErrUnreadable):
		sdk.Warnf("Cloudflare CDN DNS record list failed provider=%s reason=%s",
			Kind, cloudflareDNSRecordFailureReason(err))
		return sdk.Internal("Cloudflare CDN DNS record list response was unreadable; wildcard expansion cannot continue")
	}

	mapped := cloudflareFailure(err, apiToken)
	var rpcErr *protocol.Error
	if !errors.As(mapped, &rpcErr) || rpcErr.Code != protocol.CodeInvalidConfig {
		return mapped
	}
	data, ok := rpcErr.Data.(protocol.InvalidConfigData)
	if !ok || data.Field != fieldAPIToken {
		return mapped
	}
	return &protocol.Error{
		Code:    rpcErr.Code,
		Message: rpcErr.Message + ". Expanding wildcard CDN domains also requires the Zone DNS Read permission.",
		Data:    rpcErr.Data,
	}
}

func cloudflareTokenMessage(codes []string) string {
	message := "Cloudflare CDN rejected the API token. Check that it is valid and allowed to edit custom certificates for this zone"
	if safe := provider.SafeCode(strings.Join(codes, ",")); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}

func cloudflareZoneMessage(codes []string) string {
	message := "Cloudflare CDN rejected the Zone ID. Check that the zone exists in this account and the token can manage custom certificates"
	if safe := provider.SafeCode(strings.Join(codes, ",")); safe != "" {
		message += fmt.Sprintf(" (error code %s)", safe)
	}
	return message
}
