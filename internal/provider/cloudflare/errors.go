package cloudflare

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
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
