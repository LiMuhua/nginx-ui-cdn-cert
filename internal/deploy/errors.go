package deploy

import (
	"errors"
	"fmt"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/cdn-cert/internal/target"
)

// requireCDNDomains keeps the shared contract that every deploy target has at
// least one CDN domain, even if a provider's ParseConfig forgets to check.
// The detail is rendered in locale, falling back to English.
func requireCDNDomains(domains []string, locale string) error {
	if len(domains) == 0 {
		return sdk.InvalidConfig(target.FieldCDNDomain,
			messagesForLocale(locale).requiredDomains)
	}
	return nil
}

// withDomainEntry annotates an InvalidConfig error for the cdn_domain field
// with the one-based entry index and total count. When expanded, the index is
// into the expanded list, so the suffix says "expanded entry N of M" to keep
// it distinct from the source "config entry" or "wildcard entry" annotations.
// It never includes the domain value. Other errors pass through unchanged.
func withDomainEntry(err error, entry, total int, expanded bool) error {
	var rpcErr *protocol.Error
	if !errors.As(err, &rpcErr) || rpcErr.Code != protocol.CodeInvalidConfig {
		return err
	}
	data, ok := rpcErr.Data.(protocol.InvalidConfigData)
	if !ok || data.Field != target.FieldCDNDomain {
		return err
	}
	position := fmt.Sprintf("entry %d of %d", entry, total)
	if expanded {
		position = fmt.Sprintf("expanded entry %d of %d", entry, total)
	}
	return &protocol.Error{
		Code:    rpcErr.Code,
		Message: fmt.Sprintf("%s (%s)", rpcErr.Message, position),
		Data:    rpcErr.Data,
	}
}
