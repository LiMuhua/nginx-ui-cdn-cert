package deploy

import (
	"errors"
	"fmt"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/aliyun-cdn-cert/internal/target"
)

// requireCDNDomains keeps the shared contract that every deploy target has at
// least one CDN domain, even if a provider's ParseConfig forgets to check.
func requireCDNDomains(domains []string) error {
	if len(domains) == 0 {
		return sdk.InvalidConfig(target.FieldCDNDomain, "at least one CDN domain is required")
	}
	return nil
}

// withDomainEntry annotates an InvalidConfig error for the cdn_domain field
// with the one-based entry index and total count. It never includes the
// domain value. Other errors pass through unchanged.
func withDomainEntry(err error, entry, total int) error {
	var rpcErr *protocol.Error
	if !errors.As(err, &rpcErr) || rpcErr.Code != protocol.CodeInvalidConfig {
		return err
	}
	data, ok := rpcErr.Data.(protocol.InvalidConfigData)
	if !ok || data.Field != target.FieldCDNDomain {
		return err
	}
	return &protocol.Error{
		Code:    rpcErr.Code,
		Message: fmt.Sprintf("%s (entry %d of %d)", rpcErr.Message, entry, total),
		Data:    rpcErr.Data,
	}
}
