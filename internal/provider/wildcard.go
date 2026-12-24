package provider

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/cdn-cert/internal/target"
)

const wildcardCancelCheckInterval = 256

// DomainOrigin identifies the original config entry that produced one entry
// of an expanded domain list. Entry is the one-based index into the original
// config entries before expansion; Wildcard reports whether that entry was a
// "*.base" wildcard.
type DomainOrigin struct {
	Entry    int
	Wildcard bool
}

// Expansion records how a provider expanded wildcard entries into actual
// domains. The zero value is safe: Active reports false and Annotate returns
// errors unchanged. A provider stores the Expansion next to the expanded list
// so a later per-domain failure can name the original config entry without
// echoing any domain value.
type Expansion struct {
	origins []DomainOrigin
	total   int
	active  bool
}

// Active reports whether wildcard expansion ran. It is false for the zero
// value and for configs without any wildcard, which ExpandWildcardDomains
// returns without expanding.
func (e Expansion) Active() bool { return e.active }

// Annotate appends the original config entry behind the expanded domain at
// index (zero-based) to an InvalidConfig error for the cdn_domain field.
// Wildcard matches become "expanded from wildcard entry N of M" and exact
// entries become "config entry N of M", where M is the number of original
// config entries before expansion. Other errors, an out-of-range index and
// the zero value pass through unchanged. Domain values are never echoed.
func (e Expansion) Annotate(err error, index int) error {
	if !e.active || e.total <= 0 || index < 0 || index >= len(e.origins) {
		return err
	}
	origin := e.origins[index]
	if origin.Entry <= 0 {
		return err
	}
	var rpcErr *protocol.Error
	if !errors.As(err, &rpcErr) || rpcErr.Code != protocol.CodeInvalidConfig {
		return err
	}
	data, ok := rpcErr.Data.(protocol.InvalidConfigData)
	if !ok || data.Field != target.FieldCDNDomain {
		return err
	}
	suffix := fmt.Sprintf("config entry %d of %d", origin.Entry, e.total)
	if origin.Wildcard {
		suffix = fmt.Sprintf("expanded from wildcard entry %d of %d", origin.Entry, e.total)
	}
	return &protocol.Error{
		Code:    rpcErr.Code,
		Message: rpcErr.Message + " (" + suffix + ")",
		Data:    rpcErr.Data,
	}
}

// HasWildcard reports whether any entry contains a wildcard character. The
// wildcard-supporting providers use it to skip account listing when a config
// has no wildcard. Entries are normalized defensively before testing.
func HasWildcard(entries []string) bool {
	for _, entry := range entries {
		if strings.Contains(target.NormalizeDomain(entry), "*") {
			return true
		}
	}
	return false
}

// ExpandWildcardDomains replaces "*.base" entries with the actual account
// hostnames that match them. Exact entries stay in their original position,
// each wildcard's matches are sorted lexicographically, and every final entry
// is de-duplicated in first-seen order. Zero matches for a wildcard entry and
// an expanded list above target.MaxCDNDomains both fail with an InvalidConfig
// error for the cdn_domain field; the configured wildcard and remote
// hostnames are never included in the error text.
//
// actual is the candidate account hostname list supplied by the caller after
// its provider-specific deployable-status filter. This helper normalizes and
// de-duplicates actual, and silently skips empty, malformed, IP literal and
// wildcard remote entries so a literal "*.base" remote value can never match
// itself. Skipped remote entries are not an error.
//
// When entries contains no wildcard, the normalized copies are returned with
// an inactive Expansion and zeroMatchMessage is never called. A pre-canceled
// ctx, or ctx canceled or timed out while candidates are prepared or matched,
// stops the work and returns ErrDeployCanceled.
func ExpandWildcardDomains(ctx context.Context, entries, actual []string, zeroMatchMessage func(entry, total int) string) ([]string, Expansion, error) {
	if ctx.Err() != nil {
		return nil, Expansion{}, ErrDeployCanceled
	}
	normalizedEntries := make([]string, len(entries))
	for i, entry := range entries {
		normalizedEntries[i] = target.NormalizeDomain(entry)
	}
	if !HasWildcard(normalizedEntries) {
		if entries == nil {
			return nil, Expansion{}, nil
		}
		return normalizedEntries, Expansion{}, nil
	}

	candidates := make([]string, 0, len(actual))
	seenActual := make(map[string]struct{}, len(actual))
	for i, value := range actual {
		if i%wildcardCancelCheckInterval == 0 && ctx.Err() != nil {
			return nil, Expansion{}, ErrDeployCanceled
		}
		domain := target.NormalizeDomain(value)
		if domain == "" || strings.Contains(domain, "*") {
			continue
		}
		if target.ValidateHostname(domain) != nil {
			continue
		}
		if _, ok := seenActual[domain]; ok {
			continue
		}
		seenActual[domain] = struct{}{}
		candidates = append(candidates, domain)
	}

	entryTotal := len(normalizedEntries)
	expanded := make([]string, 0, entryTotal)
	origins := make([]DomainOrigin, 0, entryTotal)
	seen := make(map[string]struct{}, entryTotal)
	add := func(domain string, origin DomainOrigin) {
		if _, ok := seen[domain]; ok {
			return
		}
		seen[domain] = struct{}{}
		expanded = append(expanded, domain)
		origins = append(origins, origin)
	}

	for i, entry := range normalizedEntries {
		if ctx.Err() != nil {
			return nil, Expansion{}, ErrDeployCanceled
		}
		origin := DomainOrigin{Entry: i + 1}
		if !strings.HasPrefix(entry, "*.") {
			if entry != "" {
				add(entry, origin)
			}
			continue
		}
		origin.Wildcard = true

		var matches []string
		for j, candidate := range candidates {
			if j%wildcardCancelCheckInterval == 0 && ctx.Err() != nil {
				return nil, Expansion{}, ErrDeployCanceled
			}
			if target.DNSNameMatchesNormalized(entry, candidate) {
				matches = append(matches, candidate)
			}
		}
		sort.Strings(matches)
		if len(matches) == 0 {
			message := defaultZeroMatchMessage(i+1, entryTotal)
			if zeroMatchMessage != nil {
				message = zeroMatchMessage(i+1, entryTotal)
			}
			return nil, Expansion{}, sdk.InvalidConfig(target.FieldCDNDomain, message)
		}
		for _, match := range matches {
			add(match, origin)
		}
	}

	// Count every expanded entry, including exact entries, before failing so
	// the message reports the actual matched count instead of the first value
	// that crossed the limit.
	if len(expanded) > target.MaxCDNDomains {
		return nil, Expansion{}, sdk.InvalidConfig(target.FieldCDNDomain,
			fmt.Sprintf("wildcard expansion produced %d CDN domains, but at most %d are allowed",
				len(expanded), target.MaxCDNDomains))
	}

	return expanded, Expansion{origins: origins, total: entryTotal, active: true}, nil
}

// defaultZeroMatchMessage is the zero-match error detail when the provider
// passes no status-specific callback. It names only entry positions.
func defaultZeroMatchMessage(entry, total int) string {
	return fmt.Sprintf("wildcard entry %d of %d matched no CDN domains in this account", entry, total)
}
