// Package provider defines the shared CDN provider contract and common HTTP
// helpers used by every vendor adapter.
package provider

import (
	"context"
	"errors"

	sdk "github.com/nginxui/plugin-sdk-go"
)

// Config is the parsed and validated form values of one deploy target.
// Providers may carry vendor-specific settings in their concrete type.
type Config interface {
	Domains() []string
}

// Provider is one CDN vendor implementation. Each vendor package exports New
// and registers itself with the deploy registry; shared parsing, certificate
// validation, timeout, message building and error annotation then apply without
// further changes.
type Provider interface {
	// Kind is the target code declared in the plugin manifest.
	Kind() string
	// Label is the vendor name used in user-visible messages.
	Label() string
	// ParseConfig validates the target form values without any network access.
	ParseConfig(values map[string]string) (Config, error)
	// DryRun checks the target without changing anything.
	DryRun(ctx context.Context, cfg Config) (Result, error)
	// Push deploys the certificate to every configured domain.
	Push(ctx context.Context, cfg Config, cert sdk.DeployCertificate) (Result, error)
}

// Result is the provider outcome the shared message builder may use.
type Result struct {
	RequestID    string
	SSLStatus    string
	DomainStatus string
}

// DomainFailure marks a provider error caused by one entry of the domain
// list. Entry is the one-based index into the domain list valid at the stage
// that failed: after ConfigExpander.ExpandConfig ran, this is the expanded
// list, not the original config entries. Expanded reports that the list was
// in fact expanded, so the handler can label the position as an "expanded
// entry N of M" instead of a plain config entry. The handler annotates only
// when the mapped field is cdn_domain; credentials and other fields pass
// through unannotated.
type DomainFailure struct {
	Entry    int
	Expanded bool
	Err      error
}

func (f *DomainFailure) Error() string { return f.Err.Error() }
func (f *DomainFailure) Unwrap() error { return f.Err }

// ConfigExpander is an optional provider capability. When a provider
// implements it, the deploy handler calls ExpandConfig after starting the
// total timeout and before certificate validation, so syntactic entries such
// as wildcards can be replaced by the actual domains of the account. A
// provider that does not implement it keeps the parsed config unchanged.
//
// ExpandConfig must return an ordinary error, never DomainFailure, because
// the expanded list does not exist yet when expansion itself fails. Any
// DomainFailure returned by a later Push or DryRun call must use the one-based
// index into the expanded domain list, not into the original config entries.
type ConfigExpander interface {
	ExpandConfig(ctx context.Context, cfg Config) (Config, error)
}

// ErrDeployCanceled reports that the request context or the total timeout
// stopped the operation.
var ErrDeployCanceled = errors.New("deploy request canceled")
