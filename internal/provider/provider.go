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
// list. The handler adds "entry N of M" only when the mapped field is
// cdn_domain; credentials and other fields pass through unannotated.
type DomainFailure struct {
	Entry int
	Err   error
}

func (f *DomainFailure) Error() string { return f.Err.Error() }
func (f *DomainFailure) Unwrap() error { return f.Err }

// ErrDeployCanceled reports that the request context or the total timeout
// stopped the operation.
var ErrDeployCanceled = errors.New("deploy request canceled")
