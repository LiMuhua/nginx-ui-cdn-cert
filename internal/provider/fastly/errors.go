package fastly

import (
	"context"
	"errors"
	"fmt"

	sdk "github.com/nginxui/plugin-sdk-go"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/target"
)

type fastlyOperation int

const (
	fastlyOpListConfigurations fastlyOperation = iota
	fastlyOpListActivationDomains
	fastlyOpListActivations
	fastlyOpCreatePrivateKey
	fastlyOpCreateCertificate
	fastlyOpCreateActivation
	fastlyOpUpdateActivation
)

func (o fastlyOperation) domainOperation() bool {
	switch o {
	case fastlyOpListActivations, fastlyOpCreateActivation, fastlyOpUpdateActivation:
		return true
	}
	return false
}

// fastlyAPIError is the classified error state. Remote titles and details are
// consulted only to set the two relationship flags and are never retained.
type fastlyAPIError struct {
	Operation            fastlyOperation
	HTTPStatus           int
	RequestID            string
	ConfigurationRelated bool
	DomainRelated        bool
}

func (e *fastlyAPIError) Error() string {
	if e.HTTPStatus != 0 {
		return fmt.Sprintf("Fastly CDN request failed with HTTP %d", e.HTTPStatus)
	}
	return "Fastly CDN request failed"
}

// fastlyFailure turns a client error into a JSON-RPC error and reports
// whether the handler should annotate it with the domain entry index. Remote
// text, domains, credentials and certificate material never enter the
// returned text or the log line.
func fastlyFailure(err error) (error, bool) {
	if err == nil {
		return nil, false
	}
	// A per-call context deadline or cancellation is reported as a canceled
	// deploy even when the outer deploy timeout is still alive.
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return provider.ErrDeployCanceled, false
	}

	info := fastlyAPIError{}
	var apiErr *fastlyAPIError
	if errors.As(err, &apiErr) {
		info = *apiErr
	}

	sdk.Warnf("Fastly CDN request failed provider=%s status=%d request_id=%s",
		Kind, info.HTTPStatus, info.RequestID)

	switch {
	case errors.Is(err, errFastlyConfigurationPaginationLimit):
		return sdk.Internal("Fastly CDN TLS configuration list exceeded the pagination limit"), false
	case errors.Is(err, errFastlyPaginationIncomplete):
		return sdk.Internal("Fastly CDN TLS activation list was incomplete because it ended before all pages were listed"), false
	case errors.Is(err, errFastlyPaginationLimit):
		return sdk.Internal("Fastly CDN TLS activation list exceeded the pagination limit"), false
	case info.HTTPStatus == 401 || info.HTTPStatus == 403:
		return sdk.InvalidConfig(fieldFastlyAPIToken,
			"Fastly CDN rejected the API token. Check that it is valid and has TLS management permission"), false
	case info.HTTPStatus == 404:
		switch {
		case info.Operation == fastlyOpListActivationDomains:
			return sdk.Internal(provider.RemoteFailureText(Label, "", info.HTTPStatus)), false
		case info.ConfigurationRelated:
			return sdk.InvalidConfig(fieldFastlyTLSConfigurationID,
				"Fastly CDN did not find the configured TLS configuration. Check the TLS Configuration ID"), false
		case info.Operation.domainOperation() || info.DomainRelated:
			return sdk.InvalidConfig(target.FieldCDNDomain,
				"Fastly CDN did not find the CDN domain or its TLS activation. Check that the domain exists in Fastly with TLS enabled"), true
		default:
			return sdk.Internal(provider.RemoteFailureText(Label, "", info.HTTPStatus)), false
		}
	case info.HTTPStatus == 400 || info.HTTPStatus == 422:
		switch {
		case info.Operation == fastlyOpListActivationDomains:
			return sdk.Internal(provider.RemoteFailureText(Label, "", info.HTTPStatus)), false
		case info.ConfigurationRelated:
			return sdk.InvalidConfig(fieldFastlyTLSConfigurationID,
				"Fastly CDN rejected the TLS configuration. Check the TLS Configuration ID"), false
		case info.Operation.domainOperation() || info.DomainRelated:
			return sdk.InvalidConfig(target.FieldCDNDomain,
				"Fastly CDN rejected the CDN domain or TLS activation. Check that the domain is configured for TLS in Fastly"), true
		case info.Operation == fastlyOpCreatePrivateKey || info.Operation == fastlyOpCreateCertificate:
			return sdk.InvalidParams("Fastly CDN rejected the certificate or private key. Check that the PEM data is valid, the key matches the certificate, and the chain is complete"), false
		}
		return sdk.Internal(provider.RemoteFailureText(Label, "", info.HTTPStatus)), false
	case info.HTTPStatus == 429 || info.HTTPStatus >= 500:
		return sdk.Internal(provider.RemoteFailureText(Label, "", info.HTTPStatus)), false
	default:
		return sdk.Internal(provider.RemoteFailureText(Label, "", info.HTTPStatus)), false
	}
}
