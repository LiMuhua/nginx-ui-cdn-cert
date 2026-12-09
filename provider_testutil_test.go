package main

import (
	"io"
	"net/http"
	"net/url"
	"time"

	sdk "github.com/nginxui/plugin-sdk-go"
)

// jsonCall is one captured JSON API request. Tests inspect the raw body,
// because signing must cover the exact bytes that are sent.
type jsonCall struct {
	method string
	url    *url.URL
	host   string
	header http.Header
	body   []byte
}

// fakeJSONCDN is a network-free httpDoer for the JSON providers. Responses
// are selected by 1-based call index; an unset entry returns an empty JSON
// object.
type fakeJSONCDN struct {
	calls     []jsonCall
	responses []*http.Response
	errAt     map[int]error
	hook      func(call int)
}

func (f *fakeJSONCDN) Do(req *http.Request) (*http.Response, error) {
	if err := req.Context().Err(); err != nil {
		return nil, err
	}

	var raw []byte
	if req.Body != nil {
		defer req.Body.Close()
		var err error
		raw, err = io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
	}

	f.calls = append(f.calls, jsonCall{
		method: req.Method,
		url:    req.URL,
		host:   req.Host,
		header: req.Header.Clone(),
		body:   raw,
	})
	call := len(f.calls)
	if f.hook != nil {
		f.hook(call)
	}
	if err := f.errAt[call]; err != nil {
		return nil, err
	}
	if call <= len(f.responses) && f.responses[call-1] != nil {
		return f.responses[call-1], nil
	}
	return jsonResponse(http.StatusOK, map[string]any{}), nil
}

func handlerForProvider(p provider) *deployHandler {
	return &deployHandler{providers: providerRegistry{p.Kind(): p}}
}

func deployRequestForKind(kind string, cfg map[string]string, cert testCert, dryRun bool) sdk.DeployRequest {
	notAfter := ""
	if cert.leaf != nil {
		notAfter = cert.leaf.NotAfter.UTC().Format(time.RFC3339)
	}
	return sdk.DeployRequest{
		Kind:   kind,
		Config: cfg,
		Certificate: sdk.DeployCertificate{
			Name:           "example.com",
			Domains:        []string{"cdn.example.com"},
			CertificatePEM: cert.certPEM,
			PrivateKeyPEM:  cert.keyPEM,
			ChainPEM:       cert.chainPEM,
			NotAfter:       notAfter,
		},
		DryRun: dryRun,
	}
}
