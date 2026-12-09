// Package providertest provides shared fake HTTP transports, test
// certificates and assertions for the provider and deploy tests.
package providertest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"
)

// Cert is a generated leaf certificate, its private key and a CA chain.
type Cert struct {
	CertPEM  string
	KeyPEM   string
	ChainPEM string
	Leaf     *x509.Certificate
}

// MakeCertificate creates a CA and a leaf signed by it for dnsNames.
func MakeCertificate(t *testing.T, dnsNames []string) Cert {
	t.Helper()

	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1000),
		Subject:               pkix.Name{CommonName: "Nginx UI CDN Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	commonName := "test.example.com"
	if len(dnsNames) > 0 {
		commonName = dnsNames[0]
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2000),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    now.Add(-10 * time.Minute),
		NotAfter:     now.Add(24 * time.Hour).Truncate(time.Second),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caTemplate, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parse created leaf: %v", err)
	}

	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}

	return Cert{
		CertPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})),
		KeyPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
		ChainPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		Leaf:     leaf,
	}
}

// UnrelatedPrivateKeyPEM creates a private key that does not match any
// MakeCertificate leaf.
func UnrelatedPrivateKeyPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate unrelated key: %v", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal unrelated key: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

// DeployCertificate returns the SDK certificate for this test material.
func (c Cert) DeployCertificate() sdk.DeployCertificate {
	notAfter := ""
	if c.Leaf != nil {
		notAfter = c.Leaf.NotAfter.UTC().Format(time.RFC3339)
	}
	return sdk.DeployCertificate{
		Name:           "example.com",
		Domains:        []string{"cdn.example.com"},
		CertificatePEM: c.CertPEM,
		PrivateKeyPEM:  c.KeyPEM,
		ChainPEM:       c.ChainPEM,
		NotAfter:       notAfter,
	}
}

// DeployRequest builds an SDK deploy request for kind and config.
func DeployRequest(kind string, cfg map[string]string, cert Cert, dryRun bool) sdk.DeployRequest {
	return sdk.DeployRequest{
		Kind:        kind,
		Config:      cfg,
		Certificate: cert.DeployCertificate(),
		DryRun:      dryRun,
	}
}

// APICall is one captured form-encoded HTTP request.
type APICall struct {
	Action     string
	Method     string
	Form       url.Values
	URL        *url.URL
	Header     http.Header
	GetBodyNil bool
}

// FakeCDN is a network-free HTTPDoer. Responses are selected by 1-based call
// index; an unset entry returns an empty JSON object.
type FakeCDN struct {
	Calls     []APICall
	Responses []*http.Response
	ErrAt     map[int]error
	Hook      func(call int)
}

func (f *FakeCDN) Do(req *http.Request) (*http.Response, error) {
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
	form, err := url.ParseQuery(string(raw))
	if err != nil {
		return nil, err
	}

	f.Calls = append(f.Calls, APICall{
		Action:     form.Get("Action"),
		Method:     req.Method,
		Form:       form,
		URL:        req.URL,
		Header:     req.Header.Clone(),
		GetBodyNil: req.GetBody == nil,
	})
	call := len(f.Calls)
	if f.Hook != nil {
		f.Hook(call)
	}
	if err := f.ErrAt[call]; err != nil {
		return nil, err
	}
	if call <= len(f.Responses) && f.Responses[call-1] != nil {
		return f.Responses[call-1], nil
	}
	return JSONResponse(http.StatusOK, map[string]any{}), nil
}

// JSONCall is one captured JSON API request.
type JSONCall struct {
	Method string
	URL    *url.URL
	Host   string
	Header http.Header
	Body   []byte
}

// FakeJSONCDN is a network-free HTTPDoer for JSON providers. Responses are
// selected by 1-based call index; an unset entry returns an empty JSON object.
type FakeJSONCDN struct {
	Calls     []JSONCall
	Responses []*http.Response
	ErrAt     map[int]error
	Hook      func(call int)
}

func (f *FakeJSONCDN) Do(req *http.Request) (*http.Response, error) {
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

	f.Calls = append(f.Calls, JSONCall{
		Method: req.Method,
		URL:    req.URL,
		Host:   req.Host,
		Header: req.Header.Clone(),
		Body:   raw,
	})
	call := len(f.Calls)
	if f.Hook != nil {
		f.Hook(call)
	}
	if err := f.ErrAt[call]; err != nil {
		return nil, err
	}
	if call <= len(f.Responses) && f.Responses[call-1] != nil {
		return f.Responses[call-1], nil
	}
	return JSONResponse(http.StatusOK, map[string]any{}), nil
}

// JSONResponse builds a JSON HTTP response.
func JSONResponse(status int, value any) *http.Response {
	raw, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(raw)),
	}
}

// EmptyResponse builds an empty-body HTTP response.
func EmptyResponse(status int) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader("")),
	}
}

// AssertInvalidConfigError asserts a protocol InvalidConfig error naming field.
func AssertInvalidConfigError(t *testing.T, err error, field string) {
	t.Helper()
	var rpcErr *protocol.Error
	if !errors.As(err, &rpcErr) {
		t.Fatalf("expected *protocol.Error, got %T: %v", err, err)
	}
	if rpcErr.Code != protocol.CodeInvalidConfig {
		t.Fatalf("expected code %d, got %d: %s", protocol.CodeInvalidConfig, rpcErr.Code, rpcErr.Message)
	}
	data, ok := rpcErr.Data.(protocol.InvalidConfigData)
	if !ok {
		t.Fatalf("expected InvalidConfigData, got %T", rpcErr.Data)
	}
	if data.Field != field {
		t.Fatalf("expected field %q, got %q", field, data.Field)
	}
}

// AssertRPCErrorCode asserts a protocol error with code.
func AssertRPCErrorCode(t *testing.T, err error, code int) *protocol.Error {
	t.Helper()
	var rpcErr *protocol.Error
	if !errors.As(err, &rpcErr) {
		t.Fatalf("expected *protocol.Error, got %T: %v", err, err)
	}
	if rpcErr.Code != code {
		t.Fatalf("expected code %d, got %d: %s", code, rpcErr.Code, rpcErr.Message)
	}
	return rpcErr
}

// AssertNoSecrets fails when text contains any non-empty secret.
func AssertNoSecrets(t *testing.T, text string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if secret != "" && strings.Contains(text, secret) {
			t.Fatalf("text contains secret material of length %d", len(secret))
		}
	}
}
