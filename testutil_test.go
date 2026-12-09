package main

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

type testCert struct {
	certPEM  string
	keyPEM   string
	chainPEM string
	leaf     *x509.Certificate
}

func makeTestCertificate(t *testing.T, dnsNames []string) testCert {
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

	return testCert{
		certPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})),
		keyPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
		chainPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		leaf:     leaf,
	}
}

func unrelatedPrivateKeyPEM(t *testing.T) string {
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

func validConfigValues() map[string]string {
	return map[string]string{
		fieldAccessKeyID:     "LTAI5tFakeAccessKeyId",
		fieldAccessKeySecret: "fake-access-key-secret-0123456789",
		fieldCDNDomain:       "cdn.example.com",
		fieldCertRegion:      "",
	}
}

func deployRequest(cfg map[string]string, cert testCert, dryRun bool) sdk.DeployRequest {
	notAfter := ""
	if cert.leaf != nil {
		notAfter = cert.leaf.NotAfter.UTC().Format(time.RFC3339)
	}
	return sdk.DeployRequest{
		Kind:   targetKind,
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

// apiCall is one captured HTTP request. Tests inspect the form body, which is
// where the client must put every API parameter, including the private key.
type apiCall struct {
	action     string
	method     string
	form       url.Values
	url        *url.URL
	header     http.Header
	getBodyNil bool
}

// fakeCDN is a network-free httpDoer. Responses are selected by 1-based call
// index; an unset entry returns an empty JSON object.
type fakeCDN struct {
	calls     []apiCall
	responses []*http.Response
	errAt     map[int]error
	hook      func(call int)
}

func (f *fakeCDN) Do(req *http.Request) (*http.Response, error) {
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

	f.calls = append(f.calls, apiCall{
		action:     form.Get("Action"),
		method:     req.Method,
		form:       form,
		url:        req.URL,
		header:     req.Header.Clone(),
		getBodyNil: req.GetBody == nil,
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

func jsonResponse(status int, value any) *http.Response {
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

func emptyResponse(status int) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader("")),
	}
}

func describeResponse(requestID, sslStatus, domainStatus string) *http.Response {
	return jsonResponse(http.StatusOK, map[string]any{
		"RequestId": requestID,
		"GetDomainDetailModel": map[string]any{
			"ServerCertificateStatus": sslStatus,
			"DomainStatus":            domainStatus,
		},
	})
}

func setResponse(requestID string) *http.Response {
	return jsonResponse(http.StatusOK, map[string]any{"RequestId": requestID})
}

func errorResponse(status int, code, message, requestID string) *http.Response {
	return jsonResponse(status, map[string]any{
		"RequestId": requestID,
		"Code":      code,
		"Message":   message,
		"HostId":    "cdn.aliyuncs.com",
	})
}

func handlerWith(fake *fakeCDN) *deployHandler {
	p := &aliyunProvider{newDoer: func() httpDoer { return fake }}
	return &deployHandler{providers: providerRegistry{p.Kind(): p}}
}

func assertInvalidConfigError(t *testing.T, err error, field string) {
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

func assertRPCErrorCode(t *testing.T, err error, code int) *protocol.Error {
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

func assertNoSecrets(t *testing.T, text string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if secret != "" && strings.Contains(text, secret) {
			t.Fatalf("text contains secret material of length %d", len(secret))
		}
	}
}

var (
	_ sdk.DeployHandler   = (*deployHandler)(nil)
	_ sdk.DeployValidator = (*deployHandler)(nil)
	_ provider            = (*aliyunProvider)(nil)
	_ providerConfig      = aliyunConfig{}
	_ httpDoer            = (*fakeCDN)(nil)
)
