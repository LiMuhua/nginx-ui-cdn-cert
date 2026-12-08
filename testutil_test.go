package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	cdn "github.com/alibabacloud-go/cdn-20180510/v10/client"
	"github.com/alibabacloud-go/tea/tea"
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
		Subject:               pkix.Name{CommonName: "Nginx UI Aliyun CDN Test CA"},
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

type fakeCDN struct {
	describeCalls int
	setCalls      int

	describeReq   *cdn.DescribeCdnDomainDetailRequest
	setReq        *cdn.SetCdnDomainSSLCertificateRequest
	describeReqs  []*cdn.DescribeCdnDomainDetailRequest
	setReqs       []*cdn.SetCdnDomainSSLCertificateRequest
	describeResp  *cdn.DescribeCdnDomainDetailResponse
	setResp       *cdn.SetCdnDomainSSLCertificateResponse
	describeResps []*cdn.DescribeCdnDomainDetailResponse
	setResps      []*cdn.SetCdnDomainSSLCertificateResponse
	describeErr   error
	setErr        error
	describeErrAt map[int]error
	setErrAt      map[int]error

	describeHook func(context.Context)
	setHook      func(context.Context)
}

func (f *fakeCDN) DescribeCdnDomainDetail(ctx context.Context, req *cdn.DescribeCdnDomainDetailRequest) (*cdn.DescribeCdnDomainDetailResponse, error) {
	f.describeCalls++
	f.describeReq = req
	f.describeReqs = append(f.describeReqs, req)
	if f.describeHook != nil {
		f.describeHook(ctx)
	}
	if err := f.describeErrAt[f.describeCalls]; err != nil {
		return nil, err
	}
	if f.describeCalls <= len(f.describeResps) {
		return f.describeResps[f.describeCalls-1], f.describeErr
	}
	return f.describeResp, f.describeErr
}

func (f *fakeCDN) SetCdnDomainSSLCertificate(ctx context.Context, req *cdn.SetCdnDomainSSLCertificateRequest) (*cdn.SetCdnDomainSSLCertificateResponse, error) {
	f.setCalls++
	f.setReq = req
	f.setReqs = append(f.setReqs, req)
	if f.setHook != nil {
		f.setHook(ctx)
	}
	if err := f.setErrAt[f.setCalls]; err != nil {
		return nil, err
	}
	if f.setCalls <= len(f.setResps) {
		return f.setResps[f.setCalls-1], f.setErr
	}
	return f.setResp, f.setErr
}

func handlerWith(fake *fakeCDN) *deployHandler {
	return &deployHandler{
		newClient: func(config) (cdnAPI, error) {
			return fake, nil
		},
	}
}

func describeResponse(requestID, domain, sslStatus string) *cdn.DescribeCdnDomainDetailResponse {
	return &cdn.DescribeCdnDomainDetailResponse{
		Body: &cdn.DescribeCdnDomainDetailResponseBody{
			RequestId: tea.String(requestID),
			GetDomainDetailModel: &cdn.DescribeCdnDomainDetailResponseBodyGetDomainDetailModel{
				DomainName:              tea.String(domain),
				ServerCertificateStatus: tea.String(sslStatus),
			},
		},
	}
}

func setResponse(requestID string) *cdn.SetCdnDomainSSLCertificateResponse {
	return &cdn.SetCdnDomainSSLCertificateResponse{
		Body: &cdn.SetCdnDomainSSLCertificateResponseBody{RequestId: tea.String(requestID)},
	}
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
)
