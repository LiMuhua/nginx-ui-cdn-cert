package deploy

import (
	"context"
	"strings"
	"testing"
	"time"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
	"github.com/limuhua/aliyun-cdn-cert/internal/provider/aliyun"
	"github.com/limuhua/aliyun-cdn-cert/internal/provider/baidu"
	"github.com/limuhua/aliyun-cdn-cert/internal/provider/bunny"
	"github.com/limuhua/aliyun-cdn-cert/internal/provider/cloudflare"
	"github.com/limuhua/aliyun-cdn-cert/internal/provider/fastly"
	"github.com/limuhua/aliyun-cdn-cert/internal/provider/huawei"
	"github.com/limuhua/aliyun-cdn-cert/internal/provider/qiniu"
	"github.com/limuhua/aliyun-cdn-cert/internal/provider/tencent"
	"github.com/limuhua/aliyun-cdn-cert/internal/provider/ucloud"
	"github.com/limuhua/aliyun-cdn-cert/internal/provider/volcengine"
	"github.com/limuhua/aliyun-cdn-cert/internal/providertest"
	"github.com/limuhua/aliyun-cdn-cert/internal/target"
)

type fakeConfig struct {
	domains []string
}

func (c fakeConfig) Domains() []string { return c.domains }

type fakeProvider struct {
	kind       string
	label      string
	domains    []string
	parseErr   error
	result     provider.Result
	dryRunErr  error
	pushErr    error
	dryRun     func(context.Context)
	push       func(context.Context)
	parseCalls int
	dryRuns    int
	pushes     int
}

func (f *fakeProvider) Kind() string  { return f.kind }
func (f *fakeProvider) Label() string { return f.label }
func (f *fakeProvider) ParseConfig(map[string]string) (provider.Config, error) {
	f.parseCalls++
	if f.parseErr != nil {
		return nil, f.parseErr
	}
	domains := f.domains
	if domains == nil {
		domains = []string{"cdn.example.com"}
	}
	return fakeConfig{domains: domains}, nil
}
func (f *fakeProvider) DryRun(ctx context.Context, cfg provider.Config) (provider.Result, error) {
	f.dryRuns++
	if f.dryRun != nil {
		f.dryRun(ctx)
	}
	if err := ctx.Err(); err != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}
	return f.result, f.dryRunErr
}
func (f *fakeProvider) Push(ctx context.Context, cfg provider.Config, cert sdk.DeployCertificate) (provider.Result, error) {
	f.pushes++
	if f.push != nil {
		f.push(ctx)
	}
	if err := ctx.Err(); err != nil {
		return provider.Result{}, provider.ErrDeployCanceled
	}
	return f.result, f.pushErr
}

func handlerWith(p provider.Provider) *Handler {
	return &Handler{providers: map[string]provider.Provider{p.Kind(): p}}
}

func TestValidateChecksConfigWithoutNetwork(t *testing.T) {
	fake := &fakeProvider{kind: "fake-kind", label: "Fake CDN"}
	handler := handlerWith(fake)
	if err := handler.Validate(context.Background(), "fake-kind", map[string]string{}); err != nil {
		t.Fatalf("Validate returned %v", err)
	}
	if fake.parseCalls != 1 {
		t.Fatalf("parse calls = %d, want 1", fake.parseCalls)
	}

	aliyunFake := &fakeProvider{
		kind:     "bad-config",
		label:    "Bad Config",
		parseErr: sdk.InvalidConfig(target.FieldAccessKeyID, "AccessKey ID is required"),
	}
	if err := handlerWith(aliyunFake).Validate(context.Background(), "bad-config", map[string]string{}); err != nil {
		providertest.AssertInvalidConfigError(t, err, target.FieldAccessKeyID)
	}

	err := handler.Validate(context.Background(), "some-other-kind", map[string]string{})
	providertest.AssertRPCErrorCode(t, err, protocol.CodeInvalidParams)
}

func TestPushDryRunMessageStatuses(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	fake := &fakeProvider{
		kind:  "fake-kind",
		label: "Fake CDN",
		result: provider.Result{
			RequestID:    "request-dry-run",
			SSLStatus:    "off",
			DomainStatus: "online",
		},
	}
	handler := handlerWith(fake)

	message, err := handler.Push(context.Background(), providertest.DeployRequest("fake-kind", map[string]string{}, cert, true))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	for _, want := range []string{"Dry run", "Fake CDN", "request-dry-run", "1 CDN domain",
		"current SSL status is off", "current domain status is online", "No changes were made",
		cert.Leaf.NotAfter.UTC().Format(time.RFC3339)} {
		if !strings.Contains(message, want) {
			t.Fatalf("dry run message does not contain %q", want)
		}
	}
	if strings.Contains(message, "cdn.example.com") {
		t.Fatalf("dry run message contains the configured CDN domain")
	}
	providertest.AssertNoSecrets(t, message, "cdn.example.com", cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
	if fake.dryRuns != 1 || fake.pushes != 0 {
		t.Fatalf("dry runs = %d, pushes = %d", fake.dryRuns, fake.pushes)
	}
}

func TestPushSuccessMessage(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	fake := &fakeProvider{
		kind:   "fake-kind",
		label:  "Fake CDN",
		result: provider.Result{RequestID: "request-set"},
	}
	handler := handlerWith(fake)

	message, err := handler.Push(context.Background(), providertest.DeployRequest("fake-kind", map[string]string{}, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	for _, want := range []string{"request-set", "1 CDN domain", "Fake CDN target",
		cert.Leaf.NotAfter.UTC().Format(time.RFC3339)} {
		if !strings.Contains(message, want) {
			t.Fatalf("success message does not contain %q", want)
		}
	}
	if strings.Contains(message, "cdn.example.com") {
		t.Fatalf("success message contains the configured CDN domain")
	}
	providertest.AssertNoSecrets(t, message, "cdn.example.com", cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
}

func TestPushMultipleDomainsMessageCount(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	fake := &fakeProvider{
		kind:    "fake-kind",
		label:   "Fake CDN",
		domains: []string{"a.example.com", "b.example.com", "c.example.com"},
		result:  provider.Result{RequestID: "request-first"},
	}
	handler := handlerWith(fake)

	message, err := handler.Push(context.Background(), providertest.DeployRequest("fake-kind", map[string]string{}, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if !strings.Contains(message, "3 CDN domains") || !strings.Contains(message, "request-first") {
		t.Fatalf("success message is missing the domain count or request id")
	}
}

func TestPushRejectsPartiallyCoveredDomains(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	fake := &fakeProvider{
		kind:    "fake-kind",
		label:   "Fake CDN",
		domains: []string{"a.example.com", "b.example.com", "c.example.com"},
	}
	handler := handlerWith(fake)

	_, err := handler.Push(context.Background(), providertest.DeployRequest("fake-kind", map[string]string{}, cert, false))
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if fake.pushes != 0 {
		t.Fatalf("provider was called although one domain is not covered")
	}
	if !strings.Contains(err.Error(), "entry 3 of 3") {
		t.Fatalf("error message does not identify the uncovered entry")
	}
	if strings.Contains(err.Error(), "c.example.com") || strings.Contains(err.Error(), "a.example.com") || strings.Contains(err.Error(), "b.example.com") {
		t.Fatalf("error message leaked a configured domain")
	}
}

func TestPushRejectsMismatchedPrivateKey(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	req := providertest.DeployRequest("fake-kind", map[string]string{}, cert, false)
	req.Certificate.PrivateKeyPEM = providertest.UnrelatedPrivateKeyPEM(t)
	fake := &fakeProvider{kind: "fake-kind", label: "Fake CDN"}
	handler := handlerWith(fake)

	_, err := handler.Push(context.Background(), req)
	providertest.AssertRPCErrorCode(t, err, protocol.CodeInvalidParams)
	if fake.pushes != 0 {
		t.Fatalf("provider was called for an invalid key pair")
	}
}

func TestPushRejectsDomainOutsideCertificate(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	fake := &fakeProvider{kind: "fake-kind", label: "Fake CDN", domains: []string{"other.example.com"}}
	handler := handlerWith(fake)

	_, err := handler.Push(context.Background(), providertest.DeployRequest("fake-kind", map[string]string{}, cert, false))
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if fake.pushes != 0 {
		t.Fatalf("provider was called although the certificate does not cover the domain")
	}
	if strings.Contains(err.Error(), "other.example.com") {
		t.Fatalf("error message contains the configured domain")
	}
}

func TestPushEmptyConfigFailsBeforeCertificates(t *testing.T) {
	p := aliyun.New()
	handler := handlerWith(p)

	req := providertest.DeployRequest(aliyun.Kind, map[string]string{}, providertest.Cert{}, false)
	req.Certificate.CertificatePEM = ""
	req.Certificate.PrivateKeyPEM = ""

	_, err := handler.Push(context.Background(), req)
	providertest.AssertInvalidConfigError(t, err, target.FieldAccessKeyID)
}

func TestPushRejectsUnknownKind(t *testing.T) {
	fake := &fakeProvider{kind: "fake-kind", label: "Fake CDN"}
	handler := handlerWith(fake)

	req := providertest.DeployRequest("not-a-kind", map[string]string{}, providertest.Cert{}, false)
	_, err := handler.Push(context.Background(), req)
	providertest.AssertRPCErrorCode(t, err, protocol.CodeInvalidParams)
	if fake.pushes != 0 {
		t.Fatalf("provider was called for an unknown kind")
	}
}

func TestPushRejectsEmptyCertificate(t *testing.T) {
	fake := &fakeProvider{kind: "fake-kind", label: "Fake CDN"}
	handler := handlerWith(fake)

	req := providertest.DeployRequest("fake-kind", map[string]string{}, providertest.Cert{}, false)
	_, err := handler.Push(context.Background(), req)
	providertest.AssertRPCErrorCode(t, err, protocol.CodeInvalidParams)
	if fake.pushes != 0 {
		t.Fatalf("provider was called with an empty certificate")
	}
}

func TestPushWithCanceledContextDoesNotCallProvider(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	fake := &fakeProvider{kind: "fake-kind", label: "Fake CDN"}
	handler := handlerWith(fake)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := handler.Push(ctx, providertest.DeployRequest("fake-kind", map[string]string{}, cert, false))
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	if fake.pushes != 0 {
		t.Fatalf("provider was called although the request context was already canceled")
	}
	if !strings.Contains(rpcErr.Message, "canceled before contacting Fake CDN") {
		t.Fatalf("unexpected cancellation message")
	}
}

func TestPushStopsAfterOverallTimeout(t *testing.T) {
	previous := deployTotalTimeout
	deployTotalTimeout = 10 * time.Millisecond
	defer func() {
		deployTotalTimeout = previous
	}()

	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	fake := &fakeProvider{
		kind:    "fake-kind",
		label:   "Fake CDN",
		domains: []string{"a.example.com", "b.example.com", "c.example.com"},
		push: func(context.Context) {
			time.Sleep(50 * time.Millisecond)
		},
		result: provider.Result{RequestID: "request-first"},
	}
	handler := handlerWith(fake)

	message, err := handler.Push(context.Background(), providertest.DeployRequest("fake-kind", map[string]string{}, cert, false))
	if message != "" {
		t.Fatalf("Push returned a message after the overall timeout")
	}
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	if !strings.Contains(rpcErr.Message, "canceled or timed out while contacting Fake CDN") {
		t.Fatalf("unexpected overall-timeout message")
	}
	if fake.pushes != 1 {
		t.Fatalf("provider was called %d times, want 1", fake.pushes)
	}
}

func TestPushMapsProviderCanceledError(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	fake := &fakeProvider{
		kind:    "fake-kind",
		label:   "Fake CDN",
		pushErr: provider.ErrDeployCanceled,
	}
	handler := handlerWith(fake)

	_, err := handler.Push(context.Background(), providertest.DeployRequest("fake-kind", map[string]string{}, cert, false))
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	if !strings.Contains(rpcErr.Message, "canceled or timed out while contacting Fake CDN") {
		t.Fatalf("unexpected cancellation message")
	}
}

func TestPushAnnotatesDomainFailureEntry(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	fake := &fakeProvider{
		kind:    "fake-kind",
		label:   "Fake CDN",
		domains: []string{"a.example.com", "b.example.com", "c.example.com"},
		pushErr: &provider.DomainFailure{
			Entry: 2,
			Err:   sdk.InvalidConfig(target.FieldCDNDomain, "domain rejected"),
		},
	}
	handler := handlerWith(fake)

	_, err := handler.Push(context.Background(), providertest.DeployRequest("fake-kind", map[string]string{}, cert, false))
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if !strings.Contains(err.Error(), "entry 2 of 3") {
		t.Fatalf("error message does not identify the failing entry")
	}
	if !strings.Contains(err.Error(), "domain rejected") {
		t.Fatalf("error message lost the provider message")
	}
}

func TestPushCredentialErrorsAreNotAnnotated(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	fake := &fakeProvider{
		kind:    "fake-kind",
		label:   "Fake CDN",
		domains: []string{"a.example.com", "b.example.com", "c.example.com"},
		pushErr: sdk.InvalidConfig(target.FieldAccessKeyID, "credential rejected"),
	}
	handler := handlerWith(fake)

	_, err := handler.Push(context.Background(), providertest.DeployRequest("fake-kind", map[string]string{}, cert, false))
	providertest.AssertInvalidConfigError(t, err, target.FieldAccessKeyID)
	if strings.Contains(err.Error(), "entry ") {
		t.Fatalf("credential error was annotated with a domain entry")
	}
}

func TestPushMessageDoesNotEchoCertificateName(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	fake := &fakeProvider{
		kind:    "fake-kind",
		label:   "Fake CDN",
		domains: []string{"a.example.com", "b.example.com", "c.example.com"},
		result:  provider.Result{RequestID: "request-name"},
	}
	handler := handlerWith(fake)

	for _, dryRun := range []bool{true, false} {
		name := "real push"
		if dryRun {
			name = "dry run"
		}
		t.Run(name, func(t *testing.T) {
			req := providertest.DeployRequest("fake-kind", map[string]string{}, cert, dryRun)
			req.Certificate.Name = "a.example.com"

			message, err := handler.Push(context.Background(), req)
			if err != nil {
				t.Fatalf("Push returned %v", err)
			}
			if strings.Contains(message, "a.example.com") {
				t.Fatalf("message echoed the certificate name that equals the first CDN domain")
			}
			providertest.AssertNoSecrets(t, message, "a.example.com", "b.example.com", "c.example.com",
				cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
		})
	}
}

func TestHandlerRejectsConfigWithoutDomains(t *testing.T) {
	empty := &fakeProvider{
		kind:    "empty-domain",
		label:   "Empty Domain",
		domains: []string{},
	}
	handler := handlerWith(empty)

	err := handler.Validate(context.Background(), "empty-domain", map[string]string{})
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)

	_, err = handler.Push(context.Background(), providertest.DeployRequest("empty-domain", map[string]string{}, providertest.Cert{}, false))
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if empty.pushes != 0 {
		t.Fatalf("provider was called without domains")
	}
}

func TestDefaultRegistryContainsExpectedProviders(t *testing.T) {
	registry := defaultProviders()
	want := map[string]string{
		aliyun.Kind:     aliyun.Label,
		tencent.Kind:    tencent.Label,
		huawei.Kind:     huawei.Label,
		cloudflare.Kind: cloudflare.Label,
		baidu.Kind:      baidu.Label,
		volcengine.Kind: volcengine.Label,
		qiniu.Kind:      qiniu.Label,
		bunny.Kind:      bunny.Label,
		ucloud.Kind:     ucloud.Label,
		fastly.Kind:     fastly.Label,
	}
	if len(registry) != len(want) {
		t.Fatalf("registry has %d providers, want %d", len(registry), len(want))
	}
	for kind, label := range want {
		p, ok := registry[kind]
		if !ok {
			t.Fatalf("registry is missing %q", kind)
		}
		if p.Label() != label {
			t.Fatalf("provider %q label = %q", kind, p.Label())
		}
	}
}
