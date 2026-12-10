package aliyun

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/aliyun-cdn-cert/internal/provider"
	"github.com/limuhua/aliyun-cdn-cert/internal/providertest"
	"github.com/limuhua/aliyun-cdn-cert/internal/target"
)

var (
	_ provider.Provider = (*aliyunProvider)(nil)
	_ provider.Config   = aliyunConfig{}
)

func aliyunValues() map[string]string {
	return map[string]string{
		target.FieldAccessKeyID:     "LTAI5tFakeAccessKeyId",
		target.FieldAccessKeySecret: "fake-access-key-secret-0123456789",
		target.FieldCDNDomain:       "cdn.example.com",
		fieldCertRegion:             "",
	}
}

func withFake(fake *providertest.FakeCDN) *aliyunProvider {
	return &aliyunProvider{newDoer: func() provider.HTTPDoer { return fake }}
}

func mustConfig(t *testing.T, values map[string]string) aliyunConfig {
	t.Helper()
	cfg, err := parseConfig(values)
	if err != nil {
		t.Fatalf("parseConfig returned %v", err)
	}
	return cfg
}

func describeResponse(requestID, sslStatus, domainStatus string) *http.Response {
	return providertest.JSONResponse(http.StatusOK, map[string]any{
		"RequestId": requestID,
		"GetDomainDetailModel": map[string]any{
			"ServerCertificateStatus": sslStatus,
			"DomainStatus":            domainStatus,
		},
	})
}

func setResponse(requestID string) *http.Response {
	return providertest.JSONResponse(http.StatusOK, map[string]any{"RequestId": requestID})
}

func errorResponse(status int, code, message, requestID string) *http.Response {
	return providertest.JSONResponse(status, map[string]any{
		"RequestId": requestID,
		"Code":      code,
		"Message":   message,
		"HostId":    "cdn.aliyuncs.com",
	})
}

func TestParseConfigDefaultsAndNormalizes(t *testing.T) {
	cfg, err := parseConfig(map[string]string{
		target.FieldAccessKeyID:     "  LTAI-test-id  ",
		target.FieldAccessKeySecret: "  test-secret  ",
		target.FieldCDNDomain:       "  CDN.Example.COM.  ",
	})
	if err != nil {
		t.Fatalf("parseConfig returned %v", err)
	}

	if cfg.AccessKeyID != "LTAI-test-id" {
		t.Fatalf("AccessKeyID has unexpected length %d", len(cfg.AccessKeyID))
	}
	if cfg.AccessKeySecret != "test-secret" {
		t.Fatalf("AccessKeySecret has unexpected length %d", len(cfg.AccessKeySecret))
	}
	if len(cfg.CDNDomains) != 1 || cfg.CDNDomains[0] != "cdn.example.com" {
		t.Fatalf("CDNDomains was not normalized to the expected single value")
	}
	if cfg.CertRegion != regionDefault {
		t.Fatalf("CertRegion was not the default value")
	}
}

func TestParseConfigKeepsExplicitRegion(t *testing.T) {
	cfg, err := parseConfig(map[string]string{
		target.FieldAccessKeyID:     "LTAI-test-id",
		target.FieldAccessKeySecret: "test-secret",
		target.FieldCDNDomain:       "cdn.example.com",
		fieldCertRegion:             regionInternational,
	})
	if err != nil {
		t.Fatalf("parseConfig returned %v", err)
	}
	if cfg.CertRegion != regionInternational {
		t.Fatalf("CertRegion was not the explicit value")
	}
}

func TestParseConfigRejectsBadFields(t *testing.T) {
	cases := []struct {
		name   string
		values map[string]string
		field  string
	}{
		{
			name: "missing access key id",
			values: map[string]string{
				target.FieldAccessKeySecret: "test-secret",
				target.FieldCDNDomain:       "cdn.example.com",
			},
			field: target.FieldAccessKeyID,
		},
		{
			name: "missing access key secret",
			values: map[string]string{
				target.FieldAccessKeyID: "LTAI-test-id",
				target.FieldCDNDomain:   "cdn.example.com",
			},
			field: target.FieldAccessKeySecret,
		},
		{
			name: "missing domain",
			values: map[string]string{
				target.FieldAccessKeyID:     "LTAI-test-id",
				target.FieldAccessKeySecret: "test-secret",
			},
			field: target.FieldCDNDomain,
		},
		{
			name: "bad region",
			values: map[string]string{
				target.FieldAccessKeyID:     "LTAI-test-id",
				target.FieldAccessKeySecret: "test-secret",
				target.FieldCDNDomain:       "cdn.example.com",
				fieldCertRegion:             "us-west-1",
			},
			field: fieldCertRegion,
		},
		{
			name: "domain with scheme",
			values: map[string]string{
				target.FieldAccessKeyID:     "LTAI-test-id",
				target.FieldAccessKeySecret: "test-secret",
				target.FieldCDNDomain:       "https://cdn.example.com",
			},
			field: target.FieldCDNDomain,
		},
		{
			name: "domain with path",
			values: map[string]string{
				target.FieldAccessKeyID:     "LTAI-test-id",
				target.FieldAccessKeySecret: "test-secret",
				target.FieldCDNDomain:       "cdn.example.com/path",
			},
			field: target.FieldCDNDomain,
		},
		{
			name: "malformed wildcard domain",
			values: map[string]string{
				target.FieldAccessKeyID:     "LTAI-test-id",
				target.FieldAccessKeySecret: "test-secret",
				target.FieldCDNDomain:       "*.*.example.com",
			},
			field: target.FieldCDNDomain,
		},
		{
			name: "single label",
			values: map[string]string{
				target.FieldAccessKeyID:     "LTAI-test-id",
				target.FieldAccessKeySecret: "test-secret",
				target.FieldCDNDomain:       "localhost",
			},
			field: target.FieldCDNDomain,
		},
		{
			name: "underscore",
			values: map[string]string{
				target.FieldAccessKeyID:     "LTAI-test-id",
				target.FieldAccessKeySecret: "test-secret",
				target.FieldCDNDomain:       "bad_domain.example.com",
			},
			field: target.FieldCDNDomain,
		},
		{
			name: "leading hyphen",
			values: map[string]string{
				target.FieldAccessKeyID:     "LTAI-test-id",
				target.FieldAccessKeySecret: "test-secret",
				target.FieldCDNDomain:       "-bad.example.com",
			},
			field: target.FieldCDNDomain,
		},
		{
			name: "empty label",
			values: map[string]string{
				target.FieldAccessKeyID:     "LTAI-test-id",
				target.FieldAccessKeySecret: "test-secret",
				target.FieldCDNDomain:       "cdn..example.com",
			},
			field: target.FieldCDNDomain,
		},
		{
			name: "non ascii hostname",
			values: map[string]string{
				target.FieldAccessKeyID:     "LTAI-test-id",
				target.FieldAccessKeySecret: "test-secret",
				target.FieldCDNDomain:       "cdn.例子.com",
			},
			field: target.FieldCDNDomain,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseConfig(tc.values)
			providertest.AssertInvalidConfigError(t, err, tc.field)
		})
	}
}

func TestParseConfigAcceptsWildcards(t *testing.T) {
	cfg, err := parseConfig(map[string]string{
		target.FieldAccessKeyID:     "LTAI-test-id",
		target.FieldAccessKeySecret: "test-secret",
		target.FieldCDNDomain:       "*.Example.COM., cdn.example.com, *.cdn.example.com.",
	})
	if err != nil {
		t.Fatalf("parseConfig returned %v", err)
	}
	want := []string{"*.example.com", "cdn.example.com", "*.cdn.example.com"}
	if len(cfg.CDNDomains) != len(want) {
		t.Fatalf("got %d domains, want %d", len(cfg.CDNDomains), len(want))
	}
	for i := range want {
		if cfg.CDNDomains[i] != want[i] {
			t.Fatalf("wildcard entry differs at index %d", i)
		}
	}
}

func TestEndpointForRegion(t *testing.T) {
	if got := endpointForRegion(regionDefault); got != endpointDomestic {
		t.Fatalf("endpoint for %q = %q", regionDefault, got)
	}
	if got := endpointForRegion(regionInternational); got != endpointInternational {
		t.Fatalf("endpoint for %q = %q", regionInternational, got)
	}
	if got := endpointForRegion(""); got != endpointDomestic {
		t.Fatalf("endpoint for empty region = %q", got)
	}
}

func TestAliyunDryRunOnlyCallsDescribe(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := aliyunValues()
	values[fieldCertRegion] = regionInternational
	fake := &providertest.FakeCDN{Responses: []*http.Response{describeResponse("request-dry-run", "off", "online")}}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	result, err := p.DryRun(context.Background(), cfg)
	if err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
	call := fake.Calls[0]
	if call.Action != "DescribeCdnDomainDetail" {
		t.Fatalf("dry run called %q", call.Action)
	}
	if got := call.Form.Get("DomainName"); got != "cdn.example.com" {
		t.Fatalf("Describe DomainName was not the configured value")
	}
	if _, ok := call.Form["CertRegion"]; ok {
		t.Fatalf("Describe request must not send CertRegion")
	}
	if call.URL.Host != endpointInternational {
		t.Fatalf("Describe endpoint = %q, want the international endpoint", call.URL.Host)
	}
	if call.URL.RawQuery != "" {
		t.Fatalf("request parameters were placed in the URL query")
	}
	if result.RequestID != "request-dry-run" || result.SSLStatus != "off" || result.DomainStatus != "online" {
		t.Fatalf("dry run result = %+v", result)
	}
	if strings.Contains(result.RequestID, cert.CertPEM) || strings.Contains(result.SSLStatus, values[target.FieldCDNDomain]) {
		t.Fatalf("result contains secret material")
	}
}

func TestAliyunExpandConfigWithoutWildcardDoesNotListDomains(t *testing.T) {
	values := aliyunValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com"
	fake := &providertest.FakeCDN{}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 0 {
		t.Fatalf("ExpandConfig made %d API calls for a config without wildcards", len(fake.Calls))
	}
	got, ok := expanded.(aliyunConfig)
	if !ok {
		t.Fatalf("expanded config type = %T, want aliyunConfig", expanded)
	}
	if got.CertRegion != cfg.CertRegion || got.AccessKeyID != cfg.AccessKeyID || got.AccessKeySecret != cfg.AccessKeySecret {
		t.Fatalf("expanded config did not preserve the original fields")
	}
	if len(got.CDNDomains) != 2 || got.CDNDomains[0] != "a.example.com" || got.CDNDomains[1] != "b.example.com" {
		t.Fatalf("expanded config changed the exact domain entries")
	}
}

func TestAliyunExpandConfigReplacesWildcardsWithSortedMatches(t *testing.T) {
	values := aliyunValues()
	values[target.FieldCDNDomain] = "*.wild.example.com, cdn.example.com, other.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		userDomainsResponse("request-list", 6,
			"B.wild.example.com", "A.wild.example.com", "a.deep.wild.example.com",
			"wild.example.com", "cdn.example.com", "extra.other.com"),
	}}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 1 || fake.Calls[0].Action != "DescribeUserDomains" {
		t.Fatalf("ExpandConfig did not make exactly one list call")
	}
	got := expanded.(aliyunConfig)
	want := []string{"a.wild.example.com", "b.wild.example.com", "cdn.example.com", "other.example.com"}
	if len(got.CDNDomains) != len(want) {
		t.Fatalf("expanded %d domains, want %d", len(got.CDNDomains), len(want))
	}
	for i := range want {
		if got.CDNDomains[i] != want[i] {
			t.Fatalf("expanded domain order differs at index %d", i)
		}
	}
}

func TestAliyunExpandConfigDeduplicatesAcrossEntriesInFirstSeenOrder(t *testing.T) {
	values := aliyunValues()
	values[target.FieldCDNDomain] = "*.wild.example.com, B.wild.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		userDomainsResponse("request-list", 2, "b.wild.example.com", "a.wild.example.com"),
	}}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	got := expanded.(aliyunConfig)
	want := []string{"a.wild.example.com", "b.wild.example.com"}
	if len(got.CDNDomains) != len(want) {
		t.Fatalf("expanded %d domains, want %d", len(got.CDNDomains), len(want))
	}
	for i := range want {
		if got.CDNDomains[i] != want[i] {
			t.Fatalf("expanded domain order differs at index %d", i)
		}
	}
}

func TestAliyunExpandConfigZeroMatchIsInvalidConfig(t *testing.T) {
	values := aliyunValues()
	values[target.FieldCDNDomain] = "*.nomatch.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		userDomainsResponse("request-list", 1, "a.other.example.com"),
	}}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if !strings.Contains(err.Error(), "wildcard entry 1 of 1") {
		t.Fatalf("zero-match error does not identify the wildcard entry: %v", err)
	}
	if !strings.Contains(err.Error(), "only normal-status CDN domains participate in matching") {
		t.Fatalf("zero-match error does not explain which domains participate: %v", err)
	}
	if !strings.Contains(err.Error(), "console") {
		t.Fatalf("zero-match error does not tell the user to fix domains in the console: %v", err)
	}
	if strings.Contains(err.Error(), "nomatch") || strings.Contains(err.Error(), "other.example.com") ||
		strings.Contains(err.Error(), values[target.FieldAccessKeyID]) ||
		strings.Contains(err.Error(), values[target.FieldAccessKeySecret]) {
		t.Fatalf("zero-match error leaked a domain or credential")
	}
}

func TestAliyunExpandConfigEnforcesExpandedLimit(t *testing.T) {
	values := aliyunValues()
	values[target.FieldCDNDomain] = "*.many.example.com"
	names := make([]string, target.MaxCDNDomains+5)
	for i := range names {
		names[i] = fmt.Sprintf("d%d.many.example.com", i)
	}
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		userDomainsResponse("request-list", len(names), names...),
	}}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if !strings.Contains(err.Error(), fmt.Sprintf("at most %d", target.MaxCDNDomains)) {
		t.Fatalf("expanded-limit error does not state the limit: %v", err)
	}
	// The message reports the actual number of matches, not the first value
	// that crossed the limit.
	if !strings.Contains(err.Error(), fmt.Sprintf("produced %d CDN domains", len(names))) {
		t.Fatalf("expanded-limit error does not report the actual match count: %v", err)
	}
	if strings.Contains(err.Error(), "many.example.com") || strings.Contains(err.Error(), values[target.FieldAccessKeyID]) {
		t.Fatalf("expanded-limit error leaked a domain or credential")
	}
}

func TestAliyunExpandConfigCountsExactEntriesTowardLimit(t *testing.T) {
	values := aliyunValues()
	exact := make([]string, target.MaxCDNDomains-1)
	for i := range exact {
		exact[i] = fmt.Sprintf("exact%d.example.com", i)
	}
	values[target.FieldCDNDomain] = strings.Join(exact, ",") + ", *.many.example.com"
	names := make([]string, 2)
	for i := range names {
		names[i] = fmt.Sprintf("d%d.many.example.com", i)
	}
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		userDomainsResponse("request-list", len(names), names...),
	}}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if !strings.Contains(err.Error(), fmt.Sprintf("produced %d CDN domains", target.MaxCDNDomains+1)) {
		t.Fatalf("expanded-limit error does not count exact entries: %v", err)
	}
}

func TestAliyunExpandConfigMixesWildcardsAndExactEntries(t *testing.T) {
	values := aliyunValues()
	values[target.FieldCDNDomain] = "*.a.example.com, exact.example.com, *.b.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		userDomainsResponse("request-list", 4,
			"b1.b.example.com", "EXACT.example.com.", "a2.a.example.com", "a1.a.example.com"),
	}}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	got := expanded.(aliyunConfig)
	want := []string{"a1.a.example.com", "a2.a.example.com", "exact.example.com", "b1.b.example.com"}
	if len(got.CDNDomains) != len(want) {
		t.Fatalf("expanded %d domains, want %d", len(got.CDNDomains), len(want))
	}
	for i := range want {
		if got.CDNDomains[i] != want[i] {
			t.Fatalf("expanded domain order differs at index %d", i)
		}
	}
}

func TestAliyunExpandConfigRejectsInvalidRemoteDomains(t *testing.T) {
	values := aliyunValues()
	values[target.FieldCDNDomain] = "*.example.com"
	for _, remote := range []string{"*.evil.example.com", "203.0.113.10", "cdn.例子.example.com"} {
		t.Run(remote, func(t *testing.T) {
			fake := &providertest.FakeCDN{Responses: []*http.Response{
				userDomainsResponse("request-list", 1, remote),
			}}
			p := withFake(fake)
			cfg := mustConfig(t, values)

			_, err := p.ExpandConfig(context.Background(), cfg)
			rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
			if !strings.Contains(rpcErr.Message, "invalid domain name") {
				t.Fatalf("unexpected invalid-remote-domain message")
			}
			providertest.AssertNoSecrets(t, rpcErr.Message,
				remote, "evil", "例子", values[target.FieldAccessKeyID], values[target.FieldAccessKeySecret],
			)
		})
	}
}

func TestAliyunExpandConfigMapsListSentinelsToClearInternalErrors(t *testing.T) {
	cases := []struct {
		name    string
		err     error
		message string
		reason  string
	}{
		{name: "pagination limit", err: errAliyunPaginationLimit, message: "pagination limit", reason: "pagination_limit"},
		{name: "page number mismatch", err: errAliyunPageNumberMismatch, message: "unexpected page number", reason: "page_number_mismatch"},
		{name: "repeated page", err: errAliyunPaginationRepeat, message: "repeated page", reason: "pagination_repeat"},
		{name: "incomplete list", err: errAliyunPaginationIncomplete, message: "ended before all domains", reason: "pagination_incomplete"},
		{name: "inconsistent total", err: errAliyunTotalCountInvalid, message: "inconsistent total count", reason: "total_count_invalid"},
		{name: "invalid remote domain", err: errAliyunInvalidDomainName, message: "invalid domain name", reason: "invalid_domain_name"},
		{name: "response too large", err: errAliyunResponseTooLarge, message: "size limit", reason: "response_too_large"},
		{name: "unreadable response", err: errAliyunUnreadable, message: "unreadable", reason: "unreadable_response"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buffer bytes.Buffer
			previous := sdk.Logger
			sdk.Logger = sdk.NewLogger(&buffer)
			defer func() {
				sdk.Logger = previous
			}()

			mapped := describeUserDomainsFailure(tc.err)
			rpcErr := providertest.AssertRPCErrorCode(t, mapped, protocol.CodeInternalError)
			if !strings.Contains(rpcErr.Message, tc.message) {
				t.Fatalf("message does not describe the failure: %s", rpcErr.Message)
			}
			providertest.AssertNoSecrets(t, rpcErr.Message,
				"LTAI-test-id", "cdn.example.com", "a.example.com",
			)
			logText := buffer.String()
			if strings.Contains(logText, "code= status=0") {
				t.Fatalf("log line has a misleading empty code and status: %s", logText)
			}
			if !strings.Contains(logText, "reason="+tc.reason) {
				t.Fatalf("log line does not carry a clear sentinel reason: %s", logText)
			}
		})
	}
}

func TestAliyunExpandConfigListPermissionFailureMapsToAccessKey(t *testing.T) {
	values := aliyunValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		errorResponse(http.StatusForbidden, "NoPermission",
			"not authorized for a.example.com with "+values[target.FieldAccessKeySecret], "request-error"),
	}}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	providertest.AssertInvalidConfigError(t, err, target.FieldAccessKeyID)
	if !strings.Contains(err.Error(), "cdn:DescribeUserDomains") {
		t.Fatalf("permission error does not mention the list permission: %v", err)
	}
	if !strings.Contains(err.Error(), "certificates. Expanding wildcard CDN domains") {
		t.Fatalf("permission error sentences were concatenated without a period: %v", err)
	}
	providertest.AssertNoSecrets(t, err.Error(),
		values[target.FieldAccessKeyID], values[target.FieldAccessKeySecret],
		"example.com", "a.example.com", "not authorized",
	)
}

func TestAliyunExpandConfigListServerErrorIsInternal(t *testing.T) {
	values := aliyunValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		errorResponse(http.StatusInternalServerError, "InternalError", "upstream failed for a.example.com", "request-error"),
	}}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	providertest.AssertNoSecrets(t, rpcErr.Message,
		values[target.FieldAccessKeyID], values[target.FieldAccessKeySecret], "a.example.com", "upstream failed",
	)
}

func TestAliyunExpandConfigHonorsCanceledContext(t *testing.T) {
	values := aliyunValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeCDN{}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := p.ExpandConfig(ctx, cfg)
	if !errors.Is(err, provider.ErrDeployCanceled) {
		t.Fatalf("error = %v, want ErrDeployCanceled", err)
	}
	if len(fake.Calls) != 0 {
		t.Fatalf("ExpandConfig contacted the API with a canceled context")
	}
}

func TestAliyunExpandConfigThenPushUsesExpandedDomains(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := aliyunValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		userDomainsResponse("request-list", 2, "a.example.com", "b.example.com"),
		setResponse("request-first"),
		errorResponse(http.StatusNotFound, "InvalidDomain.NotFound",
			"The specified domain b.example.com does not exist.", "request-error"),
	}}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	got := expanded.(aliyunConfig)
	if len(got.CDNDomains) != 2 || got.CDNDomains[0] != "a.example.com" || got.CDNDomains[1] != "b.example.com" {
		t.Fatalf("expanded domains are not the sorted matches")
	}

	_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure from the second expanded domain")
	}
	if failure.Entry != 2 {
		t.Fatalf("entry = %d, want 2", failure.Entry)
	}
	if len(fake.Calls) != 3 {
		t.Fatalf("API calls = %d, want one list and two set calls", len(fake.Calls))
	}
	if fake.Calls[1].Action != "SetCdnDomainSSLCertificate" || fake.Calls[1].Form.Get("DomainName") != "a.example.com" {
		t.Fatalf("first push did not use the first expanded domain")
	}
	if fake.Calls[2].Action != "SetCdnDomainSSLCertificate" || fake.Calls[2].Form.Get("DomainName") != "b.example.com" {
		t.Fatalf("second push did not use the second expanded domain")
	}
	if strings.Contains(failure.Err.Error(), "b.example.com") || strings.Contains(failure.Err.Error(), "The specified domain") {
		t.Fatalf("failure error leaked the domain or remote text")
	}
}

func TestAliyunPushExpandedDomainFailureNamesWildcardEntry(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"exact.example.com", "a.wild.example.com", "b.wild.example.com"})
	values := aliyunValues()
	values[target.FieldCDNDomain] = "exact.example.com, *.wild.example.com, other.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		userDomainsResponse("request-list", 2, "a.wild.example.com", "b.wild.example.com"),
		setResponse("request-exact"),
		setResponse("request-a"),
		errorResponse(http.StatusNotFound, "InvalidDomain.NotFound",
			"The specified domain b.wild.example.com does not exist.", "request-error"),
	}}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}

	_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure from the third expanded domain")
	}
	if failure.Entry != 3 {
		t.Fatalf("entry = %d, want 3", failure.Entry)
	}
	if !failure.Expanded {
		t.Fatalf("domain failure does not report that the list was expanded")
	}
	message := failure.Err.Error()
	if !strings.Contains(message, "expanded from wildcard entry 2 of 3") {
		t.Fatalf("failure does not name the source wildcard entry: %s", message)
	}
	if strings.Contains(message, "b.wild.example.com") || strings.Contains(message, "a.wild.example.com") ||
		strings.Contains(message, "does not exist") {
		t.Fatalf("failure leaked the domain or the remote message")
	}
	if len(fake.Calls) != 4 {
		t.Fatalf("API calls = %d, want one list and three set calls", len(fake.Calls))
	}
}

func TestAliyunPushExpandedExactDomainFailureNamesConfigEntry(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.wild.example.com", "b.wild.example.com", "exact.example.com"})
	values := aliyunValues()
	values[target.FieldCDNDomain] = "*.wild.example.com, exact.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		userDomainsResponse("request-list", 2, "a.wild.example.com", "b.wild.example.com"),
		setResponse("request-a"),
		setResponse("request-b"),
		errorResponse(http.StatusNotFound, "InvalidDomain.NotFound",
			"The specified domain exact.example.com does not exist.", "request-error"),
	}}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}

	// Wildcard expansion shifts the exact entry to position 3 of the expanded
	// list, but the failure must still name config entry 2 of 2 and must not
	// repeat the wildcard origin.
	_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure from the exact entry")
	}
	if failure.Entry != 3 {
		t.Fatalf("entry = %d, want 3", failure.Entry)
	}
	if !failure.Expanded {
		t.Fatalf("domain failure does not report that the list was expanded")
	}
	message := failure.Err.Error()
	if !strings.Contains(message, "config entry 2 of 2") {
		t.Fatalf("failure does not name the source config entry: %s", message)
	}
	if strings.Contains(message, "wildcard entry") {
		t.Fatalf("failure repeated a wildcard source for an exact entry: %s", message)
	}
	if strings.Contains(message, "exact.example.com") || strings.Contains(message, "does not exist") {
		t.Fatalf("failure leaked the domain or the remote message")
	}
	if len(fake.Calls) != 4 {
		t.Fatalf("API calls = %d, want one list and three set calls", len(fake.Calls))
	}
}

func TestAliyunPushWildcardOriginOnlyAnnotatesDomainErrors(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := aliyunValues()
	values[target.FieldCDNDomain] = "*.example.com"

	cases := []struct {
		name      string
		response  *http.Response
		wantField string
		internal  bool
	}{
		{
			name: "credential error",
			response: errorResponse(http.StatusNotFound, "InvalidAccessKeyId.NotFound",
				"The specified AccessKey ID does not exist.", "request-error"),
			wantField: target.FieldAccessKeyID,
		},
		{
			name: "internal error",
			response: errorResponse(http.StatusInternalServerError, "InternalError",
				"upstream failed for b.example.com", "request-error"),
			internal: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeCDN{Responses: []*http.Response{
				userDomainsResponse("request-list", 2, "a.example.com", "b.example.com"),
				setResponse("request-a"),
				tc.response,
			}}
			p := withFake(fake)
			expanded, err := p.ExpandConfig(context.Background(), mustConfig(t, values))
			if err != nil {
				t.Fatalf("ExpandConfig returned %v", err)
			}

			_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
			var failure *provider.DomainFailure
			if !errors.As(err, &failure) {
				t.Fatalf("expected a domain failure from the second expanded domain")
			}
			if failure.Entry != 2 || !failure.Expanded {
				t.Fatalf("domain failure = entry %d, expanded %t", failure.Entry, failure.Expanded)
			}
			if tc.internal {
				providertest.AssertRPCErrorCode(t, failure.Err, protocol.CodeInternalError)
			} else {
				providertest.AssertInvalidConfigError(t, failure.Err, tc.wantField)
			}
			message := failure.Err.Error()
			if strings.Contains(message, "wildcard entry") || strings.Contains(message, "config entry") {
				t.Fatalf("non-domain error was annotated with a config source: %s", message)
			}
			if strings.Contains(message, "b.example.com") || strings.Contains(message, "upstream failed") {
				t.Fatalf("failure leaked the domain or the remote message")
			}
		})
	}
}

// stepCancelContext reports context.Canceled after a fixed number of Err
// calls. It lets a test stop ExpandConfig at a precise checkpoint, including
// inside the wildcard matching loop.
type stepCancelContext struct {
	context.Context
	remaining int32
}

func (c *stepCancelContext) Err() error {
	if atomic.AddInt32(&c.remaining, -1) <= 0 {
		return context.Canceled
	}
	return nil
}

func TestAliyunExpandConfigCancelsMidMatchLoop(t *testing.T) {
	values := aliyunValues()
	values[target.FieldCDNDomain] = "*.example.com"
	names := make([]string, 1024)
	for i := range names {
		names[i] = fmt.Sprintf("d%d.example.com", i)
	}
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		userDomainsResponse("request-list", len(names), names...),
	}}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	// ExpandConfig checks the context seven times before the matching loop
	// reaches its second periodic check (j == 256): the pre-call guard, the
	// pagination guard, the fake transport, the post-list guard, the entry
	// guard, and the j == 0 guard. Canceling on the seventh check therefore
	// lands inside the matching loop.
	ctx := &stepCancelContext{Context: context.Background(), remaining: 7}

	_, err := p.ExpandConfig(ctx, cfg)
	if !errors.Is(err, provider.ErrDeployCanceled) {
		t.Fatalf("error = %v, want ErrDeployCanceled", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want one list call", len(fake.Calls))
	}
}

func TestAliyunPushReusesExpansionClient(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com"})
	values := aliyunValues()
	values[target.FieldCDNDomain] = "*.example.com"
	created := 0
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		userDomainsResponse("request-list", 1, "a.example.com"),
		setResponse("request-set"),
	}}
	p := &aliyunProvider{newDoer: func() provider.HTTPDoer {
		created++
		return fake
	}}
	cfg := mustConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if _, err := p.Push(context.Background(), expanded, cert.DeployCertificate()); err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if created != 1 {
		t.Fatalf("created %d HTTP clients, want a single reused client", created)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want one list and one set call", len(fake.Calls))
	}
}

func TestAliyunPushRealSetRequestFields(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := aliyunValues()
	values[fieldCertRegion] = regionInternational
	fake := &providertest.FakeCDN{Responses: []*http.Response{setResponse("request-set")}}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	result, err := p.Push(context.Background(), cfg, cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
	call := fake.Calls[0]
	if call.Action != "SetCdnDomainSSLCertificate" {
		t.Fatalf("real push called %q", call.Action)
	}
	form := call.Form
	if got := form.Get("DomainName"); got != "cdn.example.com" {
		t.Fatalf("DomainName was not the configured value")
	}
	if got := form.Get("CertType"); got != "upload" {
		t.Fatalf("CertType = %q", got)
	}
	if got := form.Get("SSLProtocol"); got != "on" {
		t.Fatalf("SSLProtocol = %q", got)
	}
	if _, ok := form["CertRegion"]; ok {
		t.Fatalf("Set request must not send CertRegion")
	}
	if call.URL.Host != endpointInternational {
		t.Fatalf("Set endpoint = %q, want the international endpoint", call.URL.Host)
	}
	if got := form.Get("SSLPri"); got != cert.KeyPEM {
		t.Fatalf("SSLPri does not match the certificate private key")
	}
	if _, ok := form["CertName"]; ok {
		t.Fatalf("CertName must be omitted to avoid duplicate-name failures")
	}

	wantChain := cert.CertPEM
	if !strings.HasSuffix(wantChain, "\n") {
		wantChain += "\n"
	}
	wantChain += cert.ChainPEM
	if !strings.HasSuffix(wantChain, "\n") {
		wantChain += "\n"
	}
	if got := form.Get("SSLPub"); got != wantChain {
		t.Fatalf("SSLPub does not contain leaf followed by chain")
	}

	if call.URL.RawQuery != "" {
		t.Fatalf("request parameters were placed in the URL query")
	}
	if got := call.Header.Get("Content-Type"); got != "application/x-www-form-urlencoded" {
		t.Fatalf("Content-Type = %q", got)
	}
	for key, want := range map[string]string{
		"Version":          aliyunAPIVersion,
		"Format":           "JSON",
		"AccessKeyId":      values[target.FieldAccessKeyID],
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureVersion": "1.0",
	} {
		if got := form.Get(key); got != want {
			t.Fatalf("%s was not the expected common parameter", key)
		}
	}
	for _, key := range []string{"SignatureNonce", "Timestamp", "Signature"} {
		if form.Get(key) == "" {
			t.Fatalf("%s was missing", key)
		}
	}

	if result.RequestID != "request-set" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
}

func TestAliyunDryRunMultipleDomains(t *testing.T) {
	values := aliyunValues()
	values[target.FieldCDNDomain] = "a.example.com\nb.example.com, c.example.com"
	values[fieldCertRegion] = regionInternational
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		describeResponse("request-first", "off", "online"),
		describeResponse("request-second", "on", "stopped"),
		describeResponse("request-third", "on", "configuring"),
	}}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	result, err := p.DryRun(context.Background(), cfg)
	if err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
	if len(fake.Calls) != 3 {
		t.Fatalf("API calls = %d, want 3", len(fake.Calls))
	}
	wantDomains := []string{"a.example.com", "b.example.com", "c.example.com"}
	for i, want := range wantDomains {
		if fake.Calls[i].Action != "DescribeCdnDomainDetail" {
			t.Fatalf("call %d did not describe the domain", i+1)
		}
		if got := fake.Calls[i].Form.Get("DomainName"); got != want {
			t.Fatalf("Describe request %d DomainName was not the expected entry", i+1)
		}
	}
	if result.RequestID != "request-first" || result.SSLStatus != "off" || result.DomainStatus != "online" {
		t.Fatalf("dry run result did not use the first domain: %+v", result)
	}
}

func TestAliyunPushMultipleDomains(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := aliyunValues()
	values[target.FieldCDNDomain] = "a.example.com\nb.example.com, c.example.com"
	values[fieldCertRegion] = regionInternational
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		setResponse("request-first"),
		setResponse("request-second"),
		setResponse("request-third"),
	}}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	result, err := p.Push(context.Background(), cfg, cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 3 {
		t.Fatalf("API calls = %d, want 3", len(fake.Calls))
	}

	wantDomains := []string{"a.example.com", "b.example.com", "c.example.com"}
	wantChain := cert.CertPEM
	if !strings.HasSuffix(wantChain, "\n") {
		wantChain += "\n"
	}
	wantChain += cert.ChainPEM
	if !strings.HasSuffix(wantChain, "\n") {
		wantChain += "\n"
	}
	for i, want := range wantDomains {
		call := fake.Calls[i]
		if call.Action != "SetCdnDomainSSLCertificate" {
			t.Fatalf("call %d did not push the certificate", i+1)
		}
		form := call.Form
		if got := form.Get("DomainName"); got != want {
			t.Fatalf("Set request %d DomainName was not the expected entry", i+1)
		}
		if got := form.Get("CertType"); got != "upload" {
			t.Fatalf("Set request %d CertType was not upload", i+1)
		}
		if got := form.Get("SSLProtocol"); got != "on" {
			t.Fatalf("Set request %d SSLProtocol was not on", i+1)
		}
		if _, ok := form["CertRegion"]; ok {
			t.Fatalf("Set request %d must not send CertRegion", i+1)
		}
		if got := form.Get("SSLPri"); got != cert.KeyPEM {
			t.Fatalf("Set request %d SSLPri does not match the private key", i+1)
		}
		if got := form.Get("SSLPub"); got != wantChain {
			t.Fatalf("Set request %d SSLPub does not contain leaf followed by chain", i+1)
		}
	}
	if result.RequestID != "request-first" {
		t.Fatalf("result.RequestID = %q, want the first domain request id", result.RequestID)
	}
}

func TestAliyunPushStopsAtFailingDomain(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := aliyunValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		setResponse("request-multi"),
		errorResponse(500, "InternalError", "upstream failed for b.example.com", "request-error"),
	}}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	result, err := p.Push(context.Background(), cfg, cert.DeployCertificate())
	if result.RequestID != "" {
		t.Fatalf("Push returned a result after a failure")
	}
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2 and no call for the third domain", len(fake.Calls))
	}
	if strings.Contains(rpcErr.Message, "b.example.com") || strings.Contains(rpcErr.Message, "upstream failed") {
		t.Fatalf("error message leaked the failing domain or remote text")
	}
	providertest.AssertNoSecrets(t, rpcErr.Message,
		values[target.FieldAccessKeyID],
		values[target.FieldAccessKeySecret],
		"a.example.com", "b.example.com", "c.example.com",
		cert.KeyPEM, cert.CertPEM, cert.ChainPEM,
	)
}

func TestAliyunPushCancelsAtSecondDomain(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := aliyunValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fake := &providertest.FakeCDN{Responses: []*http.Response{setResponse("request-multi")}}
	fake.Hook = func(call int) {
		if call == 2 {
			cancel()
		}
	}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	result, err := p.Push(ctx, cfg, cert.DeployCertificate())
	if result.RequestID != "" {
		t.Fatalf("Push returned a result after cancellation")
	}
	if !errors.Is(err, provider.ErrDeployCanceled) {
		t.Fatalf("error = %v, want ErrDeployCanceled", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2 and no call for the third domain", len(fake.Calls))
	}
}

func TestAliyunFirstDomainInvalidConfigAddsEntryOne(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := aliyunValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		errorResponse(404, "InvalidDomain.NotFound", "The specified domain a.example.com does not exist.", "request-error"),
	}}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	_, err := p.Push(context.Background(), cfg, cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure")
	}
	if failure.Entry != 1 {
		t.Fatalf("entry = %d, want 1", failure.Entry)
	}
	if failure.Expanded {
		t.Fatalf("an exact-only config failure must not be marked expanded")
	}
	providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
}

func TestAliyunPushSecondDomainInvalidConfigAddsEntryIndex(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := aliyunValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		setResponse("request-first"),
		errorResponse(404, "InvalidDomain.NotFound", "The specified domain b.example.com does not exist.", "request-error"),
	}}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	_, err := p.Push(context.Background(), cfg, cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure")
	}
	if failure.Entry != 2 {
		t.Fatalf("entry = %d, want 2", failure.Entry)
	}
	if failure.Expanded {
		t.Fatalf("an exact-only config failure must not be marked expanded")
	}
	providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
	if strings.Contains(failure.Err.Error(), "b.example.com") || strings.Contains(failure.Err.Error(), "The specified domain") {
		t.Fatalf("error message leaked the domain or remote text")
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
}

func TestAliyunPushCredentialErrorsAreNotDomainFailures(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := aliyunValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com,c.example.com"

	cases := []struct {
		name      string
		response  *http.Response
		wantField string
	}{
		{
			name:      "invalid access key id",
			response:  errorResponse(404, "InvalidAccessKeyId.NotFound", "The specified AccessKey ID does not exist.", "request-error"),
			wantField: target.FieldAccessKeyID,
		},
		{
			name:      "signature mismatch",
			response:  errorResponse(400, "SignatureDoesNotMatch", "The request signature does not match.", "request-error"),
			wantField: target.FieldAccessKeySecret,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeCDN{Responses: []*http.Response{setResponse("request-first"), tc.response}}
			p := withFake(fake)
			cfg := mustConfig(t, values)

			_, err := p.Push(context.Background(), cfg, cert.DeployCertificate())
			var failure *provider.DomainFailure
			if errors.As(err, &failure) {
				err = failure.Err
			}
			providertest.AssertInvalidConfigError(t, err, tc.wantField)
			if tc.wantField == target.FieldCDNDomain {
				t.Fatalf("credential error was mapped to the CDN domain field")
			}
			if len(fake.Calls) != 2 {
				t.Fatalf("API calls = %d, want 2", len(fake.Calls))
			}
		})
	}
}

func TestAliyunDryRunStopsAtFailingDomain(t *testing.T) {
	values := aliyunValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		describeResponse("request-first", "off", "online"),
		errorResponse(404, "InvalidDomain.NotFound", "The specified domain b.example.com does not exist.", "request-error"),
	}}
	p := withFake(fake)
	cfg := mustConfig(t, values)

	_, err := p.DryRun(context.Background(), cfg)
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure")
	}
	if failure.Entry != 2 {
		t.Fatalf("entry = %d, want 2", failure.Entry)
	}
	if failure.Expanded {
		t.Fatalf("an exact-only config failure must not be marked expanded")
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
}

func TestAliyunPushDefaultsRegionToCnHangzhouEndpoint(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	fake := &providertest.FakeCDN{Responses: []*http.Response{setResponse("request-default-region")}}
	p := withFake(fake)

	if _, err := p.Push(context.Background(), mustConfig(t, aliyunValues()), cert.DeployCertificate()); err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if got := fake.Calls[0].URL.Host; got != endpointDomestic {
		t.Fatalf("endpoint = %q, want the default domestic endpoint", got)
	}
	if _, ok := fake.Calls[0].Form["CertRegion"]; ok {
		t.Fatalf("Set request must not send CertRegion")
	}
}

func TestAliyunMapsErrors(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := aliyunValues()
	akID := values[target.FieldAccessKeyID]
	akSecret := values[target.FieldAccessKeySecret]
	domain := values[target.FieldCDNDomain]

	cases := []struct {
		name       string
		status     int
		code       string
		remoteText string
		wantCode   int
		wantField  string
		annotated  bool
	}{
		{
			name:       "invalid access key id",
			status:     404,
			code:       "InvalidAccessKeyId.NotFound",
			remoteText: "The specified AccessKey ID does not exist.",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  target.FieldAccessKeyID,
		},
		{
			name:       "invalid access key secret",
			status:     400,
			code:       "InvalidAccessKeySecret",
			remoteText: "The specified AccessKey Secret is invalid.",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  target.FieldAccessKeySecret,
		},
		{
			name:       "signature mismatch",
			status:     400,
			code:       "SignatureDoesNotMatch",
			remoteText: "The request signature does not match.",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  target.FieldAccessKeySecret,
		},
		{
			name:       "invalid security token",
			status:     400,
			code:       "InvalidSecurityToken",
			remoteText: "The security token is invalid.",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  target.FieldAccessKeySecret,
		},
		{
			name:       "expired security token",
			status:     400,
			code:       "SecurityTokenExpired",
			remoteText: "The security token has expired.",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  target.FieldAccessKeySecret,
		},
		{
			name:       "forbidden with a domain in the remote message",
			status:     403,
			code:       "Forbidden",
			remoteText: "You are not authorized to manage domain cdn.example.com.",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  target.FieldAccessKeyID,
		},
		{
			name:       "no permission",
			status:     403,
			code:       "NoPermission",
			remoteText: "You are not authorized to perform this operation.",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  target.FieldAccessKeyID,
		},
		{
			name:       "ram code",
			status:     403,
			code:       "Ram.UserNotAuthorized",
			remoteText: "The RAM user is not authorized.",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  target.FieldAccessKeyID,
		},
		{
			name:       "domain not found",
			status:     404,
			code:       "InvalidDomain.NotFound",
			remoteText: "The specified domain does not exist.",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  target.FieldCDNDomain,
			annotated:  true,
		},
		{
			name:       "invalid domain name",
			status:     400,
			code:       "InvalidDomainName.NotFound",
			remoteText: "The domain name is not found.",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  target.FieldCDNDomain,
			annotated:  true,
		},
		{
			name:       "unknown invalid parameter that mentions a domain",
			status:     400,
			code:       "InvalidParameter",
			remoteText: "The domain cdn.example.com is invalid.",
			wantCode:   protocol.CodeInternalError,
		},
		{
			name:       "internal error that mentions a domain",
			status:     500,
			code:       "InternalError",
			remoteText: "upstream failed for domain cdn.example.com",
			wantCode:   protocol.CodeInternalError,
		},
		{
			name:       "invalid parameter with a server error",
			status:     500,
			code:       "InvalidParameter",
			remoteText: "server failed for domain cdn.example.com",
			wantCode:   protocol.CodeInternalError,
		},
		{
			name:       "empty code unauthorized",
			status:     401,
			remoteText: "credential text that must not be echoed",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  target.FieldAccessKeyID,
		},
		{
			name:       "empty code forbidden",
			status:     403,
			remoteText: "permission text that must not be echoed",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  target.FieldAccessKeyID,
		},
		{
			name:       "empty code not found",
			status:     404,
			remoteText: "missing resource text that must not be echoed",
			wantCode:   protocol.CodeInternalError,
		},
		{
			name:       "unknown client error",
			status:     422,
			code:       "UnrecognizedCode",
			remoteText: "unexpected client text that must not be echoed",
			wantCode:   protocol.CodeInternalError,
		},
		{
			name:       "throttled",
			status:     429,
			code:       "Throttling.User",
			remoteText: "request throttled for cdn.example.com",
			wantCode:   protocol.CodeInternalError,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeCDN{Responses: []*http.Response{
				errorResponse(tc.status, tc.code, tc.remoteText, "request-error"),
			}}
			p := withFake(fake)
			_, err := p.Push(context.Background(), mustConfig(t, values), cert.DeployCertificate())

			var failure *provider.DomainFailure
			wrapped := errors.As(err, &failure)
			targetErr := err
			annotated := false
			if wrapped {
				targetErr = failure.Err
				var rpcErr *protocol.Error
				if errors.As(targetErr, &rpcErr) && rpcErr.Code == protocol.CodeInvalidConfig {
					data, _ := rpcErr.Data.(protocol.InvalidConfigData)
					annotated = data.Field == target.FieldCDNDomain
				}
			}
			if annotated != tc.annotated {
				t.Fatalf("domain entry annotation = %t, want %t", annotated, tc.annotated)
			}
			if tc.wantCode == protocol.CodeInvalidConfig {
				providertest.AssertInvalidConfigError(t, targetErr, tc.wantField)
				if strings.Contains(targetErr.Error(), tc.remoteText) {
					t.Fatalf("error message echoed the remote message")
				}
			} else {
				rpcErr := providertest.AssertRPCErrorCode(t, targetErr, tc.wantCode)
				if strings.Contains(rpcErr.Message, "\n") || strings.Contains(rpcErr.Message, "\r") {
					t.Fatalf("internal message is not one line")
				}
				if strings.Contains(rpcErr.Message, tc.remoteText) {
					t.Fatalf("internal message echoed the remote message")
				}
				if strings.Contains(rpcErr.Message, "[redacted]") {
					t.Fatalf("internal message still contains redaction markers")
				}
			}
			providertest.AssertNoSecrets(t, targetErr.Error(), akID, akSecret, domain, values[fieldCertRegion], cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
		})
	}

	fake := &providertest.FakeCDN{Responses: []*http.Response{
		errorResponse(500, "InternalError",
			"upload failed with "+akSecret+" and "+domain+"\nretry later", "request-error"),
	}}
	p := withFake(fake)
	_, err := p.Push(context.Background(), mustConfig(t, values), cert.DeployCertificate())
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	providertest.AssertNoSecrets(t, rpcErr.Message, akID, akSecret, domain, values[fieldCertRegion], cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
	if strings.Contains(rpcErr.Message, "upload failed") || strings.Contains(rpcErr.Message, "retry later") {
		t.Fatalf("internal message leaked remote text")
	}
	if strings.Contains(rpcErr.Message, "\n") {
		t.Fatalf("internal message is not one line")
	}
}

func TestAliyunTransportErrorIsInternalAndRedacted(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := aliyunValues()
	fake := &providertest.FakeCDN{ErrAt: map[int]error{
		1: errors.New("dial tcp for cdn.example.com with " + values[target.FieldAccessKeySecret] + " failed"),
	}}
	p := withFake(fake)

	_, err := p.Push(context.Background(), mustConfig(t, values), cert.DeployCertificate())
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	if strings.Contains(rpcErr.Message, "dial tcp") || strings.Contains(rpcErr.Message, "cdn.example.com") {
		t.Fatalf("internal message leaked the transport error")
	}
	providertest.AssertNoSecrets(t, rpcErr.Message,
		values[target.FieldAccessKeyID], values[target.FieldAccessKeySecret], values[target.FieldCDNDomain],
		cert.KeyPEM, cert.CertPEM, cert.ChainPEM,
	)
}

func TestAliyunDryRunMapsDescribeError(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := aliyunValues()
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		errorResponse(404, "InvalidAccessKeyId.NotFound", "The specified AccessKey ID does not exist.", "request-error"),
	}}
	p := withFake(fake)

	_, err := p.DryRun(context.Background(), mustConfig(t, values))
	providertest.AssertInvalidConfigError(t, err, target.FieldAccessKeyID)
	providertest.AssertNoSecrets(t, err.Error(),
		values[target.FieldAccessKeyID],
		values[target.FieldAccessKeySecret],
		values[target.FieldCDNDomain],
		values[fieldCertRegion],
		cert.KeyPEM, cert.CertPEM, cert.ChainPEM,
	)
	if len(fake.Calls) != 1 || fake.Calls[0].Action != "DescribeCdnDomainDetail" {
		t.Fatalf("dry run did not make exactly one Describe call")
	}
}

func TestAliyunPushFailsWhenContextIsCanceledDuringAPICall(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := aliyunValues()

	cases := []struct {
		name       string
		dryRun     bool
		response   *http.Response
		wantAction string
	}{
		{
			name:       "dry run",
			dryRun:     true,
			response:   describeResponse("request-canceled", "off", "online"),
			wantAction: "DescribeCdnDomainDetail",
		},
		{
			name:       "real push",
			dryRun:     false,
			response:   setResponse("request-canceled"),
			wantAction: "SetCdnDomainSSLCertificate",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			fake := &providertest.FakeCDN{Responses: []*http.Response{tc.response}}
			fake.Hook = func(int) { cancel() }
			p := withFake(fake)
			cfg := mustConfig(t, values)

			var err error
			if tc.dryRun {
				_, err = p.DryRun(ctx, cfg)
			} else {
				_, err = p.Push(ctx, cfg, cert.DeployCertificate())
			}
			if !errors.Is(err, provider.ErrDeployCanceled) {
				t.Fatalf("error = %v, want ErrDeployCanceled", err)
			}
			if len(fake.Calls) != 1 || fake.Calls[0].Action != tc.wantAction {
				t.Fatalf("unexpected API call after cancellation")
			}
		})
	}
}

func TestAliyunPushMapsPerCallDeadlineAndCancelToDeployCanceled(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := aliyunValues()

	for name, callErr := range map[string]error{
		"deadline exceeded": context.DeadlineExceeded,
		"context canceled":  context.Canceled,
	} {
		t.Run(name, func(t *testing.T) {
			fake := &providertest.FakeCDN{ErrAt: map[int]error{1: callErr}}
			p := withFake(fake)

			_, err := p.Push(context.Background(), mustConfig(t, values), cert.DeployCertificate())
			if !errors.Is(err, provider.ErrDeployCanceled) {
				t.Fatalf("per-call timeout was not mapped to ErrDeployCanceled: %v", err)
			}
		})
	}
}

func TestAliyunEmptySetResponseIsStillSuccess(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := aliyunValues()

	cases := []struct {
		name     string
		response *http.Response
	}{
		{name: "empty JSON object", response: providertest.JSONResponse(200, map[string]any{})},
		{name: "empty body", response: providertest.EmptyResponse(200)},
		{name: "nil body", response: &http.Response{StatusCode: 200, Status: "200 OK", Header: http.Header{}}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeCDN{Responses: []*http.Response{tc.response}}
			p := withFake(fake)

			result, err := p.Push(context.Background(), mustConfig(t, values), cert.DeployCertificate())
			if err != nil {
				t.Fatalf("Push returned %v for an empty response", err)
			}
			if len(fake.Calls) != 1 {
				t.Fatalf("API calls = %d, want 1", len(fake.Calls))
			}
			if result.RequestID != "" {
				t.Fatalf("result.RequestID = %q, want empty", result.RequestID)
			}
		})
	}
}

func TestAliyunDryRunEmptyDetailIsError(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := aliyunValues()

	cases := []struct {
		name     string
		response *http.Response
	}{
		{name: "empty JSON object", response: providertest.JSONResponse(200, map[string]any{})},
		{name: "empty body", response: providertest.EmptyResponse(200)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeCDN{Responses: []*http.Response{tc.response}}
			p := withFake(fake)

			_, err := p.DryRun(context.Background(), mustConfig(t, values))
			rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
			if !strings.Contains(rpcErr.Message, "empty domain detail response") {
				t.Fatalf("unexpected empty-detail message")
			}
			providertest.AssertNoSecrets(t, rpcErr.Message,
				values[target.FieldAccessKeyID], values[target.FieldAccessKeySecret], values[target.FieldCDNDomain],
				cert.KeyPEM, cert.CertPEM, cert.ChainPEM,
			)
		})
	}
}

func TestAliyunOmitsUnknownRemoteStatuses(t *testing.T) {
	values := aliyunValues()
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		describeResponse("request-status", "on but with injected text\n", "online with injected text"),
	}}
	p := withFake(fake)

	result, err := p.DryRun(context.Background(), mustConfig(t, values))
	if err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
	if result.SSLStatus != "" || result.DomainStatus != "" {
		t.Fatalf("unknown remote statuses were kept: %+v", result)
	}
	if result.RequestID != "request-status" {
		t.Fatalf("dry run omitted the safe request id")
	}
}

func TestAliyunLogOmitsAccessKeyID(t *testing.T) {
	var buffer bytes.Buffer
	previous := sdk.Logger
	sdk.Logger = sdk.NewLogger(&buffer)
	defer func() {
		sdk.Logger = previous
	}()

	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := aliyunValues()
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		errorResponse(http.StatusInternalServerError, "InternalError", "remote failure marker", "request-log"),
	}}
	p := withFake(fake)

	if _, err := p.Push(context.Background(), mustConfig(t, values), cert.DeployCertificate()); err == nil {
		t.Fatalf("Push accepted an error response")
	}

	logText := buffer.String()
	if !strings.Contains(logText, "Aliyun CDN request failed") {
		t.Fatalf("expected an Aliyun failure log line")
	}
	if strings.Contains(logText, values[target.FieldAccessKeyID]) {
		t.Fatalf("log contains the AccessKey ID")
	}
	if strings.Contains(logText, "ak_id") {
		t.Fatalf("log contains an AccessKey ID field, even masked")
	}
}

func TestAliyunDryRunCancelsAtSecondDomain(t *testing.T) {
	values := aliyunValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fake := &providertest.FakeCDN{Responses: []*http.Response{
		describeResponse("request-first", "off", "online"),
		describeResponse("request-second", "on", "online"),
		describeResponse("request-third", "on", "online"),
	}}
	fake.Hook = func(call int) {
		if call == 2 {
			cancel()
		}
	}
	p := withFake(fake)

	_, err := p.DryRun(ctx, mustConfig(t, values))
	if !errors.Is(err, provider.ErrDeployCanceled) {
		t.Fatalf("error = %v, want ErrDeployCanceled", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2 and no call for the third domain", len(fake.Calls))
	}
}
