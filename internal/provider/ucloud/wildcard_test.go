package ucloud

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/providertest"
	"github.com/limuhua/cdn-cert/internal/target"
)

func ucloudCountingProvider(fake *providertest.FakeCDN) (*ucloudProvider, *int) {
	builds := 0
	p := &ucloudProvider{newDoer: func() provider.HTTPDoer {
		builds++
		return fake
	}}
	return p, &builds
}

func ucloudActionCount(calls []providertest.APICall, action string) int {
	count := 0
	for _, call := range calls {
		if call.Action == action {
			count++
		}
	}
	return count
}

func assertUCloudDomainList(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("domains = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("domains[%d] = %q, want %q (all: %v)", i, got[i], want[i], got)
		}
	}
}

func TestUCloudConfigAcceptsWildcardEntries(t *testing.T) {
	values := ucloudValues()
	values[target.FieldCDNDomain] = "*.Example.COM., a.example.com, *.sub.example.com"
	cfg := mustUCloudConfig(t, values)

	assertUCloudDomainList(t, cfg.CDNDomains,
		[]string{"*.example.com", "a.example.com", "*.sub.example.com"})
}

func TestUCloudConfigRejectsMalformedWildcardEntries(t *testing.T) {
	cases := []string{
		"*example.com",
		"a.*.example.com",
		"*.",
		"*.*.example.com",
		"https://*.example.com",
		"a*b.example.com",
	}
	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			values := ucloudValues()
			values[target.FieldCDNDomain] = raw
			_, err := parseUCloudConfig(values)
			providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
			if raw != "*." && strings.Contains(err.Error(), raw) {
				t.Fatalf("parse error echoed the rejected domain")
			}
			providertest.AssertNoSecrets(t, err.Error(), ucloudTestPublicKey, ucloudTestPrivateKey)
		})
	}
}

func TestUCloudExpandConfigWithoutWildcardDoesNotListDomains(t *testing.T) {
	values := ucloudValues()
	values[target.FieldCDNDomain] = "A.Example.com, b.example.com"
	fake := &providertest.FakeCDN{}
	p, builds := ucloudCountingProvider(fake)
	cfg := mustUCloudConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 0 {
		t.Fatalf("ExpandConfig made %d API calls for a config without wildcards", len(fake.Calls))
	}
	if *builds != 0 {
		t.Fatalf("ExpandConfig built %d HTTP clients for a config without wildcards", *builds)
	}
	got, ok := expanded.(ucloudConfig)
	if !ok {
		t.Fatalf("expanded config type = %T, want ucloudConfig", expanded)
	}
	if got.PublicKey != cfg.PublicKey || got.PrivateKey != cfg.PrivateKey || got.ProjectID != cfg.ProjectID {
		t.Fatalf("expanded config did not preserve the original fields")
	}
	assertUCloudDomainList(t, got.CDNDomains, []string{"a.example.com", "b.example.com"})
	if got.expansion.Active() || got.client != nil || got.domainList != nil {
		t.Fatalf("exact-only ExpandConfig populated wildcard expansion state")
	}
}

func TestUCloudExpandConfigExpandsWildcardMatchesInOrder(t *testing.T) {
	values := ucloudValues()
	values[target.FieldCDNDomain] = "*.wild.example.com, cdn.example.com, other.example.com"
	domains := []ucloudTestDomain{
		{domain: "B.wild.example.com.", id: "ucdn-b"},
		{domain: "A.wild.example.com", id: "ucdn-a"},
		{domain: "a.deep.wild.example.com", id: "ucdn-deep"},
		{domain: "wild.example.com", id: "ucdn-apex"},
		{domain: "cdn.example.com", id: "ucdn-cdn"},
		// A literal wildcard remote entry must never match the wildcard config.
		{domain: "*.wild.example.com", id: "ucdn-literal"},
		{domain: "1.2.3.4", id: "ucdn-ip"},
		{domain: "bad_host.example.com", id: "ucdn-bad"},
		{domain: "extra.other.com", id: "ucdn-extra"},
	}
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		ucloudDomainListResponse("req-wild-expand", len(domains), domains),
	}}
	p := withFake(fake)
	cfg := mustUCloudConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 1 || fake.Calls[0].Action != "GetUcdnDomainInfoList" {
		t.Fatalf("ExpandConfig did not make exactly one list call")
	}
	got := expanded.(ucloudConfig)
	// The list response has no status field, so every valid returned domain
	// in the configured account/project participates in matching.
	assertUCloudDomainList(t, got.CDNDomains, []string{
		"a.wild.example.com",
		"b.wild.example.com",
		"cdn.example.com",
		"other.example.com",
	})
	if !got.expansion.Active() || got.client == nil || got.domainList == nil {
		t.Fatalf("ExpandConfig did not cache expansion state, client and domain list")
	}
	if got.domainList.requestID != "req-wild-expand" {
		t.Fatalf("cached request id = %q, want req-wild-expand", got.domainList.requestID)
	}
}

func TestUCloudExpandConfigDeduplicatesInFirstSeenOrder(t *testing.T) {
	values := ucloudValues()
	values[target.FieldCDNDomain] = "*.wild.example.com, B.wild.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		ucloudDomainListResponse("req-dedupe", 2, []ucloudTestDomain{
			{domain: "b.wild.example.com", id: "ucdn-b"},
			{domain: "a.wild.example.com", id: "ucdn-a"},
		}),
	}}
	p := withFake(fake)
	cfg := mustUCloudConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	got := expanded.(ucloudConfig)
	assertUCloudDomainList(t, got.CDNDomains, []string{"a.wild.example.com", "b.wild.example.com"})
}

func TestUCloudExpandConfigSkipsLiteralWildcardRemote(t *testing.T) {
	t.Run("literal wildcard remote is skipped", func(t *testing.T) {
		values := ucloudValues()
		values[target.FieldCDNDomain] = "*.example.com"
		fake := &providertest.FakeCDN{Responses: []*http.Response{
			ucloudDomainListResponse("req-literal", 2, []ucloudTestDomain{
				{domain: "*.example.com", id: "ucdn-literal"},
				{domain: "a.example.com", id: "ucdn-a"},
			}),
		}}
		p := withFake(fake)
		cfg := mustUCloudConfig(t, values)

		expanded, err := p.ExpandConfig(context.Background(), cfg)
		if err != nil {
			t.Fatalf("ExpandConfig returned %v", err)
		}
		got := expanded.(ucloudConfig)
		assertUCloudDomainList(t, got.CDNDomains, []string{"a.example.com"})
	})

	t.Run("literal wildcard remote cannot self match", func(t *testing.T) {
		values := ucloudValues()
		values[target.FieldCDNDomain] = "*.example.com"
		fake := &providertest.FakeCDN{Responses: []*http.Response{
			ucloudDomainListResponse("req-literal-only", 1, []ucloudTestDomain{
				{domain: "*.example.com", id: "ucdn-literal"},
			}),
		}}
		p := withFake(fake)
		cfg := mustUCloudConfig(t, values)

		_, err := p.ExpandConfig(context.Background(), cfg)
		providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
		if !strings.Contains(err.Error(), "wildcard entry 1 of 1") {
			t.Fatalf("zero-match error does not identify the entry: %v", err)
		}
		var failure *provider.DomainFailure
		if errors.As(err, &failure) {
			t.Fatalf("expansion zero-match error must not be a DomainFailure")
		}
		if strings.Contains(err.Error(), "example.com") {
			t.Fatalf("zero-match error leaked a domain value")
		}
	})
}

func TestUCloudExpandConfigZeroMatchErrorExplainsScope(t *testing.T) {
	values := ucloudValues()
	values[target.FieldCDNDomain] = "exact.example.com, *.nomatch.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		ucloudDomainListResponse("req-zero", 1, []ucloudTestDomain{
			{domain: "a.other.example.com", id: "ucdn-other"},
		}),
	}}
	p := withFake(fake)
	cfg := mustUCloudConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if expanded != nil {
		t.Fatalf("ExpandConfig returned a config on zero match")
	}
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("expansion error must not be a DomainFailure")
	}
	for _, want := range []string{
		"wildcard entry 2 of 2",
		"UCloud account/project",
		"GetUcdnDomainInfoList",
		"added and enabled",
		"UCloud CDN console",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("zero-match error does not contain %q: %v", want, err)
		}
	}
	providertest.AssertNoSecrets(t, err.Error(),
		"nomatch", "other.example.com", "exact.example.com",
		values[fieldUCloudPublicKey], values[fieldUCloudPrivateKey],
	)
}

func TestUCloudExpandConfigEnforcesExpandedLimit(t *testing.T) {
	values := ucloudValues()
	values[target.FieldCDNDomain] = "*.many.example.com"
	domains := make([]ucloudTestDomain, target.MaxCDNDomains+5)
	for i := range domains {
		domains[i] = ucloudTestDomain{
			domain: fmt.Sprintf("d%d.many.example.com", i),
			id:     fmt.Sprintf("ucdn-%d", i),
		}
	}
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		ucloudDomainListResponse("req-limit", len(domains), domains),
	}}
	p := withFake(fake)
	cfg := mustUCloudConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if expanded != nil {
		t.Fatalf("ExpandConfig returned a config above the limit")
	}
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if !strings.Contains(err.Error(), fmt.Sprintf("produced %d CDN domains", len(domains))) {
		t.Fatalf("limit error does not report the actual match count: %v", err)
	}
	if !strings.Contains(err.Error(), fmt.Sprintf("at most %d", target.MaxCDNDomains)) {
		t.Fatalf("limit error does not state the limit: %v", err)
	}
	providertest.AssertNoSecrets(t, err.Error(),
		"many.example.com", values[fieldUCloudPublicKey], values[fieldUCloudPrivateKey])
}

func TestUCloudExpandConfigCountsExactEntriesTowardLimit(t *testing.T) {
	values := ucloudValues()
	exact := make([]string, target.MaxCDNDomains-1)
	for i := range exact {
		exact[i] = fmt.Sprintf("exact%d.example.com", i)
	}
	values[target.FieldCDNDomain] = strings.Join(exact, ",") + ", *.many.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		ucloudDomainListResponse("req-limit-exact", 2, []ucloudTestDomain{
			{domain: "d0.many.example.com", id: "ucdn-0"},
			{domain: "d1.many.example.com", id: "ucdn-1"},
		}),
	}}
	p := withFake(fake)
	cfg := mustUCloudConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if !strings.Contains(err.Error(), fmt.Sprintf("produced %d CDN domains", target.MaxCDNDomains+1)) {
		t.Fatalf("limit error does not count exact entries: %v", err)
	}
	providertest.AssertNoSecrets(t, err.Error(), "many.example.com", "exact0.example.com")
}

func TestUCloudExpandConfigListErrorMapsToPlainError(t *testing.T) {
	values := ucloudValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		ucloudErrorResponse(http.StatusOK, 172, "req-list-error",
			"remote-marker a.example.com "+ucloudTestPrivateKey),
	}}
	p := withFake(fake)
	cfg := mustUCloudConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if expanded != nil {
		t.Fatalf("ExpandConfig returned a config after a list error")
	}
	providertest.AssertInvalidConfigError(t, err, fieldUCloudPublicKey)
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("list error must not be a DomainFailure")
	}
	if strings.Contains(err.Error(), "entry ") || strings.Contains(err.Error(), "expanded") {
		t.Fatalf("list error was annotated as a domain entry: %v", err)
	}
	providertest.AssertNoSecrets(t, err.Error(),
		"remote-marker", "a.example.com",
		values[fieldUCloudPublicKey], values[fieldUCloudPrivateKey])
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
}

func TestUCloudListCredentialErrorWordingMatchesConfigKind(t *testing.T) {
	t.Run("exact-only dry run omits wildcard wording", func(t *testing.T) {
		fake := &providertest.FakeCDN{Responses: []*http.Response{
			ucloudErrorResponse(http.StatusOK, 172, "req-list-error", "remote-marker"),
		}}
		p := withFake(fake)

		_, err := p.DryRun(context.Background(), mustUCloudConfig(t, ucloudValues()))
		providertest.AssertInvalidConfigError(t, err, fieldUCloudPublicKey)
		if strings.Contains(strings.ToLower(err.Error()), "wildcard") || strings.Contains(err.Error(), "GetUcdnDomainInfoList") {
			t.Fatalf("exact-only credential error mentions wildcard expansion: %v", err)
		}
		providertest.AssertNoSecrets(t, err.Error(), "remote-marker",
			ucloudTestPublicKey, ucloudTestPrivateKey)
	})

	t.Run("wildcard expand keeps the list permission hint", func(t *testing.T) {
		values := ucloudValues()
		values[target.FieldCDNDomain] = "*.example.com"
		fake := &providertest.FakeCDN{Responses: []*http.Response{
			ucloudErrorResponse(http.StatusOK, 172, "req-list-error", "remote-marker"),
		}}
		p := withFake(fake)

		_, err := p.ExpandConfig(context.Background(), mustUCloudConfig(t, values))
		providertest.AssertInvalidConfigError(t, err, fieldUCloudPublicKey)
		if !strings.Contains(err.Error(), "Expanding wildcard CDN domains also requires the GetUcdnDomainInfoList permission.") {
			t.Fatalf("wildcard credential error lacks the list permission hint: %v", err)
		}
		providertest.AssertNoSecrets(t, err.Error(), "remote-marker",
			ucloudTestPublicKey, ucloudTestPrivateKey)
	})
}

func TestUCloudExpandConfigHonorsCanceledContext(t *testing.T) {
	values := ucloudValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeCDN{}
	p, builds := ucloudCountingProvider(fake)
	cfg := mustUCloudConfig(t, values)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := p.ExpandConfig(ctx, cfg)
	if !errors.Is(err, provider.ErrDeployCanceled) {
		t.Fatalf("error = %v, want ErrDeployCanceled", err)
	}
	if len(fake.Calls) != 0 || *builds != 0 {
		t.Fatalf("ExpandConfig contacted the API (%d calls, %d clients) with a canceled context",
			len(fake.Calls), *builds)
	}
}

func TestUCloudListFailureMapsSentinelsToInternalErrors(t *testing.T) {
	cases := []struct {
		name    string
		err     error
		message string
		reason  string
	}{
		{name: "pagination limit", err: errUCloudPaginationLimit, message: "pagination limit", reason: "pagination_limit"},
		{name: "repeated page", err: errUCloudPaginationRepeat, message: "repeated page", reason: "pagination_repeat"},
		{name: "incomplete list", err: errUCloudPaginationIncomplete, message: "ended before all domains", reason: "pagination_incomplete"},
		{name: "inconsistent total", err: errUCloudTotalCountInvalid, message: "inconsistent total count", reason: "total_count_invalid"},
		{name: "unusable domain id", err: errUCloudUnusableDomainID, message: "unusable domain id", reason: "unusable_domain_id"},
		{name: "response too large", err: provider.ErrResponseTooLarge, message: "size limit", reason: "response_too_large"},
		{name: "unreadable response", err: provider.ErrUnreadable, message: "unreadable", reason: "unreadable_response"},
		{name: "wrapped sentinel", err: fmt.Errorf("outer: %w", errUCloudPaginationRepeat), message: "repeated page", reason: "pagination_repeat"},
	}
	for _, tc := range cases {
		for _, wildcard := range []bool{true, false} {
			name := tc.name + "/exact-only"
			if wildcard {
				name = tc.name + "/wildcard"
			}
			t.Run(name, func(t *testing.T) {
				var buffer bytes.Buffer
				previous := sdk.Logger
				sdk.Logger = sdk.NewLogger(&buffer)
				defer func() {
					sdk.Logger = previous
				}()

				mapped := ucloudListFailure(tc.err, ucloudTestPublicKey, wildcard)
				rpcErr := providertest.AssertRPCErrorCode(t, mapped, protocol.CodeInternalError)
				if !strings.Contains(rpcErr.Message, tc.message) {
					t.Fatalf("message does not describe the failure: %s", rpcErr.Message)
				}
				mentionsWildcard := strings.Contains(strings.ToLower(rpcErr.Message), "wildcard")
				if wildcard && !mentionsWildcard {
					t.Fatalf("wildcard list error does not explain wildcard expansion: %s", rpcErr.Message)
				}
				if !wildcard && mentionsWildcard {
					t.Fatalf("exact-only list error mentions wildcard: %s", rpcErr.Message)
				}
				var failure *provider.DomainFailure
				if errors.As(mapped, &failure) {
					t.Fatalf("sentinel error was wrapped as a domain failure")
				}
				providertest.AssertNoSecrets(t, rpcErr.Message,
					ucloudTestPublicKey, ucloudTestPrivateKey, "example.com", "cdn.example.com")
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
	if mapped := ucloudListFailure(nil, "", true); mapped != nil {
		t.Fatalf("ucloudListFailure(nil) = %v, want nil", mapped)
	}
}

func TestUCloudListFailureCredentialHintDependsOnWildcard(t *testing.T) {
	cases := []struct {
		name      string
		retCode   int
		wantField string
	}{
		{name: "public key rejected", retCode: 172, wantField: fieldUCloudPublicKey},
		{name: "private key rejected", retCode: 171, wantField: fieldUCloudPrivateKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			apiErr := &ucloudAPIError{RetCode: tc.retCode, HTTPStatus: http.StatusOK}

			wildcardErr := ucloudListFailure(apiErr, ucloudTestPublicKey, true)
			providertest.AssertInvalidConfigError(t, wildcardErr, tc.wantField)
			if !strings.Contains(wildcardErr.Error(), "Expanding wildcard CDN domains also requires the GetUcdnDomainInfoList permission.") {
				t.Fatalf("wildcard credential error lacks the list permission hint: %v", wildcardErr)
			}

			exactErr := ucloudListFailure(apiErr, ucloudTestPublicKey, false)
			providertest.AssertInvalidConfigError(t, exactErr, tc.wantField)
			if strings.Contains(strings.ToLower(exactErr.Error()), "wildcard") || strings.Contains(exactErr.Error(), "GetUcdnDomainInfoList") {
				t.Fatalf("exact-only credential error mentions wildcard expansion: %v", exactErr)
			}
			providertest.AssertNoSecrets(t, wildcardErr.Error(), ucloudTestPublicKey, ucloudTestPrivateKey)
			providertest.AssertNoSecrets(t, exactErr.Error(), ucloudTestPublicKey, ucloudTestPrivateKey)
		})
	}
}

func TestUCloudFailureMapsContextErrorsToDeployCanceled(t *testing.T) {
	cases := map[string]error{
		"deadline exceeded": context.DeadlineExceeded,
		"context canceled":  context.Canceled,
		"wrapped deadline":  fmt.Errorf("outer: %w", context.DeadlineExceeded),
		"wrapped cancel":    fmt.Errorf("outer: %w", context.Canceled),
	}
	for name, callErr := range cases {
		t.Run(name, func(t *testing.T) {
			mapped, annotate := ucloudFailure(callErr, ucloudTestPublicKey)
			if mapped != provider.ErrDeployCanceled {
				t.Fatalf("ucloudFailure(%v) = %v, want ErrDeployCanceled", callErr, mapped)
			}
			if annotate {
				t.Fatalf("context error must not annotate a domain entry")
			}
			for _, wildcard := range []bool{true, false} {
				if listMapped := ucloudListFailure(callErr, ucloudTestPublicKey, wildcard); listMapped != provider.ErrDeployCanceled {
					t.Fatalf("ucloudListFailure(%v, wildcard=%v) = %v, want ErrDeployCanceled", callErr, wildcard, listMapped)
				}
			}
		})
	}
}

func TestUCloudExpandConfigMapsPerCallDeadlineToDeployCanceled(t *testing.T) {
	values := ucloudValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeCDN{ErrAt: map[int]error{
		1: fmt.Errorf("call failed: %w", context.DeadlineExceeded),
	}}
	p := withFake(fake)

	_, err := p.ExpandConfig(context.Background(), mustUCloudConfig(t, values))
	if err != provider.ErrDeployCanceled {
		t.Fatalf("error = %v, want ErrDeployCanceled", err)
	}
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("per-call timeout was wrapped as a domain failure")
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
}

func TestUCloudExpandConfigMapsListConsistencyFailureToInternal(t *testing.T) {
	values := ucloudValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		ucloudDomainListResponse("req-page-1", 3, []ucloudTestDomain{
			{domain: "a.example.com", id: "ucdn-a"},
			{domain: "b.example.com", id: "ucdn-b"},
		}),
		ucloudDomainListResponse("req-page-2", 3, []ucloudTestDomain{
			{domain: "a.example.com", id: "ucdn-a"},
			{domain: "b.example.com", id: "ucdn-b"},
		}),
	}}
	p := withFake(fake)

	_, err := p.ExpandConfig(context.Background(), mustUCloudConfig(t, values))
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	if !strings.Contains(rpcErr.Message, "repeated page") {
		t.Fatalf("error does not describe the repeated page: %v", err)
	}
	if !strings.Contains(rpcErr.Message, "wildcard expansion cannot continue") {
		t.Fatalf("wildcard expansion error does not mention wildcard expansion: %v", err)
	}
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("list consistency failure was wrapped as a domain failure")
	}
	providertest.AssertNoSecrets(t, rpcErr.Message,
		"a.example.com", "b.example.com", values[fieldUCloudPublicKey], values[fieldUCloudPrivateKey])
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
}

func TestUCloudDryRunMapsListConsistencyFailureToInternal(t *testing.T) {
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		ucloudDomainListResponse("req-list", -1, nil),
	}}
	p := withFake(fake)

	_, err := p.DryRun(context.Background(), mustUCloudConfig(t, ucloudValues()))
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	if !strings.Contains(rpcErr.Message, "inconsistent total count") {
		t.Fatalf("error does not describe the inconsistent total: %v", err)
	}
	if strings.Contains(strings.ToLower(rpcErr.Message), "wildcard") {
		t.Fatalf("exact-only list error mentions wildcard: %v", err)
	}
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("list consistency failure was wrapped as a domain failure")
	}
	providertest.AssertNoSecrets(t, rpcErr.Message,
		ucloudTestPublicKey, ucloudTestPrivateKey, "cdn.example.com")
}

func TestUCloudExpandConfigThenDryRunReusesListAndClient(t *testing.T) {
	values := ucloudValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		ucloudDomainListResponse("req-wild-list", 2, []ucloudTestDomain{
			{domain: "b.example.com", id: "ucdn-b"},
			{domain: "a.example.com", id: "ucdn-a"},
		}),
	}}
	p, builds := ucloudCountingProvider(fake)
	cfg := mustUCloudConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 1 || *builds != 1 {
		t.Fatalf("after ExpandConfig: calls=%d builds=%d, want 1 and 1", len(fake.Calls), *builds)
	}

	result, err := p.DryRun(context.Background(), expanded)
	if err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls after DryRun = %d, want one list call total", len(fake.Calls))
	}
	if *builds != 1 {
		t.Fatalf("HTTP clients built = %d, want 1 reused client", *builds)
	}
	if got := ucloudActionCount(fake.Calls, "GetUcdnDomainInfoList"); got != 1 {
		t.Fatalf("GetUcdnDomainInfoList calls = %d, want 1", got)
	}
	if result.RequestID != "req-wild-list" || result.DomainStatus != "2 of 2 target domains found" {
		t.Fatalf("dry run result = %+v", result)
	}
	providertest.AssertNoSecrets(t, result.DomainStatus, result.RequestID,
		values[fieldUCloudPublicKey], values[fieldUCloudPrivateKey],
		"a.example.com", "b.example.com")
}

func TestUCloudExpandConfigThenPushReusesListAndClient(t *testing.T) {
	values := ucloudValues()
	values[target.FieldCDNDomain] = "*.example.com"
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		ucloudDomainListResponse("req-wild-list", 2, []ucloudTestDomain{
			{domain: "b.example.com", id: "ucdn-b"},
			{domain: "a.example.com", id: "ucdn-a"},
		}),
		ucloudSuccessResponse("req-upload"),
		ucloudSuccessResponse("req-bind-a"),
		ucloudSuccessResponse("req-bind-b"),
	}}
	p, builds := ucloudCountingProvider(fake)
	cfg := mustUCloudConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	result, err := p.Push(context.Background(), expanded, cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 4 {
		t.Fatalf("API calls = %d, want 4 (one list, one upload, two binds)", len(fake.Calls))
	}
	if got := ucloudActionCount(fake.Calls, "GetUcdnDomainInfoList"); got != 1 {
		t.Fatalf("GetUcdnDomainInfoList calls = %d, want 1 total", got)
	}
	if *builds != 1 {
		t.Fatalf("HTTP clients built = %d, want 1 reused client", *builds)
	}
	if got := fake.Calls[1].Form.Get("Action"); got != "AddCertificate" {
		t.Fatalf("call 2 Action = %q, want AddCertificate", got)
	}
	for i, wantID := range []string{"ucdn-a", "ucdn-b"} {
		bind := fake.Calls[i+2]
		if got := bind.Form.Get("Action"); got != "UpdateUcdnDomainHttpsConfigV2" {
			t.Fatalf("bind %d Action = %q", i+1, got)
		}
		if got := bind.Form.Get("DomainId"); got != wantID {
			t.Fatalf("bind %d DomainId = %q, want %q", i+1, got, wantID)
		}
	}
	if result.RequestID != "req-upload" {
		t.Fatalf("result.RequestID = %q, want req-upload", result.RequestID)
	}
	providertest.AssertNoSecrets(t, result.RequestID,
		values[fieldUCloudPublicKey], values[fieldUCloudPrivateKey],
		"a.example.com", "b.example.com", cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
}

func TestUCloudExpandedMissingDomainFailureIsAnnotated(t *testing.T) {
	setup := func(t *testing.T) (*ucloudProvider, ucloudConfig, *providertest.FakeCDN, *int) {
		t.Helper()
		values := ucloudValues()
		values[target.FieldCDNDomain] = "*.wild.example.com, exact.example.com"
		fake := &providertest.FakeCDN{Responses: []*http.Response{
			ucloudDomainListResponse("req-list", 2, []ucloudTestDomain{
				{domain: "a.wild.example.com", id: "ucdn-a"},
				{domain: "exact.example.com", id: "ucdn-exact"},
			}),
		}}
		p, builds := ucloudCountingProvider(fake)
		cfg := mustUCloudConfig(t, values)
		expanded, err := p.ExpandConfig(context.Background(), cfg)
		if err != nil {
			t.Fatalf("ExpandConfig returned %v", err)
		}
		got := expanded.(ucloudConfig)
		assertUCloudDomainList(t, got.CDNDomains, []string{"a.wild.example.com", "exact.example.com"})
		return p, got, fake, builds
	}

	t.Run("wildcard origin", func(t *testing.T) {
		p, cfg, fake, builds := setup(t)
		result, err := p.DryRun(context.Background(), cfg)
		if err != nil {
			t.Fatalf("DryRun returned %v before the list was altered", err)
		}
		if len(fake.Calls) != 1 || *builds != 1 {
			t.Fatalf("DryRun re-listed: calls=%d builds=%d", len(fake.Calls), *builds)
		}
		if result.DomainStatus != "2 of 2 target domains found" {
			t.Fatalf("DomainStatus = %q", result.DomainStatus)
		}

		delete(cfg.domainList.domainIDs, "a.wild.example.com")
		_, err = p.DryRun(context.Background(), cfg)
		var failure *provider.DomainFailure
		if !errors.As(err, &failure) {
			t.Fatalf("expected a DomainFailure, got %T: %v", err, err)
		}
		if failure.Entry != 1 || !failure.Expanded {
			t.Fatalf("failure = entry %d expanded %v, want entry 1 expanded true", failure.Entry, failure.Expanded)
		}
		providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
		if !strings.Contains(failure.Err.Error(), "expanded from wildcard entry 1 of 2") {
			t.Fatalf("missing domain error was not annotated with the wildcard origin: %v", failure.Err)
		}
		if len(fake.Calls) != 1 || *builds != 1 {
			t.Fatalf("missing domain DryRun re-listed: calls=%d builds=%d", len(fake.Calls), *builds)
		}
		providertest.AssertNoSecrets(t, failure.Err.Error(),
			"a.wild.example.com", "exact.example.com",
			ucloudTestPublicKey, ucloudTestPrivateKey)
	})

	t.Run("exact origin shifted", func(t *testing.T) {
		p, cfg, fake, _ := setup(t)
		delete(cfg.domainList.domainIDs, "exact.example.com")
		_, err := p.DryRun(context.Background(), cfg)
		var failure *provider.DomainFailure
		if !errors.As(err, &failure) {
			t.Fatalf("expected a DomainFailure, got %T: %v", err, err)
		}
		if failure.Entry != 2 || !failure.Expanded {
			t.Fatalf("failure = entry %d expanded %v, want entry 2 expanded true", failure.Entry, failure.Expanded)
		}
		providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
		if !strings.Contains(failure.Err.Error(), "config entry 2 of 2") {
			t.Fatalf("missing domain error was not annotated with the exact config entry: %v", failure.Err)
		}
		if strings.Contains(failure.Err.Error(), "expanded from wildcard") {
			t.Fatalf("exact config entry was mislabeled as a wildcard match: %v", failure.Err)
		}
		if len(fake.Calls) != 1 {
			t.Fatalf("missing domain DryRun made %d calls, want one list call total", len(fake.Calls))
		}
		providertest.AssertNoSecrets(t, failure.Err.Error(),
			"a.wild.example.com", "exact.example.com",
			ucloudTestPublicKey, ucloudTestPrivateKey)
	})
}

func TestUCloudPushBindFailureAfterExpansionIsAnnotated(t *testing.T) {
	t.Run("wildcard origin", func(t *testing.T) {
		values := ucloudValues()
		values[target.FieldCDNDomain] = "*.example.com"
		cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
		fake := &providertest.FakeCDN{Responses: []*http.Response{
			ucloudDomainListResponse("req-list", 2, []ucloudTestDomain{
				{domain: "a.example.com", id: "ucdn-a"},
				{domain: "b.example.com", id: "ucdn-b"},
			}),
			ucloudSuccessResponse("req-upload"),
			ucloudSuccessResponse("req-bind-a"),
			ucloudErrorResponse(http.StatusOK, 9001, "req-bind-b", "domain not exist"),
		}}
		p := withFake(fake)
		cfg := mustUCloudConfig(t, values)

		expanded, err := p.ExpandConfig(context.Background(), cfg)
		if err != nil {
			t.Fatalf("ExpandConfig returned %v", err)
		}
		_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
		var failure *provider.DomainFailure
		if !errors.As(err, &failure) {
			t.Fatalf("expected a DomainFailure, got %T: %v", err, err)
		}
		if failure.Entry != 2 || !failure.Expanded {
			t.Fatalf("failure = entry %d expanded %v, want entry 2 expanded true", failure.Entry, failure.Expanded)
		}
		providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
		if !strings.Contains(failure.Err.Error(), "expanded from wildcard entry 1 of 1") {
			t.Fatalf("bind failure was not annotated with the wildcard origin: %v", failure.Err)
		}
		providertest.AssertNoSecrets(t, failure.Err.Error(),
			"a.example.com", "b.example.com",
			ucloudTestPublicKey, ucloudTestPrivateKey,
			cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
		if len(fake.Calls) != 4 {
			t.Fatalf("API calls = %d, want 4 (list, upload, two binds)", len(fake.Calls))
		}
	})

	t.Run("exact config entry shifted", func(t *testing.T) {
		values := ucloudValues()
		values[target.FieldCDNDomain] = "*.wild.example.com, exact.example.com"
		cert := providertest.MakeCertificate(t, []string{"a.wild.example.com", "b.wild.example.com", "exact.example.com"})
		fake := &providertest.FakeCDN{Responses: []*http.Response{
			ucloudDomainListResponse("req-list", 3, []ucloudTestDomain{
				{domain: "a.wild.example.com", id: "ucdn-a"},
				{domain: "b.wild.example.com", id: "ucdn-b"},
				{domain: "exact.example.com", id: "ucdn-exact"},
			}),
			ucloudSuccessResponse("req-upload"),
			ucloudSuccessResponse("req-bind-a"),
			ucloudSuccessResponse("req-bind-b"),
			ucloudErrorResponse(http.StatusOK, 9001, "req-bind-exact", "domain not exist"),
		}}
		p := withFake(fake)
		cfg := mustUCloudConfig(t, values)

		expanded, err := p.ExpandConfig(context.Background(), cfg)
		if err != nil {
			t.Fatalf("ExpandConfig returned %v", err)
		}
		_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
		var failure *provider.DomainFailure
		if !errors.As(err, &failure) {
			t.Fatalf("expected a DomainFailure, got %T: %v", err, err)
		}
		if failure.Entry != 3 || !failure.Expanded {
			t.Fatalf("failure = entry %d expanded %v, want entry 3 expanded true", failure.Entry, failure.Expanded)
		}
		providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
		if !strings.Contains(failure.Err.Error(), "config entry 2 of 2") {
			t.Fatalf("bind failure was not annotated with the exact config entry: %v", failure.Err)
		}
		if strings.Contains(failure.Err.Error(), "expanded from wildcard") {
			t.Fatalf("exact config entry was mislabeled as a wildcard match: %v", failure.Err)
		}
		providertest.AssertNoSecrets(t, failure.Err.Error(),
			"exact.example.com", "a.wild.example.com", "b.wild.example.com",
			ucloudTestPublicKey, ucloudTestPrivateKey,
			cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
		if len(fake.Calls) != 5 {
			t.Fatalf("API calls = %d, want 5 (list, upload, three binds)", len(fake.Calls))
		}
	})
}

func TestUCloudPushUploadFailureAfterExpansionIsNotAnnotated(t *testing.T) {
	values := ucloudValues()
	values[target.FieldCDNDomain] = "*.example.com"
	cert := providertest.MakeCertificate(t, []string{"a.example.com"})
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		ucloudDomainListResponse("req-list", 1, []ucloudTestDomain{
			{domain: "a.example.com", id: "ucdn-a"},
		}),
		// A domain-related upload error maps to cdn_domain, but the upload is
		// one operation for the whole certificate and must stay unannotated.
		ucloudErrorResponse(http.StatusOK, 9001, "req-upload", "domain not exist"),
	}}
	p := withFake(fake)
	cfg := mustUCloudConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("upload failure must not be a DomainFailure")
	}
	if strings.Contains(err.Error(), "expanded from wildcard") || strings.Contains(err.Error(), "config entry") {
		t.Fatalf("upload failure was annotated with a domain index: %v", err)
	}
	providertest.AssertNoSecrets(t, err.Error(),
		"a.example.com", ucloudTestPublicKey, ucloudTestPrivateKey,
		cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2 (list and upload only)", len(fake.Calls))
	}
}
