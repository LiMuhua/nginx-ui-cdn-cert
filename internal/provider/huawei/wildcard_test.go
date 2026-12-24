package huawei

import (
	"bytes"
	"context"
	"encoding/json"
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

func assertHuaweiDomains(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("domains = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("domain order differs at index %d: got %v, want %v", i, got, want)
		}
	}
}

func TestHuaweiConfigParsesWildcardsNormalizedAndDeduped(t *testing.T) {
	values := huaweiValues()
	values[target.FieldCDNDomain] = " *.Example.COM., A.example.com, *.example.com, a.EXAMPLE.com. "
	cfg := mustHuaweiConfig(t, values)
	want := []string{"*.example.com", "a.example.com"}
	assertHuaweiDomains(t, cfg.CDNDomains, want)
}

func TestHuaweiConfigRejectsMalformedWildcards(t *testing.T) {
	for _, domain := range []string{"*", "a*.example.com", "*.*.example.com", "*.com"} {
		t.Run(domain, func(t *testing.T) {
			values := huaweiValues()
			values[target.FieldCDNDomain] = domain
			_, err := parseHuaweiConfig(values)
			providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
			if !strings.Contains(err.Error(), "wildcard CDN domain") {
				t.Fatalf("error does not describe a malformed wildcard: %v", err)
			}
		})
	}
}

func TestHuaweiExpandConfigWithoutWildcardDoesNotListDomains(t *testing.T) {
	values := huaweiValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com"
	fake := &providertest.FakeJSONCDN{}
	p := withFakeJSON(fake)
	cfg := mustHuaweiConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 0 {
		t.Fatalf("ExpandConfig made %d API calls for a config without wildcards", len(fake.Calls))
	}
	got, ok := expanded.(huaweiConfig)
	if !ok {
		t.Fatalf("expanded config type = %T, want huaweiConfig", expanded)
	}
	if got.AccessKeyID != cfg.AccessKeyID || got.AccessKeySecret != cfg.AccessKeySecret ||
		got.EnterpriseProjectID != cfg.EnterpriseProjectID {
		t.Fatalf("expanded config did not preserve the original settings")
	}
	assertHuaweiDomains(t, got.CDNDomains, []string{"a.example.com", "b.example.com"})
	if got.expansion.Active() {
		t.Fatalf("expansion is active for a config without wildcards")
	}
	if got.client != nil {
		t.Fatalf("exact-only expansion cached an HTTP client")
	}
}

func TestHuaweiExpandConfigPagesAllDomainsAndExpandsOnlineMatches(t *testing.T) {
	values := huaweiValues()
	values[target.FieldCDNDomain] = "*.Example.COM."
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiAccountPage("request-page-1", huaweiIntPtr(6),
			huaweiDomainEntry("b.example.com", "online"),
			huaweiDomainEntry("A.EXAMPLE.COM.", "online"),
			huaweiDomainEntry("offline.example.com", "offline"),
		),
		huaweiAccountPage("request-page-2", huaweiIntPtr(6),
			huaweiDomainEntry("processing.example.com", "processing"),
			huaweiDomainEntry("c.example.com", "online"),
			huaweiDomainEntry("other.org", "online"),
		),
	}}
	p := withFakeJSON(fake)
	cfg := mustHuaweiConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2 list calls", len(fake.Calls))
	}
	for i, call := range fake.Calls {
		if call.Method != http.MethodGet || call.URL.Path != huaweiListPath {
			t.Fatalf("list call %d was not a GET to the list path", i+1)
		}
		query := call.URL.Query()
		if got := query.Get("page_size"); got != "100" {
			t.Fatalf("list call %d page_size = %q, want 100", i+1, got)
		}
		if got := query.Get("page_number"); got != fmt.Sprintf("%d", i+1) {
			t.Fatalf("list call %d page_number = %q, want %d", i+1, got, i+1)
		}
		if got := query.Get(fieldEnterpriseProjectID); got != huaweiTestProjectID {
			t.Fatalf("list call %d did not forward the enterprise project id", i+1)
		}
		for _, omitted := range []string{"domain_name", "exact_match"} {
			if _, ok := query[omitted]; ok {
				t.Fatalf("list call %d unexpectedly sent %s", i+1, omitted)
			}
		}
	}
	got := expanded.(huaweiConfig)
	assertHuaweiDomains(t, got.CDNDomains, []string{"a.example.com", "b.example.com", "c.example.com"})
	if !got.expansion.Active() {
		t.Fatalf("expansion is not active")
	}
	if got.client == nil {
		t.Fatalf("expansion did not cache the list client")
	}
	annotated := got.expansion.Annotate(sdk.InvalidConfig(target.FieldCDNDomain, "rejected"), 0)
	if !strings.Contains(annotated.Error(), "expanded from wildcard entry 1 of 1") {
		t.Fatalf("expansion origin annotation = %q", annotated.Error())
	}
}

func TestHuaweiExpandConfigMixesWildcardsAndExactEntries(t *testing.T) {
	values := huaweiValues()
	values[target.FieldCDNDomain] = "*.wild.example.com, exact.example.com, *.other.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiAccountPage("request-list", huaweiIntPtr(8),
			huaweiDomainEntry("B.wild.example.com", "online"),
			huaweiDomainEntry("a.wild.example.com", "online"),
			huaweiDomainEntry("a.deep.wild.example.com", "online"),
			huaweiDomainEntry("wild.example.com", "online"),
			huaweiDomainEntry("EXACT.EXAMPLE.COM.", "online"),
			huaweiDomainEntry("b1.other.example.com", "online"),
			huaweiDomainEntry("a1.other.example.com", "online"),
			huaweiDomainEntry("offline.wild.example.com", "offline"),
		),
	}}
	p := withFakeJSON(fake)
	cfg := mustHuaweiConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	got := expanded.(huaweiConfig)
	want := []string{"a.wild.example.com", "b.wild.example.com", "exact.example.com", "a1.other.example.com", "b1.other.example.com"}
	assertHuaweiDomains(t, got.CDNDomains, want)
	for _, tc := range []struct {
		index int
		want  string
	}{
		{index: 0, want: "expanded from wildcard entry 1 of 3"},
		{index: 2, want: "config entry 2 of 3"},
		{index: 4, want: "expanded from wildcard entry 3 of 3"},
	} {
		annotated := got.expansion.Annotate(sdk.InvalidConfig(target.FieldCDNDomain, "rejected"), tc.index)
		if !strings.Contains(annotated.Error(), tc.want) {
			t.Fatalf("annotation at index %d = %q, want %q", tc.index, annotated.Error(), tc.want)
		}
	}
}

func TestHuaweiExpandConfigDeduplicatesInFirstSeenOrder(t *testing.T) {
	values := huaweiValues()
	values[target.FieldCDNDomain] = "*.wild.example.com, B.wild.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiAccountPage("request-list", huaweiIntPtr(2),
			huaweiDomainEntry("b.wild.example.com", "online"),
			huaweiDomainEntry("a.wild.example.com", "online"),
		),
	}}
	p := withFakeJSON(fake)
	cfg := mustHuaweiConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	got := expanded.(huaweiConfig)
	assertHuaweiDomains(t, got.CDNDomains, []string{"a.wild.example.com", "b.wild.example.com"})
}

func TestHuaweiExpandConfigZeroMatchIsInvalidConfig(t *testing.T) {
	values := huaweiValues()
	values[target.FieldCDNDomain] = "*.nomatch.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiAccountPage("request-list", huaweiIntPtr(2),
			huaweiDomainEntry("a.other.example.com", "online"),
			huaweiDomainEntry("x.nomatch.example.com", "offline"),
		),
	}}
	p := withFakeJSON(fake)
	cfg := mustHuaweiConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	for _, want := range []string{
		"wildcard entry 1 of 1",
		"only online Huawei Cloud CDN domains participate in matching",
		"Huawei Cloud CDN console",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("zero-match error does not contain %q: %v", want, err)
		}
	}
	for _, leaked := range []string{
		"nomatch", "other.example.com", "example.com", values[target.FieldCDNDomain],
		huaweiTestAccessKey, huaweiTestSecretKey,
	} {
		if strings.Contains(err.Error(), leaked) {
			t.Fatalf("zero-match error leaked %q", leaked)
		}
	}
}

func TestHuaweiExpandConfigEnforcesExpandedLimit(t *testing.T) {
	values := huaweiValues()
	values[target.FieldCDNDomain] = "*.many.example.com"
	names := make([]map[string]any, target.MaxCDNDomains+5)
	for i := range names {
		names[i] = huaweiDomainEntry(fmt.Sprintf("d%d.many.example.com", i), "online")
	}
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiAccountPage("request-page-1", huaweiIntPtr(len(names)), names[:huaweiListPageSize]...),
		huaweiAccountPage("request-page-2", huaweiIntPtr(len(names)), names[huaweiListPageSize:]...),
	}}
	p := withFakeJSON(fake)
	cfg := mustHuaweiConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if !strings.Contains(err.Error(), fmt.Sprintf("produced %d CDN domains", len(names))) {
		t.Fatalf("expanded-limit error does not report the actual match count: %v", err)
	}
	if !strings.Contains(err.Error(), fmt.Sprintf("at most %d", target.MaxCDNDomains)) {
		t.Fatalf("expanded-limit error does not state the limit: %v", err)
	}
	for _, leaked := range []string{"many.example.com", "example.com", huaweiTestAccessKey, huaweiTestSecretKey} {
		if strings.Contains(err.Error(), leaked) {
			t.Fatalf("expanded-limit error leaked %q", leaked)
		}
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2 list pages", len(fake.Calls))
	}
}

func TestHuaweiExpandConfigCountsExactEntriesTowardLimit(t *testing.T) {
	values := huaweiValues()
	exact := make([]string, target.MaxCDNDomains-1)
	for i := range exact {
		exact[i] = fmt.Sprintf("exact%d.example.com", i)
	}
	values[target.FieldCDNDomain] = strings.Join(exact, ",") + ", *.many.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiAccountPage("request-list", huaweiIntPtr(2),
			huaweiDomainEntry("d0.many.example.com", "online"),
			huaweiDomainEntry("d1.many.example.com", "online"),
		),
	}}
	p := withFakeJSON(fake)
	cfg := mustHuaweiConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if !strings.Contains(err.Error(), fmt.Sprintf("produced %d CDN domains", target.MaxCDNDomains+1)) {
		t.Fatalf("expanded-limit error does not count exact entries: %v", err)
	}
}

func TestHuaweiExpandConfigListPermissionFailureIncludesHint(t *testing.T) {
	values := huaweiValues()
	values[target.FieldCDNDomain] = "*.example.com"
	cases := []struct {
		name      string
		status    int
		code      string
		wantField string
	}{
		{name: "gateway auth failure", status: 200, code: "APIGW.0301", wantField: target.FieldAccessKeyID},
		{name: "signature auth failure", status: 200, code: "CDN.0002", wantField: target.FieldAccessKeySecret},
		{name: "access key invalid", status: 200, code: "CDN.0004", wantField: target.FieldAccessKeyID},
		{name: "account in arrears", status: 200, code: "CDN.0021", wantField: target.FieldAccessKeyID},
		{name: "enterprise project unauthorized", status: 200, code: "CDN.0020", wantField: fieldEnterpriseProjectID},
		{name: "forbidden", status: 403, code: "", wantField: target.FieldAccessKeyID},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
				huaweiErrorResponse(tc.status, tc.code, "req-error", ""),
			}}
			p := withFakeJSON(fake)
			cfg := mustHuaweiConfig(t, values)

			_, err := p.ExpandConfig(context.Background(), cfg)
			providertest.AssertInvalidConfigError(t, err, tc.wantField)
			var failure *provider.DomainFailure
			if errors.As(err, &failure) {
				t.Fatalf("list error was wrapped as a domain failure")
			}
			for _, want := range []string{
				"cdn:configuration:queryDomainList",
				". Expanding wildcard CDN domains also requires the cdn:configuration:queryDomainList permission.",
			} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("permission error does not contain %q: %v", want, err)
				}
			}
			for _, leaked := range []string{
				"example.com", huaweiRemoteMessageTag, huaweiTestAccessKey,
				huaweiTestSecretKey, huaweiTestProjectID,
			} {
				if strings.Contains(err.Error(), leaked) {
					t.Fatalf("permission error leaked %q", leaked)
				}
			}
		})
	}
}

func TestHuaweiExpandConfigListDomainErrorIsOrdinaryError(t *testing.T) {
	values := huaweiValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiErrorResponse(http.StatusOK, "CDN.0105", "req-error", ""),
	}}
	p := withFakeJSON(fake)
	cfg := mustHuaweiConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("list domain error was wrapped as a domain failure")
	}
	for _, banned := range []string{
		"wildcard entry", "config entry", "cdn:configuration:queryDomainList",
		"example.com", huaweiRemoteMessageTag, huaweiTestAccessKey, huaweiTestSecretKey,
	} {
		if strings.Contains(err.Error(), banned) {
			t.Fatalf("list domain error contained %q: %v", banned, err)
		}
	}
}

func TestHuaweiExpandConfigListServerErrorIsInternal(t *testing.T) {
	values := huaweiValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiErrorResponse(http.StatusInternalServerError, "CDN.9999", "req-error", ""),
	}}
	p := withFakeJSON(fake)
	cfg := mustHuaweiConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("list server error was wrapped as a domain failure")
	}
	providertest.AssertNoSecrets(t, err.Error(),
		"example.com", huaweiRemoteMessageTag, huaweiTestAccessKey, huaweiTestSecretKey)
}

func TestHuaweiExpandConfigMapsListSentinelsToClearInternalErrors(t *testing.T) {
	values := huaweiValues()
	values[target.FieldCDNDomain] = "*.example.com"
	cases := []struct {
		name    string
		err     error
		message string
		reason  string
	}{
		{name: "pagination limit", err: errHuaweiListPaginationLimit, message: "pagination limit", reason: "pagination_limit"},
		{name: "repeated page", err: errHuaweiListPaginationRepeat, message: "repeated page", reason: "pagination_repeat"},
		{name: "incomplete list", err: errHuaweiListPaginationIncomplete, message: "ended before all domains", reason: "pagination_incomplete"},
		{name: "inconsistent total", err: errHuaweiListTotalInvalid, message: "inconsistent total count", reason: "total_count_invalid"},
		{name: "response too large", err: errHuaweiListResponseTooLarge, message: "size limit", reason: "response_too_large"},
		{name: "unreadable response", err: errHuaweiListUnreadable, message: "unreadable", reason: "unreadable_response"},
		{name: "provider response too large", err: provider.ErrResponseTooLarge, message: "size limit", reason: "response_too_large"},
		{name: "provider unreadable", err: provider.ErrUnreadable, message: "unreadable", reason: "unreadable_response"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buffer bytes.Buffer
			previous := sdk.Logger
			sdk.Logger = sdk.NewLogger(&buffer)
			defer func() {
				sdk.Logger = previous
			}()

			mapped := huaweiListFailure(tc.err)
			rpcErr := providertest.AssertRPCErrorCode(t, mapped, protocol.CodeInternalError)
			if !strings.Contains(rpcErr.Message, tc.message) {
				t.Fatalf("message does not describe the failure: %s", rpcErr.Message)
			}
			var failure *provider.DomainFailure
			if errors.As(mapped, &failure) {
				t.Fatalf("sentinel error was wrapped as a domain failure")
			}
			providertest.AssertNoSecrets(t, rpcErr.Message, values[target.FieldCDNDomain],
				"example.com", huaweiTestAccessKey, huaweiTestSecretKey)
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

func TestHuaweiExpandConfigPaginationFailureIsInternal(t *testing.T) {
	values := huaweiValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiAccountPage("request-page-1", huaweiIntPtr(3),
			huaweiDomainEntry("a.example.com", "online"),
			huaweiDomainEntry("b.example.com", "online"),
		),
		huaweiAccountPage("request-page-2", huaweiIntPtr(3),
			huaweiDomainEntry("a.example.com", "online"),
			huaweiDomainEntry("b.example.com", "online"),
		),
	}}
	p := withFakeJSON(fake)
	cfg := mustHuaweiConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	if !strings.Contains(rpcErr.Message, "repeated page") {
		t.Fatalf("error does not describe the repeated page: %v", err)
	}
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("pagination failure was wrapped as a domain failure")
	}
	providertest.AssertNoSecrets(t, rpcErr.Message,
		"example.com", huaweiRemoteMessageTag, huaweiTestAccessKey, huaweiTestSecretKey)
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
}

func TestHuaweiExpandConfigHonorsCanceledContext(t *testing.T) {
	values := huaweiValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{}
	p := withFakeJSON(fake)
	cfg := mustHuaweiConfig(t, values)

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

func TestHuaweiExpandConfigCancelsMidPagination(t *testing.T) {
	values := huaweiValues()
	values[target.FieldCDNDomain] = "*.example.com"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiAccountPage("request-page-1", huaweiIntPtr(4),
			huaweiDomainEntry("a.example.com", "online"),
			huaweiDomainEntry("b.example.com", "online"),
		),
	}}
	fake.Hook = func(call int) {
		if call == 1 {
			cancel()
		}
	}
	p := withFakeJSON(fake)
	cfg := mustHuaweiConfig(t, values)

	_, err := p.ExpandConfig(ctx, cfg)
	if !errors.Is(err, provider.ErrDeployCanceled) {
		t.Fatalf("error = %v, want ErrDeployCanceled", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1 list call", len(fake.Calls))
	}
}

func TestHuaweiFailureMapsContextErrorsToDeployCanceled(t *testing.T) {
	cases := map[string]error{
		"deadline exceeded": context.DeadlineExceeded,
		"context canceled":  context.Canceled,
		"wrapped deadline":  fmt.Errorf("outer: %w", context.DeadlineExceeded),
		"wrapped cancel":    fmt.Errorf("outer: %w", context.Canceled),
	}
	for name, callErr := range cases {
		t.Run(name, func(t *testing.T) {
			mapped, annotate := huaweiFailure(callErr, huaweiTestAccessKey)
			if mapped != provider.ErrDeployCanceled {
				t.Fatalf("huaweiFailure(%v) = %v, want ErrDeployCanceled", callErr, mapped)
			}
			if annotate {
				t.Fatalf("context error must not annotate a domain entry")
			}
			if listMapped := huaweiListFailure(callErr); listMapped != provider.ErrDeployCanceled {
				t.Fatalf("huaweiListFailure(%v) = %v, want ErrDeployCanceled", callErr, listMapped)
			}
		})
	}
}

func TestHuaweiExpandConfigMapsPerCallDeadlineToDeployCanceled(t *testing.T) {
	values := huaweiValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{ErrAt: map[int]error{
		1: fmt.Errorf("call failed: %w", context.DeadlineExceeded),
	}}
	p := withFakeJSON(fake)

	_, err := p.ExpandConfig(context.Background(), mustHuaweiConfig(t, values))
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

func TestHuaweiExpandConfigThenDryRunUsesExpandedDomains(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := huaweiValues()
	values[target.FieldCDNDomain] = "*.example.com"
	created := 0
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiAccountPage("request-list", huaweiIntPtr(2),
			huaweiDomainEntry("b.example.com", "online"),
			huaweiDomainEntry("a.example.com", "online"),
		),
		huaweiListResponse([]map[string]any{{
			"domain_name":   "a.example.com",
			"domain_status": "online",
			"https_status":  1,
		}}, "req-dry-a", ""),
		huaweiListResponse([]map[string]any{{
			"domain_name":   "b.example.com",
			"domain_status": "online",
			"https_status":  0,
		}}, "req-dry-b", ""),
	}}
	p := &huaweiProvider{newDoer: func() provider.HTTPDoer {
		created++
		return fake
	}}
	cfg := mustHuaweiConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	result, err := p.DryRun(context.Background(), expanded)
	if err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
	if created != 1 {
		t.Fatalf("created %d HTTP clients, want a single reused client", created)
	}
	if len(fake.Calls) != 3 {
		t.Fatalf("API calls = %d, want list plus two describe calls", len(fake.Calls))
	}
	listQuery := fake.Calls[0].URL.Query()
	if listQuery.Get("page_size") != "100" || listQuery.Get("page_number") != "1" {
		t.Fatalf("list query was not the unfiltered first page: %v", listQuery)
	}
	for _, omitted := range []string{"domain_name", "exact_match"} {
		if _, ok := listQuery[omitted]; ok {
			t.Fatalf("list call unexpectedly sent %s", omitted)
		}
	}
	for i, wantDomain := range []string{"a.example.com", "b.example.com"} {
		call := fake.Calls[i+1]
		if call.Method != http.MethodGet || call.URL.Path != huaweiListPath {
			t.Fatalf("describe call %d was not a GET to the list path", i+1)
		}
		query := call.URL.Query()
		if got := query.Get("domain_name"); got != wantDomain {
			t.Fatalf("describe call %d domain_name = %q, want %q", i+1, got, wantDomain)
		}
		if query.Get("exact_match") != "true" || query.Get("page_size") != "10" || query.Get("page_number") != "1" {
			t.Fatalf("describe call %d query = %v", i+1, query)
		}
		if query.Get(fieldEnterpriseProjectID) != huaweiTestProjectID {
			t.Fatalf("describe call %d did not forward the enterprise project id", i+1)
		}
		if strings.Contains(call.URL.RawQuery, "*") || strings.Contains(strings.ToLower(call.URL.RawQuery), "%2a") {
			t.Fatalf("describe call %d sent the wildcard pattern", i+1)
		}
	}
	if result.RequestID != "req-dry-a" || result.SSLStatus != "on" || result.DomainStatus != "online" {
		t.Fatalf("dry run result = %+v", result)
	}
	providertest.AssertNoSecrets(t, result.RequestID, huaweiTestAccessKey, huaweiTestSecretKey,
		"*.example.com", "a.example.com", "b.example.com", cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
}

func TestHuaweiExpandConfigThenPushUsesExpandedDomains(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := huaweiValues()
	values[target.FieldCDNDomain] = "*.example.com"
	created := 0
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiAccountPage("request-list", huaweiIntPtr(2),
			huaweiDomainEntry("b.example.com", "online"),
			huaweiDomainEntry("a.example.com", "online"),
		),
		huaweiConfigResponse("on", "follow", "off", "http", "req-config-a"),
		huaweiConfigResponse("on", "follow", "off", "http", "req-config-b"),
		huaweiUpdateResponse("success", huaweiSuccessResults([]string{"a.example.com", "b.example.com"}), "req-update", "req-update-header"),
	}}
	p := &huaweiProvider{newDoer: func() provider.HTTPDoer {
		created++
		return fake
	}}
	cfg := mustHuaweiConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	result, err := p.Push(context.Background(), expanded, cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if created != 1 {
		t.Fatalf("created %d HTTP clients, want a single reused client", created)
	}
	if len(fake.Calls) != 4 {
		t.Fatalf("API calls = %d, want list, two config reads and one update", len(fake.Calls))
	}
	listQuery := fake.Calls[0].URL.Query()
	if listQuery.Get("page_size") != "100" || listQuery.Get("page_number") != "1" {
		t.Fatalf("list query was not the unfiltered first page: %v", listQuery)
	}
	for _, omitted := range []string{"domain_name", "exact_match"} {
		if _, ok := listQuery[omitted]; ok {
			t.Fatalf("list call unexpectedly sent %s", omitted)
		}
	}
	for i, wantDomain := range []string{"a.example.com", "b.example.com"} {
		call := fake.Calls[i+1]
		if call.Method != http.MethodGet {
			t.Fatalf("config read %d method = %q, want GET", i+1, call.Method)
		}
		if call.URL.Path != huaweiDomainConfigPrefix+wantDomain+huaweiDomainConfigSuffix {
			t.Fatalf("config read %d path = %q", i+1, call.URL.Path)
		}
		if call.URL.Query().Get(fieldEnterpriseProjectID) != huaweiTestProjectID {
			t.Fatalf("config read %d did not forward the enterprise project id", i+1)
		}
	}
	updateCall := fake.Calls[3]
	if updateCall.Method != http.MethodPut || updateCall.URL.Path != huaweiUpdatePath {
		t.Fatalf("update call was not a PUT to the update path")
	}
	var payload struct {
		HTTPS struct {
			DomainName string `json:"domain_name"`
		} `json:"https"`
	}
	if err := json.Unmarshal(updateCall.Body, &payload); err != nil {
		t.Fatalf("update body is not valid JSON: %v", err)
	}
	if payload.HTTPS.DomainName != "a.example.com,b.example.com" {
		t.Fatalf("update domain set = %q, want expanded actual domains in sorted order", payload.HTTPS.DomainName)
	}
	for _, call := range fake.Calls {
		if strings.Contains(call.URL.RawQuery, "*") || strings.Contains(strings.ToLower(call.URL.RawQuery), "%2a") ||
			strings.Contains(string(call.Body), "*.example.com") {
			t.Fatalf("API call sent the wildcard pattern")
		}
	}
	if result.RequestID != "req-update-header" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
}

func TestHuaweiPushExpandedReadFailureNamesWildcardOrigin(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"exact.example.com", "a.wild.example.com", "b.wild.example.com"})
	values := huaweiValues()
	values[target.FieldCDNDomain] = "exact.example.com, *.wild.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiAccountPage("request-list", huaweiIntPtr(2),
			huaweiDomainEntry("a.wild.example.com", "online"),
			huaweiDomainEntry("b.wild.example.com", "online"),
		),
		huaweiConfigResponse("on", "follow", "off", "http", "req-config-exact"),
		huaweiConfigResponse("on", "follow", "off", "http", "req-config-a"),
		huaweiErrorResponse(http.StatusOK, "CDN.0105", "req-b", ""),
	}}
	p := withFakeJSON(fake)
	cfg := mustHuaweiConfig(t, values)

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
	providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
	message := failure.Err.Error()
	if !strings.Contains(message, "expanded from wildcard entry 2 of 2") {
		t.Fatalf("failure does not name the source wildcard entry: %s", message)
	}
	for _, leaked := range []string{
		"b.wild.example.com", "a.wild.example.com", "exact.example.com",
		huaweiRemoteMessageTag, huaweiTestAccessKey, huaweiTestSecretKey,
		cert.KeyPEM, cert.CertPEM, cert.ChainPEM,
	} {
		if strings.Contains(message, leaked) {
			t.Fatalf("failure leaked %q", leaked)
		}
	}
	if len(fake.Calls) != 4 {
		t.Fatalf("API calls = %d, want list plus three config reads", len(fake.Calls))
	}
}

func TestHuaweiPushExpandedExactDomainFailureNamesConfigEntry(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.wild.example.com", "b.wild.example.com", "exact.example.com"})
	values := huaweiValues()
	values[target.FieldCDNDomain] = "*.wild.example.com, exact.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiAccountPage("request-list", huaweiIntPtr(2),
			huaweiDomainEntry("a.wild.example.com", "online"),
			huaweiDomainEntry("b.wild.example.com", "online"),
		),
		huaweiConfigResponse("on", "follow", "off", "http", "req-config-a"),
		huaweiConfigResponse("on", "follow", "off", "http", "req-config-b"),
		huaweiErrorResponse(http.StatusOK, "CDN.0105", "req-exact", ""),
	}}
	p := withFakeJSON(fake)
	cfg := mustHuaweiConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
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
	providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
	message := failure.Err.Error()
	if !strings.Contains(message, "config entry 2 of 2") {
		t.Fatalf("failure does not name the source config entry: %s", message)
	}
	if strings.Contains(message, "wildcard entry") {
		t.Fatalf("failure repeated a wildcard source for an exact entry: %s", message)
	}
	for _, leaked := range []string{
		"exact.example.com", "a.wild.example.com", "b.wild.example.com",
		huaweiRemoteMessageTag, huaweiTestAccessKey, huaweiTestSecretKey,
	} {
		if strings.Contains(message, leaked) {
			t.Fatalf("failure leaked %q", leaked)
		}
	}
	if len(fake.Calls) != 4 {
		t.Fatalf("API calls = %d, want list plus three config reads", len(fake.Calls))
	}
}

func TestHuaweiPushExpandedBatchFailureNamesWildcardOrigin(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"exact.example.com", "a.wild.example.com", "b.wild.example.com"})
	values := huaweiValues()
	values[target.FieldCDNDomain] = "exact.example.com, *.wild.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiAccountPage("request-list", huaweiIntPtr(2),
			huaweiDomainEntry("a.wild.example.com", "online"),
			huaweiDomainEntry("b.wild.example.com", "online"),
		),
		huaweiConfigResponse("on", "follow", "off", "http", "req-config-exact"),
		huaweiConfigResponse("on", "follow", "off", "http", "req-config-a"),
		huaweiConfigResponse("on", "follow", "off", "http", "req-config-b"),
		huaweiUpdateResponse("success", []map[string]any{
			{"domain_name": "exact.example.com", "status": "success"},
			{"domain_name": "a.wild.example.com", "status": "success"},
			{"domain_name": "b.wild.example.com", "status": "fail", "reason": huaweiRemoteMessageTag},
		}, "req-second", ""),
	}}
	p := withFakeJSON(fake)
	cfg := mustHuaweiConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure from the batch result")
	}
	if failure.Entry != 3 {
		t.Fatalf("entry = %d, want 3", failure.Entry)
	}
	if !failure.Expanded {
		t.Fatalf("domain failure does not report that the list was expanded")
	}
	providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
	message := failure.Err.Error()
	if !strings.Contains(message, "expanded from wildcard entry 2 of 2") {
		t.Fatalf("failure does not name the source wildcard entry: %s", message)
	}
	for _, leaked := range []string{
		"b.wild.example.com", "a.wild.example.com", "exact.example.com",
		huaweiRemoteMessageTag, huaweiTestAccessKey, huaweiTestSecretKey,
		cert.KeyPEM, cert.CertPEM, cert.ChainPEM,
	} {
		if strings.Contains(message, leaked) {
			t.Fatalf("failure leaked %q", leaked)
		}
	}
	if len(fake.Calls) != 5 {
		t.Fatalf("API calls = %d, want list, three reads and one update", len(fake.Calls))
	}
}

func TestHuaweiDryRunExpandedMissingDomainNamesOrigin(t *testing.T) {
	cases := []struct {
		name         string
		values       map[string]string
		responses    []*http.Response
		wantEntry    int
		wantSuffix   string
		bannedValues []string
	}{
		{
			name: "wildcard origin",
			values: func() map[string]string {
				values := huaweiValues()
				values[target.FieldCDNDomain] = "*.wild.example.com"
				return values
			}(),
			responses: []*http.Response{
				huaweiAccountPage("request-list", huaweiIntPtr(1),
					huaweiDomainEntry("a.wild.example.com", "online"),
				),
				huaweiListResponse(nil, "req-missing", ""),
			},
			wantEntry:  1,
			wantSuffix: "expanded from wildcard entry 1 of 1",
			bannedValues: []string{
				"a.wild.example.com", "wild.example.com",
				huaweiTestAccessKey, huaweiTestSecretKey,
			},
		},
		{
			name: "exact origin",
			values: func() map[string]string {
				values := huaweiValues()
				values[target.FieldCDNDomain] = "*.wild.example.com, exact.example.com"
				return values
			}(),
			responses: []*http.Response{
				huaweiAccountPage("request-list", huaweiIntPtr(1),
					huaweiDomainEntry("a.wild.example.com", "online"),
				),
				huaweiListResponse([]map[string]any{{
					"domain_name":   "a.wild.example.com",
					"domain_status": "online",
					"https_status":  1,
				}}, "req-a", ""),
				huaweiListResponse(nil, "req-missing", ""),
			},
			wantEntry:  2,
			wantSuffix: "config entry 2 of 2",
			bannedValues: []string{
				"exact.example.com", "a.wild.example.com", "wild.example.com",
				huaweiTestAccessKey, huaweiTestSecretKey,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: tc.responses}
			p := withFakeJSON(fake)
			cfg := mustHuaweiConfig(t, tc.values)

			expanded, err := p.ExpandConfig(context.Background(), cfg)
			if err != nil {
				t.Fatalf("ExpandConfig returned %v", err)
			}
			_, err = p.DryRun(context.Background(), expanded)
			var failure *provider.DomainFailure
			if !errors.As(err, &failure) {
				t.Fatalf("expected a missing-domain failure")
			}
			if failure.Entry != tc.wantEntry {
				t.Fatalf("entry = %d, want %d", failure.Entry, tc.wantEntry)
			}
			if !failure.Expanded {
				t.Fatalf("missing-domain failure does not report that the list was expanded")
			}
			providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
			if !strings.Contains(failure.Err.Error(), tc.wantSuffix) {
				t.Fatalf("missing-domain failure = %q, want suffix %q", failure.Err.Error(), tc.wantSuffix)
			}
			for _, leaked := range tc.bannedValues {
				if strings.Contains(failure.Err.Error(), leaked) {
					t.Fatalf("missing-domain failure leaked %q", leaked)
				}
			}
		})
	}
}

func TestHuaweiPushWildcardOriginOnlyAnnotatesDomainErrors(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := huaweiValues()
	values[target.FieldCDNDomain] = "*.example.com"
	cases := []struct {
		name       string
		response   *http.Response
		wantField  string
		wantCode   int
		invalidCfg bool
	}{
		{
			name:       "credential error",
			response:   huaweiErrorResponse(http.StatusOK, "CDN.0002", "req-error", ""),
			wantField:  target.FieldAccessKeySecret,
			invalidCfg: true,
		},
		{
			name:       "certificate error",
			response:   huaweiErrorResponse(http.StatusOK, "CDN.0402", "req-error", ""),
			wantCode:   protocol.CodeInvalidParams,
			invalidCfg: false,
		},
		{
			name:       "internal error",
			response:   huaweiErrorResponse(http.StatusInternalServerError, "CDN.9999", "req-error", ""),
			wantCode:   protocol.CodeInternalError,
			invalidCfg: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
				huaweiAccountPage("request-list", huaweiIntPtr(2),
					huaweiDomainEntry("a.example.com", "online"),
					huaweiDomainEntry("b.example.com", "online"),
				),
				tc.response,
			}}
			p := withFakeJSON(fake)
			cfg := mustHuaweiConfig(t, values)

			expanded, err := p.ExpandConfig(context.Background(), cfg)
			if err != nil {
				t.Fatalf("ExpandConfig returned %v", err)
			}
			_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
			var failure *provider.DomainFailure
			if errors.As(err, &failure) {
				t.Fatalf("non-domain error was wrapped as a domain failure")
			}
			if tc.invalidCfg {
				providertest.AssertInvalidConfigError(t, err, tc.wantField)
			} else {
				providertest.AssertRPCErrorCode(t, err, tc.wantCode)
			}
			message := err.Error()
			for _, banned := range []string{
				"wildcard entry", "config entry", "a.example.com", "b.example.com",
				"*.example.com", huaweiRemoteMessageTag, huaweiTestAccessKey, huaweiTestSecretKey,
				cert.KeyPEM, cert.CertPEM, cert.ChainPEM,
			} {
				if strings.Contains(message, banned) {
					t.Fatalf("non-domain error contained %q: %s", banned, message)
				}
			}
		})
	}
}
