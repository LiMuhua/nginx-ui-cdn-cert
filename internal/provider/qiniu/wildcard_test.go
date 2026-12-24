package qiniu

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/providertest"
	"github.com/limuhua/cdn-cert/internal/target"
)

func TestParseQiniuConfigAcceptsWildcards(t *testing.T) {
	cfg, err := parseQiniuConfig(map[string]string{
		fieldQiniuAccessKey:   qiniuTestAccessKey,
		fieldQiniuSecretKey:   qiniuTestSecretKey,
		target.FieldCDNDomain: "*.Example.COM., cdn.example.com, *.cdn.example.com.",
	})
	if err != nil {
		t.Fatalf("parseQiniuConfig returned %v", err)
	}
	want := []string{"*.example.com", "cdn.example.com", "*.cdn.example.com"}
	if len(cfg.CDNDomains) != len(want) {
		t.Fatalf("got %d domains, want %d", len(cfg.CDNDomains), len(want))
	}
	for i := range want {
		if cfg.CDNDomains[i] != want[i] {
			t.Fatalf("wildcard entry differs at index %d: got %q want %q", i, cfg.CDNDomains[i], want[i])
		}
	}
}

func TestParseQiniuConfigRejectsMalformedWildcards(t *testing.T) {
	cases := []string{
		"*",
		"*.*.example.com",
		"a*.example.com",
		"*.example.com*",
		"foo.*.example.com",
		"*.com",
		"*.example..com",
	}
	for _, domain := range cases {
		t.Run(domain, func(t *testing.T) {
			_, err := parseQiniuConfig(map[string]string{
				fieldQiniuAccessKey:   qiniuTestAccessKey,
				fieldQiniuSecretKey:   qiniuTestSecretKey,
				target.FieldCDNDomain: domain,
			})
			providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
			if domain != "*" && strings.Contains(err.Error(), domain) {
				t.Fatalf("parse error echoed the rejected domain")
			}
		})
	}
}

func TestQiniuExpandConfigWithoutWildcardDoesNotListDomains(t *testing.T) {
	values := qiniuValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com"
	fake := &providertest.FakeJSONCDN{}
	p := withFakeJSON(fake)
	cfg := mustQiniuConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 0 {
		t.Fatalf("ExpandConfig made %d API calls for a config without wildcards", len(fake.Calls))
	}
	got, ok := expanded.(qiniuConfig)
	if !ok {
		t.Fatalf("expanded config type = %T, want qiniuConfig", expanded)
	}
	if got.AccessKey != cfg.AccessKey || got.SecretKey != cfg.SecretKey {
		t.Fatalf("expanded config did not preserve credentials")
	}
	if len(got.CDNDomains) != 2 || got.CDNDomains[0] != "a.example.com" || got.CDNDomains[1] != "b.example.com" {
		t.Fatalf("expanded config changed exact entries: %v", got.CDNDomains)
	}
	if got.expansion.Active() {
		t.Fatalf("expansion is active without wildcards")
	}
	if got.client != nil {
		t.Fatalf("client was cached without wildcard expansion")
	}
}

func TestQiniuExpandConfigReplacesWildcardWithSortedSuccessMatches(t *testing.T) {
	values := qiniuValues()
	values[target.FieldCDNDomain] = "*.wild.example.com, cdn.example.com, other.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuListPageResponse("req-list", "",
			qiniuListEntry("B.wild.example.com", "normal", "success"),
			qiniuListEntry("A.wild.example.com", "normal", "success"),
			qiniuListEntry("a.deep.wild.example.com", "normal", "success"),
			qiniuListEntry("wild.example.com", "normal", "success"),
			qiniuListEntry("cdn.example.com", "normal", "success"),
			qiniuListEntry("extra.other.com", "normal", "success"),
			qiniuListEntry("skip.wild.example.com", "wildcard", "success"),
			qiniuListEntry("failed.wild.example.com", "normal", "failed"),
		),
	}}
	p := withFakeJSON(fake)
	cfg := mustQiniuConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("ExpandConfig calls = %d, want 1", len(fake.Calls))
	}
	call := fake.Calls[0]
	if call.Method != http.MethodGet || call.URL.Path != qiniuDomainListPath || call.URL.RawQuery != "limit=1000" {
		t.Fatalf("list call = %s %s?%s", call.Method, call.URL.Path, call.URL.RawQuery)
	}
	got := expanded.(qiniuConfig)
	// A "*.base" wildcard matches exactly one label, so the deeper
	// a.deep.wild.example.com does not participate.
	want := []string{
		"a.wild.example.com",
		"b.wild.example.com",
		"cdn.example.com",
		"other.example.com",
	}
	if len(got.CDNDomains) != len(want) {
		t.Fatalf("expanded %v, want %v", got.CDNDomains, want)
	}
	for i := range want {
		if got.CDNDomains[i] != want[i] {
			t.Fatalf("expanded domain order differs at index %d: got %q want %q", i, got.CDNDomains[i], want[i])
		}
	}
	if !got.expansion.Active() {
		t.Fatalf("expansion is not active after wildcard expansion")
	}
	if got.client == nil {
		t.Fatalf("expanded config did not cache the list client")
	}
}

func TestQiniuExpandConfigMixedSortDedupe(t *testing.T) {
	values := qiniuValues()
	values[target.FieldCDNDomain] = "*.a.example.com, exact.example.com, *.b.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuListPageResponse("req-list", "",
			qiniuListEntry("b1.b.example.com", "normal", "success"),
			qiniuListEntry("EXACT.example.com.", "normal", "success"),
			qiniuListEntry("a2.a.example.com", "normal", "success"),
			qiniuListEntry("a1.a.example.com", "normal", "success"),
		),
	}}
	p := withFakeJSON(fake)

	expanded, err := p.ExpandConfig(context.Background(), mustQiniuConfig(t, values))
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	got := expanded.(qiniuConfig)
	want := []string{"a1.a.example.com", "a2.a.example.com", "exact.example.com", "b1.b.example.com"}
	if len(got.CDNDomains) != len(want) {
		t.Fatalf("expanded %v, want %v", got.CDNDomains, want)
	}
	for i := range want {
		if got.CDNDomains[i] != want[i] {
			t.Fatalf("expanded domain order differs at index %d: got %q want %q", i, got.CDNDomains[i], want[i])
		}
	}
}

func TestQiniuExpandConfigDeduplicatesAcrossEntries(t *testing.T) {
	values := qiniuValues()
	values[target.FieldCDNDomain] = "*.wild.example.com, B.wild.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuListPageResponse("req-list", "",
			qiniuListEntry("b.wild.example.com", "normal", "success"),
			qiniuListEntry("a.wild.example.com", "normal", "success"),
		),
	}}
	p := withFakeJSON(fake)

	expanded, err := p.ExpandConfig(context.Background(), mustQiniuConfig(t, values))
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	got := expanded.(qiniuConfig)
	want := []string{"a.wild.example.com", "b.wild.example.com"}
	if len(got.CDNDomains) != len(want) {
		t.Fatalf("expanded %v, want %v", got.CDNDomains, want)
	}
	for i := range want {
		if got.CDNDomains[i] != want[i] {
			t.Fatalf("expanded domain order differs at index %d: got %q want %q", i, got.CDNDomains[i], want[i])
		}
	}
}

func TestQiniuExpandConfigSkipsInvalidRemoteEntries(t *testing.T) {
	values := qiniuValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuListPageResponse("req-list", "",
			qiniuListEntry("", "normal", "success"),
			qiniuListEntry("*.example.com", "normal", "success"),
			qiniuListEntry("1.2.3.4", "normal", "success"),
			qiniuListEntry("bad_host.example.com", "normal", "success"),
			qiniuListEntry("a.example.com", "normal", "success"),
		),
	}}
	p := withFakeJSON(fake)

	expanded, err := p.ExpandConfig(context.Background(), mustQiniuConfig(t, values))
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	got := expanded.(qiniuConfig)
	if len(got.CDNDomains) != 1 || got.CDNDomains[0] != "a.example.com" {
		t.Fatalf("expanded domains = %v, want [a.example.com]", got.CDNDomains)
	}
}

func TestQiniuExpandConfigZeroMatchIsInvalidConfig(t *testing.T) {
	values := qiniuValues()
	values[target.FieldCDNDomain] = "*.nomatch.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuListPageResponse("req-list", "",
			qiniuListEntry("a.nomatch.example.com", "normal", "processing"),
			qiniuListEntry("b.nomatch.example.com", "wildcard", "success"),
			qiniuListEntry("*.nomatch.example.com", "wildcard", "success"),
			qiniuListEntry("other.example.com", "normal", "success"),
		),
	}}
	p := withFakeJSON(fake)

	_, err := p.ExpandConfig(context.Background(), mustQiniuConfig(t, values))
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if !strings.Contains(err.Error(), "wildcard entry 1 of 1") {
		t.Fatalf("zero-match error does not identify the wildcard entry: %v", err)
	}
	if !strings.Contains(err.Error(), "operatingState success") {
		t.Fatalf("zero-match error does not explain which domains participate: %v", err)
	}
	if !strings.Contains(err.Error(), "console") {
		t.Fatalf("zero-match error does not tell the user to fix domains in the console: %v", err)
	}
	providertest.AssertNoSecrets(t, err.Error(),
		"nomatch", "other.example.com", qiniuTestAccessKey, qiniuTestSecretKey,
	)
}

func TestQiniuExpandConfigEnforcesExpandedLimit(t *testing.T) {
	values := qiniuValues()
	values[target.FieldCDNDomain] = "*.many.example.com"
	entries := make([]qiniuListTestEntry, target.MaxCDNDomains+5)
	for i := range entries {
		entries[i] = qiniuListEntry(fmt.Sprintf("d%d.many.example.com", i), "normal", "success")
	}
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuListPageResponse("req-list", "", entries...),
	}}
	p := withFakeJSON(fake)

	_, err := p.ExpandConfig(context.Background(), mustQiniuConfig(t, values))
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if !strings.Contains(err.Error(), fmt.Sprintf("produced %d CDN domains", len(entries))) {
		t.Fatalf("expanded-limit error does not report the actual match count: %v", err)
	}
	if !strings.Contains(err.Error(), fmt.Sprintf("at most %d", target.MaxCDNDomains)) {
		t.Fatalf("expanded-limit error does not state the limit: %v", err)
	}
	providertest.AssertNoSecrets(t, err.Error(),
		"many.example.com", qiniuTestAccessKey, qiniuTestSecretKey,
	)
}

func TestQiniuExpandConfigCountsExactEntriesTowardLimit(t *testing.T) {
	values := qiniuValues()
	exact := make([]string, target.MaxCDNDomains-1)
	for i := range exact {
		exact[i] = fmt.Sprintf("exact%d.example.com", i)
	}
	values[target.FieldCDNDomain] = strings.Join(exact, ",") + ", *.many.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuListPageResponse("req-list", "",
			qiniuListEntry("d0.many.example.com", "normal", "success"),
			qiniuListEntry("d1.many.example.com", "normal", "success"),
		),
	}}
	p := withFakeJSON(fake)

	_, err := p.ExpandConfig(context.Background(), mustQiniuConfig(t, values))
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if !strings.Contains(err.Error(), fmt.Sprintf("produced %d CDN domains", target.MaxCDNDomains+1)) {
		t.Fatalf("expanded-limit error does not count exact entries: %v", err)
	}
}

func TestQiniuExpandConfigListSentinelsMapToClearInternalErrors(t *testing.T) {
	cases := []struct {
		name    string
		err     error
		message string
		reason  string
	}{
		{name: "pagination limit", err: errQiniuPaginationLimit, message: "pagination limit", reason: "pagination_limit"},
		{name: "repeated page", err: errQiniuPaginationRepeat, message: "repeated page", reason: "pagination_repeat"},
		{name: "response too large", err: provider.ErrResponseTooLarge, message: "size limit", reason: "response_too_large"},
		{name: "unreadable response", err: provider.ErrUnreadable, message: "unreadable", reason: "unreadable_response"},
		{name: "wrapped sentinel", err: fmt.Errorf("outer: %w", errQiniuPaginationRepeat), message: "repeated page", reason: "pagination_repeat"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			sdk.Logger.SetOutput(&logs)
			defer sdk.Logger.SetOutput(os.Stderr)

			mapped := listDomainsFailure(tc.err)
			rpcErr := providertest.AssertRPCErrorCode(t, mapped, protocol.CodeInternalError)
			if !strings.Contains(rpcErr.Message, tc.message) {
				t.Fatalf("message does not describe the failure: %s", rpcErr.Message)
			}
			providertest.AssertNoSecrets(t, rpcErr.Message,
				qiniuTestAccessKey, qiniuTestSecretKey, "cdn.example.com", "a.example.com",
			)
			logText := logs.String()
			if strings.Contains(logText, "code= status=0") {
				t.Fatalf("log line has a misleading empty code and status: %s", logText)
			}
			if !strings.Contains(logText, "reason="+tc.reason) {
				t.Fatalf("log line does not carry a clear sentinel reason: %s", logText)
			}
		})
	}
}

func TestQiniuExpandConfigListCredentialFailureAddsPermissionHint(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		errorText string
		code      any
		wantField string
	}{
		{
			name:      "access key bad token",
			status:    http.StatusUnauthorized,
			errorText: "bad token for a.example.com with " + qiniuTestSecretKey,
			wantField: fieldQiniuAccessKey,
		},
		{
			name:      "access key forbidden",
			status:    http.StatusForbidden,
			errorText: "not authorized for a.example.com with " + qiniuTestSecretKey,
			wantField: fieldQiniuAccessKey,
		},
		{
			name:      "secret key signature",
			status:    http.StatusUnauthorized,
			errorText: "签名不匹配 for a.example.com",
			code:      401001,
			wantField: fieldQiniuSecretKey,
		},
		{
			name:      "access key numeric",
			status:    http.StatusUnauthorized,
			errorText: "remote text for a.example.com",
			code:      401002,
			wantField: fieldQiniuAccessKey,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			values := qiniuValues()
			values[target.FieldCDNDomain] = "*.example.com"
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
				qiniuErrorResponse(tc.status, "req-error", tc.errorText, tc.code),
			}}
			p := withFakeJSON(fake)

			_, err := p.ExpandConfig(context.Background(), mustQiniuConfig(t, values))
			providertest.AssertInvalidConfigError(t, err, tc.wantField)
			if !strings.Contains(err.Error(), "cdn/GetDomainList") {
				t.Fatalf("permission error does not mention the list permission: %v", err)
			}
			if !strings.Contains(err.Error(), "Expanding wildcard CDN domains also requires the cdn/GetDomainList permission.") {
				t.Fatalf("permission error does not name the required action: %v", err)
			}
			if strings.Contains(err.Error(), "certificates Expanding") {
				t.Fatalf("permission error sentences were concatenated without a period: %v", err)
			}
			providertest.AssertNoSecrets(t, err.Error(),
				qiniuTestAccessKey, qiniuTestSecretKey, "example.com", "a.example.com", "not authorized", "remote text",
			)
		})
	}
}

func TestQiniuExpandConfigListServerErrorIsInternal(t *testing.T) {
	values := qiniuValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuErrorResponse(http.StatusInternalServerError, "req-error", "upstream failed for a.example.com", nil),
	}}
	p := withFakeJSON(fake)

	_, err := p.ExpandConfig(context.Background(), mustQiniuConfig(t, values))
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	providertest.AssertNoSecrets(t, rpcErr.Message,
		qiniuTestAccessKey, qiniuTestSecretKey, "a.example.com", "upstream failed",
	)
}

func TestQiniuExpandConfigIgnoresListAnnotate(t *testing.T) {
	values := qiniuValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuErrorResponse(http.StatusNotFound, "req-error", "no such domain for a.example.com", 404001),
	}}
	p := withFakeJSON(fake)

	_, err := p.ExpandConfig(context.Background(), mustQiniuConfig(t, values))
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("list error was wrapped as a domain failure before expansion")
	}
	if strings.Contains(err.Error(), "wildcard entry") || strings.Contains(err.Error(), "config entry") {
		t.Fatalf("list error was annotated with a config source: %v", err)
	}
	providertest.AssertNoSecrets(t, err.Error(),
		"a.example.com", qiniuTestAccessKey, qiniuTestSecretKey, "no such domain",
	)
}

func TestQiniuExpandConfigHonorsCanceledContext(t *testing.T) {
	values := qiniuValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{}
	p := withFakeJSON(fake)
	cfg := mustQiniuConfig(t, values)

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

func TestQiniuExpandConfigCancelsMidPagination(t *testing.T) {
	values := qiniuValues()
	values[target.FieldCDNDomain] = "*.example.com"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuListPageResponse("req-page-1", "m2", qiniuListEntry("a.example.com", "normal", "success")),
		qiniuListPageResponse("req-page-2", "", qiniuListEntry("b.example.com", "normal", "success")),
	}}
	fake.Hook = func(call int) {
		if call == 1 {
			cancel()
		}
	}
	p := withFakeJSON(fake)

	_, err := p.ExpandConfig(ctx, mustQiniuConfig(t, values))
	if !errors.Is(err, provider.ErrDeployCanceled) {
		t.Fatalf("error = %v, want ErrDeployCanceled", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1: pagination must stop after cancellation", len(fake.Calls))
	}
}

func TestQiniuFailureMapsContextErrorsToDeployCanceled(t *testing.T) {
	cases := map[string]error{
		"deadline exceeded": context.DeadlineExceeded,
		"context canceled":  context.Canceled,
		"wrapped deadline":  fmt.Errorf("outer: %w", context.DeadlineExceeded),
		"wrapped cancel":    fmt.Errorf("outer: %w", context.Canceled),
	}
	for name, callErr := range cases {
		t.Run(name, func(t *testing.T) {
			mapped, annotate := qiniuFailure(callErr, qiniuTestAccessKey)
			if mapped != provider.ErrDeployCanceled {
				t.Fatalf("qiniuFailure(%v) = %v, want ErrDeployCanceled", callErr, mapped)
			}
			if annotate {
				t.Fatalf("context error must not annotate a domain entry")
			}
			if listMapped := listDomainsFailure(callErr); listMapped != provider.ErrDeployCanceled {
				t.Fatalf("listDomainsFailure(%v) = %v, want ErrDeployCanceled", callErr, listMapped)
			}
		})
	}
}

func TestQiniuDryRunMapsPerCallDeadlineToDeployCanceled(t *testing.T) {
	fake := &providertest.FakeJSONCDN{ErrAt: map[int]error{
		1: fmt.Errorf("call failed: %w", context.DeadlineExceeded),
	}}
	p := withFakeJSON(fake)

	_, err := p.DryRun(context.Background(), mustQiniuConfig(t, qiniuValues()))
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

func TestQiniuExpandConfigLogsWithoutDomains(t *testing.T) {
	values := qiniuValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuListPageResponse("req-list", "", qiniuListEntry("a.example.com", "normal", "success")),
	}}
	p := withFakeJSON(fake)

	var logs bytes.Buffer
	sdk.Logger.SetOutput(&logs)
	defer sdk.Logger.SetOutput(os.Stderr)

	if _, err := p.ExpandConfig(context.Background(), mustQiniuConfig(t, values)); err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if strings.Contains(logs.String(), "example.com") || strings.Contains(logs.String(), qiniuTestAccessKey) ||
		strings.Contains(logs.String(), qiniuTestSecretKey) {
		t.Fatalf("domain list log leaked a domain or credential")
	}
}

func TestQiniuExpandConfigThenPushUsesExpandedDomainsAndReusesClient(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := qiniuValues()
	values[target.FieldCDNDomain] = "*.example.com"
	created := 0
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuListPageResponse("req-list", "",
			qiniuListEntry("a.example.com", "normal", "success"),
			qiniuListEntry("b.example.com", "normal", "success"),
		),
		qiniuUploadResponse("req-upload", "cert-1"),
		qiniuSuccessResponse("req-bind-a"),
		qiniuErrorResponse(http.StatusNotFound, "req-bind-b", "no such domain for b.example.com", 404001),
	}}
	p := &qiniuProvider{newDoer: func() provider.HTTPDoer {
		created++
		return fake
	}}
	cfg := mustQiniuConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	got := expanded.(qiniuConfig)
	if len(got.CDNDomains) != 2 || got.CDNDomains[0] != "a.example.com" || got.CDNDomains[1] != "b.example.com" {
		t.Fatalf("expanded domains = %v, want [a.example.com b.example.com]", got.CDNDomains)
	}

	_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure from the second expanded domain")
	}
	if failure.Entry != 2 || !failure.Expanded {
		t.Fatalf("domain failure = entry %d, expanded %t; want entry 2, expanded true", failure.Entry, failure.Expanded)
	}
	if !strings.Contains(failure.Err.Error(), "expanded from wildcard entry 1 of 1") {
		t.Fatalf("failure does not name the source wildcard entry: %v", failure.Err)
	}
	providertest.AssertNoSecrets(t, failure.Err.Error(),
		"a.example.com", "b.example.com", qiniuTestAccessKey, qiniuTestSecretKey,
		cert.KeyPEM, cert.CertPEM, cert.ChainPEM, "no such domain",
	)
	if created != 1 {
		t.Fatalf("created %d HTTP clients, want a single reused client", created)
	}
	if len(fake.Calls) != 4 {
		t.Fatalf("API calls = %d, want one list, one upload and two binds", len(fake.Calls))
	}
	if fake.Calls[0].URL.Path != qiniuDomainListPath || fake.Calls[0].URL.RawQuery != "limit=1000" {
		t.Fatalf("first call was not the domain list: %s", fake.Calls[0].URL.String())
	}
	if fake.Calls[1].URL.Host != qiniuUploadEndpointHost || fake.Calls[1].URL.Path != qiniuUploadPath {
		t.Fatalf("second call was not the certificate upload: %s", fake.Calls[1].URL.String())
	}
	if fake.Calls[2].URL.Path != "/domain/a.example.com/sslize" {
		t.Fatalf("third call did not bind the first expanded domain: %s", fake.Calls[2].URL.String())
	}
	if fake.Calls[3].URL.Path != "/domain/b.example.com/sslize" {
		t.Fatalf("fourth call did not bind the second expanded domain: %s", fake.Calls[3].URL.String())
	}
	for i, call := range fake.Calls {
		if strings.Contains(call.URL.String(), "*") {
			t.Fatalf("call %d used the unexpanded wildcard: %s", i+1, call.URL.String())
		}
	}
}

func TestQiniuExpandConfigThenDryRunUsesExpandedDomainsAndReusesClient(t *testing.T) {
	values := qiniuValues()
	values[target.FieldCDNDomain] = "*.example.com"
	created := 0
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuListPageResponse("req-list", "",
			qiniuListEntry("a.example.com", "normal", "success"),
			qiniuListEntry("b.example.com", "normal", "success"),
		),
		qiniuJSONResponse(http.StatusOK, "req-dry-a", map[string]any{
			"name":     "a.example.com",
			"protocol": "https",
		}),
		qiniuJSONResponse(http.StatusOK, "req-dry-b", map[string]any{
			"name":     "b.example.com",
			"protocol": "http",
		}),
	}}
	p := &qiniuProvider{newDoer: func() provider.HTTPDoer {
		created++
		return fake
	}}
	cfg := mustQiniuConfig(t, values)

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
		t.Fatalf("API calls = %d, want one list and two gets", len(fake.Calls))
	}
	if result.RequestID != "req-dry-a" || result.SSLStatus != "HTTPS enabled" {
		t.Fatalf("dry run result = %+v", result)
	}
	if fake.Calls[1].URL.Path != "/domain/a.example.com" || fake.Calls[2].URL.Path != "/domain/b.example.com" {
		t.Fatalf("dry run did not query the expanded domains: %s, %s",
			fake.Calls[1].URL.String(), fake.Calls[2].URL.String())
	}
	for i, call := range fake.Calls {
		if strings.Contains(call.URL.String(), "*") {
			t.Fatalf("call %d used the unexpanded wildcard: %s", i+1, call.URL.String())
		}
	}
}

func TestQiniuDryRunExpandedDomainErrorNamesWildcardEntry(t *testing.T) {
	values := qiniuValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuListPageResponse("req-list", "",
			qiniuListEntry("a.example.com", "normal", "success"),
			qiniuListEntry("b.example.com", "normal", "success"),
		),
		qiniuErrorResponse(http.StatusNotFound, "req-missing", "no such domain for a.example.com", 404001),
	}}
	p := withFakeJSON(fake)
	expanded, err := p.ExpandConfig(context.Background(), mustQiniuConfig(t, values))
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}

	_, err = p.DryRun(context.Background(), expanded)
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure from the first expanded domain")
	}
	if failure.Entry != 1 || !failure.Expanded {
		t.Fatalf("domain failure = entry %d, expanded %t; want entry 1, expanded true", failure.Entry, failure.Expanded)
	}
	if !strings.Contains(failure.Err.Error(), "expanded from wildcard entry 1 of 1") {
		t.Fatalf("failure does not name the source wildcard entry: %v", failure.Err)
	}
	providertest.AssertNoSecrets(t, failure.Err.Error(),
		"a.example.com", "b.example.com", qiniuTestAccessKey, qiniuTestSecretKey, "no such domain",
	)
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want one list and one get", len(fake.Calls))
	}
}

func TestQiniuDryRunExpandedMissingDomainNamesWildcardEntry(t *testing.T) {
	values := qiniuValues()
	values[target.FieldCDNDomain] = "*.wild.example.com, exact.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuListPageResponse("req-list", "",
			qiniuListEntry("a.wild.example.com", "normal", "success"),
			qiniuListEntry("b.wild.example.com", "normal", "success"),
		),
		qiniuJSONResponse(http.StatusOK, "req-dry-a", map[string]any{
			"name":     "a.wild.example.com",
			"protocol": "https",
		}),
		qiniuJSONResponse(http.StatusOK, "req-dry-b", map[string]any{
			"name":     "other.example.com",
			"protocol": "https",
		}),
	}}
	p := withFakeJSON(fake)
	expanded, err := p.ExpandConfig(context.Background(), mustQiniuConfig(t, values))
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}

	_, err = p.DryRun(context.Background(), expanded)
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure from the second expanded domain")
	}
	if failure.Entry != 2 || !failure.Expanded {
		t.Fatalf("domain failure = entry %d, expanded %t; want entry 2, expanded true", failure.Entry, failure.Expanded)
	}
	if !strings.Contains(failure.Err.Error(), "expanded from wildcard entry 1 of 2") {
		t.Fatalf("failure does not name the source wildcard entry: %v", failure.Err)
	}
	providertest.AssertNoSecrets(t, failure.Err.Error(),
		"a.wild.example.com", "b.wild.example.com", "exact.example.com", "other.example.com",
		qiniuTestAccessKey, qiniuTestSecretKey,
	)
	if len(fake.Calls) != 3 {
		t.Fatalf("API calls = %d, want one list and two gets", len(fake.Calls))
	}
}

func TestQiniuPushExpandedExactDomainFailureNamesConfigEntry(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.wild.example.com", "b.wild.example.com", "exact.example.com"})
	values := qiniuValues()
	values[target.FieldCDNDomain] = "*.wild.example.com, exact.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuListPageResponse("req-list", "",
			qiniuListEntry("a.wild.example.com", "normal", "success"),
			qiniuListEntry("b.wild.example.com", "normal", "success"),
		),
		qiniuUploadResponse("req-upload", "cert-1"),
		qiniuSuccessResponse("req-bind-a"),
		qiniuSuccessResponse("req-bind-b"),
		qiniuErrorResponse(http.StatusNotFound, "req-bind-exact", "no such domain for exact.example.com", 404001),
	}}
	p := withFakeJSON(fake)
	expanded, err := p.ExpandConfig(context.Background(), mustQiniuConfig(t, values))
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}

	_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure from the exact entry")
	}
	if failure.Entry != 3 || !failure.Expanded {
		t.Fatalf("domain failure = entry %d, expanded %t; want entry 3, expanded true", failure.Entry, failure.Expanded)
	}
	message := failure.Err.Error()
	if !strings.Contains(message, "config entry 2 of 2") {
		t.Fatalf("failure does not name the source config entry: %s", message)
	}
	if strings.Contains(message, "wildcard entry") {
		t.Fatalf("failure repeated a wildcard source for an exact entry: %s", message)
	}
	providertest.AssertNoSecrets(t, message,
		"a.wild.example.com", "b.wild.example.com", "exact.example.com",
		qiniuTestAccessKey, qiniuTestSecretKey, cert.KeyPEM, cert.CertPEM, cert.ChainPEM, "no such domain",
	)
	if len(fake.Calls) != 5 {
		t.Fatalf("API calls = %d, want one list, one upload and three binds", len(fake.Calls))
	}
}

func TestQiniuPushExpandedUploadFailureIsUnannotated(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com"})
	values := qiniuValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuListPageResponse("req-list", "", qiniuListEntry("a.example.com", "normal", "success")),
		qiniuErrorResponse(http.StatusUnauthorized, "req-upload", "bad token", nil),
	}}
	p := withFakeJSON(fake)
	expanded, err := p.ExpandConfig(context.Background(), mustQiniuConfig(t, values))
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}

	_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
	providertest.AssertInvalidConfigError(t, err, fieldQiniuAccessKey)
	var failure *provider.DomainFailure
	if errors.As(err, &failure) || strings.Contains(err.Error(), "wildcard entry") || strings.Contains(err.Error(), "entry ") {
		t.Fatalf("upload failure was annotated as a domain entry: %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want one list and one upload", len(fake.Calls))
	}
	providertest.AssertNoSecrets(t, err.Error(),
		qiniuTestAccessKey, qiniuTestSecretKey, "a.example.com", cert.KeyPEM, cert.CertPEM, cert.ChainPEM,
	)
}
