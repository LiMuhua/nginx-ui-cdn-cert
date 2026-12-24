package fastly

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/providertest"
	"github.com/limuhua/cdn-cert/internal/target"
)

type fastlyTestActivationDomain struct {
	domain    string
	deletedAt string
}

// fastlyActivationDomainsResponse builds a GET /tls/activations list response
// without the tls_domain filter. totalPages <= 0 omits meta.total_pages.
func fastlyActivationDomainsResponse(requestID string, totalPages int, entries ...fastlyTestActivationDomain) *http.Response {
	data := []any{}
	for i, entry := range entries {
		var deletedAt any
		if entry.deletedAt != "" {
			deletedAt = entry.deletedAt
		}
		data = append(data, map[string]any{
			"id":   fmt.Sprintf("act-%d", i+1),
			"type": "tls_activation",
			"attributes": map[string]any{
				"deleted_at": deletedAt,
			},
			"relationships": map[string]any{
				"tls_domain": map[string]any{
					"data": map[string]any{"id": entry.domain, "type": "tls_domain"},
				},
			},
		})
	}
	body := map[string]any{"data": data}
	if totalPages > 0 {
		body["meta"] = map[string]any{"total_pages": totalPages}
	}
	return fastlyJSONResponse(http.StatusOK, requestID, body)
}

func fastlyMalformedResponse() *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     http.StatusText(http.StatusOK),
		Header:     http.Header{"Content-Type": []string{fastlyMediaType}},
		Body:       io.NopCloser(strings.NewReader("not-json")),
	}
}

func TestFastlyConfigWildcardParsing(t *testing.T) {
	valid := []struct {
		raw  string
		want []string
	}{
		{raw: "*.example.com", want: []string{"*.example.com"}},
		{raw: "*.EXAMPLE.com., exact.example.com", want: []string{"*.example.com", "exact.example.com"}},
	}
	for _, tc := range valid {
		values := fastlyValues()
		values[target.FieldCDNDomain] = tc.raw
		cfg, err := parseFastlyConfig(values)
		if err != nil {
			t.Fatalf("parseFastlyConfig(%q) returned %v", tc.raw, err)
		}
		if len(cfg.CDNDomains) != len(tc.want) {
			t.Fatalf("parseFastlyConfig(%q) domains = %v, want %v", tc.raw, cfg.CDNDomains, tc.want)
		}
		for i := range tc.want {
			if cfg.CDNDomains[i] != tc.want[i] {
				t.Fatalf("parseFastlyConfig(%q) domain %d = %q, want %q",
					tc.raw, i, cfg.CDNDomains[i], tc.want[i])
			}
		}
	}

	invalid := []string{
		"*",
		"*.com",
		"a.*.example.com",
		"*.*.example.com",
		"*.example.*",
		"*..example.com",
		"cdn.example.com*",
	}
	for _, raw := range invalid {
		values := fastlyValues()
		values[target.FieldCDNDomain] = raw
		_, err := parseFastlyConfig(values)
		providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
		if len(raw) > 1 && strings.Contains(err.Error(), raw) {
			t.Fatalf("wildcard parse error echoed the configured value")
		}
	}
}

func TestFastlyExpandConfigWithoutWildcardDoesNotCallAPI(t *testing.T) {
	values := fastlyValues()
	values[target.FieldCDNDomain] = "a.example.com,b.example.com"
	fake := &providertest.FakeJSONCDN{}
	p := fastlyNewProvider(fake)
	cfg := mustFastlyConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 0 {
		t.Fatalf("ExpandConfig made %d API calls for a config without wildcards", len(fake.Calls))
	}
	got, ok := expanded.(fastlyConfig)
	if !ok {
		t.Fatalf("expanded config type = %T, want fastlyConfig", expanded)
	}
	if got.APIToken != cfg.APIToken || got.Configuration != cfg.Configuration {
		t.Fatalf("expanded config did not preserve the original fields")
	}
	if len(got.CDNDomains) != 2 || got.CDNDomains[0] != "a.example.com" || got.CDNDomains[1] != "b.example.com" {
		t.Fatalf("expanded config changed the exact domain entries")
	}
	if got.expansion.Active() {
		t.Fatalf("expansion is active for a config without wildcards")
	}
	if got.client != nil {
		t.Fatalf("ExpandConfig cached a client for a config without wildcards")
	}
}

func TestFastlyClientListActivationDomainsPaginatesWithoutDomainFilter(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyActivationDomainsResponse("req-page-1", 2,
			fastlyTestActivationDomain{domain: "gone.example.com", deletedAt: "2026-01-01T00:00:00Z"},
			fastlyTestActivationDomain{domain: "A.Example.COM."},
			fastlyTestActivationDomain{domain: "a.example.com"},
		),
		fastlyActivationDomainsResponse("req-page-2", 2,
			fastlyTestActivationDomain{domain: "b.example.com"},
			fastlyTestActivationDomain{domain: "A.EXAMPLE.COM"},
		),
	}}
	client := newFastlyClient(fastlyTestAPIToken, fake)
	if client.maxPages != fastlyActivationMaxPagesDefault {
		t.Fatalf("default maxPages = %d, want %d", client.maxPages, fastlyActivationMaxPagesDefault)
	}

	domains, requestID, err := client.listActivationDomains(context.Background(), "")
	if err != nil {
		t.Fatalf("listActivationDomains returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
	if len(domains) != 2 || domains[0] != "a.example.com" || domains[1] != "b.example.com" {
		t.Fatalf("domains = %v, want [a.example.com b.example.com]", domains)
	}
	if requestID != "req-page-1" {
		t.Fatalf("request id = %q, want req-page-1", requestID)
	}
	for i, call := range fake.Calls {
		if call.Method != http.MethodGet || call.URL.Path != "/tls/activations" {
			t.Fatalf("call %d has an unexpected method or path", i+1)
		}
		if len(call.Body) != 0 {
			t.Fatalf("call %d sent a body", i+1)
		}
		query := call.URL.Query()
		if query.Has("filter[tls_domain.id]") {
			t.Fatalf("call %d sent a tls_domain filter", i+1)
		}
		if query.Has("filter[tls_configuration.id]") {
			t.Fatalf("call %d sent a tls_configuration filter without one configured", i+1)
		}
		if got := query.Get("page[number]"); got != fmt.Sprintf("%d", i+1) {
			t.Fatalf("call %d page[number] = %q", i+1, got)
		}
		if got := query.Get("page[size]"); got != "100" {
			t.Fatalf("call %d page[size] = %q, want 100", i+1, got)
		}
		if got := query.Get("include"); got != "tls_certificate,tls_configuration,tls_domain" {
			t.Fatalf("call %d include = %q", i+1, got)
		}
		fastlyAssertHeaders(t, call)
	}
}

func TestFastlyClientListActivationDomainsScopesConfiguration(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyActivationDomainsResponse("req-config", 1,
			fastlyTestActivationDomain{domain: "a.example.com"},
		),
	}}
	client := newFastlyClient(fastlyTestAPIToken, fake)

	domains, _, err := client.listActivationDomains(context.Background(), fastlyTestConfigID)
	if err != nil {
		t.Fatalf("listActivationDomains returned %v", err)
	}
	if len(domains) != 1 || domains[0] != "a.example.com" {
		t.Fatalf("domains = %v, want [a.example.com]", domains)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
	query := fake.Calls[0].URL.Query()
	if got := query.Get("filter[tls_configuration.id]"); got != fastlyTestConfigID {
		t.Fatalf("filter[tls_configuration.id] = %q, want %q", got, fastlyTestConfigID)
	}
	if query.Has("filter[tls_domain.id]") {
		t.Fatalf("call sent a tls_domain filter")
	}
}

func TestFastlyClientListActivationDomainsStopsOnEmptyDataOrTotalPages(t *testing.T) {
	t.Run("total_pages", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			fastlyActivationDomainsResponse("req-page-1", 1,
				fastlyTestActivationDomain{domain: "a.example.com"},
			),
			fastlyActivationDomainsResponse("req-page-2", 1,
				fastlyTestActivationDomain{domain: "b.example.com"},
			),
		}}
		client := newFastlyClient(fastlyTestAPIToken, fake)

		domains, _, err := client.listActivationDomains(context.Background(), "")
		if err != nil {
			t.Fatalf("listActivationDomains returned %v", err)
		}
		if len(fake.Calls) != 1 {
			t.Fatalf("API calls = %d, want 1 after total_pages was reached", len(fake.Calls))
		}
		if len(domains) != 1 || domains[0] != "a.example.com" {
			t.Fatalf("domains = %v, want [a.example.com]", domains)
		}
	})

	t.Run("empty data", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			fastlyActivationDomainsResponse("req-page-1", 0,
				fastlyTestActivationDomain{domain: "a.example.com"},
			),
			fastlyActivationDomainsResponse("req-page-2", 0),
		}}
		client := newFastlyClient(fastlyTestAPIToken, fake)

		domains, _, err := client.listActivationDomains(context.Background(), "")
		if err != nil {
			t.Fatalf("listActivationDomains returned %v", err)
		}
		if len(fake.Calls) != 2 {
			t.Fatalf("API calls = %d, want 2 before the empty page", len(fake.Calls))
		}
		if len(domains) != 1 || domains[0] != "a.example.com" {
			t.Fatalf("domains = %v, want [a.example.com]", domains)
		}
	})
}

func TestFastlyClientListActivationDomainsRejectsEmptyPageBeforeTotalPages(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyActivationDomainsResponse("req-page-1", 3,
			fastlyTestActivationDomain{domain: "a.example.com"},
		),
		fastlyActivationDomainsResponse("req-page-2", 3),
		fastlyActivationDomainsResponse("req-page-3", 3,
			fastlyTestActivationDomain{domain: "c.example.com"},
		),
	}}
	client := newFastlyClient(fastlyTestAPIToken, fake)

	_, _, err := client.listActivationDomains(context.Background(), "")
	if !errors.Is(err, errFastlyPaginationIncomplete) {
		t.Fatalf("error = %v, want errFastlyPaginationIncomplete", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2 before the empty page", len(fake.Calls))
	}
	mapped, annotate := fastlyFailure(err)
	if annotate {
		t.Fatalf("incomplete activation list must not annotate a domain entry")
	}
	rpcErr := providertest.AssertRPCErrorCode(t, mapped, protocol.CodeInternalError)
	if !strings.Contains(rpcErr.Message, "incomplete") || !strings.Contains(rpcErr.Message, "ended before all pages") {
		t.Fatalf("mapped incomplete pagination error = %q", rpcErr.Message)
	}
}

func TestFastlyClientListActivationDomainsAllowsEmptyLastPage(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyActivationDomainsResponse("req-page-1", 2,
			fastlyTestActivationDomain{domain: "a.example.com"},
		),
		fastlyActivationDomainsResponse("req-page-2", 2),
	}}
	client := newFastlyClient(fastlyTestAPIToken, fake)

	domains, _, err := client.listActivationDomains(context.Background(), "")
	if err != nil {
		t.Fatalf("listActivationDomains returned %v for an empty last page", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
	if len(domains) != 1 || domains[0] != "a.example.com" {
		t.Fatalf("domains = %v, want [a.example.com]", domains)
	}
}

func TestFastlyClientListConfigurationsPaginatesWithTotalPages(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsPageResponse("req-config-1", 2, "cfg-other"),
		fastlyConfigurationsPageResponse("req-config-2", 2, fastlyTestConfigID),
	}}
	client := newFastlyClient(fastlyTestAPIToken, fake)

	ids, requestID, err := client.listConfigurations(context.Background())
	if err != nil {
		t.Fatalf("listConfigurations returned %v", err)
	}
	if requestID != "req-config-1" {
		t.Fatalf("request id = %q, want req-config-1", requestID)
	}
	if len(ids) != 2 || ids[0] != "cfg-other" || ids[1] != fastlyTestConfigID {
		t.Fatalf("configuration ids = %v", ids)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
	for i, call := range fake.Calls {
		if call.Method != http.MethodGet || call.URL.Path != "/tls/configurations" {
			t.Fatalf("call %d has an unexpected method or path", i+1)
		}
		query := call.URL.Query()
		if got := query.Get("page[number]"); got != fmt.Sprintf("%d", i+1) {
			t.Fatalf("call %d page[number] = %q, want %d", i+1, got, i+1)
		}
		if got := query.Get("page[size]"); got != "100" {
			t.Fatalf("call %d page[size] = %q, want 100", i+1, got)
		}
	}
}

func TestFastlyClientListConfigurationsPaginatesWithoutMeta(t *testing.T) {
	firstPage := make([]string, fastlyConfigurationPageSize)
	for i := range firstPage {
		firstPage[i] = fmt.Sprintf("cfg-%03d", i)
	}
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsResponse("req-config-1", firstPage...),
		fastlyConfigurationsResponse("req-config-2", fastlyTestConfigID),
	}}
	client := newFastlyClient(fastlyTestAPIToken, fake)

	ids, _, err := client.listConfigurations(context.Background())
	if err != nil {
		t.Fatalf("listConfigurations returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
	if len(ids) != fastlyConfigurationPageSize+1 || ids[len(ids)-1] != fastlyTestConfigID {
		t.Fatalf("configuration ids count = %d, last = %q", len(ids), ids[len(ids)-1])
	}
}

func TestFastlyClientListConfigurationsPageCapUsesClientCap(t *testing.T) {
	firstPage := make([]string, fastlyConfigurationPageSize)
	for i := range firstPage {
		firstPage[i] = fmt.Sprintf("cfg-%03d", i)
	}
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsResponse("req-config-1", firstPage...),
		fastlyConfigurationsResponse("req-config-2", firstPage...),
	}}
	client := newFastlyClient(fastlyTestAPIToken, fake)
	client.maxPages = 2

	_, _, err := client.listConfigurations(context.Background())
	if !errors.Is(err, errFastlyConfigurationPaginationLimit) {
		t.Fatalf("error = %v, want errFastlyConfigurationPaginationLimit", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want the 2-page test cap", len(fake.Calls))
	}
	mapped, annotate := fastlyFailure(err)
	if annotate {
		t.Fatalf("configuration pagination limit must not annotate a domain entry")
	}
	rpcErr := providertest.AssertRPCErrorCode(t, mapped, protocol.CodeInternalError)
	if !strings.Contains(rpcErr.Message, "configuration list exceeded the pagination limit") {
		t.Fatalf("mapped configuration pagination error = %q", rpcErr.Message)
	}
}

func TestFastlyExpandConfigFindsTLSConfigurationOnSecondPage(t *testing.T) {
	values := fastlyValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsPageResponse("req-config-1", 2, "cfg-other"),
		fastlyConfigurationsPageResponse("req-config-2", 2, fastlyTestConfigID),
		fastlyActivationDomainsResponse("req-list", 1,
			fastlyTestActivationDomain{domain: "a.example.com"},
		),
	}}
	p := fastlyNewProvider(fake)

	expanded, err := p.ExpandConfig(context.Background(), mustFastlyConfig(t, values))
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 3 {
		t.Fatalf("API calls = %d, want two configuration pages and one activation page", len(fake.Calls))
	}
	if fake.Calls[0].URL.Path != "/tls/configurations" || fake.Calls[1].URL.Path != "/tls/configurations" {
		t.Fatalf("configuration pagination did not call /tls/configurations twice")
	}
	got := expanded.(fastlyConfig)
	if len(got.CDNDomains) != 1 || got.CDNDomains[0] != "a.example.com" {
		t.Fatalf("expanded domains = %v, want [a.example.com]", got.CDNDomains)
	}
}

func TestFastlyDryRunFindsTLSConfigurationOnSecondPage(t *testing.T) {
	values := fastlyValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsPageResponse("req-config-1", 2, "cfg-other"),
		fastlyConfigurationsPageResponse("req-config-2", 2, fastlyTestConfigID),
		fastlyActivationsResponse("req-a", nil),
		fastlyActivationsResponse("req-b", nil),
	}}
	p := fastlyNewProvider(fake)

	if _, err := p.DryRun(context.Background(), mustFastlyConfig(t, values)); err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
	if len(fake.Calls) != 4 {
		t.Fatalf("API calls = %d, want two configuration pages and two activation calls", len(fake.Calls))
	}
	if fake.Calls[0].URL.Path != "/tls/configurations" || fake.Calls[1].URL.Path != "/tls/configurations" {
		t.Fatalf("configuration pagination did not call /tls/configurations twice")
	}
}

func TestFastlyClientListActivationDomainsPageCapUsesClientCap(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyActivationDomainsResponse("req-page-1", 0,
			fastlyTestActivationDomain{domain: "a.example.com"},
		),
		fastlyActivationDomainsResponse("req-page-2", 0,
			fastlyTestActivationDomain{domain: "b.example.com"},
		),
	}}
	client := newFastlyClient(fastlyTestAPIToken, fake)
	client.maxPages = 2

	_, _, err := client.listActivationDomains(context.Background(), "")
	if !errors.Is(err, errFastlyPaginationLimit) {
		t.Fatalf("error = %v, want errFastlyPaginationLimit", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want the 2-page test cap", len(fake.Calls))
	}
	mapped, annotate := fastlyFailure(err)
	if annotate {
		t.Fatalf("pagination limit must not annotate a domain entry")
	}
	providertest.AssertRPCErrorCode(t, mapped, protocol.CodeInternalError)
	if !strings.Contains(mapped.Error(), "pagination limit") {
		t.Fatalf("mapped pagination error = %q", mapped.Error())
	}
}

func TestFastlyClientListActivationDomainsRejectsUnreadableResponse(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{fastlyMalformedResponse()}}
	client := newFastlyClient(fastlyTestAPIToken, fake)

	_, _, err := client.listActivationDomains(context.Background(), "")
	if !errors.Is(err, provider.ErrUnreadable) {
		t.Fatalf("error = %v, want provider.ErrUnreadable", err)
	}
}

func TestFastlyClientListActivationDomainsHonorsCanceledContext(t *testing.T) {
	t.Run("canceled before call", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{}
		client := newFastlyClient(fastlyTestAPIToken, fake)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		if _, _, err := client.listActivationDomains(ctx, ""); err == nil {
			t.Fatalf("listActivationDomains returned no error for a canceled context")
		}
		if len(fake.Calls) != 0 {
			t.Fatalf("the fake transport received %d requests for a canceled context", len(fake.Calls))
		}
	})

	t.Run("canceled between pages", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			fastlyActivationDomainsResponse("req-page-1", 0,
				fastlyTestActivationDomain{domain: "a.example.com"},
			),
			fastlyActivationDomainsResponse("req-page-2", 0,
				fastlyTestActivationDomain{domain: "b.example.com"},
			),
		}}
		fake.Hook = func(call int) {
			if call == 1 {
				cancel()
			}
		}
		client := newFastlyClient(fastlyTestAPIToken, fake)

		_, _, err := client.listActivationDomains(ctx, "")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v, want context.Canceled", err)
		}
		if len(fake.Calls) != 1 {
			t.Fatalf("API calls = %d, want 1: pagination must stop after cancellation", len(fake.Calls))
		}
	})
}

func TestFastlyExpandConfigReplacesWildcardsAcrossPages(t *testing.T) {
	values := fastlyValues()
	values[target.FieldCDNDomain] = "*.wild.example.com, cdn.example.com, other.example.com, b.wild.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsResponse("req-config", fastlyTestConfigID),
		fastlyActivationDomainsResponse("req-page-1", 2,
			fastlyTestActivationDomain{domain: "B.wild.example.com."},
			fastlyTestActivationDomain{domain: "A.wild.example.com"},
			fastlyTestActivationDomain{domain: "a.deep.wild.example.com"},
			fastlyTestActivationDomain{domain: "gone.wild.example.com", deletedAt: "2026-01-01T00:00:00Z"},
		),
		fastlyActivationDomainsResponse("req-page-2", 2,
			fastlyTestActivationDomain{domain: "wild.example.com"},
			fastlyTestActivationDomain{domain: "cdn.example.com"},
			fastlyTestActivationDomain{domain: "extra.other.com"},
			fastlyTestActivationDomain{domain: "*.wild.example.com"},
			fastlyTestActivationDomain{domain: "203.0.113.10"},
			fastlyTestActivationDomain{domain: "Cdn.Example.Com"},
			fastlyTestActivationDomain{domain: "b.wild.example.com"},
		),
	}}
	p := fastlyNewProvider(fake)
	cfg := mustFastlyConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 3 {
		t.Fatalf("API calls = %d, want config verification and two activation pages", len(fake.Calls))
	}
	if fake.Calls[0].Method != http.MethodGet || fake.Calls[0].URL.Path != "/tls/configurations" {
		t.Fatalf("ExpandConfig did not verify the token and configuration first")
	}
	for page, callIndex := range []int{1, 2} {
		call := fake.Calls[callIndex]
		if call.Method != http.MethodGet || call.URL.Path != "/tls/activations" {
			t.Fatalf("activation page %d has an unexpected method or path", page+1)
		}
		query := call.URL.Query()
		if got := query.Get("page[number]"); got != fmt.Sprintf("%d", page+1) {
			t.Fatalf("page[number] = %q, want %d", got, page+1)
		}
		if got := query.Get("filter[tls_configuration.id]"); got != fastlyTestConfigID {
			t.Fatalf("filter[tls_configuration.id] = %q, want configured ID", got)
		}
		if query.Has("filter[tls_domain.id]") {
			t.Fatalf("wildcard expansion sent a tls_domain filter")
		}
	}
	got, ok := expanded.(fastlyConfig)
	if !ok {
		t.Fatalf("expanded config type = %T, want fastlyConfig", expanded)
	}
	want := []string{"a.wild.example.com", "b.wild.example.com", "cdn.example.com", "other.example.com"}
	if len(got.CDNDomains) != len(want) {
		t.Fatalf("expanded %d domains, want %d", len(got.CDNDomains), len(want))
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
		t.Fatalf("ExpandConfig did not cache the client")
	}
}

func TestFastlyExpandConfigMixesWildcardsAndExactEntries(t *testing.T) {
	values := fastlyValues()
	values[target.FieldCDNDomain] = "*.a.example.com, exact.example.com, *.b.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsResponse("req-config", fastlyTestConfigID),
		fastlyActivationDomainsResponse("req-list", 1,
			fastlyTestActivationDomain{domain: "b1.b.example.com"},
			fastlyTestActivationDomain{domain: "EXACT.example.com."},
			fastlyTestActivationDomain{domain: "a2.a.example.com"},
			fastlyTestActivationDomain{domain: "a1.a.example.com"},
		),
	}}
	p := fastlyNewProvider(fake)

	expanded, err := p.ExpandConfig(context.Background(), mustFastlyConfig(t, values))
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	got := expanded.(fastlyConfig)
	want := []string{"a1.a.example.com", "a2.a.example.com", "exact.example.com", "b1.b.example.com"}
	if len(got.CDNDomains) != len(want) {
		t.Fatalf("expanded %d domains, want %d", len(got.CDNDomains), len(want))
	}
	for i := range want {
		if got.CDNDomains[i] != want[i] {
			t.Fatalf("expanded domain order differs at index %d: got %q want %q", i, got.CDNDomains[i], want[i])
		}
	}
}

func TestFastlyExpandConfigValidatesTLSConfigurationFirst(t *testing.T) {
	values := fastlyValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsResponse("req-config", "cfg-other"),
	}}
	p := fastlyNewProvider(fake)

	_, err := p.ExpandConfig(context.Background(), mustFastlyConfig(t, values))
	providertest.AssertInvalidConfigError(t, err, fieldFastlyTLSConfigurationID)
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1: activation listing must not run", len(fake.Calls))
	}
	if strings.Contains(err.Error(), "cfg-other") || strings.Contains(err.Error(), fastlyTestConfigID) {
		t.Fatalf("error leaked a configuration id")
	}
}

func TestFastlyExpandConfigZeroMatchNamesEntryAndScope(t *testing.T) {
	cases := []struct {
		name             string
		configuration    string
		domains          string
		candidates       []fastlyTestActivationDomain
		wantConfigured   bool
		wantEntryMessage string
	}{
		{
			name:             "configured TLS configuration",
			configuration:    fastlyTestConfigID,
			domains:          "exact.example.com, *.nomatch.example.com",
			candidates:       []fastlyTestActivationDomain{{domain: "a.other.example.com"}},
			wantConfigured:   true,
			wantEntryMessage: "wildcard entry 2 of 2",
		},
		{
			name:             "all visible activations",
			configuration:    "",
			domains:          "*.nomatch.example.com",
			candidates:       []fastlyTestActivationDomain{{domain: "a.other.example.com"}},
			wantConfigured:   false,
			wantEntryMessage: "wildcard entry 1 of 1",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			values := fastlyValues()
			values[fieldFastlyTLSConfigurationID] = tc.configuration
			values[target.FieldCDNDomain] = tc.domains
			configIDs := []string{}
			if tc.configuration != "" {
				configIDs = append(configIDs, tc.configuration)
			}
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
				fastlyConfigurationsResponse("req-config", configIDs...),
				fastlyActivationDomainsResponse("req-list", 1, tc.candidates...),
			}}
			p := fastlyNewProvider(fake)

			_, err := p.ExpandConfig(context.Background(), mustFastlyConfig(t, values))
			providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
			message := err.Error()
			if !strings.Contains(message, tc.wantEntryMessage) {
				t.Fatalf("zero-match error does not identify the wildcard entry: %s", message)
			}
			if !strings.Contains(message, "visible to this token") {
				t.Fatalf("zero-match error does not state token visibility: %s", message)
			}
			if !strings.Contains(message, "TLS activation") || !strings.Contains(message, "Fastly") {
				t.Fatalf("zero-match error does not tell the user to add a TLS activation in Fastly: %s", message)
			}
			gotConfigured := strings.Contains(message, "configured TLS configuration")
			if tc.wantConfigured != gotConfigured {
				t.Fatalf("zero-match configured-configuration text = %t, want %t: %s",
					gotConfigured, tc.wantConfigured, message)
			}
			providertest.AssertNoSecrets(t, message,
				"nomatch", "exact.example.com", "a.other.example.com", "other.example.com",
				fastlyTestAPIToken, fastlyTestConfigID)
			if len(fake.Calls) != 2 {
				t.Fatalf("API calls = %d, want config verification and activation list", len(fake.Calls))
			}
		})
	}
}

func TestFastlyExpandConfigEnforcesExpandedLimit(t *testing.T) {
	values := fastlyValues()
	values[target.FieldCDNDomain] = "*.many.example.com"
	entries := make([]fastlyTestActivationDomain, target.MaxCDNDomains+5)
	for i := range entries {
		entries[i] = fastlyTestActivationDomain{domain: fmt.Sprintf("d%d.many.example.com", i)}
	}
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsResponse("req-config", fastlyTestConfigID),
		fastlyActivationDomainsResponse("req-list", 1, entries...),
	}}
	p := fastlyNewProvider(fake)

	_, err := p.ExpandConfig(context.Background(), mustFastlyConfig(t, values))
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	message := err.Error()
	if !strings.Contains(message, fmt.Sprintf("produced %d CDN domains", len(entries))) {
		t.Fatalf("expanded-limit error does not report the actual match count: %s", message)
	}
	if !strings.Contains(message, fmt.Sprintf("at most %d", target.MaxCDNDomains)) {
		t.Fatalf("expanded-limit error does not state the limit: %s", message)
	}
	providertest.AssertNoSecrets(t, message, "many.example.com", fastlyTestAPIToken, fastlyTestConfigID)
}

func TestFastlyExpandConfigMapsListErrors(t *testing.T) {
	values := fastlyValues()
	values[target.FieldCDNDomain] = "*.example.com"

	cases := []struct {
		name      string
		responses []*http.Response
		wantCode  int
		wantField string
		wantCalls int
	}{
		{
			name: "configuration token failure",
			responses: []*http.Response{
				fastlyErrorResponse(http.StatusUnauthorized, "req-auth", "Unauthorized", "remote-marker "+fastlyTestAPIToken),
			},
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldFastlyAPIToken,
			wantCalls: 1,
		},
		{
			name: "activation token failure",
			responses: []*http.Response{
				fastlyConfigurationsResponse("req-config", fastlyTestConfigID),
				fastlyErrorResponse(http.StatusForbidden, "req-forbidden", "Forbidden", "remote-marker a.example.com"),
			},
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldFastlyAPIToken,
			wantCalls: 2,
		},
		{
			name: "activation list 404 is list-scope internal error",
			responses: []*http.Response{
				fastlyConfigurationsResponse("req-config", fastlyTestConfigID),
				fastlyErrorResponse(http.StatusNotFound, "req-404", "Not Found", "remote-marker activation"),
			},
			wantCode:  protocol.CodeInternalError,
			wantCalls: 2,
		},
		{
			name: "activation list 422 is list-scope internal error",
			responses: []*http.Response{
				fastlyConfigurationsResponse("req-config", fastlyTestConfigID),
				fastlyErrorResponse(http.StatusUnprocessableEntity, "req-422", "Unprocessable Entity", "remote-marker domain"),
			},
			wantCode:  protocol.CodeInternalError,
			wantCalls: 2,
		},
		{
			name: "activation server error",
			responses: []*http.Response{
				fastlyConfigurationsResponse("req-config", fastlyTestConfigID),
				fastlyErrorResponse(http.StatusInternalServerError, "req-500", "Internal Server Error", "remote-marker"),
			},
			wantCode:  protocol.CodeInternalError,
			wantCalls: 2,
		},
		{
			name: "activation unreadable response",
			responses: []*http.Response{
				fastlyConfigurationsResponse("req-config", fastlyTestConfigID),
				fastlyMalformedResponse(),
			},
			wantCode:  protocol.CodeInternalError,
			wantCalls: 2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: tc.responses}
			p := fastlyNewProvider(fake)

			_, err := p.ExpandConfig(context.Background(), mustFastlyConfig(t, values))
			var failure *provider.DomainFailure
			if errors.As(err, &failure) {
				t.Fatalf("ExpandConfig must never return DomainFailure")
			}
			if len(fake.Calls) != tc.wantCalls {
				t.Fatalf("API calls = %d, want %d", len(fake.Calls), tc.wantCalls)
			}
			if tc.wantField != "" {
				providertest.AssertInvalidConfigError(t, err, tc.wantField)
			} else {
				providertest.AssertRPCErrorCode(t, err, tc.wantCode)
			}
			providertest.AssertNoSecrets(t, err.Error(),
				"remote-marker", fastlyTestAPIToken, fastlyTestConfigID,
				"example.com", "a.example.com")
		})
	}
}

func TestFastlyExpandConfigHonorsCanceledContext(t *testing.T) {
	values := fastlyValues()
	values[target.FieldCDNDomain] = "*.example.com"

	t.Run("canceled before call", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{}
		p := fastlyNewProvider(fake)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := p.ExpandConfig(ctx, mustFastlyConfig(t, values))
		if !errors.Is(err, provider.ErrDeployCanceled) {
			t.Fatalf("error = %v, want ErrDeployCanceled", err)
		}
		if len(fake.Calls) != 0 {
			t.Fatalf("ExpandConfig contacted the API with a canceled context")
		}
	})

	t.Run("canceled after configuration check", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			fastlyConfigurationsResponse("req-config", fastlyTestConfigID),
		}}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		fake.Hook = func(call int) {
			if call == 1 {
				cancel()
			}
		}
		p := fastlyNewProvider(fake)

		_, err := p.ExpandConfig(ctx, mustFastlyConfig(t, values))
		if !errors.Is(err, provider.ErrDeployCanceled) {
			t.Fatalf("error = %v, want ErrDeployCanceled", err)
		}
		if len(fake.Calls) != 1 {
			t.Fatalf("API calls = %d, want 1: activation listing must stop after cancellation", len(fake.Calls))
		}
	})
}

func TestFastlyFailureMapsContextErrorsToDeployCanceled(t *testing.T) {
	cases := map[string]error{
		"deadline exceeded": context.DeadlineExceeded,
		"context canceled":  context.Canceled,
		"wrapped deadline":  fmt.Errorf("outer: %w", context.DeadlineExceeded),
		"wrapped cancel":    fmt.Errorf("outer: %w", context.Canceled),
	}
	for name, callErr := range cases {
		t.Run(name, func(t *testing.T) {
			mapped, annotate := fastlyFailure(callErr)
			if mapped != provider.ErrDeployCanceled {
				t.Fatalf("fastlyFailure(%v) = %v, want ErrDeployCanceled", callErr, mapped)
			}
			if annotate {
				t.Fatalf("context error must not annotate a domain entry")
			}
		})
	}
}

func TestFastlyExpandConfigMapsPerCallDeadlineToDeployCanceled(t *testing.T) {
	values := fastlyValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{ErrAt: map[int]error{
		1: fmt.Errorf("call failed: %w", context.DeadlineExceeded),
	}}
	p := fastlyNewProvider(fake)

	_, err := p.ExpandConfig(context.Background(), mustFastlyConfig(t, values))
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

func TestFastlyDryRunUsesExpandedDomainsAndReusesClient(t *testing.T) {
	values := fastlyValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsResponse("req-expand", fastlyTestConfigID),
		fastlyActivationDomainsResponse("req-list", 1,
			fastlyTestActivationDomain{domain: "a.example.com"},
			fastlyTestActivationDomain{domain: "b.example.com"},
		),
		fastlyConfigurationsResponse("req-dry", fastlyTestConfigID),
		fastlyActivationsResponse("req-a", []fastlyTestActivation{{
			id:              "act-a",
			certificateID:   "cert-old",
			configurationID: fastlyTestConfigID,
			domain:          "a.example.com",
		}}),
		fastlyActivationsResponse("req-b", nil),
	}}
	doerCalls := 0
	p := &fastlyProvider{newDoer: func() provider.HTTPDoer {
		doerCalls++
		return fake
	}}
	cfg := mustFastlyConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	result, err := p.DryRun(context.Background(), expanded)
	if err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
	if doerCalls != 1 {
		t.Fatalf("newDoer calls = %d, want 1: DryRun must reuse the expansion client", doerCalls)
	}
	if len(fake.Calls) != 5 {
		t.Fatalf("API calls = %d, want 5", len(fake.Calls))
	}
	for i, domain := range []string{"a.example.com", "b.example.com"} {
		call := fake.Calls[3+i]
		if call.Method != http.MethodGet || call.URL.Path != "/tls/activations" {
			t.Fatalf("activation call %d has an unexpected method or path", i+1)
		}
		if got := call.URL.Query().Get("filter[tls_domain.id]"); got != domain {
			t.Fatalf("activation filter = %q, want expanded concrete domain %q", got, domain)
		}
	}
	if result.RequestID != "req-dry" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
	if result.SSLStatus != "TLS activation present on 1 of 2 target domains" {
		t.Fatalf("result.SSLStatus = %q", result.SSLStatus)
	}
	if result.DomainStatus != "certificate present on 1 of 2 target domains" {
		t.Fatalf("result.DomainStatus = %q", result.DomainStatus)
	}
}

func TestFastlyPushWildcardSANAcceptsDerivedWildcardAndReusesClient(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"*.example.com"})
	values := fastlyValues()
	values[target.FieldCDNDomain] = "*.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsResponse("req-expand", fastlyTestConfigID),
		fastlyActivationDomainsResponse("req-list", 1,
			fastlyTestActivationDomain{domain: "a.example.com"},
			fastlyTestActivationDomain{domain: "b.example.com"},
		),
		fastlyConfigurationsResponse("req-push", fastlyTestConfigID),
		fastlyActivationsResponse("req-a", nil),
		fastlyActivationsResponse("req-b", nil),
		fastlyJSONResponse(http.StatusOK, "req-key", map[string]any{
			"data": map[string]any{"id": "key-1", "type": "tls_private_key"},
		}),
		fastlyCertificateCreateResponse("req-cert", "cert-new", "*.example.com"),
		fastlyMutationResponse(http.StatusOK, "req-act-a"),
		fastlyMutationResponse(http.StatusOK, "req-act-b"),
	}}
	doerCalls := 0
	p := &fastlyProvider{newDoer: func() provider.HTTPDoer {
		doerCalls++
		return fake
	}}
	cfg := mustFastlyConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	result, err := p.Push(context.Background(), expanded, cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if doerCalls != 1 {
		t.Fatalf("newDoer calls = %d, want 1: Push must reuse the expansion client", doerCalls)
	}
	if len(fake.Calls) != 9 {
		t.Fatalf("API calls = %d, want 9", len(fake.Calls))
	}
	for i, domain := range []string{"a.example.com", "b.example.com"} {
		call := fake.Calls[7+i]
		if call.Method != http.MethodPost || call.URL.Path != "/tls/activations" {
			t.Fatalf("activation create %d has an unexpected method or path", i+1)
		}
		var body struct {
			Data struct {
				Relationships map[string]struct {
					Data struct {
						Type string `json:"type"`
						ID   string `json:"id"`
					} `json:"data"`
				} `json:"relationships"`
			} `json:"data"`
		}
		if err := json.Unmarshal(call.Body, &body); err != nil {
			t.Fatalf("activation body is not valid JSON: %v", err)
		}
		domainRef := body.Data.Relationships["tls_domain"].Data
		if domainRef.Type != "tls_domain" || domainRef.ID != domain {
			t.Fatalf("activation does not reference expanded concrete domain %q", domain)
		}
	}
	if result.RequestID != "req-push" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
}

func TestFastlyFirstMissingDomainAcceptsWildcardSANCoverage(t *testing.T) {
	cases := []struct {
		name      string
		derived   []string
		wanted    []string
		wantEntry int
	}{
		{
			name:      "wildcard covers expanded concrete hosts",
			derived:   []string{"*.example.com"},
			wanted:    []string{"a.example.com", "b.example.com"},
			wantEntry: 0,
		},
		{
			name:      "exact derived domain still matches",
			derived:   []string{"A.Example.COM."},
			wanted:    []string{"a.example.com"},
			wantEntry: 0,
		},
		{
			name:      "wildcard does not cover apex",
			derived:   []string{"*.example.com"},
			wanted:    []string{"example.com"},
			wantEntry: 1,
		},
		{
			name:      "wildcard covers only one label",
			derived:   []string{"*.example.com"},
			wanted:    []string{"a.deep.example.com"},
			wantEntry: 1,
		},
		{
			name:      "wildcard does not cover another suffix",
			derived:   []string{"*.example.com"},
			wanted:    []string{"a.example.com", "b.other.com"},
			wantEntry: 2,
		},
		{
			name:      "exact derived domain does not cover wildcard wanted",
			derived:   []string{"a.example.com"},
			wanted:    []string{"*.example.com"},
			wantEntry: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := fastlyFirstMissingDomain(tc.derived, tc.wanted); got != tc.wantEntry {
				t.Fatalf("fastlyFirstMissingDomain = %d, want %d", got, tc.wantEntry)
			}
		})
	}
}

func TestFastlyPushExpandedMissingDomainFailureNamesWildcardEntry(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com"})
	values := fastlyValues()
	values[target.FieldCDNDomain] = "*.example.com, other.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsResponse("req-expand", fastlyTestConfigID),
		fastlyActivationDomainsResponse("req-list", 1,
			fastlyTestActivationDomain{domain: "a.example.com"},
			fastlyTestActivationDomain{domain: "b.example.com"},
		),
		fastlyConfigurationsResponse("req-push", fastlyTestConfigID),
		fastlyActivationsResponse("req-a", nil),
		fastlyActivationsResponse("req-b", nil),
		fastlyActivationsResponse("req-other", nil),
		fastlyJSONResponse(http.StatusOK, "req-key", map[string]any{
			"data": map[string]any{"id": "key-1", "type": "tls_private_key"},
		}),
		fastlyCertificateCreateResponse("req-cert", "cert-new", "a.example.com"),
	}}
	p := fastlyNewProvider(fake)
	cfg := mustFastlyConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure")
	}
	if failure.Entry != 2 {
		t.Fatalf("entry = %d, want 2", failure.Entry)
	}
	if !failure.Expanded {
		t.Fatalf("domain failure does not report that the list was expanded")
	}
	message := failure.Err.Error()
	if !strings.Contains(message, "expanded from wildcard entry 1 of 2") {
		t.Fatalf("failure does not name the source wildcard entry: %s", message)
	}
	providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
	providertest.AssertNoSecrets(t, message,
		"example.com", "other.example.com", fastlyTestAPIToken, fastlyTestConfigID,
		cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
	if len(fake.Calls) != 8 {
		t.Fatalf("API calls = %d, want 8; no activation should be created", len(fake.Calls))
	}
}

func TestFastlyPushExpandedListFailureNamesWildcardEntry(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"*.wild.example.com"})
	values := fastlyValues()
	values[target.FieldCDNDomain] = "*.wild.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsResponse("req-expand", fastlyTestConfigID),
		fastlyActivationDomainsResponse("req-list", 1,
			fastlyTestActivationDomain{domain: "a.wild.example.com"},
			fastlyTestActivationDomain{domain: "b.wild.example.com"},
		),
		fastlyConfigurationsResponse("req-push", fastlyTestConfigID),
		fastlyActivationsResponse("req-a", nil),
		fastlyErrorResponse(http.StatusUnprocessableEntity, "req-422", "Unprocessable Entity", "remote-marker b.wild.example.com"),
	}}
	p := fastlyNewProvider(fake)
	cfg := mustFastlyConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure")
	}
	if failure.Entry != 2 {
		t.Fatalf("entry = %d, want 2", failure.Entry)
	}
	if !failure.Expanded {
		t.Fatalf("domain failure does not report that the list was expanded")
	}
	message := failure.Err.Error()
	if !strings.Contains(message, "expanded from wildcard entry 1 of 1") {
		t.Fatalf("failure does not name the source wildcard entry: %s", message)
	}
	providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
	providertest.AssertNoSecrets(t, message,
		"wild.example.com", "remote-marker", fastlyTestAPIToken, fastlyTestConfigID,
		cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
	if len(fake.Calls) != 5 {
		t.Fatalf("API calls = %d, want 5", len(fake.Calls))
	}
}

func TestFastlyPushExpandedExactDomainFailureNamesConfigEntry(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"*.wild.example.com", "exact.example.com"})
	values := fastlyValues()
	values[target.FieldCDNDomain] = "*.wild.example.com, exact.example.com"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsResponse("req-expand", fastlyTestConfigID),
		fastlyActivationDomainsResponse("req-list", 1,
			fastlyTestActivationDomain{domain: "a.wild.example.com"},
			fastlyTestActivationDomain{domain: "b.wild.example.com"},
		),
		fastlyConfigurationsResponse("req-push", fastlyTestConfigID),
		fastlyActivationsResponse("req-a", nil),
		fastlyActivationsResponse("req-b", nil),
		fastlyErrorResponse(http.StatusNotFound, "req-404", "Not Found", "remote-marker exact.example.com"),
	}}
	p := fastlyNewProvider(fake)
	cfg := mustFastlyConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure")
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
	providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
	providertest.AssertNoSecrets(t, message,
		"example.com", "remote-marker", fastlyTestAPIToken, fastlyTestConfigID,
		cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
	if len(fake.Calls) != 6 {
		t.Fatalf("API calls = %d, want 6", len(fake.Calls))
	}
}

func TestFastlyPushExpandedUpdateFailureNamesWildcardEntry(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"*.wild.example.com"})
	values := fastlyValues()
	values[target.FieldCDNDomain] = "*.wild.example.com"
	oldActivation := func(id, domain string) fastlyTestActivation {
		return fastlyTestActivation{
			id:              id,
			certificateID:   "cert-old",
			configurationID: fastlyTestConfigID,
			domain:          domain,
			serial:          fastlyTestOldSerial,
			notAfter:        fastlyNotAfterText(cert),
		}
	}
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		fastlyConfigurationsResponse("req-expand", fastlyTestConfigID),
		fastlyActivationDomainsResponse("req-list", 1,
			fastlyTestActivationDomain{domain: "a.wild.example.com"},
			fastlyTestActivationDomain{domain: "b.wild.example.com"},
		),
		fastlyConfigurationsResponse("req-push", fastlyTestConfigID),
		fastlyActivationsResponse("req-a", []fastlyTestActivation{oldActivation("act-a", "a.wild.example.com")}),
		fastlyActivationsResponse("req-b", []fastlyTestActivation{oldActivation("act-b", "b.wild.example.com")}),
		fastlyJSONResponse(http.StatusOK, "req-key", map[string]any{
			"data": map[string]any{"id": "key-1", "type": "tls_private_key"},
		}),
		fastlyCertificateCreateResponse("req-cert", "cert-new", "*.wild.example.com"),
		fastlyMutationResponse(http.StatusOK, "req-patch-a"),
		fastlyErrorResponse(http.StatusUnprocessableEntity, "req-patch-b", "Unprocessable Entity", "remote-marker b.wild.example.com"),
	}}
	p := fastlyNewProvider(fake)
	cfg := mustFastlyConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a domain failure")
	}
	if failure.Entry != 2 {
		t.Fatalf("entry = %d, want 2", failure.Entry)
	}
	if !failure.Expanded {
		t.Fatalf("domain failure does not report that the list was expanded")
	}
	message := failure.Err.Error()
	if !strings.Contains(message, "expanded from wildcard entry 1 of 1") {
		t.Fatalf("failure does not name the source wildcard entry: %s", message)
	}
	providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
	providertest.AssertNoSecrets(t, message,
		"wild.example.com", "remote-marker", fastlyTestAPIToken, fastlyTestConfigID,
		cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
	if len(fake.Calls) != 9 {
		t.Fatalf("API calls = %d, want 9", len(fake.Calls))
	}
	if fake.Calls[8].Method != http.MethodPatch || fake.Calls[8].URL.Path != "/tls/activations/act-b" {
		t.Fatalf("second activation update was not attempted at the expected path")
	}
}
