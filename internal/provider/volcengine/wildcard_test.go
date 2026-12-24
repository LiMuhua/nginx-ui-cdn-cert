package volcengine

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

func volcengineDomainRow(domain, status string) map[string]any {
	return map[string]any{"Domain": domain, "Status": status}
}

func volcengineDomainsPage(requestID string, pageNum, pageSize, total int, rows ...map[string]any) *http.Response {
	data := make([]any, 0, len(rows))
	for _, row := range rows {
		data = append(data, row)
	}
	return volcengineResponse(requestID, map[string]any{
		"PageNum":  pageNum,
		"PageSize": pageSize,
		"Total":    total,
		"Data":     data,
	}, "", "")
}

func newCountingVolcengineProvider(fake *providertest.FakeJSONCDN) (*volcengineProvider, func() int) {
	created := 0
	p := &volcengineProvider{newDoer: func() provider.HTTPDoer {
		created++
		return fake
	}}
	return p, func() int { return created }
}

func sameVolcengineDomains(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func wildcardVolcengineValues(domainList string) map[string]string {
	values := volcengineValues()
	values[target.FieldCDNDomain] = domainList
	return values
}

func TestVolcengineConfigWildcardParsing(t *testing.T) {
	values := wildcardVolcengineValues(" *.Example.COM. , cdn.example.com , *.Sub.Example.com ")
	cfg, err := parseVolcengineConfig(values)
	if err != nil {
		t.Fatalf("parseVolcengineConfig returned %v", err)
	}
	want := []string{"*.example.com", "cdn.example.com", "*.sub.example.com"}
	if !sameVolcengineDomains(cfg.CDNDomains, want) {
		t.Fatalf("domains = %v, want %v", cfg.CDNDomains, want)
	}

	jsonValues := wildcardVolcengineValues(`["*.example.com","cdn.example.com"]`)
	cfg, err = parseVolcengineConfig(jsonValues)
	if err != nil {
		t.Fatalf("parseVolcengineConfig JSON returned %v", err)
	}
	wantJSON := []string{"*.example.com", "cdn.example.com"}
	if !sameVolcengineDomains(cfg.CDNDomains, wantJSON) {
		t.Fatalf("JSON domains = %v, want %v", cfg.CDNDomains, wantJSON)
	}

	rejected := []string{
		"*",
		"*example.com",
		"*.com",
		"*.example",
		"a.*.example.com",
		"**.example.com",
		"a*b.example.com",
		"*.*.example.com",
		"https://*.example.com",
	}
	for _, raw := range rejected {
		t.Run("reject "+raw, func(t *testing.T) {
			_, err := parseVolcengineConfig(wildcardVolcengineValues(raw))
			providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
			// The guidance text mentions "*." itself, so only check values
			// that could otherwise be echoed verbatim.
			if raw != "*" && strings.Contains(err.Error(), raw) {
				t.Fatalf("error echoed the rejected value")
			}
		})
	}
}

func TestVolcengineExpandConfigWithoutWildcardDoesNotList(t *testing.T) {
	fake := &providertest.FakeJSONCDN{}
	p, created := newCountingVolcengineProvider(fake)
	cfg := mustVolcengineConfig(t, wildcardVolcengineValues(" A.Example.COM., b.example.com "))

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 0 {
		t.Fatalf("API calls = %d, want 0 for an exact-only config", len(fake.Calls))
	}
	if created() != 0 {
		t.Fatalf("newDoer called %d times, want 0 for an exact-only config", created())
	}
	got, ok := expanded.(volcengineConfig)
	if !ok {
		t.Fatalf("expanded config type = %T, want volcengineConfig", expanded)
	}
	if got.expansion.Active() {
		t.Fatalf("expansion is active for an exact-only config")
	}
	if got.client != nil {
		t.Fatalf("exact-only config cached a client")
	}
	want := []string{"a.example.com", "b.example.com"}
	if !sameVolcengineDomains(got.CDNDomains, want) {
		t.Fatalf("domains = %v, want %v", got.CDNDomains, want)
	}
}

func TestVolcengineListAllDomainsPaginatesFiltersOnlineAndNormalizes(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineDomainsPage("req-page-1", 1, 100, 5,
			volcengineDomainRow("B.Example.COM.", "ONLINE"),
			volcengineDomainRow("offline.example.com", "offline"),
		),
		volcengineDomainsPage("req-page-2", 2, 100, 5,
			volcengineDomainRow("a.example.com", "Online"),
			volcengineDomainRow("configuring.example.com", "configuring"),
			volcengineDomainRow("C.EXAMPLE.COM.", "online"),
		),
	}}
	client := newVolcengineClient(volcengineTestAccessKeyID, volcengineTestSecretAccessKey, fake)

	list, err := client.listAllDomains(context.Background())
	if err != nil {
		t.Fatalf("listAllDomains returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
	if list.requestID != "req-page-1" {
		t.Fatalf("request id = %q, want req-page-1", list.requestID)
	}
	wantDomains := []string{"b.example.com", "a.example.com", "c.example.com"}
	if !sameVolcengineDomains(list.domains, wantDomains) {
		t.Fatalf("online domains = %v, want %v", list.domains, wantDomains)
	}
	wantBodies := []string{`{"PageNum":1,"PageSize":100}`, `{"PageNum":2,"PageSize":100}`}
	for i, call := range fake.Calls {
		if call.Method != http.MethodPost || call.URL.Path != "/" {
			t.Fatalf("call %d was not a POST to the root path", i+1)
		}
		if got := call.URL.Query().Get("Action"); got != "ListCdnDomains" {
			t.Fatalf("call %d Action = %q", i+1, got)
		}
		if got := call.URL.Query().Get("Version"); got != volcengineAPIVersion {
			t.Fatalf("call %d Version = %q", i+1, got)
		}
		if got := string(call.Body); got != wantBodies[i] {
			t.Fatalf("call %d body = %s, want %s", i+1, got, wantBodies[i])
		}
		for _, field := range []string{`"Domain"`, `"ExactMatch"`, `"Status"`} {
			if strings.Contains(string(call.Body), field) {
				t.Fatalf("call %d body sent filter field %s", i+1, field)
			}
		}
		if got := call.Header.Get("X-Content-Sha256"); got != provider.HexSHA256(call.Body) {
			t.Fatalf("call %d X-Content-Sha256 does not hash the exact sent body", i+1)
		}
	}
}

func TestVolcengineListAllDomainsSkipsInvalidRemoteDomains(t *testing.T) {
	overlong := strings.Repeat("a", 260) + ".example.com"
	cases := []struct {
		name   string
		domain string
	}{
		{name: "wildcard", domain: "*.example.com"},
		{name: "bare wildcard", domain: "*"},
		{name: "ipv4", domain: "203.0.113.10"},
		{name: "ipv6", domain: "2001:db8::1"},
		{name: "unicode", domain: "cdn.例子.com"},
		{name: "overlong", domain: overlong},
		{name: "embedded wildcard", domain: "a*b.example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
				volcengineDomainsPage("req-page", 1, 100, 1, volcengineDomainRow(tc.domain, "online")),
			}}
			client := newVolcengineClient(volcengineTestAccessKeyID, volcengineTestSecretAccessKey, fake)

			list, err := client.listAllDomains(context.Background())
			if err != nil {
				t.Fatalf("listAllDomains returned %v, want invalid entries skipped", err)
			}
			if len(fake.Calls) != 1 {
				t.Fatalf("API calls = %d, want 1", len(fake.Calls))
			}
			if len(list.domains) != 0 {
				t.Fatalf("invalid remote entries were retained: %v", list.domains)
			}
		})
	}
}

func TestVolcengineListAllDomainsCountsSkippedEntriesTowardTotal(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineDomainsPage("req-page-1", 1, 100, 4,
			volcengineDomainRow("*.evil.example.com", "online"),
			volcengineDomainRow("a.example.com", "online"),
		),
		volcengineDomainsPage("req-page-2", 2, 100, 4,
			volcengineDomainRow("203.0.113.10", "online"),
			volcengineDomainRow("b.example.com", "online"),
		),
	}}
	client := newVolcengineClient(volcengineTestAccessKeyID, volcengineTestSecretAccessKey, fake)

	list, err := client.listAllDomains(context.Background())
	if err != nil {
		t.Fatalf("listAllDomains returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
	if !sameVolcengineDomains(list.domains, []string{"a.example.com", "b.example.com"}) {
		t.Fatalf("domains = %v, want [a.example.com b.example.com]", list.domains)
	}
}

func TestVolcengineListAllDomainsRepeatedInvalidPageIsDetected(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineDomainsPage("req-page-1", 1, 100, 4,
			volcengineDomainRow("*.evil.example.com", "online"),
			volcengineDomainRow("a.example.com", "online"),
		),
		volcengineDomainsPage("req-page-2", 2, 100, 4,
			volcengineDomainRow("*.evil.example.com", "online"),
			volcengineDomainRow("a.example.com", "online"),
		),
	}}
	client := newVolcengineClient(volcengineTestAccessKeyID, volcengineTestSecretAccessKey, fake)

	if _, err := client.listAllDomains(context.Background()); !errors.Is(err, errVolcenginePaginationRepeat) {
		t.Fatalf("error = %v, want the repeated-page error", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
}

func TestVolcengineExpandConfigSkipsInvalidRemoteDomains(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineDomainsPage("req-list", 1, 100, 2,
			volcengineDomainRow("*.evil.example.com", "online"),
			volcengineDomainRow("203.0.113.10", "online"),
		),
	}}
	p, _ := newCountingVolcengineProvider(fake)
	cfg := mustVolcengineConfig(t, wildcardVolcengineValues("*.example.com"))

	_, err := p.ExpandConfig(context.Background(), cfg)
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if !strings.Contains(err.Error(), "matched no online Volcengine CDN domains") {
		t.Fatalf("unexpected zero-match message: %v", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
	providertest.AssertNoSecrets(t, err.Error(),
		"evil.example.com", "203.0.113.10", "*.example.com",
		volcengineTestAccessKeyID, volcengineTestSecretAccessKey,
	)
}

func TestVolcengineListAllDomainsDeduplicatesNormalizedDomains(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineDomainsPage("req-page", 1, 100, 1,
			volcengineDomainRow(" A.Example.COM. ", "online"),
			volcengineDomainRow("a.example.com.", "online"),
			volcengineDomainRow("a.example.com", "offline"),
		),
	}}
	client := newVolcengineClient(volcengineTestAccessKeyID, volcengineTestSecretAccessKey, fake)

	list, err := client.listAllDomains(context.Background())
	if err != nil {
		t.Fatalf("listAllDomains returned %v", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
	want := []string{"a.example.com"}
	if !sameVolcengineDomains(list.domains, want) {
		t.Fatalf("online domains = %v, want %v", list.domains, want)
	}
}

func TestVolcengineListAllDomainsToleratesAbsentPageEchoAndEmptyAccount(t *testing.T) {
	t.Run("absent page echo", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			volcengineResponse("req-page", map[string]any{
				"Total": 1,
				"Data":  []any{volcengineDomainRow("a.example.com", "online")},
			}, "", ""),
		}}
		client := newVolcengineClient(volcengineTestAccessKeyID, volcengineTestSecretAccessKey, fake)
		list, err := client.listAllDomains(context.Background())
		if err != nil {
			t.Fatalf("listAllDomains returned %v", err)
		}
		if !sameVolcengineDomains(list.domains, []string{"a.example.com"}) {
			t.Fatalf("domains = %v", list.domains)
		}
	})

	t.Run("empty account", func(t *testing.T) {
		cases := []struct {
			name     string
			response *http.Response
		}{
			{name: "empty data array", response: volcengineDomainsPage("req-empty", 1, 100, 0)},
			{name: "missing data field", response: volcengineResponse("req-empty", map[string]any{
				"PageNum": 1, "PageSize": 100, "Total": 0,
			}, "", "")},
			{name: "null data field", response: volcengineResponse("req-empty", map[string]any{
				"PageNum": 1, "PageSize": 100, "Total": 0, "Data": nil,
			}, "", "")},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				fake := &providertest.FakeJSONCDN{Responses: []*http.Response{tc.response}}
				client := newVolcengineClient(volcengineTestAccessKeyID, volcengineTestSecretAccessKey, fake)
				list, err := client.listAllDomains(context.Background())
				if err != nil {
					t.Fatalf("listAllDomains returned %v for an empty account", err)
				}
				if len(fake.Calls) != 1 {
					t.Fatalf("API calls = %d, want 1", len(fake.Calls))
				}
				if len(list.domains) != 0 {
					t.Fatalf("empty account produced domains: %v", list.domains)
				}
				if list.requestID != "req-empty" {
					t.Fatalf("request id = %q", list.requestID)
				}
			})
		}
	})
}

func TestVolcengineListAllDomainsRejectsMalformedPagination(t *testing.T) {
	malformedJSON := &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader("not-json")),
	}
	overSized := &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(strings.Repeat("x", provider.MaxResponseBytes+1))),
	}

	cases := []struct {
		name      string
		responses []*http.Response
		maxPages  int
		wantErr   error
		wantCalls int
	}{
		{
			name:      "page number mismatch",
			responses: []*http.Response{volcengineDomainsPage("req", 2, 100, 1, volcengineDomainRow("a.example.com", "online"))},
			wantErr:   errVolcenginePageNumberMismatch,
			wantCalls: 1,
		},
		{
			name:      "page size mismatch",
			responses: []*http.Response{volcengineDomainsPage("req", 1, 50, 1, volcengineDomainRow("a.example.com", "online"))},
			wantErr:   errVolcenginePageSizeMismatch,
			wantCalls: 1,
		},
		{
			name: "missing total",
			responses: []*http.Response{volcengineResponse("req", map[string]any{
				"PageNum": 1, "PageSize": 100,
				"Data": []any{volcengineDomainRow("a.example.com", "online")},
			}, "", "")},
			wantErr:   errVolcengineTotalCountInvalid,
			wantCalls: 1,
		},
		{
			name:      "negative total",
			responses: []*http.Response{volcengineDomainsPage("req", 1, 100, -1)},
			wantErr:   errVolcengineTotalCountInvalid,
			wantCalls: 1,
		},
		{
			name:      "zero total with rows",
			responses: []*http.Response{volcengineDomainsPage("req", 1, 100, 0, volcengineDomainRow("a.example.com", "online"))},
			wantErr:   errVolcengineTotalCountInvalid,
			wantCalls: 1,
		},
		{
			name: "more entries than total",
			responses: []*http.Response{volcengineDomainsPage("req", 1, 100, 1,
				volcengineDomainRow("a.example.com", "online"),
				volcengineDomainRow("b.example.com", "online"),
			)},
			wantErr:   errVolcengineTotalCountInvalid,
			wantCalls: 1,
		},
		{
			name: "total changes across pages",
			responses: []*http.Response{
				volcengineDomainsPage("req-1", 1, 100, 2, volcengineDomainRow("a.example.com", "online")),
				volcengineDomainsPage("req-2", 2, 100, 3, volcengineDomainRow("b.example.com", "online")),
			},
			wantErr:   errVolcengineTotalCountInvalid,
			wantCalls: 2,
		},
		{
			name:      "empty first page before total",
			responses: []*http.Response{volcengineDomainsPage("req", 1, 100, 2)},
			wantErr:   errVolcenginePaginationIncomplete,
			wantCalls: 1,
		},
		{
			name: "empty later page before total",
			responses: []*http.Response{
				volcengineDomainsPage("req-1", 1, 100, 2, volcengineDomainRow("a.example.com", "online")),
				volcengineDomainsPage("req-2", 2, 100, 2),
			},
			wantErr:   errVolcenginePaginationIncomplete,
			wantCalls: 2,
		},
		{
			name: "repeated page adds no domains",
			responses: []*http.Response{
				volcengineDomainsPage("req-1", 1, 100, 3,
					volcengineDomainRow("a.example.com", "online"),
					volcengineDomainRow("b.example.com", "online"),
				),
				volcengineDomainsPage("req-2", 2, 100, 3,
					volcengineDomainRow("a.example.com", "online"),
					volcengineDomainRow("b.example.com", "online"),
				),
			},
			wantErr:   errVolcenginePaginationRepeat,
			wantCalls: 2,
		},
		{
			name: "page cap reached before total",
			responses: []*http.Response{
				volcengineDomainsPage("req-1", 1, 100, 5,
					volcengineDomainRow("a.example.com", "online"),
					volcengineDomainRow("b.example.com", "online"),
				),
				volcengineDomainsPage("req-2", 2, 100, 5,
					volcengineDomainRow("c.example.com", "online"),
					volcengineDomainRow("d.example.com", "online"),
				),
			},
			maxPages:  2,
			wantErr:   errVolcenginePaginationLimit,
			wantCalls: 2,
		},
		{
			name:      "missing result",
			responses: []*http.Response{volcengineResponse("req", nil, "", "")},
			wantErr:   errVolcengineUnreadable,
			wantCalls: 1,
		},
		{
			name: "data wrong type",
			responses: []*http.Response{volcengineResponse("req", map[string]any{
				"PageNum": 1, "PageSize": 100, "Total": 1, "Data": "bad",
			}, "", "")},
			wantErr:   errVolcengineUnreadable,
			wantCalls: 1,
		},
		{
			name: "total wrong type",
			responses: []*http.Response{volcengineResponse("req", map[string]any{
				"PageNum": 1, "PageSize": 100, "Total": "1", "Data": []any{},
			}, "", "")},
			wantErr:   errVolcengineUnreadable,
			wantCalls: 1,
		},
		{
			name: "missing data with positive total",
			responses: []*http.Response{volcengineResponse("req", map[string]any{
				"PageNum": 1, "PageSize": 100, "Total": 1,
			}, "", "")},
			wantErr:   errVolcengineUnreadable,
			wantCalls: 1,
		},
		{
			name:      "empty body",
			responses: []*http.Response{providertest.EmptyResponse(http.StatusOK)},
			wantErr:   errVolcengineUnreadable,
			wantCalls: 1,
		},
		{
			name:      "malformed json",
			responses: []*http.Response{malformedJSON},
			wantErr:   errVolcengineUnreadable,
			wantCalls: 1,
		},
		{
			name:      "oversized response",
			responses: []*http.Response{overSized},
			wantErr:   errVolcengineResponseTooLarge,
			wantCalls: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: tc.responses}
			client := newVolcengineClient(volcengineTestAccessKeyID, volcengineTestSecretAccessKey, fake)
			if tc.maxPages > 0 {
				client.maxPages = tc.maxPages
			}

			_, err := client.listAllDomains(context.Background())
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
			if len(fake.Calls) != tc.wantCalls {
				t.Fatalf("API calls = %d, want %d", len(fake.Calls), tc.wantCalls)
			}
			if strings.Contains(err.Error(), "example.com") {
				t.Fatalf("error echoed a domain value: %v", err)
			}
		})
	}
}

func TestVolcengineListAllDomainsDefaultPaginationCapStaysProductionValue(t *testing.T) {
	client := newVolcengineClient(volcengineTestAccessKeyID, volcengineTestSecretAccessKey, &providertest.FakeJSONCDN{})
	if client.maxPages != volcengineListDomainsMaxPagesDefault {
		t.Fatalf("default maxPages = %d, want %d", client.maxPages, volcengineListDomainsMaxPagesDefault)
	}
	if volcengineListDomainsMaxPagesDefault != 1000 {
		t.Fatalf("default maxPages constant = %d, want 1000", volcengineListDomainsMaxPagesDefault)
	}
	if volcengineListDomainsPageSize != 100 {
		t.Fatalf("page size constant = %d, want 100", volcengineListDomainsPageSize)
	}
}

func TestVolcengineListAllDomainsMaxPagesFallback(t *testing.T) {
	for name, maxPages := range map[string]int{"zero": 0, "negative": -1} {
		t.Run(name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
				volcengineDomainsPage("req-1", 1, 100, 2, volcengineDomainRow("a.example.com", "online")),
				volcengineDomainsPage("req-2", 2, 100, 2, volcengineDomainRow("b.example.com", "online")),
			}}
			client := newVolcengineClient(volcengineTestAccessKeyID, volcengineTestSecretAccessKey, fake)
			client.maxPages = maxPages

			list, err := client.listAllDomains(context.Background())
			if err != nil {
				t.Fatalf("listAllDomains returned %v with maxPages=%d", err, maxPages)
			}
			if len(fake.Calls) != 2 {
				t.Fatalf("API calls = %d, want 2: maxPages=%d must fall back to the default", len(fake.Calls), maxPages)
			}
			if len(list.domains) != 2 || list.domains[0] != "a.example.com" || list.domains[1] != "b.example.com" {
				t.Fatalf("domains = %v, want [a.example.com b.example.com]", list.domains)
			}
		})
	}
}

func TestVolcengineListAllDomainsHandlesEnvelopeErrorsAndTransport(t *testing.T) {
	t.Run("API error envelope redacts message", func(t *testing.T) {
		const remoteMessage = "the remote message with a.example.com must not be retained"
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			providertest.JSONResponse(http.StatusForbidden, map[string]any{
				"ResponseMetadata": map[string]any{
					"RequestId": "req-denied",
					"Error": map[string]any{
						"Code":    "AccessDenied",
						"Message": remoteMessage + " " + volcengineTestSecretAccessKey,
					},
				},
			}),
		}}
		client := newVolcengineClient(volcengineTestAccessKeyID, volcengineTestSecretAccessKey, fake)

		_, err := client.listAllDomains(context.Background())
		var apiErr *volcengineAPIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("error = %T, want *volcengineAPIError", err)
		}
		if apiErr.Code != "AccessDenied" || apiErr.HTTPStatus != http.StatusForbidden {
			t.Fatalf("API error = %+v", apiErr)
		}
		if apiErr.RequestID != "req-denied" {
			t.Fatalf("API request id = %q", apiErr.RequestID)
		}
		if strings.Contains(err.Error(), remoteMessage) || strings.Contains(err.Error(), "a.example.com") ||
			strings.Contains(err.Error(), volcengineTestSecretAccessKey) {
			t.Fatalf("API error text retained the remote message or secret")
		}
	})

	t.Run("transport error is not retried", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{ErrAt: map[int]error{1: errors.New("transport failed")}}
		client := newVolcengineClient(volcengineTestAccessKeyID, volcengineTestSecretAccessKey, fake)
		if _, err := client.listAllDomains(context.Background()); err == nil {
			t.Fatalf("listAllDomains returned no error")
		}
		if len(fake.Calls) != 1 {
			t.Fatalf("API calls = %d, want 1: the client must not retry", len(fake.Calls))
		}
	})

	t.Run("canceled before first call", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{}
		client := newVolcengineClient(volcengineTestAccessKeyID, volcengineTestSecretAccessKey, fake)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := client.listAllDomains(ctx); err == nil {
			t.Fatalf("listAllDomains returned no error for a canceled context")
		}
		if len(fake.Calls) != 0 {
			t.Fatalf("API calls = %d, want 0 for a canceled context", len(fake.Calls))
		}
	})

	t.Run("canceled mid-pagination", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			volcengineDomainsPage("req-1", 1, 100, 2, volcengineDomainRow("a.example.com", "online")),
		}}
		fake.Hook = func(call int) {
			if call == 1 {
				cancel()
			}
		}
		client := newVolcengineClient(volcengineTestAccessKeyID, volcengineTestSecretAccessKey, fake)
		_, err := client.listAllDomains(ctx)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v, want context.Canceled", err)
		}
		if len(fake.Calls) != 1 {
			t.Fatalf("API calls = %d, want 1 after cancellation", len(fake.Calls))
		}
	})
}

func TestVolcengineExpandConfigMixedWildcardOrderSortDedupe(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineDomainsPage("req-list", 1, 100, 8,
			volcengineDomainRow("z.example.com", "online"),
			volcengineDomainRow("a.example.com", "online"),
			volcengineDomainRow("x.sub.example.com", "online"),
			volcengineDomainRow("b.example.com", "online"),
			volcengineDomainRow("c.example.com", "online"),
			volcengineDomainRow("deep.sub.example.com", "online"),
			volcengineDomainRow("other.org", "online"),
			volcengineDomainRow("off.example.com", "offline"),
		),
	}}
	p, created := newCountingVolcengineProvider(fake)
	cfg := mustVolcengineConfig(t, wildcardVolcengineValues("c.example.com, *.example.com, a.example.com, *.sub.example.com"))

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
	if created() != 1 {
		t.Fatalf("newDoer called %d times, want 1", created())
	}
	got := expanded.(volcengineConfig)
	if !got.expansion.Active() {
		t.Fatalf("expansion is not active")
	}
	if got.client == nil {
		t.Fatalf("expanded config did not cache the client")
	}
	want := []string{
		"c.example.com",
		"a.example.com",
		"b.example.com",
		"z.example.com",
		"deep.sub.example.com",
		"x.sub.example.com",
	}
	if !sameVolcengineDomains(got.CDNDomains, want) {
		t.Fatalf("expanded domains = %v, want %v", got.CDNDomains, want)
	}
}

func TestVolcengineExpandConfigZeroMatchMessage(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineDomainsPage("req-list", 1, 100, 4,
			volcengineDomainRow("fixed.org", "online"),
			volcengineDomainRow("off.example.com", "offline"),
			volcengineDomainRow("other.org", "online"),
			volcengineDomainRow("sub.deep.example.com", "online"),
		),
	}}
	p, _ := newCountingVolcengineProvider(fake)
	cfg := mustVolcengineConfig(t, wildcardVolcengineValues("fixed.org, *.example.com"))

	_, err := p.ExpandConfig(context.Background(), cfg)
	if err == nil {
		t.Fatalf("ExpandConfig returned no error for an unmatched wildcard")
	}
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("expansion returned a DomainFailure, want a plain error")
	}
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
	message := err.Error()
	for _, want := range []string{
		"wildcard entry 2 of 2",
		"matched no online Volcengine CDN domains",
		"only online CDN domains participate in matching",
		"Volcengine CDN console first",
	} {
		if !strings.Contains(message, want) {
			t.Fatalf("zero-match message %q does not contain %q", message, want)
		}
	}
	for _, banned := range []string{"fixed.org", "off.example.com", "other.org", "sub.deep.example.com", "*.example.com"} {
		if strings.Contains(message, banned) {
			t.Fatalf("zero-match message leaked domain %q: %q", banned, message)
		}
	}
}

func TestVolcengineExpandConfigLimit(t *testing.T) {
	page1 := make([]map[string]any, 0, 100)
	page1 = append(page1, volcengineDomainRow("fixed.org", "online"))
	for i := 0; i < 99; i++ {
		page1 = append(page1, volcengineDomainRow(fmt.Sprintf("d%d.example.com", i), "online"))
	}
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineDomainsPage("req-page-1", 1, 100, 101, page1...),
		volcengineDomainsPage("req-page-2", 2, 100, 101, volcengineDomainRow("d99.example.com", "online")),
	}}
	p, _ := newCountingVolcengineProvider(fake)
	cfg := mustVolcengineConfig(t, wildcardVolcengineValues("fixed.org, *.example.com"))

	_, err := p.ExpandConfig(context.Background(), cfg)
	if err == nil {
		t.Fatalf("ExpandConfig returned no error above the domain limit")
	}
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("expansion returned a DomainFailure, want a plain error")
	}
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
	message := err.Error()
	if !strings.Contains(message, "101") || !strings.Contains(message, "at most 100 are allowed") {
		t.Fatalf("limit message = %q", message)
	}
	for _, banned := range []string{"fixed.org", "d0.example.com", "d99.example.com", "*.example.com"} {
		if strings.Contains(message, banned) {
			t.Fatalf("limit message leaked domain %q: %q", banned, message)
		}
	}
}

func TestVolcengineExpandConfigCanceled(t *testing.T) {
	t.Run("canceled before first call", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{}
		p, created := newCountingVolcengineProvider(fake)
		cfg := mustVolcengineConfig(t, wildcardVolcengineValues("*.example.com"))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := p.ExpandConfig(ctx, cfg)
		if !errors.Is(err, provider.ErrDeployCanceled) {
			t.Fatalf("error = %v, want ErrDeployCanceled", err)
		}
		if len(fake.Calls) != 0 || created() != 0 {
			t.Fatalf("calls = %d, clients = %d, want 0 and 0", len(fake.Calls), created())
		}
	})

	t.Run("canceled mid-pagination", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			volcengineDomainsPage("req-1", 1, 100, 2, volcengineDomainRow("a.example.com", "online")),
		}}
		fake.Hook = func(call int) {
			if call == 1 {
				cancel()
			}
		}
		p, _ := newCountingVolcengineProvider(fake)
		cfg := mustVolcengineConfig(t, wildcardVolcengineValues("*.example.com"))

		_, err := p.ExpandConfig(ctx, cfg)
		if !errors.Is(err, provider.ErrDeployCanceled) {
			t.Fatalf("error = %v, want ErrDeployCanceled", err)
		}
		if len(fake.Calls) != 1 {
			t.Fatalf("API calls = %d, want 1", len(fake.Calls))
		}
	})
}

func TestVolcengineFailureMapsContextErrorsToDeployCanceled(t *testing.T) {
	cases := map[string]error{
		"deadline exceeded": context.DeadlineExceeded,
		"context canceled":  context.Canceled,
		"wrapped deadline":  fmt.Errorf("outer: %w", context.DeadlineExceeded),
		"wrapped cancel":    fmt.Errorf("outer: %w", context.Canceled),
	}
	for name, callErr := range cases {
		t.Run(name, func(t *testing.T) {
			mapped, annotate := volcengineFailure(callErr, volcengineTestAccessKeyID)
			if mapped != provider.ErrDeployCanceled {
				t.Fatalf("volcengineFailure(%v) = %v, want ErrDeployCanceled", callErr, mapped)
			}
			if annotate {
				t.Fatalf("context error must not annotate a domain entry")
			}
			if listMapped := listAllDomainsFailure(callErr, volcengineTestAccessKeyID); listMapped != provider.ErrDeployCanceled {
				t.Fatalf("listAllDomainsFailure(%v) = %v, want ErrDeployCanceled", callErr, listMapped)
			}
		})
	}
}

func TestVolcengineExpandConfigMapsPerCallDeadlineToDeployCanceled(t *testing.T) {
	fake := &providertest.FakeJSONCDN{ErrAt: map[int]error{
		1: fmt.Errorf("call failed: %w", context.DeadlineExceeded),
	}}
	p := withFakeJSON(fake)
	cfg := mustVolcengineConfig(t, wildcardVolcengineValues("*.example.com"))

	_, err := p.ExpandConfig(context.Background(), cfg)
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

func TestVolcengineExpandConfigListErrors(t *testing.T) {
	t.Run("credential failure gets list permission hint", func(t *testing.T) {
		response := volcengineResponse("req-denied", nil, "AccessDenied",
			"remote-marker with "+volcengineTestSecretAccessKey+" and *.example.com")
		response.StatusCode = http.StatusForbidden
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{response}}
		p := withFakeJSON(fake)
		cfg := mustVolcengineConfig(t, wildcardVolcengineValues("*.example.com"))

		_, err := p.ExpandConfig(context.Background(), cfg)
		if err == nil {
			t.Fatalf("ExpandConfig returned no error")
		}
		var failure *provider.DomainFailure
		if errors.As(err, &failure) {
			t.Fatalf("list failure returned a DomainFailure, want a plain error")
		}
		providertest.AssertInvalidConfigError(t, err, target.FieldAccessKeyID)
		if !strings.Contains(err.Error(), "CDN:ListCdnDomains") {
			t.Fatalf("credential hint missing CDN:ListCdnDomains permission: %v", err)
		}
		if len(fake.Calls) != 1 {
			t.Fatalf("API calls = %d, want 1", len(fake.Calls))
		}
		providertest.AssertNoSecrets(t, err.Error(),
			volcengineTestAccessKeyID, volcengineTestSecretAccessKey, "*.example.com", "remote-marker")
	})

	t.Run("signature failure gets list permission hint", func(t *testing.T) {
		response := volcengineResponse("req-signature", nil, "SignatureDoesNotMatch", "remote-marker")
		response.StatusCode = http.StatusBadRequest
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{response}}
		p := withFakeJSON(fake)
		cfg := mustVolcengineConfig(t, wildcardVolcengineValues("*.example.com"))

		_, err := p.ExpandConfig(context.Background(), cfg)
		if err == nil {
			t.Fatalf("ExpandConfig returned no error")
		}
		providertest.AssertInvalidConfigError(t, err, fieldVolcengineSecretAccessKey)
		if !strings.Contains(err.Error(), "CDN:ListCdnDomains") {
			t.Fatalf("credential hint missing CDN:ListCdnDomains permission: %v", err)
		}
	})

	t.Run("domain-classified failure stays plain and unannotated", func(t *testing.T) {
		response := volcengineResponse("req-domain", nil, "InvalidParameter.Domain.NotFound", "remote-marker")
		response.StatusCode = http.StatusBadRequest
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{response}}
		p := withFakeJSON(fake)
		cfg := mustVolcengineConfig(t, wildcardVolcengineValues("*.example.com"))

		_, err := p.ExpandConfig(context.Background(), cfg)
		if err == nil {
			t.Fatalf("ExpandConfig returned no error")
		}
		var failure *provider.DomainFailure
		if errors.As(err, &failure) {
			t.Fatalf("list failure returned a DomainFailure, want a plain error")
		}
		providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
		if strings.Contains(err.Error(), "entry ") || strings.Contains(err.Error(), "remote-marker") ||
			strings.Contains(err.Error(), "*.example.com") {
			t.Fatalf("expansion error leaked an annotation, remote text or domain: %v", err)
		}
	})

	t.Run("pagination sentinel becomes internal", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			volcengineDomainsPage("req-1", 1, 100, 3,
				volcengineDomainRow("a.example.com", "online"),
				volcengineDomainRow("b.example.com", "online"),
			),
			volcengineDomainsPage("req-2", 2, 100, 3,
				volcengineDomainRow("a.example.com", "online"),
				volcengineDomainRow("b.example.com", "online"),
			),
		}}
		p := withFakeJSON(fake)
		cfg := mustVolcengineConfig(t, wildcardVolcengineValues("*.example.com"))

		_, err := p.ExpandConfig(context.Background(), cfg)
		if err == nil {
			t.Fatalf("ExpandConfig returned no error")
		}
		var failure *provider.DomainFailure
		if errors.As(err, &failure) {
			t.Fatalf("list failure returned a DomainFailure, want a plain error")
		}
		rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
		if !strings.Contains(rpcErr.Message, "repeated page") {
			t.Fatalf("internal message = %q", rpcErr.Message)
		}
		if len(fake.Calls) != 2 {
			t.Fatalf("API calls = %d, want 2", len(fake.Calls))
		}
		providertest.AssertNoSecrets(t, rpcErr.Message, "a.example.com", "b.example.com", "*.example.com",
			volcengineTestAccessKeyID, volcengineTestSecretAccessKey)
	})

	t.Run("unreadable response becomes internal", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{providertest.EmptyResponse(http.StatusOK)}}
		p := withFakeJSON(fake)
		cfg := mustVolcengineConfig(t, wildcardVolcengineValues("*.example.com"))

		_, err := p.ExpandConfig(context.Background(), cfg)
		if err == nil {
			t.Fatalf("ExpandConfig returned no error")
		}
		rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
		if !strings.Contains(rpcErr.Message, "was unreadable") {
			t.Fatalf("internal message = %q", rpcErr.Message)
		}
	})

	t.Run("oversized response becomes internal", func(t *testing.T) {
		response := &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(strings.Repeat("x", provider.MaxResponseBytes+1))),
		}
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{response}}
		p := withFakeJSON(fake)
		cfg := mustVolcengineConfig(t, wildcardVolcengineValues("*.example.com"))

		_, err := p.ExpandConfig(context.Background(), cfg)
		if err == nil {
			t.Fatalf("ExpandConfig returned no error")
		}
		rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
		if !strings.Contains(rpcErr.Message, "exceeded the size limit") {
			t.Fatalf("internal message = %q", rpcErr.Message)
		}
		if len(fake.Calls) != 1 {
			t.Fatalf("API calls = %d, want 1: the client must not retry", len(fake.Calls))
		}
	})

	t.Run("transport failure becomes redacted internal", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{ErrAt: map[int]error{
			1: errors.New("dial tcp for *.example.com with " + volcengineTestSecretAccessKey + " failed"),
		}}
		p := withFakeJSON(fake)
		cfg := mustVolcengineConfig(t, wildcardVolcengineValues("*.example.com"))

		_, err := p.ExpandConfig(context.Background(), cfg)
		if err == nil {
			t.Fatalf("ExpandConfig returned no error")
		}
		var failure *provider.DomainFailure
		if errors.As(err, &failure) {
			t.Fatalf("list failure returned a DomainFailure, want a plain error")
		}
		providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
		providertest.AssertNoSecrets(t, err.Error(), "dial tcp", "*.example.com",
			volcengineTestAccessKeyID, volcengineTestSecretAccessKey)
	})
}

func TestVolcengineWildcardDryRunUsesExpandedDomainsAndCachedClient(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineDomainsPage("req-list", 1, 100, 3,
			volcengineDomainRow("b.example.com", "online"),
			volcengineDomainRow("a.example.com", "online"),
			volcengineDomainRow("offline.example.com", "offline"),
		),
		volcengineListResponse("req-dry-a", "a.example.com", 1, []string{"a.example.com"}),
		volcengineListResponse("req-dry-b", "b.example.com", 1, []string{"b.example.com"}),
	}}
	p, created := newCountingVolcengineProvider(fake)
	cfg := mustVolcengineConfig(t, wildcardVolcengineValues("*.example.com"))

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 1 || created() != 1 {
		t.Fatalf("after expansion calls = %d, clients = %d, want 1 and 1", len(fake.Calls), created())
	}

	result, err := p.DryRun(context.Background(), expanded)
	if err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
	if result.RequestID != "req-dry-a" {
		t.Fatalf("result.RequestID = %q, want req-dry-a", result.RequestID)
	}
	if len(fake.Calls) != 3 {
		t.Fatalf("API calls = %d, want 3", len(fake.Calls))
	}
	if created() != 1 {
		t.Fatalf("newDoer called %d times, want 1: DryRun must reuse the cached client", created())
	}
	wantBodies := []string{
		`{"PageNum":1,"PageSize":100}`,
		`{"Domain":"a.example.com","ExactMatch":true}`,
		`{"Domain":"b.example.com","ExactMatch":true}`,
	}
	for i, call := range fake.Calls {
		if got := call.URL.Query().Get("Action"); got != "ListCdnDomains" {
			t.Fatalf("call %d Action = %q", i+1, got)
		}
		if got := string(call.Body); got != wantBodies[i] {
			t.Fatalf("call %d body = %s, want %s", i+1, got, wantBodies[i])
		}
		if strings.Contains(string(call.Body), "*") || strings.Contains(string(call.Body), "offline.example.com") {
			t.Fatalf("call %d body contains a wildcard or offline domain: %s", i+1, call.Body)
		}
	}
}

func TestVolcengineWildcardDryRunMissingDomainAnnotatesOrigin(t *testing.T) {
	t.Run("wildcard origin", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			volcengineDomainsPage("req-list", 1, 100, 3,
				volcengineDomainRow("fixed.org", "online"),
				volcengineDomainRow("a.example.com", "online"),
				volcengineDomainRow("b.example.com", "online"),
			),
			volcengineListResponse("req-fixed", "fixed.org", 1, []string{"fixed.org"}),
			volcengineListResponse("req-missing", "a.example.com", 0, nil),
		}}
		p, created := newCountingVolcengineProvider(fake)
		cfg := mustVolcengineConfig(t, wildcardVolcengineValues("fixed.org, *.example.com"))

		expanded, err := p.ExpandConfig(context.Background(), cfg)
		if err != nil {
			t.Fatalf("ExpandConfig returned %v", err)
		}
		_, err = p.DryRun(context.Background(), expanded)
		if err == nil {
			t.Fatalf("DryRun returned no error for a missing domain")
		}
		var failure *provider.DomainFailure
		if !errors.As(err, &failure) {
			t.Fatalf("expected a DomainFailure, got %T", err)
		}
		if failure.Entry != 2 {
			t.Fatalf("entry = %d, want 2", failure.Entry)
		}
		if !failure.Expanded {
			t.Fatalf("Expanded = false, want true")
		}
		providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
		if !strings.Contains(failure.Err.Error(), "(expanded from wildcard entry 2 of 2)") {
			t.Fatalf("error = %q, want wildcard origin annotation", failure.Err.Error())
		}
		if len(fake.Calls) != 3 {
			t.Fatalf("API calls = %d, want 3", len(fake.Calls))
		}
		if created() != 1 {
			t.Fatalf("newDoer called %d times, want 1", created())
		}
		providertest.AssertNoSecrets(t, err.Error(), "fixed.org", "a.example.com", "b.example.com", "*.example.com")
	})

	t.Run("exact entry after wildcard", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			volcengineDomainsPage("req-list", 1, 100, 3,
				volcengineDomainRow("fixed.org", "online"),
				volcengineDomainRow("a.example.com", "online"),
				volcengineDomainRow("b.example.com", "online"),
			),
			volcengineListResponse("req-a", "a.example.com", 1, []string{"a.example.com"}),
			volcengineListResponse("req-b", "b.example.com", 1, []string{"b.example.com"}),
			volcengineListResponse("req-fixed", "fixed.org", 0, nil),
		}}
		p, _ := newCountingVolcengineProvider(fake)
		cfg := mustVolcengineConfig(t, wildcardVolcengineValues("*.example.com, fixed.org"))

		expanded, err := p.ExpandConfig(context.Background(), cfg)
		if err != nil {
			t.Fatalf("ExpandConfig returned %v", err)
		}
		_, err = p.DryRun(context.Background(), expanded)
		if err == nil {
			t.Fatalf("DryRun returned no error for a missing domain")
		}
		var failure *provider.DomainFailure
		if !errors.As(err, &failure) {
			t.Fatalf("expected a DomainFailure, got %T", err)
		}
		if failure.Entry != 3 {
			t.Fatalf("entry = %d, want 3", failure.Entry)
		}
		if !failure.Expanded {
			t.Fatalf("Expanded = false, want true")
		}
		if !strings.Contains(failure.Err.Error(), "(config entry 2 of 2)") {
			t.Fatalf("error = %q, want exact origin annotation", failure.Err.Error())
		}
		if len(fake.Calls) != 4 {
			t.Fatalf("API calls = %d, want 4", len(fake.Calls))
		}
	})
}

func TestVolcengineWildcardDryRunPerDomainErrorAnnotatesOrigin(t *testing.T) {
	response := volcengineResponse("req-error", nil, "InvalidParameter.Domain.NotFound", "remote-marker")
	response.StatusCode = http.StatusBadRequest
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineDomainsPage("req-list", 1, 100, 1, volcengineDomainRow("a.example.com", "online")),
		response,
	}}
	p, created := newCountingVolcengineProvider(fake)
	cfg := mustVolcengineConfig(t, wildcardVolcengineValues("*.example.com"))

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	_, err = p.DryRun(context.Background(), expanded)
	if err == nil {
		t.Fatalf("DryRun returned no error")
	}
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a DomainFailure, got %T", err)
	}
	if failure.Entry != 1 || !failure.Expanded {
		t.Fatalf("failure = %+v, want entry 1 expanded", failure)
	}
	providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
	if !strings.Contains(failure.Err.Error(), "(expanded from wildcard entry 1 of 1)") {
		t.Fatalf("error = %q, want wildcard origin annotation", failure.Err.Error())
	}
	if len(fake.Calls) != 2 || created() != 1 {
		t.Fatalf("calls = %d, clients = %d, want 2 and 1", len(fake.Calls), created())
	}
	providertest.AssertNoSecrets(t, err.Error(), "a.example.com", "*.example.com", "remote-marker",
		volcengineTestAccessKeyID, volcengineTestSecretAccessKey)
}

func TestVolcengineWildcardPushSplitsExpandedDomainsIntoBatches(t *testing.T) {
	const count = 60
	rows := make([]map[string]any, 0, count)
	names := make([]string, 0, count)
	for i := 0; i < count; i++ {
		name := fmt.Sprintf("d%02d.example.com", i)
		names = append(names, name)
		rows = append(rows, volcengineDomainRow(name, "online"))
	}
	cert := providertest.MakeCertificate(t, []string{"*.example.com"})
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineDomainsPage("req-list", 1, 100, count, rows...),
		volcengineResponse("req-add", map[string]any{"CertId": "cert-1"}, "", ""),
		volcengineBatchResponse("req-batch-1"),
		volcengineBatchResponse("req-batch-2"),
	}}
	p, created := newCountingVolcengineProvider(fake)
	cfg := mustVolcengineConfig(t, wildcardVolcengineValues("*.example.com"))

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	result, err := p.Push(context.Background(), expanded, cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if result.RequestID != "req-add" {
		t.Fatalf("result.RequestID = %q, want req-add", result.RequestID)
	}
	if len(fake.Calls) != 4 {
		t.Fatalf("API calls = %d, want 4", len(fake.Calls))
	}
	if created() != 1 {
		t.Fatalf("newDoer called %d times, want 1", created())
	}
	if got := fake.Calls[0].URL.Query().Get("Action"); got != "ListCdnDomains" {
		t.Fatalf("call 1 Action = %q", got)
	}
	wantBodies := []string{
		strings.Join(names[:50], ","),
		strings.Join(names[50:], ","),
	}
	for i, want := range wantBodies {
		call := fake.Calls[i+2]
		if got := call.URL.Query().Get("Action"); got != "BatchDeployCert" {
			t.Fatalf("call %d Action = %q", i+3, got)
		}
		var body struct {
			Domain string `json:"Domain"`
		}
		if err := json.Unmarshal(call.Body, &body); err != nil {
			t.Fatalf("call %d body is not valid JSON: %v", i+3, err)
		}
		if body.Domain != want {
			t.Fatalf("call %d Domain = %q, want %q", i+3, body.Domain, want)
		}
		if strings.Contains(body.Domain, "*") {
			t.Fatalf("call %d sent a wildcard domain", i+3)
		}
	}
	for i, call := range fake.Calls {
		if strings.Contains(string(call.Body), "*.example.com") {
			t.Fatalf("call %d leaked the configured wildcard", i+1)
		}
	}
	providertest.AssertNoSecrets(t, result.RequestID, "*.example.com", cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
}

func TestVolcengineWildcardPushBatchFailuresAnnotateExpandedIndex(t *testing.T) {
	rows := make([]map[string]any, 0, 61)
	rows = append(rows, volcengineDomainRow("fixed.org", "online"))
	for i := 0; i < 60; i++ {
		rows = append(rows, volcengineDomainRow(fmt.Sprintf("d%02d.example.com", i), "online"))
	}
	cert := providertest.MakeCertificate(t, []string{"fixed.org", "*.example.com"})

	t.Run("failed domain inside second batch", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			volcengineDomainsPage("req-list", 1, 100, 61, rows...),
			volcengineResponse("req-add", map[string]any{"CertId": "cert-1"}, "", ""),
			volcengineBatchResponse("req-batch-1"),
			volcengineBatchResponse("req-batch-2",
				map[string]any{"Domain": "d54.example.com", "Status": "failed", "ErrorMsg": "remote-marker with testsecret and d54.example.com"}),
		}}
		p, created := newCountingVolcengineProvider(fake)
		cfg := mustVolcengineConfig(t, wildcardVolcengineValues("fixed.org, *.example.com"))

		expanded, err := p.ExpandConfig(context.Background(), cfg)
		if err != nil {
			t.Fatalf("ExpandConfig returned %v", err)
		}
		_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
		if err == nil {
			t.Fatalf("Push returned no error")
		}
		var failure *provider.DomainFailure
		if !errors.As(err, &failure) {
			t.Fatalf("expected a DomainFailure, got %T", err)
		}
		// Expanded list is fixed.org then d00..d59; d54 is expanded index 55.
		if failure.Entry != 56 {
			t.Fatalf("entry = %d, want 56", failure.Entry)
		}
		if !failure.Expanded {
			t.Fatalf("Expanded = false, want true")
		}
		providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
		if !strings.Contains(failure.Err.Error(), "(expanded from wildcard entry 2 of 2)") {
			t.Fatalf("error = %q, want wildcard origin annotation", failure.Err.Error())
		}
		if len(fake.Calls) != 4 || created() != 1 {
			t.Fatalf("calls = %d, clients = %d, want 4 and 1", len(fake.Calls), created())
		}
		providertest.AssertNoSecrets(t, err.Error(), "fixed.org", "d54.example.com", "*.example.com",
			"remote-marker", volcengineTestAccessKeyID, volcengineTestSecretAccessKey)
	})

	t.Run("batch API error on second batch", func(t *testing.T) {
		response := volcengineResponse("req-batch-2", nil, "InvalidParameter.Domain.NotFound", "remote-marker")
		response.StatusCode = http.StatusBadRequest
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			volcengineDomainsPage("req-list", 1, 100, 61, rows...),
			volcengineResponse("req-add", map[string]any{"CertId": "cert-1"}, "", ""),
			volcengineBatchResponse("req-batch-1"),
			response,
		}}
		p, created := newCountingVolcengineProvider(fake)
		cfg := mustVolcengineConfig(t, wildcardVolcengineValues("fixed.org, *.example.com"))

		expanded, err := p.ExpandConfig(context.Background(), cfg)
		if err != nil {
			t.Fatalf("ExpandConfig returned %v", err)
		}
		_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
		if err == nil {
			t.Fatalf("Push returned no error")
		}
		var failure *provider.DomainFailure
		if !errors.As(err, &failure) {
			t.Fatalf("expected a DomainFailure, got %T", err)
		}
		if failure.Entry != 51 {
			t.Fatalf("entry = %d, want 51", failure.Entry)
		}
		if !failure.Expanded {
			t.Fatalf("Expanded = false, want true")
		}
		providertest.AssertInvalidConfigError(t, failure.Err, target.FieldCDNDomain)
		if !strings.Contains(failure.Err.Error(), "(expanded from wildcard entry 2 of 2)") {
			t.Fatalf("error = %q, want wildcard origin annotation", failure.Err.Error())
		}
		if len(fake.Calls) != 4 || created() != 1 {
			t.Fatalf("calls = %d, clients = %d, want 4 and 1", len(fake.Calls), created())
		}
		providertest.AssertNoSecrets(t, err.Error(), "fixed.org", "d49.example.com", "*.example.com",
			"remote-marker", volcengineTestAccessKeyID, volcengineTestSecretAccessKey)
	})

	t.Run("AddCertificate failure stays unannotated after expansion", func(t *testing.T) {
		response := volcengineResponse("req-add", nil, "InvalidParameter.Domain.NotFound", "remote-marker")
		response.StatusCode = http.StatusBadRequest
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			volcengineDomainsPage("req-list", 1, 100, 2,
				volcengineDomainRow("fixed.org", "online"),
				volcengineDomainRow("a.example.com", "online"),
			),
			response,
		}}
		p, created := newCountingVolcengineProvider(fake)
		cfg := mustVolcengineConfig(t, wildcardVolcengineValues("fixed.org, *.example.com"))

		expanded, err := p.ExpandConfig(context.Background(), cfg)
		if err != nil {
			t.Fatalf("ExpandConfig returned %v", err)
		}
		_, err = p.Push(context.Background(), expanded, cert.DeployCertificate())
		if err == nil {
			t.Fatalf("Push returned no error")
		}
		var failure *provider.DomainFailure
		if errors.As(err, &failure) {
			t.Fatalf("AddCertificate failure was annotated as a domain entry")
		}
		providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
		if strings.Contains(err.Error(), "entry ") || strings.Contains(err.Error(), "remote-marker") ||
			strings.Contains(err.Error(), "fixed.org") || strings.Contains(err.Error(), "a.example.com") ||
			strings.Contains(err.Error(), "*.example.com") {
			t.Fatalf("AddCertificate failure leaked an annotation, remote text or domain: %v", err)
		}
		if len(fake.Calls) != 2 || created() != 1 {
			t.Fatalf("calls = %d, clients = %d, want 2 and 1", len(fake.Calls), created())
		}
	})
}

func TestVolcengineExactDomainFailureRemainsUnexpanded(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		volcengineListResponse("req-empty", "cdn.example.com", 0, nil),
	}}
	p := withFakeJSON(fake)
	_, err := p.DryRun(context.Background(), mustVolcengineConfig(t, volcengineValues()))
	if err == nil {
		t.Fatalf("DryRun returned no error")
	}
	var failure *provider.DomainFailure
	if !errors.As(err, &failure) {
		t.Fatalf("expected a DomainFailure, got %T", err)
	}
	if failure.Entry != 1 {
		t.Fatalf("entry = %d, want 1", failure.Entry)
	}
	if failure.Expanded {
		t.Fatalf("Expanded = true for an exact-only config")
	}
	if strings.Contains(err.Error(), "entry ") {
		t.Fatalf("exact-only failure was annotated with an origin: %v", err)
	}
}
