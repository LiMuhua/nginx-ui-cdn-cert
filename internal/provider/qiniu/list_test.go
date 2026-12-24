package qiniu

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/providertest"
)

type qiniuListTestEntry struct {
	name  string
	kind  string
	state string
}

func qiniuListEntry(name, kind, state string) qiniuListTestEntry {
	return qiniuListTestEntry{name: name, kind: kind, state: state}
}

func qiniuListPageResponse(requestID, marker string, entries ...qiniuListTestEntry) *http.Response {
	domains := make([]map[string]any, 0, len(entries))
	for _, entry := range entries {
		domains = append(domains, map[string]any{
			"name":           entry.name,
			"type":           entry.kind,
			"operatingState": entry.state,
		})
	}
	return qiniuJSONResponse(http.StatusOK, requestID, map[string]any{
		"domains": domains,
		"marker":  marker,
	})
}

func qiniuRawResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

// TestQiniuQuerySignatureMatchesFixedVector pins the GET /domain signature to
// the exact method, PathWithQuery, date and empty body. The expected HMAC is a
// hard-coded constant for access key "testid" and secret key "testsecret".
func TestQiniuQuerySignatureMatchesFixedVector(t *testing.T) {
	const date = "2026-01-02T03:04:05Z"
	const pathWithQuery = "/domain?limit=1000"
	wantSignData := "GET " + pathWithQuery + "\n" +
		"Host: api.qiniu.com\n" +
		"Content-Type: application/json\n" +
		"X-Qiniu-Date: 2026-01-02T03:04:05Z\n\n"
	if got := qiniuSignData(http.MethodGet, pathWithQuery, date, nil); got != wantSignData {
		t.Fatalf("signing data mismatch\n got: %q\nwant: %q", got, wantSignData)
	}

	const wantSign = "x-giimsMkCR3AXMsVThqEWn7vE0="
	want := "Qiniu " + qiniuTestAccessKey + ":" + wantSign
	if got := qiniuAPIAuthorization(qiniuTestAccessKey, qiniuTestSecretKey, http.MethodGet, pathWithQuery, date, nil); got != want {
		t.Fatalf("Qiniu query authorization mismatch\n got: %s\nwant: %s", got, want)
	}
}

func TestQiniuClientListDomainsPaginatesWithMarkerAndQuerySignature(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuListPageResponse("req-page-1", "page-2",
			qiniuListEntry("A.Example.COM.", "normal", "success"),
			qiniuListEntry("pending.example.com", "normal", "processing"),
		),
		qiniuListPageResponse("req-page-2", "",
			qiniuListEntry("b.example.com", "normal", "success"),
			qiniuListEntry("*.other.example.com", "wildcard", "success"),
		),
	}}
	client := newQiniuClient(qiniuTestAccessKey, qiniuTestSecretKey, fake)

	list, err := client.listDomains(context.Background())
	if err != nil {
		t.Fatalf("listDomains returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
	wantDomains := []string{"a.example.com", "b.example.com"}
	if len(list.domains) != len(wantDomains) ||
		list.domains[0] != wantDomains[0] || list.domains[1] != wantDomains[1] {
		t.Fatalf("domains = %v, want %v", list.domains, wantDomains)
	}
	if list.requestID != "req-page-1" {
		t.Fatalf("request id = %q, want req-page-1", list.requestID)
	}

	wantQueries := []string{"limit=1000", "limit=1000&marker=page-2"}
	wantPaths := []string{"/domain?limit=1000", "/domain?limit=1000&marker=page-2"}
	for i, call := range fake.Calls {
		if call.Method != http.MethodGet {
			t.Fatalf("call %d method = %q, want GET", i+1, call.Method)
		}
		if call.URL.Host != qiniuAPIEndpointHost || call.URL.Path != "/domain" {
			t.Fatalf("call %d URL = %s", i+1, call.URL.String())
		}
		if call.URL.RawQuery != wantQueries[i] {
			t.Fatalf("call %d RawQuery = %q, want %q", i+1, call.URL.RawQuery, wantQueries[i])
		}
		if call.Host != qiniuAPIEndpointHost {
			t.Fatalf("call %d Host = %q", i+1, call.Host)
		}
		if len(call.Body) != 0 {
			t.Fatalf("call %d sent a body", i+1)
		}
		date := call.Header.Get("X-Qiniu-Date")
		if date == "" {
			t.Fatalf("call %d is missing X-Qiniu-Date", i+1)
		}
		wantAuth := "Qiniu " + qiniuTestAccessKey + ":" +
			qiniuHMACSHA1(qiniuTestSecretKey, qiniuSignData(http.MethodGet, wantPaths[i], date, nil))
		if got := call.Header.Get("Authorization"); got != wantAuth {
			t.Fatalf("call %d Authorization does not sign the exact PathWithQuery", i+1)
		}
	}
}

func TestQiniuClientListDomainsStopsWhenMarkerEmptyOrAbsent(t *testing.T) {
	cases := []struct {
		name     string
		response *http.Response
	}{
		{
			name:     "empty marker",
			response: qiniuListPageResponse("req-empty-marker", "", qiniuListEntry("a.example.com", "normal", "success")),
		},
		{
			name: "absent marker",
			response: qiniuJSONResponse(http.StatusOK, "req-absent-marker", map[string]any{
				"domains": []map[string]any{qiniuListBodyEntry("a.example.com", "normal", "success")},
			}),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{tc.response}}
			client := newQiniuClient(qiniuTestAccessKey, qiniuTestSecretKey, fake)

			list, err := client.listDomains(context.Background())
			if err != nil {
				t.Fatalf("listDomains returned %v", err)
			}
			if len(fake.Calls) != 1 {
				t.Fatalf("API calls = %d, want 1", len(fake.Calls))
			}
			if len(list.domains) != 1 || list.domains[0] != "a.example.com" {
				t.Fatalf("domains = %v, want [a.example.com]", list.domains)
			}
		})
	}
}

func qiniuListBodyEntry(name, kind, state string) map[string]any {
	return map[string]any{
		"name":           name,
		"type":           kind,
		"operatingState": state,
	}
}

func TestQiniuClientListDomainsFiltersSuccessAndSkipsWildcardType(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuListPageResponse("req-filter", "",
			qiniuListEntry("A.Example.COM.", "normal", "success"),
			qiniuListEntry("a.example.com", "normal", "success"),
			qiniuListEntry("B.EXAMPLE.COM.", "pan", "success"),
			qiniuListEntry("c.example.com", "test", "success"),
			qiniuListEntry("skip.example.com", "wildcard", "success"),
			qiniuListEntry("processing.example.com", "normal", "processing"),
			qiniuListEntry("failed.example.com", "normal", "failed"),
			qiniuListEntry("frozen.example.com", "normal", "frozen"),
			qiniuListEntry("offlined.example.com", "normal", "offlined"),
		),
	}}
	client := newQiniuClient(qiniuTestAccessKey, qiniuTestSecretKey, fake)

	list, err := client.listDomains(context.Background())
	if err != nil {
		t.Fatalf("listDomains returned %v", err)
	}
	want := []string{"a.example.com", "b.example.com", "c.example.com"}
	if len(list.domains) != len(want) {
		t.Fatalf("domains = %v, want %v", list.domains, want)
	}
	for i := range want {
		if list.domains[i] != want[i] {
			t.Fatalf("domains[%d] = %q, want %q", i, list.domains[i], want[i])
		}
	}
}

func TestQiniuClientListDomainsEmptyAccountSucceeds(t *testing.T) {
	cases := []struct {
		name     string
		response *http.Response
	}{
		{
			name:     "empty array and marker",
			response: qiniuListPageResponse("req-empty", ""),
		},
		{
			name: "empty array without marker",
			response: qiniuJSONResponse(http.StatusOK, "req-empty", map[string]any{
				"domains": []map[string]any{},
			}),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{tc.response}}
			client := newQiniuClient(qiniuTestAccessKey, qiniuTestSecretKey, fake)

			list, err := client.listDomains(context.Background())
			if err != nil {
				t.Fatalf("listDomains returned %v for an empty account", err)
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
}

func TestQiniuClientListDomainsRejectsRepeatedMarker(t *testing.T) {
	cases := []struct {
		name      string
		responses []*http.Response
		wantCalls int
	}{
		{
			name: "same marker returned",
			responses: []*http.Response{
				qiniuListPageResponse("req-page-1", "m2", qiniuListEntry("a.example.com", "normal", "success")),
				qiniuListPageResponse("req-page-2", "m2", qiniuListEntry("b.example.com", "normal", "success")),
			},
			wantCalls: 2,
		},
		{
			name: "marker cycle",
			responses: []*http.Response{
				qiniuListPageResponse("req-page-1", "m1", qiniuListEntry("a.example.com", "normal", "success")),
				qiniuListPageResponse("req-page-2", "m2", qiniuListEntry("b.example.com", "normal", "success")),
				qiniuListPageResponse("req-page-3", "m1", qiniuListEntry("c.example.com", "normal", "success")),
			},
			wantCalls: 3,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: tc.responses}
			client := newQiniuClient(qiniuTestAccessKey, qiniuTestSecretKey, fake)

			_, err := client.listDomains(context.Background())
			if !errors.Is(err, errQiniuPaginationRepeat) {
				t.Fatalf("error = %v, want errQiniuPaginationRepeat", err)
			}
			if len(fake.Calls) != tc.wantCalls {
				t.Fatalf("API calls = %d, want %d", len(fake.Calls), tc.wantCalls)
			}
		})
	}
}

func TestQiniuClientListDomainsRejectsPageWithoutNewDomains(t *testing.T) {
	cases := []struct {
		name      string
		responses []*http.Response
		wantCalls int
	}{
		{
			name: "duplicate entries with a new marker",
			responses: []*http.Response{
				qiniuListPageResponse("req-page-1", "m2", qiniuListEntry("a.example.com", "normal", "success")),
				qiniuListPageResponse("req-page-2", "m3", qiniuListEntry("A.Example.COM.", "normal", "success")),
			},
			wantCalls: 2,
		},
		{
			name: "empty page with a next marker",
			responses: []*http.Response{
				qiniuListPageResponse("req-page-1", "m2", qiniuListEntry("a.example.com", "normal", "success")),
				qiniuListPageResponse("req-page-2", "m3"),
			},
			wantCalls: 2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: tc.responses}
			client := newQiniuClient(qiniuTestAccessKey, qiniuTestSecretKey, fake)

			_, err := client.listDomains(context.Background())
			if !errors.Is(err, errQiniuPaginationRepeat) {
				t.Fatalf("error = %v, want errQiniuPaginationRepeat", err)
			}
			if len(fake.Calls) != tc.wantCalls {
				t.Fatalf("API calls = %d, want %d", len(fake.Calls), tc.wantCalls)
			}
		})
	}
}

func TestQiniuClientListDomainsPaginationLimitUsesClientCap(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuListPageResponse("req-page-1", "m2", qiniuListEntry("a.example.com", "normal", "success")),
		qiniuListPageResponse("req-page-2", "m3", qiniuListEntry("b.example.com", "normal", "success")),
	}}
	client := newQiniuClient(qiniuTestAccessKey, qiniuTestSecretKey, fake)
	client.maxPages = 2

	_, err := client.listDomains(context.Background())
	if !errors.Is(err, errQiniuPaginationLimit) {
		t.Fatalf("error = %v, want errQiniuPaginationLimit", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want the 2-page test cap", len(fake.Calls))
	}
}

func TestQiniuClientDefaultPaginationCapStaysProductionValue(t *testing.T) {
	fake := &providertest.FakeJSONCDN{}
	client := newQiniuClient(qiniuTestAccessKey, qiniuTestSecretKey, fake)
	if client.maxPages != qiniuDomainListMaxPagesDefault {
		t.Fatalf("default maxPages = %d, want %d", client.maxPages, qiniuDomainListMaxPagesDefault)
	}
}

func TestQiniuClientListDomainsRejectsUnreadableResponses(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{name: "empty body", body: ""},
		{name: "malformed json", body: "{"},
		{name: "missing domains", body: `{"marker":""}`},
		{name: "null domains", body: `{"domains":null,"marker":""}`},
		{name: "wrong domains type", body: `{"domains":"a.example.com","marker":""}`},
		{name: "wrong name type", body: `{"domains":[{"name":123,"type":"normal","operatingState":"success"}],"marker":""}`},
		{name: "wrong marker type", body: `{"domains":[],"marker":123}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
				qiniuRawResponse(http.StatusOK, tc.body),
			}}
			client := newQiniuClient(qiniuTestAccessKey, qiniuTestSecretKey, fake)

			_, err := client.listDomains(context.Background())
			if !errors.Is(err, provider.ErrUnreadable) {
				t.Fatalf("error = %v, want provider.ErrUnreadable", err)
			}
			if len(fake.Calls) != 1 {
				t.Fatalf("API calls = %d, want 1", len(fake.Calls))
			}
		})
	}
}

func TestQiniuClientListDomainsResponseTooLarge(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		qiniuRawResponse(http.StatusOK, strings.Repeat("a", provider.MaxResponseBytes+1)),
	}}
	client := newQiniuClient(qiniuTestAccessKey, qiniuTestSecretKey, fake)

	_, err := client.listDomains(context.Background())
	if !errors.Is(err, provider.ErrResponseTooLarge) {
		t.Fatalf("error = %v, want provider.ErrResponseTooLarge", err)
	}
}

func TestQiniuClientListDomainsCancelsMidPagination(t *testing.T) {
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
	client := newQiniuClient(qiniuTestAccessKey, qiniuTestSecretKey, fake)

	_, err := client.listDomains(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1: pagination must stop after cancellation", len(fake.Calls))
	}
}
