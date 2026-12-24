package huawei

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/providertest"
)

func huaweiIntPtr(value int) *int { return &value }

func huaweiDomainEntry(name, status string) map[string]any {
	return map[string]any{
		"domain_name":   name,
		"domain_status": status,
	}
}

func huaweiAccountPage(requestID string, total *int, entries ...map[string]any) *http.Response {
	if entries == nil {
		entries = []map[string]any{}
	}
	body := map[string]any{
		"request_id": requestID,
		"domains":    entries,
	}
	if total != nil {
		body["total"] = *total
	}
	return providertest.JSONResponse(http.StatusOK, body)
}

func TestHuaweiClientListDomainsPaginates(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiAccountPage("request-page-1", huaweiIntPtr(4),
			huaweiDomainEntry("a.example.com", "online"),
			huaweiDomainEntry("offline.example.com", "offline"),
		),
		huaweiAccountPage("request-page-2", huaweiIntPtr(4),
			huaweiDomainEntry("b.example.com", "online"),
			huaweiDomainEntry("processing.example.com", "processing"),
		),
	}}
	client := newHuaweiClient(huaweiTestAccessKey, huaweiTestSecretKey, fake)

	list, err := client.listDomains(context.Background(), huaweiTestProjectID)
	if err != nil {
		t.Fatalf("listDomains returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
	if len(list.domains) != 2 || list.domains[0] != "a.example.com" || list.domains[1] != "b.example.com" {
		t.Fatalf("online domains = %v, want [a.example.com b.example.com]", list.domains)
	}
	if list.requestID != "request-page-1" {
		t.Fatalf("request id = %q, want request-page-1", list.requestID)
	}
	for i, call := range fake.Calls {
		if call.Method != http.MethodGet || call.URL.Path != huaweiListPath {
			t.Fatalf("call %d was not a GET to the list path", i+1)
		}
		query := call.URL.Query()
		if got := query.Get("page_size"); got != "100" {
			t.Fatalf("call %d page_size = %q, want 100", i+1, got)
		}
		if got := query.Get("page_number"); got != strconv.Itoa(i+1) {
			t.Fatalf("call %d page_number = %q, want %d", i+1, got, i+1)
		}
		if got := query.Get(fieldEnterpriseProjectID); got != huaweiTestProjectID {
			t.Fatalf("call %d did not forward the enterprise project id", i+1)
		}
		for _, omitted := range []string{"domain_name", "exact_match"} {
			if _, ok := query[omitted]; ok {
				t.Fatalf("call %d unexpectedly sent %s", i+1, omitted)
			}
		}
		if len(call.Body) != 0 {
			t.Fatalf("call %d GET request has a body", i+1)
		}
	}
}

func TestHuaweiClientListDomainsOmitsEmptyEnterpriseProjectID(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiAccountPage("request-empty", huaweiIntPtr(0)),
	}}
	client := newHuaweiClient(huaweiTestAccessKey, huaweiTestSecretKey, fake)

	if _, err := client.listDomains(context.Background(), ""); err != nil {
		t.Fatalf("listDomains returned %v", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
	if _, ok := fake.Calls[0].URL.Query()[fieldEnterpriseProjectID]; ok {
		t.Fatalf("empty enterprise project id was sent")
	}
}

func TestHuaweiClientListDomainsStopsAtTotal(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiAccountPage("request-total", huaweiIntPtr(2),
			huaweiDomainEntry("a.example.com", "online"),
			huaweiDomainEntry("b.example.com", "online"),
		),
		huaweiAccountPage("request-extra", huaweiIntPtr(2),
			huaweiDomainEntry("c.example.com", "online"),
		),
	}}
	client := newHuaweiClient(huaweiTestAccessKey, huaweiTestSecretKey, fake)

	list, err := client.listDomains(context.Background(), "")
	if err != nil {
		t.Fatalf("listDomains returned %v", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1 after total was reached", len(fake.Calls))
	}
	if len(list.domains) != 2 {
		t.Fatalf("collected %d domains, want 2", len(list.domains))
	}
}

func TestHuaweiClientListDomainsEmptyAccountSucceeds(t *testing.T) {
	cases := []struct {
		name     string
		response *http.Response
	}{
		{name: "empty domain list", response: huaweiAccountPage("request-empty", huaweiIntPtr(0))},
		{name: "missing domains field", response: providertest.JSONResponse(http.StatusOK, map[string]any{
			"request_id": "request-empty",
			"total":      0,
		})},
		{name: "null domains field", response: providertest.JSONResponse(http.StatusOK, map[string]any{
			"request_id": "request-empty",
			"total":      0,
			"domains":    nil,
		})},
		{name: "missing total with empty list", response: huaweiAccountPage("request-empty", nil)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{tc.response}}
			client := newHuaweiClient(huaweiTestAccessKey, huaweiTestSecretKey, fake)

			list, err := client.listDomains(context.Background(), "")
			if err != nil {
				t.Fatalf("listDomains returned %v for an empty account", err)
			}
			if len(fake.Calls) != 1 {
				t.Fatalf("API calls = %d, want 1", len(fake.Calls))
			}
			if len(list.domains) != 0 {
				t.Fatalf("empty account produced domains: %v", list.domains)
			}
			if list.requestID != "request-empty" {
				t.Fatalf("request id = %q", list.requestID)
			}
		})
	}
}

func TestHuaweiClientListDomainsRejectsEmptyPageBeforeTotal(t *testing.T) {
	t.Run("first page empty", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			huaweiAccountPage("request-empty", huaweiIntPtr(10)),
		}}
		client := newHuaweiClient(huaweiTestAccessKey, huaweiTestSecretKey, fake)

		_, err := client.listDomains(context.Background(), "")
		if !errors.Is(err, errHuaweiListPaginationIncomplete) {
			t.Fatalf("error = %v, want the incomplete-list error", err)
		}
		if len(fake.Calls) != 1 {
			t.Fatalf("API calls = %d, want 1", len(fake.Calls))
		}
	})

	t.Run("later page empty", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			huaweiAccountPage("request-page-1", huaweiIntPtr(3),
				huaweiDomainEntry("a.example.com", "online"),
			),
			huaweiAccountPage("request-page-2", huaweiIntPtr(3)),
		}}
		client := newHuaweiClient(huaweiTestAccessKey, huaweiTestSecretKey, fake)

		_, err := client.listDomains(context.Background(), "")
		if !errors.Is(err, errHuaweiListPaginationIncomplete) {
			t.Fatalf("error = %v, want the incomplete-list error", err)
		}
		if len(fake.Calls) != 2 {
			t.Fatalf("API calls = %d, want 2", len(fake.Calls))
		}
	})
}

func TestHuaweiClientListDomainsRejectsRepeatedPage(t *testing.T) {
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
	client := newHuaweiClient(huaweiTestAccessKey, huaweiTestSecretKey, fake)

	_, err := client.listDomains(context.Background(), "")
	if !errors.Is(err, errHuaweiListPaginationRepeat) {
		t.Fatalf("error = %v, want the repeated-page error", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
}

func TestHuaweiClientListDomainsRejectsInconsistentTotal(t *testing.T) {
	missingDomains := func(total int) *http.Response {
		return providertest.JSONResponse(http.StatusOK, map[string]any{
			"request_id": "request-page",
			"total":      total,
		})
	}
	missingTotal := func() *http.Response {
		return providertest.JSONResponse(http.StatusOK, map[string]any{
			"request_id": "request-page",
			"domains":    []map[string]any{huaweiDomainEntry("a.example.com", "online")},
		})
	}

	cases := []struct {
		name      string
		responses []*http.Response
		wantErr   error
		wantCalls int
	}{
		{
			name:      "page data with zero total",
			responses: []*http.Response{huaweiAccountPage("request-page", huaweiIntPtr(0), huaweiDomainEntry("a.example.com", "online"))},
			wantErr:   errHuaweiListTotalInvalid,
			wantCalls: 1,
		},
		{
			name:      "empty page data with negative total",
			responses: []*http.Response{huaweiAccountPage("request-page", huaweiIntPtr(-1))},
			wantErr:   errHuaweiListTotalInvalid,
			wantCalls: 1,
		},
		{
			name:      "page data with negative total",
			responses: []*http.Response{huaweiAccountPage("request-page", huaweiIntPtr(-1), huaweiDomainEntry("a.example.com", "online"))},
			wantErr:   errHuaweiListTotalInvalid,
			wantCalls: 1,
		},
		{
			name:      "missing domains with negative total",
			responses: []*http.Response{missingDomains(-1)},
			wantErr:   errHuaweiListTotalInvalid,
			wantCalls: 1,
		},
		{
			name:      "missing domains with positive total",
			responses: []*http.Response{missingDomains(1)},
			wantErr:   errHuaweiListUnreadable,
			wantCalls: 1,
		},
		{
			name:      "missing total with page data",
			responses: []*http.Response{missingTotal()},
			wantErr:   errHuaweiListTotalInvalid,
			wantCalls: 1,
		},
		{
			name: "page contains more entries than total",
			responses: []*http.Response{huaweiAccountPage("request-page", huaweiIntPtr(1),
				huaweiDomainEntry("a.example.com", "online"),
				huaweiDomainEntry("b.example.com", "online"),
			)},
			wantErr:   errHuaweiListTotalInvalid,
			wantCalls: 1,
		},
		{
			name: "total changes across pages",
			responses: []*http.Response{
				huaweiAccountPage("request-page-1", huaweiIntPtr(3), huaweiDomainEntry("a.example.com", "online")),
				huaweiAccountPage("request-page-2", huaweiIntPtr(4), huaweiDomainEntry("b.example.com", "online")),
			},
			wantErr:   errHuaweiListTotalInvalid,
			wantCalls: 2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: tc.responses}
			client := newHuaweiClient(huaweiTestAccessKey, huaweiTestSecretKey, fake)

			_, err := client.listDomains(context.Background(), "")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
			if len(fake.Calls) != tc.wantCalls {
				t.Fatalf("API calls = %d, want %d", len(fake.Calls), tc.wantCalls)
			}
		})
	}
}

func TestHuaweiClientListDomainsFiltersOnlineStatuses(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiAccountPage("request-page", huaweiIntPtr(9),
			huaweiDomainEntry("online.example.com", "online"),
			huaweiDomainEntry("upper.example.com", "ONLINE"),
			huaweiDomainEntry("offline.example.com", "offline"),
			huaweiDomainEntry("processing.example.com", "processing"),
			huaweiDomainEntry("disabled.example.com", "disabled"),
			huaweiDomainEntry("deleting.example.com", "deleting"),
			huaweiDomainEntry("unknown.example.com", "other"),
			map[string]any{"domain_name": "missing.example.com"},
			map[string]any{"domain_name": "empty.example.com", "domain_status": ""},
		),
	}}
	client := newHuaweiClient(huaweiTestAccessKey, huaweiTestSecretKey, fake)

	list, err := client.listDomains(context.Background(), "")
	if err != nil {
		t.Fatalf("listDomains returned %v", err)
	}
	want := []string{"online.example.com", "upper.example.com"}
	if len(list.domains) != len(want) {
		t.Fatalf("domains = %v, want %v", list.domains, want)
	}
	for i := range want {
		if list.domains[i] != want[i] {
			t.Fatalf("domains = %v, want %v", list.domains, want)
		}
	}
}

func TestHuaweiClientListDomainsNormalizesAndDeduplicates(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiAccountPage("request-page", huaweiIntPtr(1),
			huaweiDomainEntry("A.Example.COM.", "online"),
			huaweiDomainEntry("a.example.com.", "online"),
			huaweiDomainEntry("a.EXAMPLE.com", "online"),
			huaweiDomainEntry("a.example.com..", "online"),
		),
	}}
	client := newHuaweiClient(huaweiTestAccessKey, huaweiTestSecretKey, fake)

	list, err := client.listDomains(context.Background(), "")
	if err != nil {
		t.Fatalf("listDomains returned %v", err)
	}
	if len(list.domains) != 1 || list.domains[0] != "a.example.com" {
		t.Fatalf("domains were not normalized and de-duplicated: %v", list.domains)
	}
}

func TestHuaweiClientListDomainsPaginationLimitUsesClientCap(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiAccountPage("request-page-1", huaweiIntPtr(5),
			huaweiDomainEntry("a.example.com", "online"),
			huaweiDomainEntry("b.example.com", "online"),
		),
		huaweiAccountPage("request-page-2", huaweiIntPtr(5),
			huaweiDomainEntry("c.example.com", "online"),
			huaweiDomainEntry("d.example.com", "online"),
		),
	}}
	client := newHuaweiClient(huaweiTestAccessKey, huaweiTestSecretKey, fake)
	client.maxPages = 2

	_, err := client.listDomains(context.Background(), "")
	if !errors.Is(err, errHuaweiListPaginationLimit) {
		t.Fatalf("error = %v, want the pagination-limit error", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want the 2-page test cap", len(fake.Calls))
	}
}

func TestHuaweiClientDefaultPaginationCapStaysProductionValue(t *testing.T) {
	fake := &providertest.FakeJSONCDN{}
	client := newHuaweiClient(huaweiTestAccessKey, huaweiTestSecretKey, fake)
	if client.maxPages != huaweiListMaxPagesDefault {
		t.Fatalf("default maxPages = %d, want %d", client.maxPages, huaweiListMaxPagesDefault)
	}
	if huaweiListPageSize != 100 {
		t.Fatalf("list page size = %d, want 100", huaweiListPageSize)
	}
}

func TestHuaweiClientListDomainsCancelsMidPagination(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		huaweiAccountPage("request-page-1", huaweiIntPtr(4),
			huaweiDomainEntry("a.example.com", "online"),
			huaweiDomainEntry("b.example.com", "online"),
		),
		huaweiAccountPage("request-page-2", huaweiIntPtr(4),
			huaweiDomainEntry("c.example.com", "online"),
			huaweiDomainEntry("d.example.com", "online"),
		),
	}}
	fake.Hook = func(call int) {
		if call == 1 {
			cancel()
		}
	}
	client := newHuaweiClient(huaweiTestAccessKey, huaweiTestSecretKey, fake)

	_, err := client.listDomains(ctx, "")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1: pagination must stop after cancellation", len(fake.Calls))
	}
}

func TestHuaweiClientListDomainsHonorsCanceledContext(t *testing.T) {
	fake := &providertest.FakeJSONCDN{}
	client := newHuaweiClient(huaweiTestAccessKey, huaweiTestSecretKey, fake)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := client.listDomains(ctx, ""); err == nil {
		t.Fatalf("listDomains returned no error for a canceled context")
	}
	if len(fake.Calls) != 0 {
		t.Fatalf("the fake transport received %d requests for a canceled context", len(fake.Calls))
	}
}

func TestHuaweiClientListDomainsRejectsEmptyOrMalformedResponses(t *testing.T) {
	cases := []struct {
		name     string
		response *http.Response
	}{
		{name: "empty body", response: providertest.EmptyResponse(http.StatusOK)},
		{name: "malformed json", response: &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader("not-json")),
		}},
		{name: "domains wrong type", response: providertest.JSONResponse(http.StatusOK, map[string]any{
			"request_id": "request-page",
			"total":      1,
			"domains":    "bad",
		})},
		{name: "total wrong type", response: providertest.JSONResponse(http.StatusOK, map[string]any{
			"request_id": "request-page",
			"total":      "1",
			"domains":    []map[string]any{},
		})},
		{name: "empty object", response: providertest.JSONResponse(http.StatusOK, map[string]any{})},
		{name: "json null", response: providertest.JSONResponse(http.StatusOK, nil)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{tc.response}}
			client := newHuaweiClient(huaweiTestAccessKey, huaweiTestSecretKey, fake)

			_, err := client.listDomains(context.Background(), "")
			if !errors.Is(err, errHuaweiListUnreadable) {
				t.Fatalf("error = %v, want the unreadable-response error", err)
			}
		})
	}
}

func TestHuaweiClientListDomainsParsesErrorEnvelopeWithoutRetainingMessage(t *testing.T) {
	const remoteMessage = "the remote message with a.example.com must not be retained"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		providertest.JSONResponse(http.StatusForbidden, map[string]any{
			"error_code": "CDN.0004",
			"error_msg":  remoteMessage + " " + huaweiTestSecretKey,
			"request_id": "request-error",
		}),
	}}
	client := newHuaweiClient(huaweiTestAccessKey, huaweiTestSecretKey, fake)

	_, err := client.listDomains(context.Background(), "")
	var apiErr *huaweiAPIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %T, want *huaweiAPIError", err)
	}
	if apiErr.Code != "CDN.0004" || apiErr.HTTPStatus != http.StatusForbidden {
		t.Fatalf("API error = %+v", apiErr)
	}
	if apiErr.RequestID != "request-error" {
		t.Fatalf("API request id = %q", apiErr.RequestID)
	}
	if strings.Contains(err.Error(), remoteMessage) || strings.Contains(err.Error(), "a.example.com") ||
		strings.Contains(err.Error(), huaweiTestSecretKey) {
		t.Fatalf("API error text retained the remote message or secret")
	}
}

func TestHuaweiClientListDomainsCapsResponseAndDoesNotRetry(t *testing.T) {
	t.Run("response too large", func(t *testing.T) {
		body := strings.Repeat("x", provider.MaxResponseBytes+1)
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}}}
		client := newHuaweiClient(huaweiTestAccessKey, huaweiTestSecretKey, fake)

		_, err := client.listDomains(context.Background(), "")
		if !errors.Is(err, errHuaweiListResponseTooLarge) {
			t.Fatalf("error = %v, want the size-limit error", err)
		}
	})

	t.Run("transport error", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{ErrAt: map[int]error{1: errors.New("transport failed")}}
		client := newHuaweiClient(huaweiTestAccessKey, huaweiTestSecretKey, fake)

		if _, err := client.listDomains(context.Background(), ""); err == nil {
			t.Fatalf("listDomains returned no error")
		}
		if len(fake.Calls) != 1 {
			t.Fatalf("API calls = %d, want 1: the client must not retry", len(fake.Calls))
		}
	})
}
