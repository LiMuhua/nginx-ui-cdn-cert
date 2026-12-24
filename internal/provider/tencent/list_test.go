package tencent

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

func TestTencentClientDescribeDomainsPaginates(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDomainsPageResponse("request-page-1", 4,
			tencentDomainEntry("a.example.com", "online"),
			tencentDomainEntry("offline.example.com", "offline"),
		),
		tencentDomainsPageResponse("request-page-2", 4,
			tencentDomainEntry("b.example.com", "online"),
			tencentDomainEntry("processing.example.com", "processing"),
		),
	}}
	client := newTencentClient(tencentTestSecretID, tencentTestSecretKey, fake)

	list, err := client.describeDomains(context.Background())
	if err != nil {
		t.Fatalf("describeDomains returned %v", err)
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
	wantBodies := []string{`{"Offset":0,"Limit":100}`, `{"Offset":100,"Limit":100}`}
	for i, call := range fake.Calls {
		if call.Method != http.MethodPost || call.URL.Path != "/" || call.URL.RawQuery != "" {
			t.Fatalf("call %d was not a POST to the root path", i+1)
		}
		if call.Host != tencentEndpointHost {
			t.Fatalf("call %d Host = %q", i+1, call.Host)
		}
		if got := string(call.Body); got != wantBodies[i] {
			t.Fatalf("call %d body = %s, want %s", i+1, got, wantBodies[i])
		}
		if got := call.Header.Get("X-TC-Action"); got != "DescribeDomains" {
			t.Fatalf("call %d X-TC-Action = %q", i+1, got)
		}
		if got := call.Header.Get("X-TC-Version"); got != tencentAPIVersion {
			t.Fatalf("call %d X-TC-Version = %q", i+1, got)
		}
		if call.Header.Get("X-TC-Timestamp") == "" {
			t.Fatalf("call %d X-TC-Timestamp is empty", i+1)
		}
		if !strings.HasPrefix(call.Header.Get("Authorization"), "TC3-HMAC-SHA256 Credential="+tencentTestSecretID+"/") {
			t.Fatalf("call %d Authorization does not use TC3-HMAC-SHA256", i+1)
		}
		if strings.Contains(string(call.Body), "Filters") {
			t.Fatalf("call %d sent query filters", i+1)
		}
	}
}

func TestTencentClientDescribeDomainsStopsAtTotalNumber(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDomainsPageResponse("request-total", 2,
			tencentDomainEntry("a.example.com", "online"),
			tencentDomainEntry("b.example.com", "online"),
		),
		tencentDomainsPageResponse("request-extra", 2,
			tencentDomainEntry("c.example.com", "online"),
		),
	}}
	client := newTencentClient(tencentTestSecretID, tencentTestSecretKey, fake)

	list, err := client.describeDomains(context.Background())
	if err != nil {
		t.Fatalf("describeDomains returned %v", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1 after TotalNumber was reached", len(fake.Calls))
	}
	if len(list.domains) != 2 {
		t.Fatalf("collected %d domains, want 2", len(list.domains))
	}
}

func TestTencentClientDescribeDomainsEmptyAccountSucceeds(t *testing.T) {
	cases := []struct {
		name     string
		response *http.Response
	}{
		{name: "empty domain list", response: tencentDomainsPageResponse("request-empty", 0)},
		{name: "missing domains field", response: providertest.JSONResponse(http.StatusOK, map[string]any{
			"Response": map[string]any{
				"RequestId":   "request-empty",
				"TotalNumber": 0,
			},
		})},
		{name: "null domains field", response: providertest.JSONResponse(http.StatusOK, map[string]any{
			"Response": map[string]any{
				"RequestId":   "request-empty",
				"TotalNumber": 0,
				"Domains":     nil,
			},
		})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{tc.response}}
			client := newTencentClient(tencentTestSecretID, tencentTestSecretKey, fake)

			list, err := client.describeDomains(context.Background())
			if err != nil {
				t.Fatalf("describeDomains returned %v for an empty account", err)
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

func TestTencentClientDescribeDomainsRejectsEmptyPageBeforeTotalNumber(t *testing.T) {
	t.Run("first page empty", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			tencentDomainsPageResponse("request-empty", 10),
		}}
		client := newTencentClient(tencentTestSecretID, tencentTestSecretKey, fake)

		_, err := client.describeDomains(context.Background())
		if !errors.Is(err, errTencentPaginationIncomplete) {
			t.Fatalf("error = %v, want the incomplete-list error", err)
		}
		if len(fake.Calls) != 1 {
			t.Fatalf("API calls = %d, want 1", len(fake.Calls))
		}
	})

	t.Run("later page empty", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			tencentDomainsPageResponse("request-page-1", 3,
				tencentDomainEntry("a.example.com", "online"),
			),
			tencentDomainsPageResponse("request-page-2", 3),
		}}
		client := newTencentClient(tencentTestSecretID, tencentTestSecretKey, fake)

		_, err := client.describeDomains(context.Background())
		if !errors.Is(err, errTencentPaginationIncomplete) {
			t.Fatalf("error = %v, want the incomplete-list error", err)
		}
		if len(fake.Calls) != 2 {
			t.Fatalf("API calls = %d, want 2", len(fake.Calls))
		}
	})
}

func TestTencentClientDescribeDomainsRejectsRepeatedPage(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDomainsPageResponse("request-page-1", 3,
			tencentDomainEntry("a.example.com", "online"),
			tencentDomainEntry("b.example.com", "online"),
		),
		tencentDomainsPageResponse("request-page-2", 3,
			tencentDomainEntry("a.example.com", "online"),
			tencentDomainEntry("b.example.com", "online"),
		),
	}}
	client := newTencentClient(tencentTestSecretID, tencentTestSecretKey, fake)

	_, err := client.describeDomains(context.Background())
	if !errors.Is(err, errTencentPaginationRepeat) {
		t.Fatalf("error = %v, want the repeated-page error", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
}

func TestTencentClientDescribeDomainsRejectsInconsistentTotalNumber(t *testing.T) {
	missingDomains := func(total *int) *http.Response {
		response := map[string]any{"RequestId": "request-page"}
		if total != nil {
			response["TotalNumber"] = *total
		}
		return providertest.JSONResponse(http.StatusOK, map[string]any{"Response": response})
	}
	missingTotal := func() *http.Response {
		return providertest.JSONResponse(http.StatusOK, map[string]any{
			"Response": map[string]any{
				"RequestId": "request-page",
				"Domains":   []map[string]any{tencentDomainEntry("a.example.com", "online")},
			},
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
			responses: []*http.Response{tencentDomainsPageResponse("request-page", 0, tencentDomainEntry("a.example.com", "online"))},
			wantErr:   errTencentTotalNumberInvalid,
			wantCalls: 1,
		},
		{
			name:      "empty page data with negative total",
			responses: []*http.Response{tencentDomainsPageResponse("request-page", -1)},
			wantErr:   errTencentTotalNumberInvalid,
			wantCalls: 1,
		},
		{
			name:      "page data with negative total",
			responses: []*http.Response{tencentDomainsPageResponse("request-page", -1, tencentDomainEntry("a.example.com", "online"))},
			wantErr:   errTencentTotalNumberInvalid,
			wantCalls: 1,
		},
		{
			name: "missing domains with negative total",
			responses: []*http.Response{
				missingDomains(intPtr(-1)),
			},
			wantErr:   errTencentTotalNumberInvalid,
			wantCalls: 1,
		},
		{
			name: "missing domains with positive total",
			responses: []*http.Response{
				missingDomains(intPtr(1)),
			},
			wantErr:   errTencentUnreadable,
			wantCalls: 1,
		},
		{
			name:      "missing total with page data",
			responses: []*http.Response{missingTotal()},
			wantErr:   errTencentTotalNumberInvalid,
			wantCalls: 1,
		},
		{
			name: "page contains more entries than total",
			responses: []*http.Response{tencentDomainsPageResponse("request-page", 1,
				tencentDomainEntry("a.example.com", "online"),
				tencentDomainEntry("b.example.com", "online"),
			)},
			wantErr:   errTencentTotalNumberInvalid,
			wantCalls: 1,
		},
		{
			name: "total changes across pages",
			responses: []*http.Response{
				tencentDomainsPageResponse("request-page-1", 3, tencentDomainEntry("a.example.com", "online")),
				tencentDomainsPageResponse("request-page-2", 4, tencentDomainEntry("b.example.com", "online")),
			},
			wantErr:   errTencentTotalNumberInvalid,
			wantCalls: 2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: tc.responses}
			client := newTencentClient(tencentTestSecretID, tencentTestSecretKey, fake)

			_, err := client.describeDomains(context.Background())
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
			if len(fake.Calls) != tc.wantCalls {
				t.Fatalf("API calls = %d, want %d", len(fake.Calls), tc.wantCalls)
			}
		})
	}
}

func intPtr(value int) *int { return &value }

func TestTencentClientDescribeDomainsFiltersOnlineStatuses(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDomainsPageResponse("request-page", 8,
			tencentDomainEntry("online.example.com", "online"),
			tencentDomainEntry("offline.example.com", "offline"),
			tencentDomainEntry("processing.example.com", "processing"),
			tencentDomainEntry("rejected.example.com", "rejected"),
			tencentDomainEntry("closing.example.com", "closing"),
			tencentDomainEntry("unknown.example.com", "other"),
			map[string]any{"Domain": "missing.example.com"},
			map[string]any{"Domain": "empty.example.com", "Status": ""},
		),
	}}
	client := newTencentClient(tencentTestSecretID, tencentTestSecretKey, fake)

	list, err := client.describeDomains(context.Background())
	if err != nil {
		t.Fatalf("describeDomains returned %v", err)
	}
	if len(list.domains) != 1 || list.domains[0] != "online.example.com" {
		t.Fatalf("domains = %v, want only online.example.com", list.domains)
	}
}

func TestTencentClientDescribeDomainsNormalizesAndDeduplicates(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDomainsPageResponse("request-page", 1,
			tencentDomainEntry("A.Example.COM.", "online"),
			tencentDomainEntry("a.example.com.", "online"),
			tencentDomainEntry("a.EXAMPLE.com", "online"),
			tencentDomainEntry("a.example.com..", "online"),
		),
	}}
	client := newTencentClient(tencentTestSecretID, tencentTestSecretKey, fake)

	list, err := client.describeDomains(context.Background())
	if err != nil {
		t.Fatalf("describeDomains returned %v", err)
	}
	if len(list.domains) != 1 || list.domains[0] != "a.example.com" {
		t.Fatalf("domains were not normalized and de-duplicated: %v", list.domains)
	}
}

func TestTencentClientDescribeDomainsSkipsInvalidRemoteDomains(t *testing.T) {
	overlong := strings.Repeat("a", 260) + ".example.com"
	cases := []struct {
		name   string
		domain string
		status string
	}{
		{name: "wildcard", domain: "*.example.com", status: "online"},
		{name: "bare wildcard", domain: "*", status: "online"},
		{name: "ipv4", domain: "203.0.113.10", status: "online"},
		{name: "ipv6", domain: "2001:db8::1", status: "online"},
		{name: "unicode", domain: "cdn.例子.com", status: "online"},
		{name: "overlong", domain: overlong, status: "online"},
		{name: "embedded wildcard", domain: "a*b.example.com", status: "online"},
		{name: "offline invalid", domain: "*.evil.example.com", status: "offline"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
				tencentDomainsResponse("request-page", tencentDomainEntry(tc.domain, tc.status)),
			}}
			client := newTencentClient(tencentTestSecretID, tencentTestSecretKey, fake)

			list, err := client.describeDomains(context.Background())
			if err != nil {
				t.Fatalf("describeDomains returned %v, want invalid entries skipped", err)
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

func TestTencentClientDescribeDomainsCountsSkippedEntriesTowardTotalNumber(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDomainsPageResponse("request-page-1", 4,
			tencentDomainEntry("*.evil.example.com", "online"),
			tencentDomainEntry("a.example.com", "online"),
		),
		tencentDomainsPageResponse("request-page-2", 4,
			tencentDomainEntry("203.0.113.10", "online"),
			tencentDomainEntry("b.example.com", "online"),
		),
	}}
	client := newTencentClient(tencentTestSecretID, tencentTestSecretKey, fake)

	list, err := client.describeDomains(context.Background())
	if err != nil {
		t.Fatalf("describeDomains returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
	if len(list.domains) != 2 || list.domains[0] != "a.example.com" || list.domains[1] != "b.example.com" {
		t.Fatalf("domains = %v, want [a.example.com b.example.com]", list.domains)
	}
}

func TestTencentClientDescribeDomainsRepeatedInvalidPageIsDetected(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDomainsPageResponse("request-page-1", 4,
			tencentDomainEntry("*.evil.example.com", "online"),
			tencentDomainEntry("a.example.com", "online"),
		),
		tencentDomainsPageResponse("request-page-2", 4,
			tencentDomainEntry("*.evil.example.com", "online"),
			tencentDomainEntry("a.example.com", "online"),
		),
	}}
	client := newTencentClient(tencentTestSecretID, tencentTestSecretKey, fake)

	if _, err := client.describeDomains(context.Background()); !errors.Is(err, errTencentPaginationRepeat) {
		t.Fatalf("error = %v, want the repeated-page error", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
}

func TestTencentClientDescribeDomainsPaginationLimitUsesClientCap(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDomainsPageResponse("request-page-1", 5,
			tencentDomainEntry("a.example.com", "online"),
			tencentDomainEntry("b.example.com", "online"),
		),
		tencentDomainsPageResponse("request-page-2", 5,
			tencentDomainEntry("c.example.com", "online"),
			tencentDomainEntry("d.example.com", "online"),
		),
	}}
	client := newTencentClient(tencentTestSecretID, tencentTestSecretKey, fake)
	client.maxPages = 2

	_, err := client.describeDomains(context.Background())
	if !errors.Is(err, errTencentPaginationLimit) {
		t.Fatalf("error = %v, want the pagination-limit error", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want the 2-page test cap", len(fake.Calls))
	}
}

func TestTencentClientDefaultPaginationCapStaysProductionValue(t *testing.T) {
	fake := &providertest.FakeJSONCDN{}
	client := newTencentClient(tencentTestSecretID, tencentTestSecretKey, fake)
	if client.maxPages != tencentDescribeDomainsMaxPagesDefault {
		t.Fatalf("default maxPages = %d, want %d", client.maxPages, tencentDescribeDomainsMaxPagesDefault)
	}
}

func TestTencentClientDescribeDomainsCancelsMidPagination(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentDomainsPageResponse("request-page-1", 4,
			tencentDomainEntry("a.example.com", "online"),
			tencentDomainEntry("b.example.com", "online"),
		),
		tencentDomainsPageResponse("request-page-2", 4,
			tencentDomainEntry("c.example.com", "online"),
			tencentDomainEntry("d.example.com", "online"),
		),
	}}
	fake.Hook = func(call int) {
		if call == 1 {
			cancel()
		}
	}
	client := newTencentClient(tencentTestSecretID, tencentTestSecretKey, fake)

	_, err := client.describeDomains(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1: pagination must stop after cancellation", len(fake.Calls))
	}
}

func TestTencentClientDescribeDomainsRejectsEmptyOrMalformedResponses(t *testing.T) {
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
			"Response": map[string]any{
				"RequestId":   "request-page",
				"TotalNumber": 1,
				"Domains":     "bad",
			},
		})},
		{name: "total number wrong type", response: providertest.JSONResponse(http.StatusOK, map[string]any{
			"Response": map[string]any{
				"RequestId":   "request-page",
				"TotalNumber": "1",
				"Domains":     []map[string]any{},
			},
		})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{tc.response}}
			client := newTencentClient(tencentTestSecretID, tencentTestSecretKey, fake)

			_, err := client.describeDomains(context.Background())
			if !errors.Is(err, errTencentUnreadable) {
				t.Fatalf("error = %v, want the unreadable-response error", err)
			}
		})
	}
}

func TestTencentClientDescribeDomainsParsesErrorEnvelopeWithoutRetainingMessage(t *testing.T) {
	const remoteMessage = "the remote message with a.example.com must not be retained"
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		providertest.JSONResponse(http.StatusForbidden, map[string]any{
			"Response": map[string]any{
				"RequestId": "request-error",
				"Error": map[string]any{
					"Code":    "UnauthorizedOperation.CdnCamUnauthorized",
					"Message": remoteMessage + " " + tencentTestSecretKey,
				},
			},
		}),
	}}
	client := newTencentClient(tencentTestSecretID, tencentTestSecretKey, fake)

	_, err := client.describeDomains(context.Background())
	var apiErr *tencentAPIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %T, want *tencentAPIError", err)
	}
	if apiErr.Code != "UnauthorizedOperation.CdnCamUnauthorized" || apiErr.HTTPStatus != http.StatusForbidden {
		t.Fatalf("API error = %+v", apiErr)
	}
	if apiErr.RequestID != "request-error" {
		t.Fatalf("API request id = %q", apiErr.RequestID)
	}
	if strings.Contains(err.Error(), remoteMessage) || strings.Contains(err.Error(), "a.example.com") ||
		strings.Contains(err.Error(), tencentTestSecretKey) {
		t.Fatalf("API error text retained the remote message or secret")
	}
}

func TestTencentClientDescribeDomainsCapsResponseAndDoesNotRetry(t *testing.T) {
	t.Run("response too large", func(t *testing.T) {
		body := strings.Repeat("x", provider.MaxResponseBytes+1)
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}}}
		client := newTencentClient(tencentTestSecretID, tencentTestSecretKey, fake)

		_, err := client.describeDomains(context.Background())
		if !errors.Is(err, errTencentResponseTooLarge) {
			t.Fatalf("error = %v, want the size-limit error", err)
		}
	})

	t.Run("transport error", func(t *testing.T) {
		fake := &providertest.FakeJSONCDN{ErrAt: map[int]error{1: errors.New("transport failed")}}
		client := newTencentClient(tencentTestSecretID, tencentTestSecretKey, fake)

		if _, err := client.describeDomains(context.Background()); err == nil {
			t.Fatalf("describeDomains returned no error")
		}
		if len(fake.Calls) != 1 {
			t.Fatalf("API calls = %d, want 1: the client must not retry", len(fake.Calls))
		}
	})
}

func TestTencentClientDescribeDomainsHonorsCanceledContext(t *testing.T) {
	fake := &providertest.FakeJSONCDN{}
	client := newTencentClient(tencentTestSecretID, tencentTestSecretKey, fake)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := client.describeDomains(ctx); err == nil {
		t.Fatalf("describeDomains returned no error for a canceled context")
	}
	if len(fake.Calls) != 0 {
		t.Fatalf("the fake transport received %d requests for a canceled context", len(fake.Calls))
	}
}
