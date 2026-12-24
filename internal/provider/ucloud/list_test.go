package ucloud

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"testing"

	"github.com/limuhua/cdn-cert/internal/providertest"
)

func ucloudListTestClient(responses ...*http.Response) (*ucloudClient, *providertest.FakeCDN) {
	fake := &providertest.FakeCDN{Responses: responses}
	return newUCloudClient(ucloudTestPublicKey, ucloudTestPrivateKey, "project-list", fake), fake
}

func assertUCloudDomainIDs(t *testing.T, got map[string]string, want map[string]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("domainIDs = %v, want %v", got, want)
	}
	for domain, id := range want {
		if got[domain] != id {
			t.Fatalf("domainIDs[%q] = %q, want %q", domain, got[domain], id)
		}
	}
}

func TestUCloudClientListDomainsContinuesAfterShortPage(t *testing.T) {
	client, fake := ucloudListTestClient(
		ucloudDomainListResponse("req-page-1", 3, []ucloudTestDomain{
			{domain: "a.example.com", id: "ucdn-a"},
		}),
		ucloudDomainListResponse("req-page-2", 3, []ucloudTestDomain{
			{domain: "b.example.com", id: "ucdn-b"},
			{domain: "c.example.com", id: "ucdn-c"},
		}),
	)

	list, err := client.listDomains(context.Background())
	if err != nil {
		t.Fatalf("listDomains returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2 after a short non-empty page before TotalCount", len(fake.Calls))
	}
	for i, call := range fake.Calls {
		if got := call.Form.Get("Action"); got != "GetUcdnDomainInfoList" {
			t.Fatalf("call %d Action = %q", i+1, got)
		}
		if got := call.Form.Get("PageIndex"); got != strconv.Itoa(i+1) {
			t.Fatalf("call %d PageIndex = %q, want %d", i+1, got, i+1)
		}
		if got := call.Form.Get("PageSize"); got != strconv.Itoa(ucloudDomainPageLimit) {
			t.Fatalf("call %d PageSize = %q", i+1, got)
		}
		if got := call.Form.Get("ProjectId"); got != "project-list" {
			t.Fatalf("call %d ProjectId = %q", i+1, got)
		}
		assertUCloudFormSignature(t, call)
	}
	if list.requestID != "req-page-1" {
		t.Fatalf("requestID = %q, want req-page-1", list.requestID)
	}
	assertUCloudDomainIDs(t, list.domainIDs, map[string]string{
		"a.example.com": "ucdn-a",
		"b.example.com": "ucdn-b",
		"c.example.com": "ucdn-c",
	})
}

func TestUCloudClientListDomainsAcceptsEmptyAccount(t *testing.T) {
	cases := []struct {
		name     string
		response *http.Response
	}{
		{
			name:     "empty list",
			response: ucloudDomainListResponse("req-empty", 0, nil),
		},
		{
			name: "missing list field",
			response: ucloudJSONResponse(http.StatusOK, "req-missing-list", map[string]any{
				"RetCode":    0,
				"TotalCount": 0,
			}),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, fake := ucloudListTestClient(tc.response)

			list, err := client.listDomains(context.Background())
			if err != nil {
				t.Fatalf("listDomains returned %v for an empty account", err)
			}
			if len(fake.Calls) != 1 {
				t.Fatalf("API calls = %d, want 1", len(fake.Calls))
			}
			if len(list.domainIDs) != 0 {
				t.Fatalf("empty account produced domains: %v", list.domainIDs)
			}
			if list.requestID == "" {
				t.Fatalf("empty account lost the request id")
			}
		})
	}
}

func TestUCloudClientListDomainsRejectsEmptyPageBeforeTotalCount(t *testing.T) {
	cases := []struct {
		name      string
		responses []*http.Response
		wantCalls int
	}{
		{
			name: "first page empty",
			responses: []*http.Response{
				ucloudDomainListResponse("req-empty", 5, nil),
			},
			wantCalls: 1,
		},
		{
			name: "later page empty",
			responses: []*http.Response{
				ucloudDomainListResponse("req-page-1", 3, []ucloudTestDomain{
					{domain: "a.example.com", id: "ucdn-a"},
				}),
				ucloudDomainListResponse("req-page-2", 3, nil),
			},
			wantCalls: 2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, fake := ucloudListTestClient(tc.responses...)

			list, err := client.listDomains(context.Background())
			if !errors.Is(err, errUCloudPaginationIncomplete) {
				t.Fatalf("error = %v, want errUCloudPaginationIncomplete", err)
			}
			if list != nil {
				t.Fatalf("listDomains returned a partial list on error")
			}
			if len(fake.Calls) != tc.wantCalls {
				t.Fatalf("API calls = %d, want %d", len(fake.Calls), tc.wantCalls)
			}
		})
	}
}

func TestUCloudClientListDomainsRejectsRepeatedPage(t *testing.T) {
	client, fake := ucloudListTestClient(
		ucloudDomainListResponse("req-page-1", 3, []ucloudTestDomain{
			{domain: "a.example.com", id: "ucdn-a"},
			{domain: "b.example.com", id: "ucdn-b"},
		}),
		ucloudDomainListResponse("req-page-2", 3, []ucloudTestDomain{
			{domain: "a.example.com", id: "ucdn-a"},
			{domain: "b.example.com", id: "ucdn-b"},
		}),
	)

	list, err := client.listDomains(context.Background())
	if !errors.Is(err, errUCloudPaginationRepeat) {
		t.Fatalf("error = %v, want errUCloudPaginationRepeat", err)
	}
	if list != nil {
		t.Fatalf("listDomains returned a partial list on a repeated page")
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
}

func TestUCloudClientListDomainsRejectsInconsistentTotalCount(t *testing.T) {
	cases := []struct {
		name      string
		responses []*http.Response
		wantCalls int
	}{
		{
			name: "negative total",
			responses: []*http.Response{
				ucloudDomainListResponse("req-negative", -1, nil),
			},
			wantCalls: 1,
		},
		{
			name: "zero total with domains",
			responses: []*http.Response{
				ucloudDomainListResponse("req-zero", 0, []ucloudTestDomain{
					{domain: "a.example.com", id: "ucdn-a"},
				}),
			},
			wantCalls: 1,
		},
		{
			name: "more domains than total",
			responses: []*http.Response{
				ucloudDomainListResponse("req-more", 1, []ucloudTestDomain{
					{domain: "a.example.com", id: "ucdn-a"},
					{domain: "b.example.com", id: "ucdn-b"},
				}),
			},
			wantCalls: 1,
		},
		{
			name: "total changes between pages",
			responses: []*http.Response{
				ucloudDomainListResponse("req-page-1", 3, []ucloudTestDomain{
					{domain: "a.example.com", id: "ucdn-a"},
				}),
				ucloudDomainListResponse("req-page-2", 4, []ucloudTestDomain{
					{domain: "b.example.com", id: "ucdn-b"},
				}),
			},
			wantCalls: 2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, fake := ucloudListTestClient(tc.responses...)

			list, err := client.listDomains(context.Background())
			if !errors.Is(err, errUCloudTotalCountInvalid) {
				t.Fatalf("error = %v, want errUCloudTotalCountInvalid", err)
			}
			if list != nil {
				t.Fatalf("listDomains returned a list for an inconsistent total")
			}
			if len(fake.Calls) != tc.wantCalls {
				t.Fatalf("API calls = %d, want %d", len(fake.Calls), tc.wantCalls)
			}
		})
	}
}

func TestUCloudClientListDomainsPaginationLimitUsesClientCap(t *testing.T) {
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		ucloudDomainListResponse("req-page-1", 5, []ucloudTestDomain{
			{domain: "a.example.com", id: "ucdn-a"},
			{domain: "b.example.com", id: "ucdn-b"},
		}),
		ucloudDomainListResponse("req-page-2", 5, []ucloudTestDomain{
			{domain: "c.example.com", id: "ucdn-c"},
			{domain: "d.example.com", id: "ucdn-d"},
		}),
	}}
	client := newUCloudClient(ucloudTestPublicKey, ucloudTestPrivateKey, "", fake)
	client.maxPages = 2

	list, err := client.listDomains(context.Background())
	if !errors.Is(err, errUCloudPaginationLimit) {
		t.Fatalf("error = %v, want errUCloudPaginationLimit", err)
	}
	if list != nil {
		t.Fatalf("listDomains returned a partial list at the page cap")
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want the 2-page test cap", len(fake.Calls))
	}
}

func TestUCloudClientDefaultPaginationCapStaysProductionValue(t *testing.T) {
	client := newUCloudClient(ucloudTestPublicKey, ucloudTestPrivateKey, "", &providertest.FakeCDN{})
	if ucloudDomainMaxPagesDefault != 1000 {
		t.Fatalf("default pagination cap constant = %d, want 1000", ucloudDomainMaxPagesDefault)
	}
	if client.maxPages != ucloudDomainMaxPagesDefault {
		t.Fatalf("default maxPages = %d, want %d", client.maxPages, ucloudDomainMaxPagesDefault)
	}
}

func TestUCloudClientListDomainsHonorsCanceledContext(t *testing.T) {
	client, fake := ucloudListTestClient()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	list, err := client.listDomains(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if list != nil {
		t.Fatalf("listDomains returned a list for a canceled context")
	}
	if len(fake.Calls) != 0 {
		t.Fatalf("the fake transport received %d requests for a canceled context", len(fake.Calls))
	}
}
