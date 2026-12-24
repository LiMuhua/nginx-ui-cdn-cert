package cloudflare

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

func cloudflareWildcardValues(domain string) map[string]string {
	values := cloudflareValues()
	values[target.FieldCDNDomain] = domain
	return values
}

func cloudflareDNSRecordsResponse(records []map[string]any, totalPages int, ray string) *http.Response {
	return cloudflareEnvelopeResponse(http.StatusOK, true, records, totalPages, nil, ray)
}

func cloudflareDNSRecordJSON(name, recordType string, proxied bool) map[string]any {
	return map[string]any{
		"name":    name,
		"type":    recordType,
		"proxied": proxied,
	}
}

func cloudflareRawResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func cloudflareEqualStrings(got, want []string) bool {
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

func TestCloudflareConfigAcceptsWildcardsAndNormalizesEntries(t *testing.T) {
	values := cloudflareWildcardValues("*.Example.COM., *.example.com, CDN.example.com.")
	cfg := mustCloudflareConfig(t, values)
	want := []string{"*.example.com", "cdn.example.com"}
	if !cloudflareEqualStrings(cfg.CDNDomains, want) {
		t.Fatalf("CDNDomains = %v, want %v", cfg.CDNDomains, want)
	}
	if cfg.expansion.Active() {
		t.Fatalf("parsed config reports an active wildcard expansion")
	}
}

func TestCloudflareConfigRejectsMalformedWildcards(t *testing.T) {
	for _, domain := range []string{"*", "a*.example.com", "*.*.example.com", "*.com"} {
		t.Run(domain, func(t *testing.T) {
			values := cloudflareWildcardValues(domain)
			_, err := parseCloudflareConfig(values)
			providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
			if !strings.Contains(err.Error(), "wildcard CDN domain") {
				t.Fatalf("error does not describe a malformed wildcard: %v", err)
			}
		})
	}
}

func TestCloudflareExpandConfigWithoutWildcardDoesNotListDNSRecords(t *testing.T) {
	values := cloudflareWildcardValues("a.example.com,b.example.com")
	fake := &providertest.FakeJSONCDN{}
	p := withFakeJSON(fake)
	cfg := mustCloudflareConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 0 {
		t.Fatalf("ExpandConfig made %d API calls for a config without wildcards", len(fake.Calls))
	}
	got, ok := expanded.(cloudflareConfig)
	if !ok {
		t.Fatalf("expanded config type = %T, want cloudflareConfig", expanded)
	}
	if got.APIToken != cfg.APIToken || got.ZoneID != cfg.ZoneID {
		t.Fatalf("expanded config did not preserve the original token and zone")
	}
	want := []string{"a.example.com", "b.example.com"}
	if !cloudflareEqualStrings(got.CDNDomains, want) {
		t.Fatalf("CDNDomains = %v, want %v", got.CDNDomains, want)
	}
	if got.expansion.Active() {
		t.Fatalf("exact-only expansion reports active")
	}
	if got.client != nil {
		t.Fatalf("exact-only expansion cached an HTTP client")
	}
}

func TestCloudflareExpandConfigWildcardListsProxiedDNSRecords(t *testing.T) {
	values := cloudflareWildcardValues("*.Example.COM.")
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareDNSRecordsResponse([]map[string]any{
			cloudflareDNSRecordJSON("B.Example.COM.", "A", true),
			cloudflareDNSRecordJSON("A.EXAMPLE.COM.", "CNAME", true),
			cloudflareDNSRecordJSON("aaaa.example.com", "AAAA", true),
			cloudflareDNSRecordJSON("dns-only.example.com", "A", false),
			cloudflareDNSRecordJSON("mx.example.com", "MX", true),
			cloudflareDNSRecordJSON("txt.example.com", "TXT", false),
			cloudflareDNSRecordJSON("other.org", "CNAME", true),
			cloudflareDNSRecordJSON("b.example.com", "A", true),
		}, 1, "ray-list"),
	}}
	p := withFakeJSON(fake)
	cfg := mustCloudflareConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want one DNS list call", len(fake.Calls))
	}
	call := fake.Calls[0]
	if call.Method != http.MethodGet {
		t.Fatalf("method = %q, want GET", call.Method)
	}
	if call.URL.Path != "/client/v4/zones/"+cloudflareTestZoneID+"/dns_records" {
		t.Fatalf("path = %q", call.URL.Path)
	}
	if call.Host != cloudflareEndpointHost {
		t.Fatalf("Host = %q", call.Host)
	}
	if got := call.Header.Get("Authorization"); got != "Bearer "+cloudflareTestToken {
		t.Fatalf("Authorization is not a bearer token")
	}
	query := call.URL.Query()
	if query.Get("proxied") != "true" || query.Get("page") != "1" || query.Get("per_page") != "100" {
		t.Fatalf("DNS list query is not proxied=true&page=1&per_page=100: %s", call.URL.RawQuery)
	}

	got := expanded.(cloudflareConfig)
	want := []string{"a.example.com", "aaaa.example.com", "b.example.com"}
	if !cloudflareEqualStrings(got.CDNDomains, want) {
		t.Fatalf("expanded domains = %v, want %v", got.CDNDomains, want)
	}
	if !got.expansion.Active() {
		t.Fatalf("expansion is not active after wildcard expansion")
	}
	if got.client == nil {
		t.Fatalf("expansion did not cache the HTTP client")
	}
}

func TestCloudflareExpandConfigPaginatesProxiedDNSRecords(t *testing.T) {
	values := cloudflareWildcardValues("*.example.com")
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareDNSRecordsResponse([]map[string]any{
			cloudflareDNSRecordJSON("d.example.com", "A", true),
			cloudflareDNSRecordJSON("b.example.com", "A", true),
		}, 3, "ray-page-1"),
		cloudflareDNSRecordsResponse([]map[string]any{
			cloudflareDNSRecordJSON("c.example.com", "AAAA", true),
			cloudflareDNSRecordJSON("a.example.com", "CNAME", true),
		}, 3, "ray-page-2"),
		cloudflareDNSRecordsResponse([]map[string]any{
			cloudflareDNSRecordJSON("e.example.com", "A", true),
		}, 3, "ray-page-3"),
	}}
	p := withFakeJSON(fake)
	cfg := mustCloudflareConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 3 {
		t.Fatalf("API calls = %d, want 3 pages", len(fake.Calls))
	}
	for i, call := range fake.Calls {
		if call.URL.Path != "/client/v4/zones/"+cloudflareTestZoneID+"/dns_records" {
			t.Fatalf("call %d path = %q", i+1, call.URL.Path)
		}
		query := call.URL.Query()
		if query.Get("proxied") != "true" {
			t.Fatalf("call %d did not explicitly request proxied=true", i+1)
		}
		if query.Get("page") != fmt.Sprintf("%d", i+1) {
			t.Fatalf("call %d page = %q, want %d", i+1, query.Get("page"), i+1)
		}
		if query.Get("per_page") != "100" {
			t.Fatalf("call %d per_page = %q, want 100", i+1, query.Get("per_page"))
		}
	}
	got := expanded.(cloudflareConfig)
	want := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com"}
	if !cloudflareEqualStrings(got.CDNDomains, want) {
		t.Fatalf("expanded domains = %v, want %v", got.CDNDomains, want)
	}
}

func TestCloudflareExpandConfigRejectsEmptyDNSPageBeforeTotalPages(t *testing.T) {
	values := cloudflareWildcardValues("*.example.com")
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareDNSRecordsResponse([]map[string]any{
			cloudflareDNSRecordJSON("a.example.com", "A", true),
		}, 3, "ray-page-1"),
		cloudflareDNSRecordsResponse([]map[string]any{}, 3, "ray-page-2"),
		cloudflareDNSRecordsResponse([]map[string]any{
			cloudflareDNSRecordJSON("c.example.com", "A", true),
		}, 3, "ray-page-3"),
	}}
	p := withFakeJSON(fake)
	cfg := mustCloudflareConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("incomplete DNS page error was wrapped as a DomainFailure")
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2 before the empty page", len(fake.Calls))
	}
	if !strings.Contains(rpcErr.Message, "incomplete") || !strings.Contains(rpcErr.Message, "ended before all pages") {
		t.Fatalf("incomplete DNS page error message is unclear: %s", rpcErr.Message)
	}
	providertest.AssertNoSecrets(t, rpcErr.Message,
		cloudflareTestToken, cloudflareTestZoneID, "example.com", "a.example.com", "c.example.com")
}

func TestCloudflareExpandConfigPaginatesWithoutTotalPagesUntilEmpty(t *testing.T) {
	values := cloudflareWildcardValues("*.example.com")
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareDNSRecordsResponse([]map[string]any{
			cloudflareDNSRecordJSON("a.example.com", "A", true),
		}, 0, "ray-page-1"),
		cloudflareDNSRecordsResponse([]map[string]any{
			cloudflareDNSRecordJSON("b.example.com", "A", true),
		}, 0, "ray-page-2"),
		cloudflareDNSRecordsResponse([]map[string]any{}, 0, "ray-page-3"),
	}}
	p := withFakeJSON(fake)
	cfg := mustCloudflareConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 3 {
		t.Fatalf("API calls = %d, want 3 before the empty page", len(fake.Calls))
	}
	got := expanded.(cloudflareConfig)
	want := []string{"a.example.com", "b.example.com"}
	if !cloudflareEqualStrings(got.CDNDomains, want) {
		t.Fatalf("expanded domains = %v, want %v", got.CDNDomains, want)
	}
}

func TestCloudflareClientListProxiedDNSRecordsAllowsEmptyLastPage(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareDNSRecordsResponse([]map[string]any{
			cloudflareDNSRecordJSON("a.example.com", "A", true),
		}, 2, "ray-page-1"),
		cloudflareDNSRecordsResponse([]map[string]any{}, 2, "ray-page-2"),
	}}
	client := newCloudflareClient(cloudflareTestToken, fake)

	list, err := client.listProxiedDNSRecords(context.Background(), cloudflareTestZoneID)
	if err != nil {
		t.Fatalf("listProxiedDNSRecords returned %v for an empty last page", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
	if !cloudflareEqualStrings(list.domains, []string{"a.example.com"}) {
		t.Fatalf("domains = %v, want [a.example.com]", list.domains)
	}
}

func TestCloudflareExpandConfigMixesWildcardsExactEntriesAndDedupes(t *testing.T) {
	values := cloudflareWildcardValues("*.wild.example.com, EXACT.EXAMPLE.COM., *.other.example.com")
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareDNSRecordsResponse([]map[string]any{
			cloudflareDNSRecordJSON("B.wild.example.com", "A", true),
			cloudflareDNSRecordJSON("a.wild.example.com", "AAAA", true),
			cloudflareDNSRecordJSON("a.deep.wild.example.com", "CNAME", true),
			cloudflareDNSRecordJSON("wild.example.com", "A", true),
			cloudflareDNSRecordJSON("EXACT.EXAMPLE.COM.", "A", true),
			cloudflareDNSRecordJSON("b1.other.example.com", "CNAME", true),
			cloudflareDNSRecordJSON("a1.other.example.com", "A", true),
			cloudflareDNSRecordJSON("a.wild.example.com", "A", true),
		}, 1, "ray-list"),
	}}
	p := withFakeJSON(fake)
	cfg := mustCloudflareConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want one DNS list call for all wildcards", len(fake.Calls))
	}
	got := expanded.(cloudflareConfig)
	want := []string{
		"a.wild.example.com",
		"b.wild.example.com",
		"exact.example.com",
		"a1.other.example.com",
		"b1.other.example.com",
	}
	if !cloudflareEqualStrings(got.CDNDomains, want) {
		t.Fatalf("expanded domains = %v, want %v", got.CDNDomains, want)
	}
}

func TestCloudflareExpandConfigDeduplicatesWildcardMatchesWithExactEntry(t *testing.T) {
	values := cloudflareWildcardValues("*.wild.example.com, B.wild.example.com")
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareDNSRecordsResponse([]map[string]any{
			cloudflareDNSRecordJSON("b.wild.example.com", "A", true),
			cloudflareDNSRecordJSON("a.wild.example.com", "A", true),
		}, 1, "ray-list"),
	}}
	p := withFakeJSON(fake)
	cfg := mustCloudflareConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	got := expanded.(cloudflareConfig)
	want := []string{"a.wild.example.com", "b.wild.example.com"}
	if !cloudflareEqualStrings(got.CDNDomains, want) {
		t.Fatalf("expanded domains = %v, want %v", got.CDNDomains, want)
	}
}

func TestCloudflareExpandConfigZeroMatchIsInvalidConfig(t *testing.T) {
	values := cloudflareWildcardValues("*.nomatch.example.com")
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareDNSRecordsResponse([]map[string]any{
			cloudflareDNSRecordJSON("*.nomatch.example.com", "A", true),
			cloudflareDNSRecordJSON("203.0.113.10", "A", true),
			cloudflareDNSRecordJSON("x.nomatch.example.com", "A", false),
			cloudflareDNSRecordJSON("other.example.com", "A", true),
		}, 1, "ray-list"),
	}}
	p := withFakeJSON(fake)
	cfg := mustCloudflareConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("zero-match error was wrapped as a DomainFailure")
	}
	for _, want := range []string{
		"wildcard entry 1 of 1",
		"proxied A, AAAA or CNAME DNS records in this Cloudflare zone",
		"add the DNS records",
		"enable proxy in Cloudflare first",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("zero-match error does not contain %q: %v", want, err)
		}
	}
	for _, leaked := range []string{
		"nomatch", "other.example.com", "203.0.113.10", values[target.FieldCDNDomain],
		cloudflareTestToken, cloudflareTestZoneID,
	} {
		if strings.Contains(err.Error(), leaked) {
			t.Fatalf("zero-match error leaked %q", leaked)
		}
	}
}

func TestCloudflareExpandConfigEnforcesExpandedLimit(t *testing.T) {
	values := cloudflareWildcardValues("*.many.example.com")
	records := make([]map[string]any, target.MaxCDNDomains+5)
	for i := range records {
		records[i] = cloudflareDNSRecordJSON(fmt.Sprintf("d%d.many.example.com", i), "A", true)
	}
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareDNSRecordsResponse(records, 1, "ray-list"),
	}}
	p := withFakeJSON(fake)
	cfg := mustCloudflareConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if !strings.Contains(err.Error(), fmt.Sprintf("produced %d CDN domains", len(records))) {
		t.Fatalf("expanded-limit error does not report the actual match count: %v", err)
	}
	if !strings.Contains(err.Error(), fmt.Sprintf("at most %d", target.MaxCDNDomains)) {
		t.Fatalf("expanded-limit error does not state the limit: %v", err)
	}
	for _, leaked := range []string{"many.example.com", cloudflareTestToken, cloudflareTestZoneID} {
		if strings.Contains(err.Error(), leaked) {
			t.Fatalf("expanded-limit error leaked %q", leaked)
		}
	}
}

func TestCloudflareExpandConfigCountsExactEntriesTowardLimit(t *testing.T) {
	exact := make([]string, target.MaxCDNDomains-1)
	for i := range exact {
		exact[i] = fmt.Sprintf("exact%d.example.com", i)
	}
	values := cloudflareWildcardValues(strings.Join(exact, ",") + ", *.many.example.com")
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareDNSRecordsResponse([]map[string]any{
			cloudflareDNSRecordJSON("d0.many.example.com", "A", true),
			cloudflareDNSRecordJSON("d1.many.example.com", "A", true),
		}, 1, "ray-list"),
	}}
	p := withFakeJSON(fake)
	cfg := mustCloudflareConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	providertest.AssertInvalidConfigError(t, err, target.FieldCDNDomain)
	if !strings.Contains(err.Error(), fmt.Sprintf("produced %d CDN domains", target.MaxCDNDomains+1)) {
		t.Fatalf("expanded-limit error does not count exact entries: %v", err)
	}
}

func TestCloudflareExpandConfigSkipsLiteralWildcardAndInvalidRemoteNames(t *testing.T) {
	values := cloudflareWildcardValues("*.example.com")
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareDNSRecordsResponse([]map[string]any{
			cloudflareDNSRecordJSON("*.example.com", "A", true),
			cloudflareDNSRecordJSON("*", "A", true),
			cloudflareDNSRecordJSON("a*b.example.com", "A", true),
			cloudflareDNSRecordJSON("203.0.113.10", "A", true),
			cloudflareDNSRecordJSON("bad_host.example.com", "A", true),
			cloudflareDNSRecordJSON("-bad.example.com", "A", true),
			cloudflareDNSRecordJSON("a..example.com", "A", true),
			cloudflareDNSRecordJSON("cdn.例子.example.com", "A", true),
			cloudflareDNSRecordJSON("GOOD.Example.COM.", "A", true),
			cloudflareDNSRecordJSON("good.example.com", "A", true),
		}, 1, "ray-list"),
	}}
	p := withFakeJSON(fake)
	cfg := mustCloudflareConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	got := expanded.(cloudflareConfig)
	if want := []string{"good.example.com"}; !cloudflareEqualStrings(got.CDNDomains, want) {
		t.Fatalf("expanded domains = %v, want %v", got.CDNDomains, want)
	}
}

func TestCloudflareExpandConfigListPermissionFailureIncludesHint(t *testing.T) {
	values := cloudflareWildcardValues("*.example.com")
	cases := []struct {
		name      string
		response  *http.Response
		wantField string
		wantHint  bool
	}{
		{
			name:      "forbidden",
			response:  cloudflareErrorResponse(http.StatusForbidden, nil, cloudflareRemoteMarker+" forbidden", "ray-error"),
			wantField: fieldAPIToken,
			wantHint:  true,
		},
		{
			name:      "invalid token",
			response:  cloudflareErrorResponse(http.StatusUnauthorized, []int{9109}, cloudflareRemoteMarker+" invalid token", "ray-error"),
			wantField: fieldAPIToken,
			wantHint:  true,
		},
		{
			name:      "token code on http 200",
			response:  cloudflareErrorResponse(http.StatusOK, []int{9109}, cloudflareRemoteMarker+" invalid token", "ray-error"),
			wantField: fieldAPIToken,
			wantHint:  true,
		},
		{
			name:      "zone route error",
			response:  cloudflareErrorResponse(http.StatusNotFound, []int{7003}, cloudflareRemoteMarker+" zone route", "ray-error"),
			wantField: fieldZoneID,
			wantHint:  false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{tc.response}}
			p := withFakeJSON(fake)
			cfg := mustCloudflareConfig(t, values)

			_, err := p.ExpandConfig(context.Background(), cfg)
			providertest.AssertInvalidConfigError(t, err, tc.wantField)
			var failure *provider.DomainFailure
			if errors.As(err, &failure) {
				t.Fatalf("list permission error was wrapped as a DomainFailure")
			}
			message := err.Error()
			if tc.wantHint {
				if !strings.Contains(message,
					"Expanding wildcard CDN domains also requires the Zone DNS Read permission.") {
					t.Fatalf("permission error lacks the Zone DNS Read hint: %s", message)
				}
			} else if strings.Contains(message, "Zone DNS Read") {
				t.Fatalf("zone error unexpectedly includes the DNS Read hint: %s", message)
			}
			for _, leaked := range []string{
				cloudflareRemoteMarker, cloudflareTestToken, cloudflareTestZoneID,
				"example.com", "wildcard entry",
			} {
				if strings.Contains(message, leaked) {
					t.Fatalf("list permission error leaked %q: %s", leaked, message)
				}
			}
		})
	}
}

func TestCloudflareExpandConfigListServerErrorIsInternalAndPlain(t *testing.T) {
	values := cloudflareWildcardValues("*.example.com")
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareErrorResponse(http.StatusInternalServerError, []int{1234}, cloudflareRemoteMarker+" internal", "ray-error"),
	}}
	p := withFakeJSON(fake)
	cfg := mustCloudflareConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("list server error was wrapped as a DomainFailure")
	}
	providertest.AssertNoSecrets(t, rpcErr.Message, cloudflareRemoteMarker, cloudflareTestToken,
		cloudflareTestZoneID, "example.com", "wildcard entry")
}

func TestCloudflareExpandConfigListTransportErrorIsInternalAndRedacted(t *testing.T) {
	values := cloudflareWildcardValues("*.example.com")
	fake := &providertest.FakeJSONCDN{ErrAt: map[int]error{
		1: errors.New("dial tcp for cdn.example.com with " + cloudflareTestToken + " failed"),
	}}
	p := withFakeJSON(fake)
	cfg := mustCloudflareConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	providertest.AssertNoSecrets(t, rpcErr.Message, "dial tcp", cloudflareTestToken,
		cloudflareTestZoneID, "example.com")
}

func TestCloudflareExpandConfigListMalformedResponseIsInternal(t *testing.T) {
	cases := []struct {
		name     string
		response *http.Response
	}{
		{name: "empty body", response: providertest.EmptyResponse(http.StatusOK)},
		{name: "malformed json", response: cloudflareRawResponse(http.StatusOK, `{"success":true,"result":[`)},
		{name: "missing result", response: cloudflareRawResponse(http.StatusOK, `{"success":true}`)},
		{name: "null result", response: cloudflareRawResponse(http.StatusOK, `{"success":true,"result":null}`)},
		{name: "non-array result", response: cloudflareRawResponse(http.StatusOK, `{"success":true,"result":"not-a-list"}`)},
		{name: "object result", response: cloudflareRawResponse(http.StatusOK, `{"success":true,"result":{"name":"a.example.com"}}`)},
		{name: "malformed record", response: cloudflareRawResponse(http.StatusOK, `{"success":true,"result":[{"name":123,"type":"A","proxied":true}]}`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			values := cloudflareWildcardValues("*.example.com")
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{tc.response}}
			p := withFakeJSON(fake)
			cfg := mustCloudflareConfig(t, values)

			_, err := p.ExpandConfig(context.Background(), cfg)
			rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
			var failure *provider.DomainFailure
			if errors.As(err, &failure) {
				t.Fatalf("malformed list response was wrapped as a DomainFailure")
			}
			if !strings.Contains(rpcErr.Message, "unreadable") {
				t.Fatalf("malformed list response error does not say unreadable: %s", rpcErr.Message)
			}
			providertest.AssertNoSecrets(t, rpcErr.Message, cloudflareTestToken,
				cloudflareTestZoneID, "example.com")
		})
	}
}

func TestCloudflareExpandConfigListOversizedResponseIsInternal(t *testing.T) {
	values := cloudflareWildcardValues("*.example.com")
	body := strings.Repeat("x", provider.MaxResponseBytes+1)
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareRawResponse(http.StatusOK, body),
	}}
	p := withFakeJSON(fake)
	cfg := mustCloudflareConfig(t, values)

	_, err := p.ExpandConfig(context.Background(), cfg)
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("oversized list response was wrapped as a DomainFailure")
	}
	if !strings.Contains(rpcErr.Message, "size limit") {
		t.Fatalf("oversized list response error does not mention the size limit: %s", rpcErr.Message)
	}
	providertest.AssertNoSecrets(t, rpcErr.Message, cloudflareTestToken,
		cloudflareTestZoneID, "example.com")
}

func TestCloudflareDNSRecordsFailureMapsListSentinels(t *testing.T) {
	cases := []struct {
		name    string
		err     error
		message string
	}{
		{name: "pagination limit", err: errCloudflareDNSRecordPaginationLimit, message: "pagination limit"},
		{name: "incomplete pagination", err: errCloudflareDNSRecordPaginationIncomplete, message: "incomplete"},
		{name: "response too large", err: provider.ErrResponseTooLarge, message: "size limit"},
		{name: "unreadable response", err: provider.ErrUnreadable, message: "unreadable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mapped := dnsRecordsFailure(tc.err, cloudflareTestToken)
			rpcErr := providertest.AssertRPCErrorCode(t, mapped, protocol.CodeInternalError)
			if !strings.Contains(rpcErr.Message, tc.message) {
				t.Fatalf("message does not describe the failure: %s", rpcErr.Message)
			}
			var failure *provider.DomainFailure
			if errors.As(mapped, &failure) {
				t.Fatalf("list sentinel was wrapped as a DomainFailure")
			}
			providertest.AssertNoSecrets(t, rpcErr.Message, cloudflareTestToken,
				cloudflareTestZoneID, "example.com")
		})
	}
	if dnsRecordsFailure(nil, "") != nil {
		t.Fatalf("dnsRecordsFailure(nil) returned a non-nil error")
	}
	if got := dnsRecordsFailure(provider.ErrDeployCanceled, ""); !errors.Is(got, provider.ErrDeployCanceled) {
		t.Fatalf("dnsRecordsFailure(ErrDeployCanceled) = %v, want ErrDeployCanceled", got)
	}
}

func TestCloudflareFailureMapsContextErrorsToDeployCanceled(t *testing.T) {
	cases := map[string]error{
		"deadline exceeded": context.DeadlineExceeded,
		"context canceled":  context.Canceled,
		"wrapped deadline":  fmt.Errorf("outer: %w", context.DeadlineExceeded),
		"wrapped cancel":    fmt.Errorf("outer: %w", context.Canceled),
	}
	for name, callErr := range cases {
		t.Run(name, func(t *testing.T) {
			if mapped := cloudflareFailure(callErr, cloudflareTestToken); mapped != provider.ErrDeployCanceled {
				t.Fatalf("cloudflareFailure(%v) = %v, want ErrDeployCanceled", callErr, mapped)
			}
			if mapped := dnsRecordsFailure(callErr, cloudflareTestToken); mapped != provider.ErrDeployCanceled {
				t.Fatalf("dnsRecordsFailure(%v) = %v, want ErrDeployCanceled", callErr, mapped)
			}
		})
	}
}

func TestCloudflareDryRunMapsPerCallDeadlineToDeployCanceled(t *testing.T) {
	fake := &providertest.FakeJSONCDN{ErrAt: map[int]error{
		1: fmt.Errorf("call failed: %w", context.DeadlineExceeded),
	}}
	p := withFakeJSON(fake)

	_, err := p.DryRun(context.Background(), mustCloudflareConfig(t, cloudflareValues()))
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

func TestCloudflareExpandConfigHonorsCanceledContext(t *testing.T) {
	values := cloudflareWildcardValues("*.example.com")
	fake := &providertest.FakeJSONCDN{}
	p := withFakeJSON(fake)
	cfg := mustCloudflareConfig(t, values)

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

func TestCloudflareExpandConfigCancelsMidList(t *testing.T) {
	values := cloudflareWildcardValues("*.example.com")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fake := &providertest.FakeJSONCDN{
		Responses: []*http.Response{
			cloudflareDNSRecordsResponse([]map[string]any{
				cloudflareDNSRecordJSON("a.example.com", "A", true),
			}, 2, "ray-page-1"),
			cloudflareDNSRecordsResponse([]map[string]any{
				cloudflareDNSRecordJSON("b.example.com", "A", true),
			}, 2, "ray-page-2"),
		},
		Hook: func(call int) {
			if call == 1 {
				cancel()
			}
		},
	}
	p := withFakeJSON(fake)
	cfg := mustCloudflareConfig(t, values)

	_, err := p.ExpandConfig(ctx, cfg)
	if !errors.Is(err, provider.ErrDeployCanceled) {
		t.Fatalf("error = %v, want ErrDeployCanceled", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1: pagination must stop after cancellation", len(fake.Calls))
	}
}

func TestCloudflareClientListProxiedDNSRecordsPaginationLimitUsesClientCap(t *testing.T) {
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareDNSRecordsResponse([]map[string]any{
			cloudflareDNSRecordJSON("a.example.com", "A", true),
		}, 3, "ray-page-1"),
		cloudflareDNSRecordsResponse([]map[string]any{
			cloudflareDNSRecordJSON("b.example.com", "A", true),
		}, 3, "ray-page-2"),
	}}
	client := newCloudflareClient(cloudflareTestToken, fake)
	client.maxPages = 2

	_, err := client.listProxiedDNSRecords(context.Background(), cloudflareTestZoneID)
	if !errors.Is(err, errCloudflareDNSRecordPaginationLimit) {
		t.Fatalf("error = %v, want the pagination-limit error", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want the 2-page test cap", len(fake.Calls))
	}
}

func TestCloudflareClientDefaultPaginationCapStaysProductionValue(t *testing.T) {
	client := newCloudflareClient(cloudflareTestToken, &providertest.FakeJSONCDN{})
	if client.maxPages != cloudflareDNSRecordMaxPagesDefault {
		t.Fatalf("default maxPages = %d, want %d", client.maxPages, cloudflareDNSRecordMaxPagesDefault)
	}
	if cloudflareDNSRecordMaxPagesDefault != 1000 {
		t.Fatalf("production DNS pagination cap = %d, want 1000", cloudflareDNSRecordMaxPagesDefault)
	}
}

func TestCloudflareClientListProxiedDNSRecordsCancelsMidPagination(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fake := &providertest.FakeJSONCDN{
		Responses: []*http.Response{
			cloudflareDNSRecordsResponse([]map[string]any{
				cloudflareDNSRecordJSON("a.example.com", "A", true),
			}, 2, "ray-page-1"),
			cloudflareDNSRecordsResponse([]map[string]any{
				cloudflareDNSRecordJSON("b.example.com", "A", true),
			}, 2, "ray-page-2"),
		},
		Hook: func(call int) {
			if call == 1 {
				cancel()
			}
		},
	}
	client := newCloudflareClient(cloudflareTestToken, fake)

	_, err := client.listProxiedDNSRecords(ctx, cloudflareTestZoneID)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1: pagination must stop after cancellation", len(fake.Calls))
	}
}

func TestCloudflareExpandConfigThenDryRunUsesExpandedDomainsAndReusesClient(t *testing.T) {
	values := cloudflareWildcardValues("*.example.com")
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareDNSRecordsResponse([]map[string]any{
			cloudflareDNSRecordJSON("b.example.com", "A", true),
			cloudflareDNSRecordJSON("a.example.com", "A", true),
		}, 1, "ray-dns"),
		cloudflareListResponse([]map[string]any{{
			"id":     "cert-1",
			"hosts":  []string{"a.example.com", "b.example.com"},
			"status": "active",
		}}, 0, "ray-dry"),
	}}
	created := 0
	p := &cloudflareProvider{newDoer: func() provider.HTTPDoer {
		created++
		return fake
	}}
	cfg := mustCloudflareConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	if created != 1 {
		t.Fatalf("created %d HTTP clients during ExpandConfig, want 1", created)
	}

	result, err := p.DryRun(context.Background(), expanded)
	if err != nil {
		t.Fatalf("DryRun returned %v", err)
	}
	if created != 1 {
		t.Fatalf("created %d HTTP clients for expansion and DryRun, want a single reused client", created)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want DNS list plus certificate list", len(fake.Calls))
	}
	if fake.Calls[0].URL.Path != "/client/v4/zones/"+cloudflareTestZoneID+"/dns_records" {
		t.Fatalf("first call path = %q, want DNS records", fake.Calls[0].URL.Path)
	}
	second := fake.Calls[1]
	if second.URL.Path != "/client/v4/zones/"+cloudflareTestZoneID+"/custom_certificates" {
		t.Fatalf("second call path = %q, want custom certificates", second.URL.Path)
	}
	if got := second.URL.Query().Get("page"); got != "1" {
		t.Fatalf("certificate list page = %q, want 1", got)
	}
	if got := second.URL.Query().Get("per_page"); got != "50" {
		t.Fatalf("certificate list per_page = %q, want 50", got)
	}
	for i, call := range fake.Calls {
		if strings.Contains(call.URL.String(), "*") || strings.Contains(string(call.Body), "*") {
			t.Fatalf("call %d sent the wildcard pattern", i+1)
		}
	}
	if result.RequestID != "ray-dry" || result.SSLStatus != "active" {
		t.Fatalf("dry run result = %+v", result)
	}
	providertest.AssertNoSecrets(t, result.RequestID+result.SSLStatus+result.DomainStatus,
		cloudflareTestToken, cloudflareTestZoneID, "*.example.com", "a.example.com", "b.example.com")
}

func TestCloudflareExpandConfigThenPushUsesExpandedDomainsAndReusesClient(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := cloudflareWildcardValues("*.example.com")
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareDNSRecordsResponse([]map[string]any{
			cloudflareDNSRecordJSON("b.example.com", "A", true),
			cloudflareDNSRecordJSON("a.example.com", "A", true),
		}, 1, "ray-dns"),
		cloudflareListResponse([]map[string]any{{
			"id":     "cert-1",
			"hosts":  []string{"a.example.com", "b.example.com"},
			"status": "active",
		}}, 0, "ray-list"),
		cloudflareMutationResponse("cert-1", "ray-patch"),
	}}
	created := 0
	p := &cloudflareProvider{newDoer: func() provider.HTTPDoer {
		created++
		return fake
	}}
	cfg := mustCloudflareConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	result, err := p.Push(context.Background(), expanded, cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if created != 1 {
		t.Fatalf("created %d HTTP clients for expansion and Push, want a single reused client", created)
	}
	if len(fake.Calls) != 3 {
		t.Fatalf("API calls = %d, want DNS list, certificate list and PATCH", len(fake.Calls))
	}
	if fake.Calls[0].URL.Path != "/client/v4/zones/"+cloudflareTestZoneID+"/dns_records" {
		t.Fatalf("first call path = %q, want DNS records", fake.Calls[0].URL.Path)
	}
	if fake.Calls[1].URL.Path != "/client/v4/zones/"+cloudflareTestZoneID+"/custom_certificates" {
		t.Fatalf("second call path = %q, want custom certificates", fake.Calls[1].URL.Path)
	}
	mutation := fake.Calls[2]
	if mutation.Method != http.MethodPatch || mutation.URL.Path != "/client/v4/zones/"+cloudflareTestZoneID+"/custom_certificates/cert-1" {
		t.Fatalf("mutation = %s %s, want PATCH /custom_certificates/cert-1", mutation.Method, mutation.URL.Path)
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(mutation.Body, &body); err != nil {
		t.Fatalf("PATCH body is not valid JSON: %v", err)
	}
	var certificate, privateKey, bundleMethod string
	if err := json.Unmarshal(body["certificate"], &certificate); err != nil {
		t.Fatalf("certificate field is not a string: %v", err)
	}
	if err := json.Unmarshal(body["private_key"], &privateKey); err != nil {
		t.Fatalf("private_key field is not a string: %v", err)
	}
	if err := json.Unmarshal(body["bundle_method"], &bundleMethod); err != nil {
		t.Fatalf("bundle_method field is not a string: %v", err)
	}
	if certificate != cert.CertPEM || privateKey != cert.KeyPEM || bundleMethod != "ubiquitous" {
		t.Fatalf("PATCH body does not carry the leaf certificate and key")
	}
	for i, call := range fake.Calls {
		if strings.Contains(call.URL.String(), "*") || strings.Contains(string(call.Body), "*") {
			t.Fatalf("call %d sent the wildcard pattern", i+1)
		}
	}
	if result.RequestID != "ray-patch" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
}

func TestCloudflareExpandConfigThenPushCreatesWhenExistingCertIsSubset(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com", "b.example.com"})
	values := cloudflareWildcardValues("*.example.com")
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		cloudflareDNSRecordsResponse([]map[string]any{
			cloudflareDNSRecordJSON("b.example.com", "A", true),
			cloudflareDNSRecordJSON("a.example.com", "A", true),
		}, 1, "ray-dns"),
		cloudflareListResponse([]map[string]any{{
			"id":     "cert-old",
			"hosts":  []string{"a.example.com"},
			"status": "active",
		}}, 0, "ray-list"),
		cloudflareMutationResponse("cert-new", "ray-post"),
	}}
	p := withFakeJSON(fake)
	cfg := mustCloudflareConfig(t, values)

	expanded, err := p.ExpandConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("ExpandConfig returned %v", err)
	}
	result, err := p.Push(context.Background(), expanded, cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 3 {
		t.Fatalf("API calls = %d, want DNS list, certificate list and POST", len(fake.Calls))
	}
	mutation := fake.Calls[2]
	if mutation.Method != http.MethodPost || mutation.URL.Path != "/client/v4/zones/"+cloudflareTestZoneID+"/custom_certificates" {
		t.Fatalf("mutation = %s %s, want POST /custom_certificates", mutation.Method, mutation.URL.Path)
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(mutation.Body, &body); err != nil {
		t.Fatalf("POST body is not valid JSON: %v", err)
	}
	var certType string
	if err := json.Unmarshal(body["type"], &certType); err != nil {
		t.Fatalf("type field is not a string: %v", err)
	}
	if certType != "sni_custom" {
		t.Fatalf("type = %q, want sni_custom", certType)
	}
	for i, call := range fake.Calls {
		if strings.Contains(call.URL.String(), "*") || strings.Contains(string(call.Body), "*") {
			t.Fatalf("call %d sent the wildcard pattern", i+1)
		}
	}
	if result.RequestID != "ray-post" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
}
