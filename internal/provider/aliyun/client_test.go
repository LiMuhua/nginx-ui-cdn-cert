package aliyun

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

// TestRPCSignatureMatchesOfficialVector checks the stdlib signer against a
// deterministic vector produced by the official SDK's
// openapiutil.GetRPCSignature (darabonba-openapi/v2 v2.2.6, POST,
// AccessKeySecret "testsecret"). The official SDK was used only to generate
// this constant and is not a test dependency.
func TestRPCSignatureMatchesOfficialVector(t *testing.T) {
	params := map[string]string{
		"Action":           "SetCdnDomainSSLCertificate",
		"Format":           "JSON",
		"Version":          "2018-05-10",
		"Timestamp":        "2026-12-09T02:03:04Z",
		"SignatureNonce":   "0123456789abcdef0123456789abcdef",
		"AccessKeyId":      "testid",
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureVersion": "1.0",
		"DomainName":       "cdn.example.com",
		"CertType":         "upload",
		"SSLProtocol":      "on",
		"SSLPub":           "-----BEGIN CERTIFICATE-----\nQUJD+/==\n-----END CERTIFICATE-----\n",
		"SSLPri":           "dummy-pem-body\n",
	}
	const want = "j1iliBptCyg+w8SEJcr/HkwcXSc="

	if got := rpcSignature(http.MethodPost, params, "testsecret"); got != want {
		t.Fatalf("signature mismatch\n got: %s\nwant: %s", got, want)
	}
}

func TestPercentEncodeRFC3986(t *testing.T) {
	cases := map[string]string{
		"a b":      "a%20b",
		"*":        "%2A",
		"~":        "~",
		"/":        "%2F",
		"+=":       "%2B%3D",
		"中文":       "%E4%B8%AD%E6%96%87",
		"A-z_0.9~": "A-z_0.9~",
	}
	for input, want := range cases {
		if got := percentEncode(input); got != want {
			t.Errorf("percentEncode(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestAliyunClientCallUsesFormBodyAndCommonParams(t *testing.T) {
	fake := &providertest.FakeCDN{}
	// A non-empty cert region must select the endpoint without becoming an
	// RPC action parameter.
	client := newAliyunClient("testid", "testsecret", regionInternational, fake)

	if _, err := client.setCdnDomainSSLCertificate(context.Background(),
		"cdn.example.com", "certificate-chain", "private-key"); err != nil {
		t.Fatalf("setCdnDomainSSLCertificate returned %v", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
	call := fake.Calls[0]
	if call.Method != http.MethodPost {
		t.Fatalf("method = %q, want POST", call.Method)
	}
	if call.URL.RawQuery != "" {
		t.Fatalf("request parameters were placed in the URL query")
	}
	if got := call.URL.Path; got != "/" {
		t.Fatalf("path = %q, want /", got)
	}
	if got := call.Header.Get("Content-Type"); got != "application/x-www-form-urlencoded" {
		t.Fatalf("Content-Type = %q", got)
	}
	for key, want := range map[string]string{
		"Action":           "SetCdnDomainSSLCertificate",
		"Version":          aliyunAPIVersion,
		"Format":           "JSON",
		"AccessKeyId":      "testid",
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureVersion": "1.0",
		"DomainName":       "cdn.example.com",
		"CertType":         "upload",
		"SSLProtocol":      "on",
		"SSLPub":           "certificate-chain",
		"SSLPri":           "private-key",
	} {
		if got := call.Form.Get(key); got != want {
			t.Fatalf("%s was not the expected parameter", key)
		}
	}
	for _, key := range []string{"SignatureNonce", "Timestamp", "Signature"} {
		if call.Form.Get(key) == "" {
			t.Fatalf("%s was missing", key)
		}
	}
	if _, ok := call.Form["CertRegion"]; ok {
		t.Fatalf("CertRegion must never be sent as an action parameter")
	}
	if _, ok := call.Form["CertName"]; ok {
		t.Fatalf("CertName must be omitted")
	}
	if call.URL.Host != endpointInternational {
		t.Fatalf("endpoint = %q, want the international endpoint selected by cert_region", call.URL.Host)
	}
	if !call.GetBodyNil {
		t.Fatalf("POST GetBody must be nil so net/http cannot replay the signed form")
	}
}

func TestAliyunClientCapsResponseBody(t *testing.T) {
	body := strings.Repeat("x", aliyunMaxResponseBytes+1)
	fake := &providertest.FakeCDN{Responses: []*http.Response{{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}}}
	client := newAliyunClient("testid", "testsecret", regionDefault, fake)

	_, err := client.setCdnDomainSSLCertificate(context.Background(),
		"cdn.example.com", "certificate-chain", "private-key")
	if !errors.Is(err, errAliyunResponseTooLarge) {
		t.Fatalf("error = %v, want the size-limit error", err)
	}
}

func TestAliyunClientRejectsUnreadableSuccessResponse(t *testing.T) {
	fake := &providertest.FakeCDN{Responses: []*http.Response{{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader("not-json")),
	}}}
	client := newAliyunClient("testid", "testsecret", regionDefault, fake)

	_, err := client.setCdnDomainSSLCertificate(context.Background(),
		"cdn.example.com", "certificate-chain", "private-key")
	if !errors.Is(err, errAliyunUnreadable) {
		t.Fatalf("error = %v, want the unreadable-response error", err)
	}
}

func TestAliyunClientParsesErrorEnvelopeWithoutRetainingMessage(t *testing.T) {
	const remoteMessage = "the remote message with cdn.example.com must not be retained"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		errorResponse(http.StatusNotFound, "InvalidDomain.NotFound", remoteMessage, "request-error"),
	}}
	client := newAliyunClient("testid", "testsecret", regionDefault, fake)

	_, err := client.setCdnDomainSSLCertificate(context.Background(),
		"cdn.example.com", "certificate-chain", "private-key")
	var apiErr *aliyunAPIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %T, want *aliyunAPIError", err)
	}
	if apiErr.Code != "InvalidDomain.NotFound" {
		t.Fatalf("Code = %q", apiErr.Code)
	}
	if apiErr.HTTPStatus != http.StatusNotFound {
		t.Fatalf("HTTPStatus = %d", apiErr.HTTPStatus)
	}
	if apiErr.RequestID != "request-error" {
		t.Fatalf("RequestID was not retained")
	}
	if strings.Contains(err.Error(), remoteMessage) || strings.Contains(err.Error(), "cdn.example.com") {
		t.Fatalf("API error text retained the remote message")
	}
}

func TestAliyunClientDoesNotCallTwiceOnError(t *testing.T) {
	fake := &providertest.FakeCDN{ErrAt: map[int]error{1: errors.New("transport failed")}}
	client := newAliyunClient("testid", "testsecret", regionDefault, fake)

	if _, err := client.setCdnDomainSSLCertificate(context.Background(),
		"cdn.example.com", "certificate-chain", "private-key"); err == nil {
		t.Fatalf("setCdnDomainSSLCertificate returned no error")
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1: the client must not retry", len(fake.Calls))
	}
}

func userDomainsResponse(requestID string, total int, names ...string) *http.Response {
	return userDomainsPageResponse(requestID, 0, total, names...)
}

func userDomainsPageResponse(requestID string, pageNumber, total int, names ...string) *http.Response {
	pageData := make([]map[string]any, 0, len(names))
	for _, name := range names {
		pageData = append(pageData, map[string]any{"DomainName": name})
	}
	return providertest.JSONResponse(http.StatusOK, map[string]any{
		"RequestId":  requestID,
		"PageNumber": pageNumber,
		"TotalCount": total,
		"Domains":    map[string]any{"PageData": pageData},
	})
}

func TestAliyunClientDescribeUserDomainsPaginates(t *testing.T) {
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		userDomainsPageResponse("request-page-1", 1, 3, "a.example.com", "b.example.com"),
		userDomainsPageResponse("request-page-2", 2, 3, "c.example.com"),
	}}
	client := newAliyunClient("testid", "testsecret", regionDefault, fake)

	list, err := client.describeUserDomains(context.Background())
	if err != nil {
		t.Fatalf("describeUserDomains returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
	if len(list.domains) != 3 || list.domains[0] != "a.example.com" ||
		list.domains[1] != "b.example.com" || list.domains[2] != "c.example.com" {
		t.Fatalf("collected domains were not the concatenated page data")
	}
	if list.requestID != "request-page-1" {
		t.Fatalf("request id was not retained")
	}
	for i, call := range fake.Calls {
		if call.Action != "DescribeUserDomains" {
			t.Fatalf("call %d action = %q", i+1, call.Action)
		}
		if call.Method != http.MethodPost || call.URL.RawQuery != "" || call.URL.Path != "/" {
			t.Fatalf("call %d was not a POST to the root path", i+1)
		}
		if got := call.Form.Get("PageNumber"); got != strconv.Itoa(i+1) {
			t.Fatalf("call %d PageNumber = %q", i+1, got)
		}
		if got := call.Form.Get("PageSize"); got != strconv.Itoa(aliyunUserDomainsPageSize) {
			t.Fatalf("call %d PageSize = %q, want %d", i+1, got, aliyunUserDomainsPageSize)
		}
		if values, ok := call.Form["CheckDomainShow"]; !ok || len(values) != 1 || values[0] != "false" {
			t.Fatalf("call %d CheckDomainShow = %v, want an explicit false", i+1, values)
		}
		if got := call.Form.Get("Version"); got != aliyunAPIVersion {
			t.Fatalf("call %d Version = %q", i+1, got)
		}
		if got := call.Form.Get("Format"); got != "JSON" {
			t.Fatalf("call %d Format = %q", i+1, got)
		}
		if _, ok := call.Form["DomainName"]; ok {
			t.Fatalf("call %d filtered by DomainName instead of listing the whole account", i+1)
		}
		if _, ok := call.Form["DomainSearchType"]; ok {
			t.Fatalf("call %d filtered by DomainSearchType instead of listing the whole account", i+1)
		}
	}
}

func TestAliyunClientDescribeUserDomainsStopsAtTotalCount(t *testing.T) {
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		userDomainsResponse("request-total", 2, "a.example.com", "b.example.com"),
		userDomainsResponse("request-extra", 2, "c.example.com"),
	}}
	client := newAliyunClient("testid", "testsecret", regionDefault, fake)

	list, err := client.describeUserDomains(context.Background())
	if err != nil {
		t.Fatalf("describeUserDomains returned %v", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1 after TotalCount was reached", len(fake.Calls))
	}
	if len(list.domains) != 2 {
		t.Fatalf("collected %d domains, want 2", len(list.domains))
	}
}

func TestAliyunClientDescribeUserDomainsRejectsEmptyPageBeforeTotalCount(t *testing.T) {
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		userDomainsResponse("request-empty", 10),
	}}
	client := newAliyunClient("testid", "testsecret", regionDefault, fake)

	_, err := client.describeUserDomains(context.Background())
	if !errors.Is(err, errAliyunPaginationIncomplete) {
		t.Fatalf("error = %v, want the incomplete-list error", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
}

func TestAliyunClientDescribeUserDomainsEmptyAccountSucceeds(t *testing.T) {
	cases := []struct {
		name     string
		response *http.Response
	}{
		{name: "empty page data", response: userDomainsResponse("request-empty", 0)},
		{name: "missing domains object", response: providertest.JSONResponse(http.StatusOK, map[string]any{
			"RequestId":  "request-empty",
			"TotalCount": 0,
		})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeCDN{Responses: []*http.Response{tc.response}}
			client := newAliyunClient("testid", "testsecret", regionDefault, fake)

			list, err := client.describeUserDomains(context.Background())
			if err != nil {
				t.Fatalf("describeUserDomains returned %v for an empty account", err)
			}
			if len(fake.Calls) != 1 {
				t.Fatalf("API calls = %d, want 1", len(fake.Calls))
			}
			if len(list.domains) != 0 {
				t.Fatalf("empty account produced domains")
			}
			if list.requestID != "request-empty" {
				t.Fatalf("request id was not retained")
			}
		})
	}
}

func TestAliyunClientDescribeUserDomainsRejectsDuplicatePage(t *testing.T) {
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		userDomainsPageResponse("request-page-1", 1, 3, "a.example.com", "b.example.com"),
		userDomainsPageResponse("request-page-2", 2, 3, "a.example.com", "b.example.com"),
	}}
	client := newAliyunClient("testid", "testsecret", regionDefault, fake)

	_, err := client.describeUserDomains(context.Background())
	if !errors.Is(err, errAliyunPaginationRepeat) {
		t.Fatalf("error = %v, want the repeated-page error", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
}

func TestAliyunClientDescribeUserDomainsRejectsPageNumberMismatch(t *testing.T) {
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		userDomainsPageResponse("request-page", 2, 3, "a.example.com", "b.example.com"),
	}}
	client := newAliyunClient("testid", "testsecret", regionDefault, fake)

	_, err := client.describeUserDomains(context.Background())
	if !errors.Is(err, errAliyunPageNumberMismatch) {
		t.Fatalf("error = %v, want the page-number mismatch error", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.Calls))
	}
}

func TestAliyunClientDescribeUserDomainsRejectsInconsistentTotalCount(t *testing.T) {
	cases := []struct {
		name     string
		response *http.Response
		wantErr  error
	}{
		{
			name:     "page data with zero total",
			response: userDomainsResponse("request-page", 0, "a.example.com"),
			wantErr:  errAliyunTotalCountInvalid,
		},
		{
			name: "missing domains with positive total",
			response: providertest.JSONResponse(http.StatusOK, map[string]any{
				"RequestId":  "request-page",
				"TotalCount": 1,
			}),
			wantErr: errAliyunUnreadable,
		},
		{
			name:     "empty page data with negative total",
			response: userDomainsResponse("request-page", -1),
			wantErr:  errAliyunTotalCountInvalid,
		},
		{
			name: "missing domains with negative total",
			response: providertest.JSONResponse(http.StatusOK, map[string]any{
				"RequestId":  "request-page",
				"TotalCount": -1,
			}),
			wantErr: errAliyunTotalCountInvalid,
		},
		{
			name:     "page data with negative total",
			response: userDomainsResponse("request-page", -1, "a.example.com"),
			wantErr:  errAliyunTotalCountInvalid,
		},
		{
			name:     "page contains more entries than total",
			response: userDomainsResponse("request-page", 1, "a.example.com", "b.example.com"),
			wantErr:  errAliyunTotalCountInvalid,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeCDN{Responses: []*http.Response{tc.response}}
			client := newAliyunClient("testid", "testsecret", regionDefault, fake)

			_, err := client.describeUserDomains(context.Background())
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestAliyunClientDescribeUserDomainsNormalizesAndDeduplicates(t *testing.T) {
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		userDomainsResponse("request-page", 1, "A.Example.COM.", "a.example.com.", "a.EXAMPLE.com", "a.example.com.."),
	}}
	client := newAliyunClient("testid", "testsecret", regionDefault, fake)

	list, err := client.describeUserDomains(context.Background())
	if err != nil {
		t.Fatalf("describeUserDomains returned %v", err)
	}
	if len(list.domains) != 1 || list.domains[0] != "a.example.com" {
		t.Fatalf("domains were not normalized and de-duplicated")
	}
}

func TestAliyunClientDescribeUserDomainsSkipsInvalidRemoteDomains(t *testing.T) {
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
			fake := &providertest.FakeCDN{Responses: []*http.Response{
				userDomainsResponse("request-page", 1, tc.domain),
			}}
			client := newAliyunClient("testid", "testsecret", regionDefault, fake)

			list, err := client.describeUserDomains(context.Background())
			if err != nil {
				t.Fatalf("describeUserDomains returned %v, want invalid entries skipped", err)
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

func TestAliyunClientDescribeUserDomainsCountsSkippedEntriesTowardPagination(t *testing.T) {
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		userDomainsPageResponse("request-page-1", 1, 4, "*.evil.example.com", "a.example.com"),
		userDomainsPageResponse("request-page-2", 2, 4, "203.0.113.10", "b.example.com"),
	}}
	client := newAliyunClient("testid", "testsecret", regionDefault, fake)

	list, err := client.describeUserDomains(context.Background())
	if err != nil {
		t.Fatalf("describeUserDomains returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
	if len(list.domains) != 2 || list.domains[0] != "a.example.com" || list.domains[1] != "b.example.com" {
		t.Fatalf("domains = %v, want [a.example.com b.example.com]", list.domains)
	}
}

func TestAliyunClientDescribeUserDomainsRepeatedInvalidPageIsDetected(t *testing.T) {
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		userDomainsPageResponse("request-page-1", 1, 3, "*.evil.example.com", "a.example.com"),
		userDomainsPageResponse("request-page-2", 2, 3, "*.evil.example.com", "a.example.com"),
	}}
	client := newAliyunClient("testid", "testsecret", regionDefault, fake)

	if _, err := client.describeUserDomains(context.Background()); !errors.Is(err, errAliyunPaginationRepeat) {
		t.Fatalf("error = %v, want the repeated-page error", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
}

func TestAliyunClientDescribeUserDomainsPaginationLimitUsesClientCap(t *testing.T) {
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		userDomainsPageResponse("request-page-1", 1, 5, "a.example.com", "b.example.com"),
		userDomainsPageResponse("request-page-2", 2, 5, "c.example.com", "d.example.com"),
	}}
	client := newAliyunClient("testid", "testsecret", regionDefault, fake)
	client.maxPages = 2

	_, err := client.describeUserDomains(context.Background())
	if !errors.Is(err, errAliyunPaginationLimit) {
		t.Fatalf("error = %v, want the pagination-limit error", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want the 2-page test cap", len(fake.Calls))
	}
}

func TestAliyunClientDefaultPaginationCapStaysProductionValue(t *testing.T) {
	fake := &providertest.FakeCDN{}
	client := newAliyunClient("testid", "testsecret", regionDefault, fake)
	if client.maxPages != aliyunUserDomainsMaxPagesDefault {
		t.Fatalf("default maxPages = %d, want %d", client.maxPages, aliyunUserDomainsMaxPagesDefault)
	}
}

func TestAliyunClientDescribeUserDomainsCancelsMidPagination(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fake := &providertest.FakeCDN{Responses: []*http.Response{
		userDomainsPageResponse("request-page-1", 1, 3, "a.example.com", "b.example.com"),
		userDomainsPageResponse("request-page-2", 2, 3, "c.example.com"),
		userDomainsResponse("request-page-3", 3, "d.example.com"),
	}}
	fake.Hook = func(call int) {
		if call == 1 {
			cancel()
		}
	}
	client := newAliyunClient("testid", "testsecret", regionDefault, fake)

	_, err := client.describeUserDomains(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if len(fake.Calls) != 1 {
		t.Fatalf("API calls = %d, want 1: pagination must stop after cancellation", len(fake.Calls))
	}
}

func TestAliyunClientDescribeUserDomainsRejectsEmptyOrMalformedResponses(t *testing.T) {
	cases := []struct {
		name     string
		response *http.Response
	}{
		{name: "empty body", response: providertest.EmptyResponse(http.StatusOK)},
		{name: "missing domains object", response: providertest.JSONResponse(http.StatusOK, map[string]any{
			"RequestId":  "request-empty",
			"TotalCount": 1,
		})},
		{name: "malformed json", response: &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader("not-json")),
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeCDN{Responses: []*http.Response{tc.response}}
			client := newAliyunClient("testid", "testsecret", regionDefault, fake)

			_, err := client.describeUserDomains(context.Background())
			if !errors.Is(err, errAliyunUnreadable) {
				t.Fatalf("error = %v, want the unreadable-response error", err)
			}
		})
	}
}

func TestAliyunClientDescribeUserDomainsParsesErrorEnvelopeWithoutRetainingMessage(t *testing.T) {
	const remoteMessage = "the remote message with a.example.com must not be retained"
	fake := &providertest.FakeCDN{Responses: []*http.Response{
		errorResponse(http.StatusForbidden, "Forbidden", remoteMessage, "request-error"),
	}}
	client := newAliyunClient("testid", "testsecret", regionDefault, fake)

	_, err := client.describeUserDomains(context.Background())
	var apiErr *aliyunAPIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %T, want *aliyunAPIError", err)
	}
	if apiErr.Code != "Forbidden" || apiErr.HTTPStatus != http.StatusForbidden {
		t.Fatalf("API error = %+v", apiErr)
	}
	if strings.Contains(err.Error(), remoteMessage) || strings.Contains(err.Error(), "a.example.com") {
		t.Fatalf("API error text retained the remote message")
	}
}

func TestAliyunClientDescribeUserDomainsCapsResponseAndDoesNotRetry(t *testing.T) {
	t.Run("response too large", func(t *testing.T) {
		body := strings.Repeat("x", aliyunMaxResponseBytes+1)
		fake := &providertest.FakeCDN{Responses: []*http.Response{{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}}}
		client := newAliyunClient("testid", "testsecret", regionDefault, fake)

		_, err := client.describeUserDomains(context.Background())
		if !errors.Is(err, errAliyunResponseTooLarge) {
			t.Fatalf("error = %v, want the size-limit error", err)
		}
	})

	t.Run("transport error", func(t *testing.T) {
		fake := &providertest.FakeCDN{ErrAt: map[int]error{1: errors.New("transport failed")}}
		client := newAliyunClient("testid", "testsecret", regionDefault, fake)

		if _, err := client.describeUserDomains(context.Background()); err == nil {
			t.Fatalf("describeUserDomains returned no error")
		}
		if len(fake.Calls) != 1 {
			t.Fatalf("API calls = %d, want 1: the client must not retry", len(fake.Calls))
		}
	})
}

func TestAliyunClientDescribeUserDomainsHonorsCanceledContext(t *testing.T) {
	fake := &providertest.FakeCDN{}
	client := newAliyunClient("test-id", "test-secret", regionDefault, fake)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := client.describeUserDomains(ctx); err == nil {
		t.Fatalf("describeUserDomains returned no error for a canceled context")
	}
	if len(fake.Calls) != 0 {
		t.Fatalf("the fake transport received %d requests for a canceled context", len(fake.Calls))
	}
}

func TestAliyunClientHonorsCanceledContext(t *testing.T) {
	fake := &providertest.FakeCDN{}
	client := newAliyunClient("test-id", "test-secret", regionDefault, fake)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := client.describeCdnDomainDetail(ctx, "cdn.example.com"); err == nil {
		t.Fatalf("describeCdnDomainDetail returned no error for a canceled context")
	}
	if _, err := client.setCdnDomainSSLCertificate(ctx, "cdn.example.com", "certificate", "private-key"); err == nil {
		t.Fatalf("setCdnDomainSSLCertificate returned no error for a canceled context")
	}
	if len(fake.Calls) != 0 {
		t.Fatalf("the fake transport received %d requests for a canceled context", len(fake.Calls))
	}
}

type aliyunErrReadCloser struct {
	err error
}

func (r aliyunErrReadCloser) Read([]byte) (int, error) { return 0, r.err }
func (aliyunErrReadCloser) Close() error               { return nil }

func TestAliyunClientCallPreservesContextReadErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "canceled", err: context.Canceled},
		{name: "deadline exceeded", err: context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeCDN{Responses: []*http.Response{{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       aliyunErrReadCloser{err: tc.err},
			}}}
			client := newAliyunClient("testid", "testsecret", regionDefault, fake)

			_, err := client.describeUserDomains(context.Background())
			if !errors.Is(err, tc.err) {
				t.Fatalf("error = %v, want %v unchanged", err, tc.err)
			}
			if mapped := aliyunFailure(err); mapped != provider.ErrDeployCanceled {
				t.Fatalf("aliyunFailure(%v) = %v, want ErrDeployCanceled", err, mapped)
			}
		})
	}

	t.Run("other read errors stay generic", func(t *testing.T) {
		fake := &providertest.FakeCDN{Responses: []*http.Response{{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       aliyunErrReadCloser{err: errors.New("read failed for a.example.com")},
		}}}
		client := newAliyunClient("testid", "testsecret", regionDefault, fake)

		_, err := client.describeUserDomains(context.Background())
		if err == nil || err.Error() != "Aliyun CDN response could not be read" {
			t.Fatalf("error = %v, want the generic read error", err)
		}
	})
}
