package main

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"
)

var (
	_ provider       = (*ucloudProvider)(nil)
	_ providerConfig = ucloudConfig{}
)

const (
	ucloudTestPublicKey  = "testid"
	ucloudTestPrivateKey = "testsecret"
)

func ucloudValues() map[string]string {
	return map[string]string{
		fieldUCloudPublicKey:  ucloudTestPublicKey,
		fieldUCloudPrivateKey: ucloudTestPrivateKey,
		fieldCDNDomain:        "cdn.example.com",
	}
}

func ucloudJSONResponse(status int, requestID string, value any) *http.Response {
	response := jsonResponse(status, value)
	if requestID != "" {
		response.Header.Set("X-Request-Id", requestID)
	}
	return response
}

type ucloudTestDomain struct {
	domain string
	id     string
}

func ucloudDomainListResponse(requestID string, total int, domains []ucloudTestDomain) *http.Response {
	list := []any{}
	for _, domain := range domains {
		list = append(list, map[string]any{
			"Domain":   domain.domain,
			"DomainId": domain.id,
		})
	}
	return ucloudJSONResponse(http.StatusOK, requestID, map[string]any{
		"RetCode":        0,
		"Action":         "GetUcdnDomainInfoListResponse",
		"TotalCount":     total,
		"DomainInfoList": list,
	})
}

func ucloudSuccessResponse(requestID string) *http.Response {
	return ucloudJSONResponse(http.StatusOK, requestID, map[string]any{"RetCode": 0})
}

func ucloudErrorResponse(httpStatus, retCode int, requestID, message string) *http.Response {
	return ucloudJSONResponse(httpStatus, requestID, map[string]any{
		"RetCode": retCode,
		"Action":  "ErrorResponse",
		"Message": message,
	})
}

// TestUCloudSignatureMatchesFixedVector pins the sorted name+value SHA1
// signing, including a space and a plus sign in a raw value; URL escaping must
// not enter the signature. The expected value is a hard-coded constant for
// Public Key "testid" and Private Key "testsecret".
func TestUCloudSignatureMatchesFixedVector(t *testing.T) {
	params := map[string]string{
		"Action":    "GetUcdnDomainInfoList",
		"Limit":     "100",
		"Offset":    "0",
		"ProjectId": "project one+two",
		"PublicKey": "testid",
	}
	const want = "c734de3ee3c268e236fb6dd3771c4e21a633289a"
	if got := ucloudSignature(params, ucloudTestPrivateKey); got != want {
		t.Fatalf("signature mismatch\n got: %s\nwant: %s", got, want)
	}
}

func assertUCloudFormSignature(t *testing.T, call apiCall) {
	t.Helper()
	params := map[string]string{}
	for name := range call.form {
		if name == "Signature" {
			continue
		}
		params[name] = call.form.Get(name)
	}
	if got, want := call.form.Get("Signature"), ucloudSignature(params, ucloudTestPrivateKey); got != want {
		t.Fatalf("Signature does not cover the raw form values")
	}
}

func TestUCloudDryRunPagesAndFindsDomains(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := ucloudValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com"
	fake := &fakeCDN{responses: []*http.Response{
		ucloudDomainListResponse("req-page1", 3, []ucloudTestDomain{
			{domain: "a.example.com", id: "ucdn-a"},
		}),
		ucloudDomainListResponse("req-page2", 3, []ucloudTestDomain{
			{domain: "b.example.com", id: "ucdn-b"},
			{domain: "other.example.com", id: "ucdn-other"},
		}),
	}}
	handler := handlerForProvider(&ucloudProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(ucloudTargetKind, values, cert, true))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 2 {
		t.Fatalf("API calls = %d, want 2 pages", len(fake.calls))
	}
	for i, call := range fake.calls {
		if call.method != http.MethodPost {
			t.Fatalf("page %d method = %q, want POST", i+1, call.method)
		}
		if call.url.Host != ucloudEndpointHost {
			t.Fatalf("page %d host = %q", i+1, call.url.Host)
		}
		if got := call.header.Get("Content-Type"); got != "application/x-www-form-urlencoded" {
			t.Fatalf("page %d Content-Type = %q", i+1, got)
		}
		if got := call.form.Get("Action"); got != "GetUcdnDomainInfoList" {
			t.Fatalf("page %d Action = %q", i+1, got)
		}
		if got := call.form.Get("PublicKey"); got != ucloudTestPublicKey {
			t.Fatalf("page %d PublicKey was not sent", i+1)
		}
		if got := call.form.Get("Limit"); got != "100" {
			t.Fatalf("page %d Limit = %q, want 100", i+1, got)
		}
		if got := call.form.Get("PageSize"); got != "100" {
			t.Fatalf("page %d PageSize = %q, want 100", i+1, got)
		}
		if got := call.form.Get("PageIndex"); got != strconv.Itoa(i+1) {
			t.Fatalf("page %d PageIndex = %q", i+1, got)
		}
	}
	if got := fake.calls[0].form.Get("Offset"); got != "0" {
		t.Fatalf("first Offset = %q, want 0", got)
	}
	if got := fake.calls[1].form.Get("Offset"); got != "100" {
		t.Fatalf("second Offset = %q, want 100", got)
	}
	if got := fake.calls[1].form.Get("PageIndex"); got != "2" {
		t.Fatalf("second PageIndex = %q, want 2", got)
	}
	for _, call := range fake.calls {
		assertUCloudFormSignature(t, call)
	}

	for _, want := range []string{"Dry run", "UCloud CDN", "req-page1", "2 CDN domains",
		"2 of 2 target domains found", "No changes were made",
		cert.leaf.NotAfter.UTC().Format("2006-01-02T15:04:05Z")} {
		if !strings.Contains(message, want) {
			t.Fatalf("dry run message does not contain the required token")
		}
	}
	assertNoSecrets(t, message,
		ucloudTestPublicKey, ucloudTestPrivateKey, values[fieldCDNDomain],
		"a.example.com", "b.example.com", "other.example.com",
		cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestUCloudMissingDomainIsEntryFailure(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := ucloudValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com"
	fake := &fakeCDN{responses: []*http.Response{
		ucloudDomainListResponse("req-list", 1, []ucloudTestDomain{
			{domain: "a.example.com", id: "ucdn-a"},
		}),
	}}
	handler := handlerForProvider(&ucloudProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(ucloudTargetKind, values, cert, true))
	assertInvalidConfigError(t, err, fieldCDNDomain)
	if !strings.Contains(err.Error(), "entry 2 of 2") {
		t.Fatalf("error does not identify the failing entry")
	}
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.calls))
	}
	assertNoSecrets(t, err.Error(),
		ucloudTestPublicKey, ucloudTestPrivateKey, values[fieldCDNDomain],
		"a.example.com", "b.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestUCloudPushUploadsOnceThenBindsEachDomain(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := ucloudValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com"
	values[fieldUCloudProjectID] = "project-1"
	fake := &fakeCDN{responses: []*http.Response{
		ucloudDomainListResponse("req-list", 2, []ucloudTestDomain{
			{domain: "a.example.com", id: "ucdn-a"},
			{domain: "b.example.com", id: "ucdn-b"},
		}),
		ucloudSuccessResponse("req-upload"),
		ucloudSuccessResponse("req-bind-a"),
		ucloudSuccessResponse("req-bind-b"),
	}}
	handler := handlerForProvider(&ucloudProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(ucloudTargetKind, values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 4 {
		t.Fatalf("API calls = %d, want 4 (list, one upload, two binds)", len(fake.calls))
	}

	chain := fullChainPEM(sdk.DeployCertificate{
		CertificatePEM: cert.certPEM,
		ChainPEM:       cert.chainPEM,
	})
	wantCertName := ucloudCertName(chain)

	upload := fake.calls[1]
	if got := upload.form.Get("Action"); got != "AddCertificate" {
		t.Fatalf("upload Action = %q", got)
	}
	if got := upload.form.Get("CertName"); got != wantCertName {
		t.Fatalf("CertName is not the deterministic full-chain hash name")
	}
	if got := upload.form.Get("UserCert"); got != chain {
		t.Fatalf("UserCert does not match the full chain PEM")
	}
	if got := upload.form.Get("PrivateKey"); got != cert.keyPEM {
		t.Fatalf("PrivateKey does not match the private key PEM")
	}
	if got := upload.form.Get("CaCert"); got != cert.chainPEM {
		t.Fatalf("CaCert does not match the chain PEM")
	}
	if got := upload.form.Get("ProjectId"); got != "project-1" {
		t.Fatalf("upload ProjectId = %q", got)
	}

	wantIDs := []string{"ucdn-a", "ucdn-b"}
	for i, id := range wantIDs {
		bind := fake.calls[i+2]
		if got := bind.form.Get("Action"); got != "UpdateUcdnDomainHttpsConfigV2" {
			t.Fatalf("bind %d Action = %q", i+1, got)
		}
		if got := bind.form.Get("DomainId"); got != id {
			t.Fatalf("bind %d DomainId = %q", i+1, got)
		}
		if got := bind.form.Get("CertName"); got != wantCertName {
			t.Fatalf("bind %d CertName does not match the uploaded certificate", i+1)
		}
		if got := bind.form.Get("CertType"); got != "ucdn" {
			t.Fatalf("bind %d CertType = %q", i+1, got)
		}
		if got := bind.form.Get("HttpsStatusCn"); got != "enable" {
			t.Fatalf("bind %d HttpsStatusCn = %q", i+1, got)
		}
		if got := bind.form.Get("HttpsStatusAbroad"); got != "enable" {
			t.Fatalf("bind %d HttpsStatusAbroad = %q", i+1, got)
		}
		if got := bind.form.Get("ProjectId"); got != "project-1" {
			t.Fatalf("bind %d ProjectId = %q", i+1, got)
		}
	}
	for _, call := range fake.calls {
		assertUCloudFormSignature(t, call)
	}

	if !strings.Contains(message, "2 CDN domains") {
		t.Fatalf("success message does not contain the domain count")
	}
	if strings.Contains(message, wantCertName) ||
		strings.Contains(message, "a.example.com") || strings.Contains(message, "b.example.com") ||
		strings.Contains(message, "ucdn-a") || strings.Contains(message, "ucdn-b") {
		t.Fatalf("success message leaked a remote identifier or domain")
	}
	assertNoSecrets(t, message,
		ucloudTestPublicKey, ucloudTestPrivateKey, "project-1", values[fieldCDNDomain],
		"a.example.com", "b.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestUCloudDuplicateCertificateNameContinuesToBind(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := ucloudValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com"
	fake := &fakeCDN{responses: []*http.Response{
		ucloudDomainListResponse("req-list", 2, []ucloudTestDomain{
			{domain: "a.example.com", id: "ucdn-a"},
			{domain: "b.example.com", id: "ucdn-b"},
		}),
		ucloudErrorResponse(http.StatusOK, 8030, "req-upload", "certificate name already exists"),
		ucloudSuccessResponse("req-bind-a"),
		ucloudSuccessResponse("req-bind-b"),
	}}
	handler := handlerForProvider(&ucloudProvider{newDoer: func() httpDoer { return fake }})

	message, err := handler.Push(context.Background(), deployRequestForKind(ucloudTargetKind, values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 4 {
		t.Fatalf("API calls = %d, want 4 and both binds after a duplicate-name upload error", len(fake.calls))
	}
	if !strings.Contains(message, "2 CDN domains") {
		t.Fatalf("success message does not contain the domain count")
	}
	assertNoSecrets(t, message,
		ucloudTestPublicKey, ucloudTestPrivateKey, values[fieldCDNDomain],
		"a.example.com", "b.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestUCloudMapsErrors(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com"})
	values := ucloudValues()
	values[fieldCDNDomain] = "a.example.com"

	cases := []struct {
		name      string
		status    int
		retCode   int
		message   string
		wantCode  int
		wantField string
		annotated bool
	}{
		{
			name:      "HTTP unauthorized",
			status:    http.StatusUnauthorized,
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldUCloudPublicKey,
		},
		{
			name:      "signature error",
			status:    http.StatusOK,
			retCode:   171,
			message:   "signature error",
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldUCloudPrivateKey,
		},
		{
			name:      "public key does not exist",
			status:    http.StatusOK,
			retCode:   172,
			message:   "user does not exist",
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldUCloudPublicKey,
		},
		{
			name:      "IAM permission",
			status:    http.StatusOK,
			retCode:   299,
			message:   "IAM permission check failed",
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldUCloudPublicKey,
		},
		{
			name:      "project does not exist",
			status:    http.StatusOK,
			retCode:   292,
			message:   "project does not exist",
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldUCloudProjectID,
		},
		{
			name:      "domain related",
			status:    http.StatusOK,
			retCode:   9001,
			message:   "domain not exist",
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldCDNDomain,
			annotated: true,
		},
		{
			name:     "certificate related",
			status:   http.StatusOK,
			retCode:  9002,
			message:  "certificate format invalid",
			wantCode: protocol.CodeInvalidParams,
		},
		{
			name:     "server error",
			status:   http.StatusInternalServerError,
			wantCode: protocol.CodeInternalError,
		},
		{
			name:     "unknown client error",
			status:   http.StatusBadRequest,
			retCode:  7777,
			message:  "remote-marker",
			wantCode: protocol.CodeInternalError,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeCDN{responses: []*http.Response{
				ucloudDomainListResponse("req-list", 1, []ucloudTestDomain{
					{domain: "a.example.com", id: "ucdn-a"},
				}),
			}}
			if tc.status == http.StatusInternalServerError && tc.message == "" {
				fake.responses = append(fake.responses, emptyResponse(tc.status))
			} else {
				fake.responses = append(fake.responses,
					ucloudErrorResponse(tc.status, tc.retCode, "req-error", tc.message))
			}
			handler := handlerForProvider(&ucloudProvider{newDoer: func() httpDoer { return fake }})

			_, err := handler.Push(context.Background(), deployRequestForKind(ucloudTargetKind, values, cert, false))
			if tc.wantCode == protocol.CodeInvalidConfig {
				assertInvalidConfigError(t, err, tc.wantField)
			} else {
				assertRPCErrorCode(t, err, tc.wantCode)
			}
			if strings.Contains(err.Error(), "entry ") != tc.annotated {
				t.Fatalf("domain entry annotation = %t, want %t", !tc.annotated, tc.annotated)
			}
			if tc.annotated && !strings.Contains(err.Error(), "entry 1 of 1") {
				t.Fatalf("error does not identify the failing entry")
			}
			if strings.Contains(err.Error(), "remote-marker") ||
				strings.Contains(err.Error(), values[fieldCDNDomain]) {
				t.Fatalf("error leaked remote text or the domain")
			}
			assertNoSecrets(t, err.Error(),
				ucloudTestPublicKey, ucloudTestPrivateKey, values[fieldCDNDomain],
				"a.example.com", cert.keyPEM, cert.certPEM, cert.chainPEM,
			)
		})
	}
}

func TestUCloudTransportErrorIsInternalAndRedacted(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := ucloudValues()
	fake := &fakeCDN{errAt: map[int]error{
		1: errors.New("dial tcp for cdn.example.com with " + ucloudTestPrivateKey + " failed"),
	}}
	handler := handlerForProvider(&ucloudProvider{newDoer: func() httpDoer { return fake }})

	_, err := handler.Push(context.Background(), deployRequestForKind(ucloudTargetKind, values, cert, true))
	assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if strings.Contains(err.Error(), "dial tcp") || strings.Contains(err.Error(), values[fieldCDNDomain]) {
		t.Fatalf("internal error leaked transport details")
	}
	assertNoSecrets(t, err.Error(),
		ucloudTestPublicKey, ucloudTestPrivateKey, values[fieldCDNDomain],
		cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestUCloudConfigValidation(t *testing.T) {
	cases := []struct {
		name   string
		values map[string]string
		field  string
	}{
		{
			name: "missing public key",
			values: map[string]string{
				fieldUCloudPrivateKey: ucloudTestPrivateKey,
				fieldCDNDomain:        "cdn.example.com",
			},
			field: fieldUCloudPublicKey,
		},
		{
			name: "missing private key",
			values: map[string]string{
				fieldUCloudPublicKey: ucloudTestPublicKey,
				fieldCDNDomain:       "cdn.example.com",
			},
			field: fieldUCloudPrivateKey,
		},
		{
			name: "missing domain",
			values: map[string]string{
				fieldUCloudPublicKey:  ucloudTestPublicKey,
				fieldUCloudPrivateKey: ucloudTestPrivateKey,
			},
			field: fieldCDNDomain,
		},
		{
			name: "invalid domain",
			values: map[string]string{
				fieldUCloudPublicKey:  ucloudTestPublicKey,
				fieldUCloudPrivateKey: ucloudTestPrivateKey,
				fieldCDNDomain:        "https://cdn.example.com",
			},
			field: fieldCDNDomain,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeCDN{}
			handler := handlerForProvider(&ucloudProvider{newDoer: func() httpDoer { return fake }})
			if err := handler.Validate(context.Background(), ucloudTargetKind, tc.values); err != nil {
				assertInvalidConfigError(t, err, tc.field)
			} else {
				t.Fatalf("Validate accepted invalid config")
			}
			if len(fake.calls) != 0 {
				t.Fatalf("Validate contacted the provider")
			}
		})
	}
}
