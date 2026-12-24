package tencent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/cdn-cert/internal/provider"
	"github.com/limuhua/cdn-cert/internal/providertest"
	"github.com/limuhua/cdn-cert/internal/target"
)

func tencentAssertNoJSONNull(t *testing.T, path string, value any) {
	t.Helper()
	switch typed := value.(type) {
	case nil:
		t.Fatalf("%s is JSON null", path)
	case map[string]any:
		for key, child := range typed {
			tencentAssertNoJSONNull(t, path+"."+key, child)
		}
	case []any:
		for i, child := range typed {
			tencentAssertNoJSONNull(t, fmt.Sprintf("%s[%d]", path, i), child)
		}
	}
}

func tencentDecodeJSONValue(t *testing.T, raw []byte) any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		t.Fatalf("decode JSON %s: %v", string(raw), err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		t.Fatalf("JSON has trailing data: %s", string(raw))
	}
	tencentAssertNoJSONNull(t, "$", value)
	return value
}

func tencentDecodeJSONObject(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	value := tencentDecodeJSONValue(t, raw)
	object, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("JSON is not an object: %s", string(raw))
	}
	return object
}

func tencentAssertKeys(t *testing.T, object map[string]any, want ...string) {
	t.Helper()
	got := make([]string, 0, len(object))
	for key := range object {
		got = append(got, key)
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("keys = %v, want %v", got, want)
	}
}

func tencentDecodeUpdateBody(t *testing.T, body []byte) (string, map[string]any) {
	t.Helper()
	root := tencentDecodeJSONObject(t, body)
	tencentAssertKeys(t, root, "Domain", "Https")
	domain, ok := root["Domain"].(string)
	if !ok {
		t.Fatalf("Domain is not a string")
	}
	https, ok := root["Https"].(map[string]any)
	if !ok {
		t.Fatalf("Https is not an object")
	}
	return domain, https
}

func tencentBuildHTTPS(t *testing.T, raw, advance, chain, privateKey string) map[string]any {
	t.Helper()
	update, err := tencentHTTPSForUpdate(json.RawMessage(raw), json.RawMessage(advance), chain, privateKey)
	if err != nil {
		t.Fatalf("tencentHTTPSForUpdate(%s, advance=%s) returned %v", raw, advance, err)
	}
	encoded, err := json.Marshal(update)
	if err != nil {
		t.Fatalf("marshal update: %v", err)
	}
	return tencentDecodeJSONObject(t, encoded)
}

func tencentExpectedHTTPS(extra map[string]any) map[string]any {
	want := map[string]any{
		"Switch": "on",
		"CertInfo": map[string]any{
			"Certificate": "new-chain",
			"PrivateKey":  "new-key",
		},
	}
	for key, value := range extra {
		want[key] = value
	}
	return want
}

func tencentAssertHTTPSMap(t *testing.T, got, want map[string]any) {
	t.Helper()
	if reflect.DeepEqual(got, want) {
		return
	}
	gotEncoded, _ := json.Marshal(got)
	wantEncoded, _ := json.Marshal(want)
	t.Fatalf("Https = %s, want %s", gotEncoded, wantEncoded)
}

func tencentFullChain(cert providertest.Cert) string {
	chain := cert.CertPEM
	if !strings.HasSuffix(chain, "\n") {
		chain += "\n"
	}
	chain += cert.ChainPEM
	if !strings.HasSuffix(chain, "\n") {
		chain += "\n"
	}
	return chain
}

func tencentFixtureResponse(t *testing.T, name string) *http.Response {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return tencentRawResponse(t, string(raw))
}

func tencentRawResponse(t *testing.T, body string) *http.Response {
	t.Helper()
	if !json.Valid([]byte(body)) {
		t.Fatalf("fixture is not valid JSON: %s", body)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func tencentAssertMinimalHTTPS(t *testing.T, https map[string]any, cert providertest.Cert) {
	t.Helper()
	tencentAssertKeys(t, https, "Switch", "CertInfo")
	if https["Switch"] != "on" {
		t.Fatalf("Switch = %v, want on", https["Switch"])
	}
	certInfo, ok := https["CertInfo"].(map[string]any)
	if !ok {
		t.Fatalf("CertInfo is not an object")
	}
	tencentAssertKeys(t, certInfo, "Certificate", "PrivateKey")
	if certInfo["Certificate"] != tencentFullChain(cert) {
		t.Fatalf("CertInfo.Certificate does not match the full chain")
	}
	if certInfo["PrivateKey"] != cert.KeyPEM {
		t.Fatalf("CertInfo.PrivateKey does not match the private key")
	}
}

func TestTencentPushRebuildsHTTPSFromResponseFixture(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentFixtureResponse(t, "describe_domains_config_response_shape.json"),
		tencentUpdateResponse(http.StatusOK, "req-update", ""),
	}}
	p := withFakeJSON(fake)

	result, err := p.Push(context.Background(), mustTencentConfig(t, values), cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
	if got := fake.Calls[0].Header.Get("X-TC-Action"); got != "DescribeDomainsConfig" {
		t.Fatalf("first action = %q", got)
	}
	if got := fake.Calls[1].Header.Get("X-TC-Action"); got != "UpdateDomainConfig" {
		t.Fatalf("second action = %q", got)
	}

	domain, https := tencentDecodeUpdateBody(t, fake.Calls[1].Body)
	if domain != "cdn.example.com" {
		t.Fatalf("Domain = %q", domain)
	}
	tencentAssertKeys(t, https, "Switch", "Http2", "Spdy", "OcspStapling", "VerifyClient", "TlsVersion", "Hsts", "CertInfo")
	if https["Switch"] != "on" {
		t.Fatalf("Switch = %v, want on", https["Switch"])
	}
	if https["Http2"] != "on" || https["Spdy"] != "off" || https["OcspStapling"] != "on" || https["VerifyClient"] != "off" {
		t.Fatalf("existing on/off attributes were not preserved: %v", https)
	}
	versions, ok := https["TlsVersion"].([]any)
	if !ok || len(versions) != 2 || versions[0] != "TLSv1.2" || versions[1] != "TLSv1.3" {
		t.Fatalf("TlsVersion = %v, want [TLSv1.2 TLSv1.3]", https["TlsVersion"])
	}
	hsts, ok := https["Hsts"].(map[string]any)
	if !ok {
		t.Fatalf("Hsts is not an object")
	}
	tencentAssertKeys(t, hsts, "Switch", "MaxAge", "IncludeSubDomains")
	if hsts["Switch"] != "on" || hsts["IncludeSubDomains"] != "on" {
		t.Fatalf("Hsts attributes were not preserved: %v", hsts)
	}
	maxAge, ok := hsts["MaxAge"].(json.Number)
	if !ok || maxAge.String() != "31536000" {
		t.Fatalf("Hsts.MaxAge = %v, want 31536000", hsts["MaxAge"])
	}
	certInfo, ok := https["CertInfo"].(map[string]any)
	if !ok {
		t.Fatalf("CertInfo is not an object")
	}
	tencentAssertKeys(t, certInfo, "Certificate", "PrivateKey")
	if certInfo["Certificate"] != tencentFullChain(cert) {
		t.Fatalf("CertInfo.Certificate does not match the full chain")
	}
	if certInfo["PrivateKey"] != cert.KeyPEM {
		t.Fatalf("CertInfo.PrivateKey does not match the private key")
	}

	body := string(fake.Calls[1].Body)
	for _, banned := range []string{
		"legacy-server-certificate", "UnknownFutureField", "SslStatus", "ServerCertificate",
		"ClientCertInfo", "CertId", "remote-marker", tencentTestSecretID, tencentTestSecretKey,
	} {
		if strings.Contains(body, banned) {
			t.Fatalf("UpdateDomainConfig request body leaked %q", banned)
		}
	}
	if result.RequestID != "req-update" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
	providertest.AssertNoSecrets(t, result.RequestID, tencentTestSecretID, tencentTestSecretKey,
		values[target.FieldCDNDomain], cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
}

func TestTencentPushDropsNestedNullsFromFixture(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentFixtureResponse(t, "describe_domains_config_nested_nulls.json"),
		tencentUpdateResponse(http.StatusOK, "req-update", ""),
	}}
	p := withFakeJSON(fake)

	result, err := p.Push(context.Background(), mustTencentConfig(t, values), cert.DeployCertificate())
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
	_, https := tencentDecodeUpdateBody(t, fake.Calls[1].Body)
	tencentAssertKeys(t, https, "Switch", "Http2", "VerifyClient", "CertInfo")
	if https["Switch"] != "on" || https["Http2"] != "on" || https["VerifyClient"] != "off" {
		t.Fatalf("valid attributes were not preserved: %v", https)
	}
	certInfo, ok := https["CertInfo"].(map[string]any)
	if !ok {
		t.Fatalf("CertInfo is not an object")
	}
	tencentAssertKeys(t, certInfo, "Certificate", "PrivateKey")
	if certInfo["Certificate"] != tencentFullChain(cert) || certInfo["PrivateKey"] != cert.KeyPEM {
		t.Fatalf("CertInfo was not rebuilt from the new certificate")
	}

	body := string(fake.Calls[1].Body)
	for _, banned := range []string{
		"old-certificate", "old-private-key", "old-cert-id", "old-cert-name", "remote-marker",
		"ClientCertInfo", "ExpireTime", "DeployTime", "SslStatus",
	} {
		if strings.Contains(body, banned) {
			t.Fatalf("UpdateDomainConfig request body leaked %q", banned)
		}
	}
	if result.RequestID != "req-update" {
		t.Fatalf("result.RequestID = %q", result.RequestID)
	}
}

func TestTencentPushHandlesEmptySourceHTTPS(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()
	cases := []struct {
		name     string
		response string
	}{
		{
			name:     "null https",
			response: `{"Response":{"RequestId":"req","Domains":[{"Domain":"cdn.example.com","Https":null}]}}`,
		},
		{
			name:     "missing https",
			response: `{"Response":{"RequestId":"req","Domains":[{"Domain":"cdn.example.com"}]}}`,
		},
		{
			name:     "empty object",
			response: `{"Response":{"RequestId":"req","Domains":[{"Domain":"cdn.example.com","Https":{}}]}}`,
		},
		{
			name:     "all null fields",
			response: `{"Response":{"RequestId":"req","Domains":[{"Domain":"cdn.example.com","Https":{"Switch":null,"Http2":null,"Spdy":null,"OcspStapling":null,"VerifyClient":null,"TlsVersion":null,"Hsts":null,"CertInfo":null,"ClientCertInfo":null,"SslStatus":null,"CertId":null}}]}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
				tencentRawResponse(t, tc.response),
				tencentUpdateResponse(http.StatusOK, "req-update", ""),
			}}
			p := withFakeJSON(fake)

			if _, err := p.Push(context.Background(), mustTencentConfig(t, values), cert.DeployCertificate()); err != nil {
				t.Fatalf("Push returned %v", err)
			}
			if len(fake.Calls) != 2 {
				t.Fatalf("API calls = %d, want 2", len(fake.Calls))
			}
			_, https := tencentDecodeUpdateBody(t, fake.Calls[1].Body)
			tencentAssertMinimalHTTPS(t, https, cert)
		})
	}
}

func TestTencentPushClientCertInfo(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()

	t.Run("verify client on keeps writable client certificate", func(t *testing.T) {
		response := `{"Response":{"RequestId":"req","Domains":[{"Domain":"cdn.example.com","Https":{"VerifyClient":"on","Switch":"on","ClientCertInfo":{"Certificate":"client-certificate","CertName":"client-cert-name","ExpireTime":"2026-01-01T00:00:00Z","DeployTime":"2025-01-01T00:00:00Z","Message":"remote-marker","From":"manual","PrivateKey":"client-old-private-key","UnknownFutureField":"x"}}}]}}`
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			tencentRawResponse(t, response),
			tencentUpdateResponse(http.StatusOK, "req-update", ""),
		}}
		p := withFakeJSON(fake)

		if _, err := p.Push(context.Background(), mustTencentConfig(t, values), cert.DeployCertificate()); err != nil {
			t.Fatalf("Push returned %v", err)
		}
		_, https := tencentDecodeUpdateBody(t, fake.Calls[1].Body)
		tencentAssertKeys(t, https, "Switch", "VerifyClient", "ClientCertInfo", "CertInfo")
		if https["VerifyClient"] != "on" {
			t.Fatalf("VerifyClient = %v, want on", https["VerifyClient"])
		}
		clientInfo, ok := https["ClientCertInfo"].(map[string]any)
		if !ok {
			t.Fatalf("ClientCertInfo is not an object")
		}
		tencentAssertKeys(t, clientInfo, "Certificate", "CertName")
		if clientInfo["Certificate"] != "client-certificate" || clientInfo["CertName"] != "client-cert-name" {
			t.Fatalf("ClientCertInfo = %v", clientInfo)
		}
		body := string(fake.Calls[1].Body)
		for _, banned := range []string{"client-old-private-key", "remote-marker", "ExpireTime", "DeployTime", "UnknownFutureField"} {
			if strings.Contains(body, banned) {
				t.Fatalf("UpdateDomainConfig request body leaked %q", banned)
			}
		}
	})

	t.Run("verify client on omits empty cert name", func(t *testing.T) {
		response := `{"Response":{"RequestId":"req","Domains":[{"Domain":"cdn.example.com","Https":{"VerifyClient":"on","ClientCertInfo":{"Certificate":"client-certificate","CertName":null}}}]}}`
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			tencentRawResponse(t, response),
			tencentUpdateResponse(http.StatusOK, "req-update", ""),
		}}
		p := withFakeJSON(fake)

		if _, err := p.Push(context.Background(), mustTencentConfig(t, values), cert.DeployCertificate()); err != nil {
			t.Fatalf("Push returned %v", err)
		}
		_, https := tencentDecodeUpdateBody(t, fake.Calls[1].Body)
		tencentAssertKeys(t, https, "Switch", "VerifyClient", "ClientCertInfo", "CertInfo")
		clientInfo, ok := https["ClientCertInfo"].(map[string]any)
		if !ok {
			t.Fatalf("ClientCertInfo is not an object")
		}
		tencentAssertKeys(t, clientInfo, "Certificate")
		if clientInfo["Certificate"] != "client-certificate" {
			t.Fatalf("ClientCertInfo = %v", clientInfo)
		}
	})

	t.Run("verify client off drops client certificate", func(t *testing.T) {
		response := `{"Response":{"RequestId":"req","Domains":[{"Domain":"cdn.example.com","Https":{"VerifyClient":"off","ClientCertInfo":{"Certificate":"client-certificate","CertName":"client-cert-name"}}}]}}`
		fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
			tencentRawResponse(t, response),
			tencentUpdateResponse(http.StatusOK, "req-update", ""),
		}}
		p := withFakeJSON(fake)

		if _, err := p.Push(context.Background(), mustTencentConfig(t, values), cert.DeployCertificate()); err != nil {
			t.Fatalf("Push returned %v", err)
		}
		_, https := tencentDecodeUpdateBody(t, fake.Calls[1].Body)
		tencentAssertKeys(t, https, "Switch", "VerifyClient", "CertInfo")
		if https["VerifyClient"] != "off" {
			t.Fatalf("VerifyClient = %v, want off", https["VerifyClient"])
		}
	})

	t.Run("verify client on without valid client certificate fails before update", func(t *testing.T) {
		cases := []struct {
			name     string
			response string
		}{
			{
				name:     "missing client cert info",
				response: `{"Response":{"RequestId":"req","Domains":[{"Domain":"cdn.example.com","Https":{"VerifyClient":"on"}}]}}`,
			},
			{
				name:     "null client cert info",
				response: `{"Response":{"RequestId":"req","Domains":[{"Domain":"cdn.example.com","Https":{"VerifyClient":"on","ClientCertInfo":null}}]}}`,
			},
			{
				name:     "nested null certificate",
				response: `{"Response":{"RequestId":"req","Domains":[{"Domain":"cdn.example.com","Https":{"VerifyClient":"on","ClientCertInfo":{"Certificate":null,"CertName":null,"ExpireTime":null}}}]}}`,
			},
			{
				name:     "empty certificate",
				response: `{"Response":{"RequestId":"req","Domains":[{"Domain":"cdn.example.com","Https":{"VerifyClient":"on","ClientCertInfo":{"Certificate":""}}}]}}`,
			},
			{
				name:     "non-string certificate",
				response: `{"Response":{"RequestId":"req","Domains":[{"Domain":"cdn.example.com","Https":{"VerifyClient":"on","ClientCertInfo":{"Certificate":123}}}]}}`,
			},
			{
				name:     "whitespace certificate",
				response: `{"Response":{"RequestId":"req","Domains":[{"Domain":"cdn.example.com","Https":{"VerifyClient":"on","ClientCertInfo":{"Certificate":"   "}}}]}}`,
			},
			{
				name:     "non-object client cert info",
				response: `{"Response":{"RequestId":"req","Domains":[{"Domain":"cdn.example.com","Https":{"VerifyClient":"on","ClientCertInfo":[]}}]}}`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
					tencentRawResponse(t, tc.response),
				}}
				p := withFakeJSON(fake)

				_, err := p.Push(context.Background(), mustTencentConfig(t, values), cert.DeployCertificate())
				rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
				if len(fake.Calls) != 1 {
					t.Fatalf("API calls = %d, want 1 and no UpdateDomainConfig", len(fake.Calls))
				}
				if !strings.Contains(rpcErr.Message, "HTTPS configuration that could not be updated") {
					t.Fatalf("error message = %q", rpcErr.Message)
				}
				if strings.Contains(rpcErr.Message, "remote-marker") || strings.Contains(rpcErr.Message, values[target.FieldCDNDomain]) {
					t.Fatalf("error leaked remote text or the domain")
				}
				providertest.AssertNoSecrets(t, rpcErr.Message, tencentTestSecretID, tencentTestSecretKey,
					values[target.FieldCDNDomain], cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
			})
		}
	})
}

func TestTencentPushAdvanceControlsTLSVersion(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()
	cases := []struct {
		name        string
		response    string
		wantVersion []string
	}{
		{
			name:     "advance off omits tls version",
			response: `{"Response":{"RequestId":"req","Domains":[{"Domain":"cdn.example.com","Advance":"off","Https":{"Switch":"on","TlsVersion":["TLSv1.2","TLSv1.3"]}}]}}`,
		},
		{
			name:        "advance on keeps normalized tls version",
			response:    `{"Response":{"RequestId":"req","Domains":[{"Domain":"cdn.example.com","Advance":"on","Https":{"Switch":"on","TlsVersion":["TLSv1.3","TLSv1.2","TLSv1.3"]}}]}}`,
			wantVersion: []string{"TLSv1.2", "TLSv1.3"},
		},
		{
			name:        "missing advance keeps tls version",
			response:    `{"Response":{"RequestId":"req","Domains":[{"Domain":"cdn.example.com","Https":{"Switch":"on","TlsVersion":["TLSv1","TLSv1.1"]}}]}}`,
			wantVersion: []string{"TLSv1", "TLSv1.1"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
				tencentRawResponse(t, tc.response),
				tencentUpdateResponse(http.StatusOK, "req-update", ""),
			}}
			p := withFakeJSON(fake)

			if _, err := p.Push(context.Background(), mustTencentConfig(t, values), cert.DeployCertificate()); err != nil {
				t.Fatalf("Push returned %v", err)
			}
			_, https := tencentDecodeUpdateBody(t, fake.Calls[1].Body)
			rawVersion, present := https["TlsVersion"]
			if len(tc.wantVersion) == 0 {
				if present {
					t.Fatalf("TlsVersion = %v, want omitted", rawVersion)
				}
				return
			}
			versions, ok := rawVersion.([]any)
			if !ok || len(versions) != len(tc.wantVersion) {
				t.Fatalf("TlsVersion = %v, want %v", rawVersion, tc.wantVersion)
			}
			for i, want := range tc.wantVersion {
				if versions[i] != want {
					t.Fatalf("TlsVersion = %v, want %v", versions, tc.wantVersion)
				}
			}
		})
	}
}

func TestTencentHTTPSMinimalSource(t *testing.T) {
	raws := map[string]string{
		"missing":  "",
		"null":     "null",
		"spaced":   "  null  ",
		"empty":    "{}",
		"all null": `{"Switch":null,"Http2":null,"Spdy":null,"OcspStapling":null,"VerifyClient":null,"TlsVersion":null,"Hsts":null,"CertInfo":null,"ClientCertInfo":null,"SslStatus":null,"CertId":null}`,
	}
	for name, raw := range raws {
		t.Run(name, func(t *testing.T) {
			got := tencentBuildHTTPS(t, raw, "", "new-chain", "new-key")
			tencentAssertHTTPSMap(t, got, tencentExpectedHTTPS(nil))
		})
	}
}

func TestTencentHTTPSOnOffFields(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want map[string]any
	}{
		{
			name: "valid values preserved",
			raw:  `{"Http2":"on","OcspStapling":"off","Spdy":"on","VerifyClient":"off"}`,
			want: map[string]any{"Http2": "on", "OcspStapling": "off", "Spdy": "on", "VerifyClient": "off"},
		},
		{
			name: "null values omitted",
			raw:  `{"Http2":null,"OcspStapling":null,"Spdy":null,"VerifyClient":null}`,
			want: map[string]any{},
		},
		{
			name: "wrong case omitted",
			raw:  `{"Http2":"ON","OcspStapling":"OFF","Spdy":"On","VerifyClient":"Off"}`,
			want: map[string]any{},
		},
		{
			name: "non-string omitted",
			raw:  `{"Http2":1,"OcspStapling":true,"Spdy":{},"VerifyClient":[]}`,
			want: map[string]any{},
		},
		{
			name: "other strings omitted",
			raw:  `{"Http2":"enabled","OcspStapling":"off ","Spdy":"","VerifyClient":"yes"}`,
			want: map[string]any{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tencentBuildHTTPS(t, tc.raw, "", "new-chain", "new-key")
			tencentAssertHTTPSMap(t, got, tencentExpectedHTTPS(tc.want))
		})
	}
}

func TestTencentHTTPSHsts(t *testing.T) {
	cases := []struct {
		name     string
		raw      string
		wantHsts string
	}{
		{name: "null omitted", raw: `{"Hsts":null}`},
		{name: "missing omitted", raw: `{}`},
		{name: "string omitted", raw: `{"Hsts":"on"}`},
		{name: "array omitted", raw: `{"Hsts":[]}`},
		{name: "number omitted", raw: `{"Hsts":123}`},
		{name: "switch null omits block", raw: `{"Hsts":{"Switch":null,"MaxAge":3600,"IncludeSubDomains":"on"}}`},
		{name: "switch missing omits block", raw: `{"Hsts":{"MaxAge":3600,"IncludeSubDomains":"on"}}`},
		{name: "switch invalid omits block", raw: `{"Hsts":{"Switch":"ON"}}`},
		{name: "switch on only", raw: `{"Hsts":{"Switch":"on"}}`, wantHsts: `{"Switch":"on"}`},
		{name: "switch off only", raw: `{"Hsts":{"Switch":"off"}}`, wantHsts: `{"Switch":"off"}`},
		{name: "max age null omitted", raw: `{"Hsts":{"Switch":"on","MaxAge":null}}`, wantHsts: `{"Switch":"on"}`},
		{name: "max age zero kept", raw: `{"Hsts":{"Switch":"on","MaxAge":0}}`, wantHsts: `{"Switch":"on","MaxAge":0}`},
		{name: "max age positive kept", raw: `{"Hsts":{"Switch":"on","MaxAge":31536000}}`, wantHsts: `{"Switch":"on","MaxAge":31536000}`},
		{name: "max age negative omitted", raw: `{"Hsts":{"Switch":"on","MaxAge":-1}}`, wantHsts: `{"Switch":"on"}`},
		{name: "max age fractional omitted", raw: `{"Hsts":{"Switch":"on","MaxAge":3600.5}}`, wantHsts: `{"Switch":"on"}`},
		{name: "max age exponent omitted", raw: `{"Hsts":{"Switch":"on","MaxAge":1e3}}`, wantHsts: `{"Switch":"on"}`},
		{name: "max age string omitted", raw: `{"Hsts":{"Switch":"on","MaxAge":"3600"}}`, wantHsts: `{"Switch":"on"}`},
		{name: "include null omitted", raw: `{"Hsts":{"Switch":"on","IncludeSubDomains":null}}`, wantHsts: `{"Switch":"on"}`},
		{name: "include invalid omitted", raw: `{"Hsts":{"Switch":"on","IncludeSubDomains":"yes"}}`, wantHsts: `{"Switch":"on"}`},
		{name: "include off kept", raw: `{"Hsts":{"Switch":"off","IncludeSubDomains":"off"}}`, wantHsts: `{"Switch":"off","IncludeSubDomains":"off"}`},
		{name: "unknown fields dropped", raw: `{"Hsts":{"Switch":"on","CertId":"hsts-cert-id","UnknownField":null,"MaxAge":0,"IncludeSubDomains":"on"}}`, wantHsts: `{"Switch":"on","MaxAge":0,"IncludeSubDomains":"on"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tencentBuildHTTPS(t, tc.raw, "", "new-chain", "new-key")
			extra := map[string]any{}
			if tc.wantHsts != "" {
				extra["Hsts"] = tencentDecodeJSONObject(t, []byte(tc.wantHsts))
			}
			tencentAssertHTTPSMap(t, got, tencentExpectedHTTPS(extra))
		})
	}
}

func TestTencentHTTPSTlsVersion(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		advance string
		want    string
	}{
		{name: "null omitted", raw: `{"TlsVersion":null}`},
		{name: "missing omitted", raw: `{}`},
		{name: "empty array omitted", raw: `{"TlsVersion":[]}`},
		{name: "single version kept", raw: `{"TlsVersion":["TLSv1.2"]}`, want: `["TLSv1.2"]`},
		{name: "full ascending kept", raw: `{"TlsVersion":["TLSv1","TLSv1.1","TLSv1.2","TLSv1.3"]}`, want: `["TLSv1","TLSv1.1","TLSv1.2","TLSv1.3"]`},
		{name: "contiguous subset kept", raw: `{"TlsVersion":["TLSv1.2","TLSv1.3"]}`, want: `["TLSv1.2","TLSv1.3"]`},
		{name: "unsorted normalized", raw: `{"TlsVersion":["TLSv1.3","TLSv1.2"]}`, want: `["TLSv1.2","TLSv1.3"]`},
		{name: "duplicates deduped", raw: `{"TlsVersion":["TLSv1.2","TLSv1.2","TLSv1.3"]}`, want: `["TLSv1.2","TLSv1.3"]`},
		{name: "non contiguous omitted", raw: `{"TlsVersion":["TLSv1","TLSv1.2"]}`},
		{name: "non contiguous three omitted", raw: `{"TlsVersion":["TLSv1","TLSv1.1","TLSv1.3"]}`},
		{name: "null element omitted", raw: `{"TlsVersion":["TLSv1.2",null]}`},
		{name: "non string element omitted", raw: `{"TlsVersion":["TLSv1.2",123]}`},
		{name: "unknown version omitted", raw: `{"TlsVersion":["TLSv1.2","SSLv3"]}`},
		{name: "future version omitted", raw: `{"TlsVersion":["TLSv1.4"]}`},
		{name: "string omitted", raw: `{"TlsVersion":"TLSv1.2"}`},
		{name: "object omitted", raw: `{"TlsVersion":{"Version":"TLSv1.2"}}`},
		{name: "null raw omitted", raw: `{"TlsVersion":null}`, advance: `"on"`},
		{name: "advance off omits valid", raw: `{"TlsVersion":["TLSv1.2","TLSv1.3"]}`, advance: `"off"`},
		{name: "advance on keeps and sorts", raw: `{"TlsVersion":["TLSv1.3","TLSv1.2"]}`, advance: `"on"`, want: `["TLSv1.2","TLSv1.3"]`},
		{name: "advance missing keeps", raw: `{"TlsVersion":["TLSv1","TLSv1.1"]}`, want: `["TLSv1","TLSv1.1"]`},
		{name: "advance null keeps", raw: `{"TlsVersion":["TLSv1.2"]}`, advance: `null`, want: `["TLSv1.2"]`},
		{name: "advance non-string keeps", raw: `{"TlsVersion":["TLSv1.2"]}`, advance: `123`, want: `["TLSv1.2"]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tencentBuildHTTPS(t, tc.raw, tc.advance, "new-chain", "new-key")
			extra := map[string]any{}
			if tc.want != "" {
				extra["TlsVersion"] = tencentDecodeJSONValue(t, []byte(tc.want))
			}
			tencentAssertHTTPSMap(t, got, tencentExpectedHTTPS(extra))
		})
	}
}

func TestTencentHTTPSClientCertInfo(t *testing.T) {
	cases := []struct {
		name       string
		raw        string
		wantVerify string
		wantClient string
	}{
		{
			name:       "verify off drops client cert",
			raw:        `{"VerifyClient":"off","ClientCertInfo":{"Certificate":"client-certificate","CertName":"client-cert-name"}}`,
			wantVerify: "off",
		},
		{
			name: "missing verify drops client cert",
			raw:  `{"ClientCertInfo":{"Certificate":"client-certificate","CertName":"client-cert-name"}}`,
		},
		{
			name:       "invalid verify drops client cert",
			raw:        `{"VerifyClient":"on ","ClientCertInfo":{"Certificate":"client-certificate"}}`,
			wantClient: "",
			wantVerify: "",
		},
		{
			name:       "verify on keeps only writable fields",
			raw:        `{"VerifyClient":"on","ClientCertInfo":{"Certificate":"client-certificate","CertName":"client-cert-name","ExpireTime":"2026-01-01T00:00:00Z","DeployTime":"2025-01-01T00:00:00Z","Message":"remote-marker","From":"manual","PrivateKey":"client-old-private-key","UnknownField":null}}`,
			wantVerify: "on",
			wantClient: `{"Certificate":"client-certificate","CertName":"client-cert-name"}`,
		},
		{
			name:       "verify on without cert name",
			raw:        `{"VerifyClient":"on","ClientCertInfo":{"Certificate":"client-certificate"}}`,
			wantVerify: "on",
			wantClient: `{"Certificate":"client-certificate"}`,
		},
		{
			name:       "cert name null omitted",
			raw:        `{"VerifyClient":"on","ClientCertInfo":{"Certificate":"client-certificate","CertName":null}}`,
			wantVerify: "on",
			wantClient: `{"Certificate":"client-certificate"}`,
		},
		{
			name:       "cert name empty omitted",
			raw:        `{"VerifyClient":"on","ClientCertInfo":{"Certificate":"client-certificate","CertName":""}}`,
			wantVerify: "on",
			wantClient: `{"Certificate":"client-certificate"}`,
		},
		{
			name:       "cert name non-string omitted",
			raw:        `{"VerifyClient":"on","ClientCertInfo":{"Certificate":"client-certificate","CertName":123}}`,
			wantVerify: "on",
			wantClient: `{"Certificate":"client-certificate"}`,
		},
		{
			name:       "cert name whitespace omitted",
			raw:        `{"VerifyClient":"on","ClientCertInfo":{"Certificate":"client-certificate","CertName":"   "}}`,
			wantVerify: "on",
			wantClient: `{"Certificate":"client-certificate"}`,
		},
		{
			name:       "non-blank values preserved verbatim",
			raw:        `{"VerifyClient":"on","ClientCertInfo":{"Certificate":" client-certificate ","CertName":" client-cert-name "}}`,
			wantVerify: "on",
			wantClient: `{"Certificate":" client-certificate ","CertName":" client-cert-name "}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tencentBuildHTTPS(t, tc.raw, "", "new-chain", "new-key")
			extra := map[string]any{}
			if tc.wantVerify != "" {
				extra["VerifyClient"] = tc.wantVerify
			}
			if tc.wantClient != "" {
				extra["ClientCertInfo"] = tencentDecodeJSONObject(t, []byte(tc.wantClient))
			}
			tencentAssertHTTPSMap(t, got, tencentExpectedHTTPS(extra))
		})
	}
}

func TestTencentHTTPSClientCertInfoInvalid(t *testing.T) {
	cases := map[string]string{
		"missing client cert info": `{"VerifyClient":"on"}`,
		"null client cert info":    `{"VerifyClient":"on","ClientCertInfo":null}`,
		"array client cert info":   `{"VerifyClient":"on","ClientCertInfo":[]}`,
		"string client cert info":  `{"VerifyClient":"on","ClientCertInfo":"client-certificate"}`,
		"missing certificate":      `{"VerifyClient":"on","ClientCertInfo":{"CertName":"client-cert-name"}}`,
		"null certificate":         `{"VerifyClient":"on","ClientCertInfo":{"Certificate":null}}`,
		"empty certificate":        `{"VerifyClient":"on","ClientCertInfo":{"Certificate":""}}`,
		"whitespace certificate":   `{"VerifyClient":"on","ClientCertInfo":{"Certificate":"   "}}`,
		"non-string certificate":   `{"VerifyClient":"on","ClientCertInfo":{"Certificate":123}}`,
		"nested null certificate":  `{"VerifyClient":"on","ClientCertInfo":{"Certificate":null,"CertName":null,"ExpireTime":null}}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := tencentHTTPSForUpdate(json.RawMessage(raw), nil, "new-chain", "new-key")
			if !errors.Is(err, errTencentHTTPSIncomplete) {
				t.Fatalf("error = %v, want errTencentHTTPSIncomplete", err)
			}
		})
	}
}

func TestTencentHTTPSDropsReadOnlyAndUnknownFields(t *testing.T) {
	raw := `{
		"Switch":"off",
		"SslStatus":"on",
		"CertId":"top-cert-id",
		"ServerCertificate":"server-certificate",
		"UnknownFutureField":{"Nested":null},
		"CertInfo":{
			"CertId":"old-cert-id",
			"CertName":"old-cert-name",
			"Certificate":"old-certificate",
			"PrivateKey":"old-private-key",
			"ExpireTime":"2026-01-01T00:00:00Z",
			"DeployTime":"2025-01-01T00:00:00Z",
			"Message":"remote-marker",
			"From":"manual"
		},
		"Hsts":{"Switch":"on","CertId":"hsts-cert-id","Unknown":null},
		"Http2":"on",
		"ClientCertInfo":null
	}`
	got := tencentBuildHTTPS(t, raw, "", "new-chain", "new-key")
	want := tencentExpectedHTTPS(map[string]any{
		"Http2": "on",
		"Hsts":  map[string]any{"Switch": "on"},
	})
	tencentAssertHTTPSMap(t, got, want)

	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal got: %v", err)
	}
	for _, banned := range []string{
		"top-cert-id", "server-certificate", "UnknownFutureField", "old-cert-id", "old-cert-name",
		"old-certificate", "old-private-key", "remote-marker", "hsts-cert-id", "SslStatus", "CertId",
	} {
		if strings.Contains(string(encoded), banned) {
			t.Fatalf("rebuilt Https leaked %q", banned)
		}
	}
}

func TestTencentHTTPSRejectsUnreadableSource(t *testing.T) {
	cases := map[string]string{
		"array":    `[]`,
		"number":   `123`,
		"string":   `"text"`,
		"boolean":  `true`,
		"invalid":  `{"Switch":`,
		"trailing": `{} {}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := tencentHTTPSForUpdate(json.RawMessage(raw), nil, "new-chain", "new-key")
			if !errors.Is(err, provider.ErrUnreadable) {
				t.Fatalf("error = %v, want provider.ErrUnreadable", err)
			}
		})
	}
}

func TestTencentHTTPSRequiresCertificateMaterial(t *testing.T) {
	cases := []struct {
		name       string
		chain      string
		privateKey string
	}{
		{name: "empty chain", chain: "", privateKey: "new-key"},
		{name: "empty private key", chain: "new-chain", privateKey: ""},
		{name: "both empty", chain: "", privateKey: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tencentHTTPSForUpdate(json.RawMessage(`{"Switch":"on"}`), nil, tc.chain, tc.privateKey)
			if !errors.Is(err, errTencentHTTPSIncomplete) {
				t.Fatalf("error = %v, want errTencentHTTPSIncomplete", err)
			}
		})
	}
}

func TestTencentPushRequiresCertificateMaterial(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()
	describe := `{"Response":{"RequestId":"req","Domains":[{"Domain":"cdn.example.com","Https":{"Switch":"on"}}]}}`
	cases := []struct {
		name string
		cert func() providertest.Cert
	}{
		{
			name: "empty chain",
			cert: func() providertest.Cert {
				value := cert
				value.CertPEM = ""
				value.ChainPEM = ""
				return value
			},
		},
		{
			name: "empty private key",
			cert: func() providertest.Cert {
				value := cert
				value.KeyPEM = ""
				return value
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
				tencentRawResponse(t, describe),
			}}
			p := withFakeJSON(fake)
			_, err := p.Push(context.Background(), mustTencentConfig(t, values), tc.cert().DeployCertificate())
			providertest.AssertRPCErrorCode(t, err, protocol.CodeInternalError)
			if len(fake.Calls) != 1 {
				t.Fatalf("API calls = %d, want 1 and no UpdateDomainConfig", len(fake.Calls))
			}
		})
	}
}

func TestTencentDescribeBareInvalidParameterMapsToInvalidParams(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()
	for _, push := range []bool{false, true} {
		name := "dry run"
		if push {
			name = "push"
		}
		t.Run(name, func(t *testing.T) {
			fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
				tencentDescribeResponse(http.StatusOK, "req-read", nil, "InvalidParameter"),
			}}
			p := withFakeJSON(fake)
			var err error
			if push {
				_, err = p.Push(context.Background(), mustTencentConfig(t, values), cert.DeployCertificate())
			} else {
				_, err = p.DryRun(context.Background(), mustTencentConfig(t, values))
			}
			rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInvalidParams)
			var failure *provider.DomainFailure
			if errors.As(err, &failure) {
				t.Fatalf("bare InvalidParameter was wrapped as a domain failure")
			}
			if len(fake.Calls) != 1 {
				t.Fatalf("API calls = %d, want 1", len(fake.Calls))
			}
			if !strings.Contains(rpcErr.Message, "InvalidParameter") {
				t.Fatalf("message = %q, want sanitized error code", rpcErr.Message)
			}
			if strings.Contains(rpcErr.Message, "remote-marker") || strings.Contains(rpcErr.Message, values[target.FieldCDNDomain]) {
				t.Fatalf("error leaked remote text or the domain")
			}
			providertest.AssertNoSecrets(t, rpcErr.Message, tencentTestSecretID, tencentTestSecretKey,
				values[target.FieldCDNDomain], cert.KeyPEM, cert.CertPEM, cert.ChainPEM)
		})
	}
}

func TestTencentUpdateErrorNeverLeaksOldMaterialOrRemoteMessage(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"cdn.example.com"})
	values := tencentValues()
	errorResponse := providertest.JSONResponse(http.StatusOK, map[string]any{
		"Response": map[string]any{
			"RequestId": "bad.req:cdn.example.com",
			"Error": map[string]any{
				"Code":    "InvalidParameter",
				"Message": "old-certificate old-private-key client-old-private-key remote-marker cdn.example.com testid testsecret",
			},
		},
	})
	fake := &providertest.FakeJSONCDN{Responses: []*http.Response{
		tencentFixtureResponse(t, "describe_domains_config_nested_nulls.json"),
		errorResponse,
	}}
	p := withFakeJSON(fake)

	_, err := p.Push(context.Background(), mustTencentConfig(t, values), cert.DeployCertificate())
	rpcErr := providertest.AssertRPCErrorCode(t, err, protocol.CodeInvalidParams)
	var failure *provider.DomainFailure
	if errors.As(err, &failure) {
		t.Fatalf("bare InvalidParameter was wrapped as a domain failure")
	}
	if len(fake.Calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.Calls))
	}
	if !strings.Contains(rpcErr.Message, "InvalidParameter") {
		t.Fatalf("message = %q, want sanitized error code", rpcErr.Message)
	}
	for _, banned := range []string{
		"old-certificate", "old-private-key", "client-old-private-key", "remote-marker",
		"bad.req", values[target.FieldCDNDomain], tencentTestSecretID, tencentTestSecretKey,
		cert.KeyPEM, cert.CertPEM, cert.ChainPEM,
	} {
		if strings.Contains(rpcErr.Message, banned) {
			t.Fatalf("error message leaked %q", banned)
		}
	}
	updateBody := string(fake.Calls[1].Body)
	for _, banned := range []string{
		"old-certificate", "old-private-key", "client-old-private-key", "remote-marker",
		tencentTestSecretID, tencentTestSecretKey,
	} {
		if strings.Contains(updateBody, banned) {
			t.Fatalf("UpdateDomainConfig request body leaked %q", banned)
		}
	}
}
