package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"
)

func TestPushDryRunOnlyCallsDescribe(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := validConfigValues()
	values[fieldCertRegion] = regionInternational
	fake := &fakeCDN{responses: []*http.Response{describeResponse("request-dry-run", "off", "online")}}
	handler := handlerWith(fake)

	message, err := handler.Push(context.Background(), deployRequest(values, cert, true))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.calls))
	}
	call := fake.calls[0]
	if call.action != "DescribeCdnDomainDetail" {
		t.Fatalf("dry run called %q", call.action)
	}
	if got := call.form.Get("DomainName"); got != "cdn.example.com" {
		t.Fatalf("Describe DomainName was not the configured value")
	}
	if _, ok := call.form["CertRegion"]; ok {
		t.Fatalf("Describe request must not send CertRegion")
	}
	if call.url.Host != endpointInternational {
		t.Fatalf("Describe endpoint = %q, want the international endpoint", call.url.Host)
	}
	if call.url.RawQuery != "" {
		t.Fatalf("request parameters were placed in the URL query")
	}
	for _, want := range []string{"Dry run", "No changes were made", "request-dry-run", "1 CDN domain",
		"current SSL status is off", "current domain status is online",
		cert.leaf.NotAfter.UTC().Format(time.RFC3339)} {
		if !strings.Contains(message, want) {
			t.Fatalf("dry run message does not contain the required token")
		}
	}
	if strings.Contains(message, values[fieldCDNDomain]) {
		t.Fatalf("dry run message contains the configured CDN domain")
	}
	assertNoSecrets(t, message,
		values[fieldAccessKeyID],
		values[fieldAccessKeySecret],
		values[fieldCDNDomain],
		values[fieldCertRegion],
		"example.com",
		cert.keyPEM,
		cert.certPEM,
		cert.chainPEM,
	)
}

func TestPushRealSetRequestFields(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := validConfigValues()
	values[fieldCertRegion] = regionInternational
	fake := &fakeCDN{responses: []*http.Response{setResponse("request-set")}}
	handler := handlerWith(fake)

	message, err := handler.Push(context.Background(), deployRequest(values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.calls))
	}
	call := fake.calls[0]
	if call.action != "SetCdnDomainSSLCertificate" {
		t.Fatalf("real push called %q", call.action)
	}
	form := call.form
	if got := form.Get("DomainName"); got != "cdn.example.com" {
		t.Fatalf("DomainName was not the configured value")
	}
	if got := form.Get("CertType"); got != "upload" {
		t.Fatalf("CertType = %q", got)
	}
	if got := form.Get("SSLProtocol"); got != "on" {
		t.Fatalf("SSLProtocol = %q", got)
	}
	if _, ok := form["CertRegion"]; ok {
		t.Fatalf("Set request must not send CertRegion")
	}
	if call.url.Host != endpointInternational {
		t.Fatalf("Set endpoint = %q, want the international endpoint", call.url.Host)
	}
	if got := form.Get("SSLPri"); got != cert.keyPEM {
		t.Fatalf("SSLPri does not match the certificate private key")
	}
	if _, ok := form["CertName"]; ok {
		t.Fatalf("CertName must be omitted to avoid duplicate-name failures")
	}

	wantChain := cert.certPEM
	if !strings.HasSuffix(wantChain, "\n") {
		wantChain += "\n"
	}
	wantChain += cert.chainPEM
	if !strings.HasSuffix(wantChain, "\n") {
		wantChain += "\n"
	}
	if got := form.Get("SSLPub"); got != wantChain {
		t.Fatalf("SSLPub does not contain leaf followed by chain")
	}

	if call.url.RawQuery != "" {
		t.Fatalf("request parameters were placed in the URL query")
	}
	if got := call.header.Get("Content-Type"); got != "application/x-www-form-urlencoded" {
		t.Fatalf("Content-Type = %q", got)
	}
	for key, want := range map[string]string{
		"Version":          aliyunAPIVersion,
		"Format":           "JSON",
		"AccessKeyId":      values[fieldAccessKeyID],
		"SignatureMethod":  "HMAC-SHA1",
		"SignatureVersion": "1.0",
	} {
		if got := form.Get(key); got != want {
			t.Fatalf("%s was not the expected common parameter", key)
		}
	}
	for _, key := range []string{"SignatureNonce", "Timestamp", "Signature"} {
		if form.Get(key) == "" {
			t.Fatalf("%s was missing", key)
		}
	}

	for _, want := range []string{"request-set", "1 CDN domain", cert.leaf.NotAfter.UTC().Format(time.RFC3339)} {
		if !strings.Contains(message, want) {
			t.Fatalf("success message does not contain the required token")
		}
	}
	if strings.Contains(message, values[fieldCDNDomain]) {
		t.Fatalf("success message contains the configured CDN domain")
	}
	assertNoSecrets(t, message,
		values[fieldAccessKeyID],
		values[fieldAccessKeySecret],
		values[fieldCDNDomain],
		values[fieldCertRegion],
		"example.com",
		cert.keyPEM,
		cert.certPEM,
		cert.chainPEM,
	)
}

func TestPushDryRunMultipleDomains(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := validConfigValues()
	values[fieldCDNDomain] = "a.example.com\nb.example.com, c.example.com"
	values[fieldCertRegion] = regionInternational
	fake := &fakeCDN{responses: []*http.Response{
		describeResponse("request-first", "off", "online"),
		describeResponse("request-second", "on", "stopped"),
		describeResponse("request-third", "on", "configuring"),
	}}
	handler := handlerWith(fake)

	message, err := handler.Push(context.Background(), deployRequest(values, cert, true))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 3 {
		t.Fatalf("API calls = %d, want 3", len(fake.calls))
	}
	wantDomains := []string{"a.example.com", "b.example.com", "c.example.com"}
	for i, want := range wantDomains {
		if fake.calls[i].action != "DescribeCdnDomainDetail" {
			t.Fatalf("call %d did not describe the domain", i+1)
		}
		if got := fake.calls[i].form.Get("DomainName"); got != want {
			t.Fatalf("Describe request %d DomainName was not the expected entry", i+1)
		}
	}
	for _, want := range []string{"Dry run", "3 CDN domains", "request-first",
		"current SSL status is off", "current domain status is online",
		cert.leaf.NotAfter.UTC().Format(time.RFC3339)} {
		if !strings.Contains(message, want) {
			t.Fatalf("dry run message does not contain the required token")
		}
	}
	if strings.Contains(message, "request-second") || strings.Contains(message, "request-third") {
		t.Fatalf("dry run message used a RequestId other than the first domain")
	}
	for _, unexpected := range []string{"current SSL status is on", "stopped", "configuring"} {
		if strings.Contains(message, unexpected) {
			t.Fatalf("dry run message used a status other than the first domain")
		}
	}
	assertNoSecrets(t, message,
		values[fieldAccessKeyID],
		values[fieldAccessKeySecret],
		values[fieldCertRegion],
		"a.example.com", "b.example.com", "c.example.com",
		cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestPushMultipleDomains(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := validConfigValues()
	values[fieldCDNDomain] = "a.example.com\nb.example.com, c.example.com"
	values[fieldCertRegion] = regionInternational
	fake := &fakeCDN{responses: []*http.Response{
		setResponse("request-first"),
		setResponse("request-second"),
		setResponse("request-third"),
	}}
	handler := handlerWith(fake)

	message, err := handler.Push(context.Background(), deployRequest(values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if len(fake.calls) != 3 {
		t.Fatalf("API calls = %d, want 3", len(fake.calls))
	}

	wantDomains := []string{"a.example.com", "b.example.com", "c.example.com"}
	wantChain := cert.certPEM
	if !strings.HasSuffix(wantChain, "\n") {
		wantChain += "\n"
	}
	wantChain += cert.chainPEM
	if !strings.HasSuffix(wantChain, "\n") {
		wantChain += "\n"
	}
	for i, want := range wantDomains {
		call := fake.calls[i]
		if call.action != "SetCdnDomainSSLCertificate" {
			t.Fatalf("call %d did not push the certificate", i+1)
		}
		form := call.form
		if got := form.Get("DomainName"); got != want {
			t.Fatalf("Set request %d DomainName was not the expected entry", i+1)
		}
		if got := form.Get("CertType"); got != "upload" {
			t.Fatalf("Set request %d CertType was not upload", i+1)
		}
		if got := form.Get("SSLProtocol"); got != "on" {
			t.Fatalf("Set request %d SSLProtocol was not on", i+1)
		}
		if _, ok := form["CertRegion"]; ok {
			t.Fatalf("Set request %d must not send CertRegion", i+1)
		}
		if got := form.Get("SSLPri"); got != cert.keyPEM {
			t.Fatalf("Set request %d SSLPri does not match the private key", i+1)
		}
		if got := form.Get("SSLPub"); got != wantChain {
			t.Fatalf("Set request %d SSLPub does not contain leaf followed by chain", i+1)
		}
	}

	for _, want := range []string{"request-first", "3 CDN domains", cert.leaf.NotAfter.UTC().Format(time.RFC3339)} {
		if !strings.Contains(message, want) {
			t.Fatalf("success message does not contain the required token")
		}
	}
	if strings.Contains(message, "request-second") || strings.Contains(message, "request-third") {
		t.Fatalf("success message used a RequestId other than the first domain")
	}
	assertNoSecrets(t, message,
		values[fieldAccessKeyID],
		values[fieldAccessKeySecret],
		values[fieldCertRegion],
		"a.example.com", "b.example.com", "c.example.com",
		cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestPushRejectsPartiallyCoveredDomains(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com"})
	values := validConfigValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	fake := &fakeCDN{}
	handler := handlerWith(fake)

	_, err := handler.Push(context.Background(), deployRequest(values, cert, false))
	assertInvalidConfigError(t, err, fieldCDNDomain)
	if len(fake.calls) != 0 {
		t.Fatalf("provider was called although one domain is not covered")
	}
	if !strings.Contains(err.Error(), "entry 3 of 3") {
		t.Fatalf("error message does not identify the uncovered entry")
	}
	if strings.Contains(err.Error(), "c.example.com") || strings.Contains(err.Error(), "a.example.com") || strings.Contains(err.Error(), "b.example.com") {
		t.Fatalf("error message leaked a configured domain")
	}
}

func TestPushStopsAtFailingDomain(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := validConfigValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	fake := &fakeCDN{responses: []*http.Response{
		setResponse("request-multi"),
		errorResponse(500, "InternalError", "upstream failed for b.example.com", "request-error"),
	}}
	handler := handlerWith(fake)

	message, err := handler.Push(context.Background(), deployRequest(values, cert, false))
	if message != "" {
		t.Fatalf("Push returned a message after a failure")
	}
	rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if len(fake.calls) != 2 {
		t.Fatalf("API calls = %d, want 2 and no call for the third domain", len(fake.calls))
	}
	if strings.Contains(rpcErr.Message, "b.example.com") || strings.Contains(rpcErr.Message, "upstream failed") {
		t.Fatalf("error message leaked the failing domain or remote text")
	}
	assertNoSecrets(t, rpcErr.Message,
		values[fieldAccessKeyID],
		values[fieldAccessKeySecret],
		"a.example.com", "b.example.com", "c.example.com",
		cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestPushCancelsAtSecondDomain(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := validConfigValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fake := &fakeCDN{responses: []*http.Response{setResponse("request-multi")}}
	fake.hook = func(call int) {
		if call == 2 {
			cancel()
		}
	}
	handler := handlerWith(fake)

	message, err := handler.Push(ctx, deployRequest(values, cert, false))
	if message != "" {
		t.Fatalf("Push returned a message after cancellation")
	}
	rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if len(fake.calls) != 2 {
		t.Fatalf("API calls = %d, want 2 and no call for the third domain", len(fake.calls))
	}
	if !strings.Contains(rpcErr.Message, "canceled or timed out while contacting Aliyun CDN") {
		t.Fatalf("unexpected cancellation message")
	}
	assertNoSecrets(t, rpcErr.Message,
		values[fieldAccessKeyID],
		values[fieldAccessKeySecret],
		"a.example.com", "b.example.com", "c.example.com",
		cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestPushFirstDomainInvalidConfigAddsEntryOne(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := validConfigValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	fake := &fakeCDN{responses: []*http.Response{
		errorResponse(404, "InvalidDomain.NotFound", "The specified domain a.example.com does not exist.", "request-error"),
	}}
	handler := handlerWith(fake)

	_, err := handler.Push(context.Background(), deployRequest(values, cert, false))
	assertInvalidConfigError(t, err, fieldCDNDomain)
	var rpcErr *protocol.Error
	if !errors.As(err, &rpcErr) {
		t.Fatalf("expected *protocol.Error")
	}
	if !strings.Contains(rpcErr.Message, "entry 1 of 3") {
		t.Fatalf("error message does not identify the first entry")
	}
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1", len(fake.calls))
	}
	assertNoSecrets(t, rpcErr.Message,
		values[fieldAccessKeyID],
		values[fieldAccessKeySecret],
		"a.example.com", "b.example.com", "c.example.com",
		cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestPushCredentialErrorsAreNotAnnotated(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := validConfigValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com,c.example.com"

	cases := []struct {
		name      string
		response  *http.Response
		wantField string
	}{
		{
			name:      "invalid access key id",
			response:  errorResponse(404, "InvalidAccessKeyId.NotFound", "The specified AccessKey ID does not exist.", "request-error"),
			wantField: fieldAccessKeyID,
		},
		{
			name:      "signature mismatch",
			response:  errorResponse(400, "SignatureDoesNotMatch", "The request signature does not match.", "request-error"),
			wantField: fieldAccessKeySecret,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeCDN{responses: []*http.Response{setResponse("request-first"), tc.response}}
			handler := handlerWith(fake)

			_, err := handler.Push(context.Background(), deployRequest(values, cert, false))
			assertInvalidConfigError(t, err, tc.wantField)
			var rpcErr *protocol.Error
			if !errors.As(err, &rpcErr) {
				t.Fatalf("expected *protocol.Error")
			}
			if strings.Contains(rpcErr.Message, "entry ") {
				t.Fatalf("credential error was annotated with a domain entry")
			}
			if len(fake.calls) != 2 {
				t.Fatalf("API calls = %d, want 2", len(fake.calls))
			}
			assertNoSecrets(t, rpcErr.Message,
				values[fieldAccessKeyID],
				values[fieldAccessKeySecret],
				"a.example.com", "b.example.com", "c.example.com",
				cert.keyPEM, cert.certPEM, cert.chainPEM,
			)
		})
	}
}

func TestPushStopsAfterOverallTimeout(t *testing.T) {
	previous := deployTotalTimeout
	deployTotalTimeout = 10 * time.Millisecond
	defer func() {
		deployTotalTimeout = previous
	}()

	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := validConfigValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	fake := &fakeCDN{responses: []*http.Response{
		describeResponse("request-first", "off", "online"),
		describeResponse("request-second", "on", "online"),
		describeResponse("request-third", "on", "online"),
	}}
	fake.hook = func(int) {
		time.Sleep(50 * time.Millisecond)
	}
	handler := handlerWith(fake)

	message, err := handler.Push(context.Background(), deployRequest(values, cert, true))
	if message != "" {
		t.Fatalf("Push returned a message after the overall timeout")
	}
	rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if len(fake.calls) != 1 {
		t.Fatalf("API calls = %d, want 1 and no later domains", len(fake.calls))
	}
	if !strings.Contains(rpcErr.Message, "canceled or timed out while contacting Aliyun CDN") {
		t.Fatalf("unexpected overall-timeout message")
	}
	assertNoSecrets(t, rpcErr.Message,
		values[fieldAccessKeyID],
		values[fieldAccessKeySecret],
		"a.example.com", "b.example.com", "c.example.com",
		cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestPushSecondDomainInvalidConfigAddsEntryIndex(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := validConfigValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	fake := &fakeCDN{responses: []*http.Response{
		setResponse("request-first"),
		errorResponse(404, "InvalidDomain.NotFound", "The specified domain b.example.com does not exist.", "request-error"),
	}}
	handler := handlerWith(fake)

	_, err := handler.Push(context.Background(), deployRequest(values, cert, false))
	assertInvalidConfigError(t, err, fieldCDNDomain)
	var rpcErr *protocol.Error
	if !errors.As(err, &rpcErr) {
		t.Fatalf("expected *protocol.Error")
	}
	if !strings.Contains(rpcErr.Message, "entry 2 of 3") {
		t.Fatalf("error message does not identify the failing entry")
	}
	if strings.Contains(rpcErr.Message, "b.example.com") || strings.Contains(rpcErr.Message, "The specified domain") {
		t.Fatalf("error message leaked the domain or remote text")
	}
	if len(fake.calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.calls))
	}
	assertNoSecrets(t, rpcErr.Message,
		values[fieldAccessKeyID],
		values[fieldAccessKeySecret],
		"a.example.com", "b.example.com", "c.example.com",
		cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestPushDryRunStopsAtFailingDomain(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := validConfigValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	fake := &fakeCDN{responses: []*http.Response{
		describeResponse("request-first", "off", "online"),
		errorResponse(404, "InvalidDomain.NotFound", "The specified domain b.example.com does not exist.", "request-error"),
	}}
	handler := handlerWith(fake)

	_, err := handler.Push(context.Background(), deployRequest(values, cert, true))
	assertInvalidConfigError(t, err, fieldCDNDomain)
	var rpcErr *protocol.Error
	if !errors.As(err, &rpcErr) {
		t.Fatalf("expected *protocol.Error")
	}
	if !strings.Contains(rpcErr.Message, "entry 2 of 3") {
		t.Fatalf("error message does not identify the failing entry")
	}
	if len(fake.calls) != 2 {
		t.Fatalf("API calls = %d, want 2", len(fake.calls))
	}
	assertNoSecrets(t, rpcErr.Message,
		values[fieldAccessKeyID],
		values[fieldAccessKeySecret],
		"a.example.com", "b.example.com", "c.example.com",
		cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestPushDryRunCancelsAtSecondDomain(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := validConfigValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com,c.example.com"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fake := &fakeCDN{responses: []*http.Response{
		describeResponse("request-first", "off", "online"),
		describeResponse("request-second", "on", "online"),
		describeResponse("request-third", "on", "online"),
	}}
	fake.hook = func(call int) {
		if call == 2 {
			cancel()
		}
	}
	handler := handlerWith(fake)

	message, err := handler.Push(ctx, deployRequest(values, cert, true))
	if message != "" {
		t.Fatalf("Push returned a message after cancellation")
	}
	rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if len(fake.calls) != 2 {
		t.Fatalf("API calls = %d, want 2 and no call for the third domain", len(fake.calls))
	}
	if !strings.Contains(rpcErr.Message, "canceled or timed out while contacting Aliyun CDN") {
		t.Fatalf("unexpected cancellation message")
	}
	assertNoSecrets(t, rpcErr.Message,
		values[fieldAccessKeyID],
		values[fieldAccessKeySecret],
		"a.example.com", "b.example.com", "c.example.com",
		cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestPushDefaultsRegionToCnHangzhouEndpoint(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	fake := &fakeCDN{responses: []*http.Response{setResponse("request-default-region")}}
	handler := handlerWith(fake)

	if _, err := handler.Push(context.Background(), deployRequest(validConfigValues(), cert, false)); err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if got := fake.calls[0].url.Host; got != endpointDomestic {
		t.Fatalf("endpoint = %q, want the default domestic endpoint", got)
	}
	if _, ok := fake.calls[0].form["CertRegion"]; ok {
		t.Fatalf("Set request must not send CertRegion")
	}
}

func TestPushRejectsMismatchedPrivateKey(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	req := deployRequest(validConfigValues(), cert, false)
	req.Certificate.PrivateKeyPEM = unrelatedPrivateKeyPEM(t)
	fake := &fakeCDN{}
	handler := handlerWith(fake)

	_, err := handler.Push(context.Background(), req)
	assertRPCErrorCode(t, err, protocol.CodeInvalidParams)
	if len(fake.calls) != 0 {
		t.Fatalf("provider was called for an invalid key pair")
	}
}

func TestPushRejectsDomainOutsideCertificate(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := validConfigValues()
	values[fieldCDNDomain] = "other.example.com"
	fake := &fakeCDN{}
	handler := handlerWith(fake)

	_, err := handler.Push(context.Background(), deployRequest(values, cert, false))
	assertInvalidConfigError(t, err, fieldCDNDomain)
	if len(fake.calls) != 0 {
		t.Fatalf("provider was called although the certificate does not cover the domain")
	}
	if strings.Contains(err.Error(), "other.example.com") {
		t.Fatalf("error message contains the configured domain")
	}
}

func TestPushEmptyConfigFailsBeforeCertificates(t *testing.T) {
	fake := &fakeCDN{}
	handler := handlerWith(fake)

	req := deployRequest(validConfigValues(), testCert{}, false)
	req.Config = map[string]string{}
	req.Certificate.CertificatePEM = ""
	req.Certificate.PrivateKeyPEM = ""

	_, err := handler.Push(context.Background(), req)
	assertInvalidConfigError(t, err, fieldAccessKeyID)
	if len(fake.calls) != 0 {
		t.Fatalf("provider was called with an empty config")
	}
}

func TestPushRejectsUnknownKind(t *testing.T) {
	fake := &fakeCDN{}
	handler := handlerWith(fake)

	req := deployRequest(validConfigValues(), testCert{}, false)
	req.Kind = "not-aliyun-cdn"

	_, err := handler.Push(context.Background(), req)
	assertRPCErrorCode(t, err, protocol.CodeInvalidParams)
	if len(fake.calls) != 0 {
		t.Fatalf("provider was called for an unknown kind")
	}
}

func TestPushMapsAliyunErrors(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := validConfigValues()
	akID := values[fieldAccessKeyID]
	akSecret := values[fieldAccessKeySecret]
	domain := values[fieldCDNDomain]

	cases := []struct {
		name       string
		status     int
		code       string
		remoteText string
		wantCode   int
		wantField  string
	}{
		{
			name:       "invalid access key id",
			status:     404,
			code:       "InvalidAccessKeyId.NotFound",
			remoteText: "The specified AccessKey ID does not exist.",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  fieldAccessKeyID,
		},
		{
			name:       "invalid access key secret",
			status:     400,
			code:       "InvalidAccessKeySecret",
			remoteText: "The specified AccessKey Secret is invalid.",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  fieldAccessKeySecret,
		},
		{
			name:       "signature mismatch",
			status:     400,
			code:       "SignatureDoesNotMatch",
			remoteText: "The request signature does not match.",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  fieldAccessKeySecret,
		},
		{
			name:       "invalid security token",
			status:     400,
			code:       "InvalidSecurityToken",
			remoteText: "The security token is invalid.",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  fieldAccessKeySecret,
		},
		{
			name:       "expired security token",
			status:     400,
			code:       "SecurityTokenExpired",
			remoteText: "The security token has expired.",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  fieldAccessKeySecret,
		},
		{
			name:       "forbidden with a domain in the remote message",
			status:     403,
			code:       "Forbidden",
			remoteText: "You are not authorized to manage domain cdn.example.com.",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  fieldAccessKeyID,
		},
		{
			name:       "no permission",
			status:     403,
			code:       "NoPermission",
			remoteText: "You are not authorized to perform this operation.",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  fieldAccessKeyID,
		},
		{
			name:       "ram code",
			status:     403,
			code:       "Ram.UserNotAuthorized",
			remoteText: "The RAM user is not authorized.",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  fieldAccessKeyID,
		},
		{
			name:       "domain not found",
			status:     404,
			code:       "InvalidDomain.NotFound",
			remoteText: "The specified domain does not exist.",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  fieldCDNDomain,
		},
		{
			name:       "invalid domain name",
			status:     400,
			code:       "InvalidDomainName.NotFound",
			remoteText: "The domain name is not found.",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  fieldCDNDomain,
		},
		{
			name:       "unknown invalid parameter that mentions a domain",
			status:     400,
			code:       "InvalidParameter",
			remoteText: "The domain cdn.example.com is invalid.",
			wantCode:   protocol.CodeInternalError,
		},
		{
			name:       "internal error that mentions a domain",
			status:     500,
			code:       "InternalError",
			remoteText: "upstream failed for domain cdn.example.com",
			wantCode:   protocol.CodeInternalError,
		},
		{
			name:       "invalid parameter with a server error",
			status:     500,
			code:       "InvalidParameter",
			remoteText: "server failed for domain cdn.example.com",
			wantCode:   protocol.CodeInternalError,
		},
		{
			name:       "empty code unauthorized",
			status:     401,
			remoteText: "credential text that must not be echoed",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  fieldAccessKeyID,
		},
		{
			name:       "empty code forbidden",
			status:     403,
			remoteText: "permission text that must not be echoed",
			wantCode:   protocol.CodeInvalidConfig,
			wantField:  fieldAccessKeyID,
		},
		{
			name:       "empty code not found",
			status:     404,
			remoteText: "missing resource text that must not be echoed",
			wantCode:   protocol.CodeInternalError,
		},
		{
			name:       "unknown client error",
			status:     422,
			code:       "UnrecognizedCode",
			remoteText: "unexpected client text that must not be echoed",
			wantCode:   protocol.CodeInternalError,
		},
		{
			name:       "throttled",
			status:     429,
			code:       "Throttling.User",
			remoteText: "request throttled for cdn.example.com",
			wantCode:   protocol.CodeInternalError,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeCDN{responses: []*http.Response{
				errorResponse(tc.status, tc.code, tc.remoteText, "request-error"),
			}}
			handler := handlerWith(fake)
			_, err := handler.Push(context.Background(), deployRequest(values, cert, false))
			if tc.wantCode == protocol.CodeInvalidConfig {
				assertInvalidConfigError(t, err, tc.wantField)
				var rpcErr *protocol.Error
				if !errors.As(err, &rpcErr) {
					t.Fatalf("expected *protocol.Error")
				}
				if strings.Contains(rpcErr.Message, tc.remoteText) {
					t.Fatalf("error message echoed the remote message")
				}
				if tc.wantField != fieldCDNDomain && strings.Contains(rpcErr.Message, "entry ") {
					t.Fatalf("non-domain error was annotated with a domain entry")
				}
				assertNoSecrets(t, rpcErr.Message, akID, akSecret, domain, values[fieldCertRegion], cert.keyPEM, cert.certPEM, cert.chainPEM)
				return
			}
			rpcErr := assertRPCErrorCode(t, err, tc.wantCode)
			if strings.Contains(rpcErr.Message, "\n") || strings.Contains(rpcErr.Message, "\r") {
				t.Fatalf("internal message is not one line")
			}
			if strings.Contains(rpcErr.Message, tc.remoteText) {
				t.Fatalf("internal message echoed the remote message")
			}
			if strings.Contains(rpcErr.Message, "entry ") {
				t.Fatalf("internal error was annotated with a domain entry")
			}
			if strings.Contains(rpcErr.Message, "[redacted]") {
				t.Fatalf("internal message still contains redaction markers")
			}
			assertNoSecrets(t, rpcErr.Message, akID, akSecret, domain, values[fieldCertRegion], cert.keyPEM, cert.certPEM, cert.chainPEM)
		})
	}

	fake := &fakeCDN{responses: []*http.Response{
		errorResponse(500, "InternalError",
			"upload failed with "+akSecret+" and "+domain+"\nretry later", "request-error"),
	}}
	handler := handlerWith(fake)
	_, err := handler.Push(context.Background(), deployRequest(values, cert, false))
	rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
	assertNoSecrets(t, rpcErr.Message, akID, akSecret, domain, values[fieldCertRegion], cert.keyPEM, cert.certPEM, cert.chainPEM)
	if strings.Contains(rpcErr.Message, "upload failed") || strings.Contains(rpcErr.Message, "retry later") {
		t.Fatalf("internal message leaked remote text")
	}
	if strings.Contains(rpcErr.Message, "\n") {
		t.Fatalf("internal message is not one line")
	}
}

func TestPushMapsTransportErrorWithoutLeakingIt(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := validConfigValues()
	fake := &fakeCDN{errAt: map[int]error{
		1: errors.New("dial tcp for cdn.example.com with " + values[fieldAccessKeySecret] + " failed"),
	}}
	handler := handlerWith(fake)

	_, err := handler.Push(context.Background(), deployRequest(values, cert, false))
	rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if strings.Contains(rpcErr.Message, "dial tcp") || strings.Contains(rpcErr.Message, "cdn.example.com") {
		t.Fatalf("internal message leaked the transport error")
	}
	assertNoSecrets(t, rpcErr.Message,
		values[fieldAccessKeyID], values[fieldAccessKeySecret], values[fieldCDNDomain],
		cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
}

func TestPushDryRunMapsDescribeError(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := validConfigValues()
	fake := &fakeCDN{responses: []*http.Response{
		errorResponse(404, "InvalidAccessKeyId.NotFound", "The specified AccessKey ID does not exist.", "request-error"),
	}}
	handler := handlerWith(fake)

	_, err := handler.Push(context.Background(), deployRequest(values, cert, true))
	assertInvalidConfigError(t, err, fieldAccessKeyID)
	assertNoSecrets(t, err.Error(),
		values[fieldAccessKeyID],
		values[fieldAccessKeySecret],
		values[fieldCDNDomain],
		values[fieldCertRegion],
		cert.keyPEM, cert.certPEM, cert.chainPEM,
	)
	if len(fake.calls) != 1 || fake.calls[0].action != "DescribeCdnDomainDetail" {
		t.Fatalf("dry run did not make exactly one Describe call")
	}
}

func TestPushRejectsEmptyCertificate(t *testing.T) {
	fake := &fakeCDN{}
	handler := handlerWith(fake)

	req := deployRequest(validConfigValues(), testCert{}, false)
	_, err := handler.Push(context.Background(), req)
	assertRPCErrorCode(t, err, protocol.CodeInvalidParams)
	if len(fake.calls) != 0 {
		t.Fatalf("provider was called with an empty certificate")
	}
}

func TestPushWithCanceledContextDoesNotCallProvider(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := validConfigValues()
	fake := &fakeCDN{}
	handler := handlerWith(fake)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := handler.Push(ctx, deployRequest(values, cert, false))
	assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if len(fake.calls) != 0 {
		t.Fatalf("provider was called although the request context was already canceled")
	}
	assertNoSecrets(t, err.Error(),
		values[fieldAccessKeyID],
		values[fieldAccessKeySecret],
		values[fieldCDNDomain],
		cert.keyPEM,
		cert.certPEM,
		cert.chainPEM,
	)
}

func TestPushFailsWhenContextIsCanceledDuringAPICall(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := validConfigValues()

	cases := []struct {
		name       string
		dryRun     bool
		response   *http.Response
		wantAction string
	}{
		{
			name:       "dry run",
			dryRun:     true,
			response:   describeResponse("request-canceled", "off", "online"),
			wantAction: "DescribeCdnDomainDetail",
		},
		{
			name:       "real push",
			dryRun:     false,
			response:   setResponse("request-canceled"),
			wantAction: "SetCdnDomainSSLCertificate",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			fake := &fakeCDN{responses: []*http.Response{tc.response}}
			fake.hook = func(int) { cancel() }
			handler := handlerWith(fake)

			message, err := handler.Push(ctx, deployRequest(values, cert, tc.dryRun))
			if message != "" {
				t.Fatalf("Push returned a success message after cancellation")
			}
			rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
			if !strings.Contains(rpcErr.Message, "canceled or timed out while contacting Aliyun CDN") {
				t.Fatalf("unexpected cancellation message")
			}
			if len(fake.calls) != 1 || fake.calls[0].action != tc.wantAction {
				t.Fatalf("unexpected API call after cancellation")
			}
			assertNoSecrets(t, rpcErr.Message,
				values[fieldAccessKeyID],
				values[fieldAccessKeySecret],
				values[fieldCDNDomain],
				cert.keyPEM,
				cert.certPEM,
				cert.chainPEM,
			)
		})
	}
}

func TestPushEmptySetResponseIsStillSuccess(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := validConfigValues()

	cases := []struct {
		name     string
		response *http.Response
	}{
		{name: "empty JSON object", response: jsonResponse(200, map[string]any{})},
		{name: "empty body", response: emptyResponse(200)},
		{name: "nil body", response: &http.Response{StatusCode: 200, Status: "200 OK", Header: http.Header{}}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeCDN{responses: []*http.Response{tc.response}}
			handler := handlerWith(fake)

			message, err := handler.Push(context.Background(), deployRequest(values, cert, false))
			if err != nil {
				t.Fatalf("Push returned %v for an empty response", err)
			}
			if len(fake.calls) != 1 {
				t.Fatalf("API calls = %d, want 1", len(fake.calls))
			}
			if strings.Contains(message, "example.com") {
				t.Fatalf("success message contains the certificate name")
			}
			if !strings.Contains(message, cert.leaf.NotAfter.UTC().Format(time.RFC3339)) {
				t.Fatalf("success message does not contain the expiry")
			}
			assertNoSecrets(t, message,
				values[fieldAccessKeyID],
				values[fieldAccessKeySecret],
				values[fieldCDNDomain],
				cert.keyPEM,
				cert.certPEM,
				cert.chainPEM,
			)
		})
	}
}

func TestPushDryRunEmptyDetailIsError(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := validConfigValues()

	cases := []struct {
		name     string
		response *http.Response
	}{
		{name: "empty JSON object", response: jsonResponse(200, map[string]any{})},
		{name: "empty body", response: emptyResponse(200)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeCDN{responses: []*http.Response{tc.response}}
			handler := handlerWith(fake)

			_, err := handler.Push(context.Background(), deployRequest(values, cert, true))
			rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
			if !strings.Contains(rpcErr.Message, "empty domain detail response") {
				t.Fatalf("unexpected empty-detail message")
			}
			assertNoSecrets(t, rpcErr.Message,
				values[fieldAccessKeyID], values[fieldAccessKeySecret], values[fieldCDNDomain],
				cert.keyPEM, cert.certPEM, cert.chainPEM,
			)
		})
	}
}

func TestPushMessageDoesNotEchoCertificateName(t *testing.T) {
	cert := makeTestCertificate(t, []string{"a.example.com", "b.example.com", "c.example.com"})
	values := validConfigValues()
	values[fieldCDNDomain] = "a.example.com,b.example.com,c.example.com"

	for _, dryRun := range []bool{true, false} {
		name := "real push"
		if dryRun {
			name = "dry run"
		}
		t.Run(name, func(t *testing.T) {
			req := deployRequest(values, cert, dryRun)
			req.Certificate.Name = "a.example.com"

			responses := []*http.Response{setResponse("request-name")}
			if dryRun {
				responses = []*http.Response{
					describeResponse("request-name", "off", "online"),
					describeResponse("request-name", "off", "online"),
					describeResponse("request-name", "off", "online"),
				}
			}
			fake := &fakeCDN{responses: responses}
			handler := handlerWith(fake)

			message, err := handler.Push(context.Background(), req)
			if err != nil {
				t.Fatalf("Push returned %v", err)
			}
			if strings.Contains(message, "a.example.com") {
				t.Fatalf("message echoed the certificate name that equals the first CDN domain")
			}
			assertNoSecrets(t, message,
				values[fieldAccessKeyID],
				values[fieldAccessKeySecret],
				values[fieldCertRegion],
				"a.example.com", "b.example.com", "c.example.com",
				cert.keyPEM,
				cert.certPEM,
				cert.chainPEM,
			)
		})
	}
}

func TestPushMapsPerCallDeadlineAndCancelToDeployCanceled(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := validConfigValues()

	for name, callErr := range map[string]error{
		"deadline exceeded": context.DeadlineExceeded,
		"context canceled":  context.Canceled,
	} {
		t.Run(name, func(t *testing.T) {
			fake := &fakeCDN{errAt: map[int]error{1: callErr}}
			handler := handlerWith(fake)

			message, err := handler.Push(context.Background(), deployRequest(values, cert, false))
			if message != "" {
				t.Fatalf("Push returned a message after a per-call timeout")
			}
			rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
			if !strings.Contains(rpcErr.Message, "canceled or timed out while contacting Aliyun CDN") {
				t.Fatalf("per-call timeout was not mapped to a canceled deploy message")
			}
			assertNoSecrets(t, rpcErr.Message,
				values[fieldAccessKeyID], values[fieldAccessKeySecret], values[fieldCDNDomain],
				cert.keyPEM, cert.certPEM, cert.chainPEM,
			)
		})
	}
}

func TestPushOmitsUnknownRemoteStatuses(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := validConfigValues()
	fake := &fakeCDN{responses: []*http.Response{
		describeResponse("request-status", "on but with injected text\n", "online with injected text"),
	}}
	handler := handlerWith(fake)

	message, err := handler.Push(context.Background(), deployRequest(values, cert, true))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	for _, injected := range []string{"injected text", "current SSL status", "current domain status"} {
		if strings.Contains(message, injected) {
			t.Fatalf("message echoed an unknown remote status or kept its label")
		}
	}
	if !strings.Contains(message, "request-status") {
		t.Fatalf("message omitted the safe request id")
	}
}

func TestAliyunLogOmitsAccessKeyID(t *testing.T) {
	var buffer bytes.Buffer
	previous := sdk.Logger
	sdk.Logger = sdk.NewLogger(&buffer)
	defer func() {
		sdk.Logger = previous
	}()

	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := validConfigValues()
	fake := &fakeCDN{responses: []*http.Response{
		errorResponse(http.StatusInternalServerError, "InternalError", "remote failure marker", "request-log"),
	}}
	handler := handlerWith(fake)

	if _, err := handler.Push(context.Background(), deployRequest(values, cert, false)); err == nil {
		t.Fatalf("Push accepted an error response")
	}

	logText := buffer.String()
	if !strings.Contains(logText, "Aliyun CDN request failed") {
		t.Fatalf("expected an Aliyun failure log line")
	}
	if strings.Contains(logText, values[fieldAccessKeyID]) {
		t.Fatalf("log contains the AccessKey ID")
	}
	if strings.Contains(logText, "ak_id") {
		t.Fatalf("log contains an AccessKey ID field, even masked")
	}
}

type emptyDomainConfig struct{}

func (emptyDomainConfig) Domains() []string { return nil }

type emptyDomainProvider struct{}

func (emptyDomainProvider) Kind() string  { return "empty-domain" }
func (emptyDomainProvider) Label() string { return "Empty Domain" }
func (emptyDomainProvider) ParseConfig(map[string]string) (providerConfig, error) {
	return emptyDomainConfig{}, nil
}
func (emptyDomainProvider) DryRun(context.Context, providerConfig) (deployResult, error) {
	return deployResult{}, sdk.Internal("must not be called")
}
func (emptyDomainProvider) Push(context.Context, providerConfig, sdk.DeployCertificate) (deployResult, error) {
	return deployResult{}, sdk.Internal("must not be called")
}

func TestHandlerRejectsConfigWithoutDomains(t *testing.T) {
	handler := &deployHandler{providers: providerRegistry{
		"empty-domain": emptyDomainProvider{},
	}}

	err := handler.Validate(context.Background(), "empty-domain", map[string]string{})
	assertInvalidConfigError(t, err, fieldCDNDomain)

	_, err = handler.Push(context.Background(), sdk.DeployRequest{
		Kind:        "empty-domain",
		Config:      map[string]string{},
		Certificate: sdk.DeployCertificate{},
	})
	assertInvalidConfigError(t, err, fieldCDNDomain)
}

func TestDefaultRegistryContainsExpectedProviders(t *testing.T) {
	registry := defaultProviders()
	want := map[string]string{
		targetKind:           providerLabel,
		tencentTargetKind:    tencentProviderLabel,
		huaweiTargetKind:     huaweiProviderLabel,
		cloudflareTargetKind: cloudflareProviderLabel,
		baiduTargetKind:      baiduProviderLabel,
		volcengineTargetKind: volcengineProviderLabel,
		qiniuTargetKind:      qiniuProviderLabel,
		bunnyTargetKind:      bunnyProviderLabel,
		ucloudTargetKind:     ucloudProviderLabel,
		fastlyTargetKind:     fastlyProviderLabel,
	}
	if len(registry) != len(want) {
		t.Fatalf("registry has %d providers, want %d", len(registry), len(want))
	}
	for kind, label := range want {
		p, ok := registry[kind]
		if !ok {
			t.Fatalf("registry is missing %q", kind)
		}
		if p.Label() != label {
			t.Fatalf("provider %q label = %q", kind, p.Label())
		}
	}
}
