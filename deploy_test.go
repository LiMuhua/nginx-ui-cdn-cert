package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	cdn "github.com/alibabacloud-go/cdn-20180510/v10/client"
	"github.com/alibabacloud-go/tea/dara"
	"github.com/alibabacloud-go/tea/tea"
	"github.com/nginxui/plugin-sdk-go/protocol"
)

func TestPushDryRunOnlyCallsDescribe(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := validConfigValues()
	values[fieldCertRegion] = regionInternational
	fake := &fakeCDN{describeResp: describeResponse("request-dry-run", "cdn.example.com", "off")}
	handler := handlerWith(fake)

	message, err := handler.Push(context.Background(), deployRequest(values, cert, true))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if fake.describeCalls != 1 {
		t.Fatalf("Describe calls = %d, want 1", fake.describeCalls)
	}
	if fake.setCalls != 0 {
		t.Fatalf("Set calls = %d, want 0 in a dry run", fake.setCalls)
	}
	if got := tea.StringValue(fake.describeReq.DomainName); got != "cdn.example.com" {
		t.Fatalf("Describe DomainName was not the configured value")
	}
	for _, want := range []string{"Dry run", "No changes were made", "request-dry-run", "1 CDN domain", "current SSL status is off", cert.leaf.NotAfter.UTC().Format(time.RFC3339)} {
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
	fake := &fakeCDN{setResp: setResponse("request-set")}
	handler := handlerWith(fake)

	message, err := handler.Push(context.Background(), deployRequest(values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if fake.setCalls != 1 {
		t.Fatalf("Set calls = %d, want 1", fake.setCalls)
	}
	if fake.describeCalls != 0 {
		t.Fatalf("Describe calls = %d, want 0 for a real push", fake.describeCalls)
	}

	req := fake.setReq
	if got := tea.StringValue(req.DomainName); got != "cdn.example.com" {
		t.Fatalf("DomainName was not the configured value")
	}
	if got := tea.StringValue(req.CertType); got != "upload" {
		t.Fatalf("CertType = %q", got)
	}
	if got := tea.StringValue(req.SSLProtocol); got != "on" {
		t.Fatalf("SSLProtocol = %q", got)
	}
	if got := tea.StringValue(req.CertRegion); got != regionInternational {
		t.Fatalf("CertRegion was not the configured value")
	}
	if got := tea.StringValue(req.SSLPri); got != cert.keyPEM {
		t.Fatalf("SSLPri does not match the certificate private key")
	}

	wantChain := cert.certPEM
	if !strings.HasSuffix(wantChain, "\n") {
		wantChain += "\n"
	}
	wantChain += cert.chainPEM
	if !strings.HasSuffix(wantChain, "\n") {
		wantChain += "\n"
	}
	if got := tea.StringValue(req.SSLPub); got != wantChain {
		t.Fatalf("SSLPub does not contain leaf followed by chain")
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
	fake := &fakeCDN{describeResps: []*cdn.DescribeCdnDomainDetailResponse{
		describeResponse("request-first", "a.example.com", "off"),
		describeResponse("request-second", "b.example.com", "on"),
		describeResponse("request-third", "c.example.com", "on"),
	}}
	handler := handlerWith(fake)

	message, err := handler.Push(context.Background(), deployRequest(values, cert, true))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if fake.describeCalls != 3 {
		t.Fatalf("Describe calls = %d, want 3", fake.describeCalls)
	}
	if fake.setCalls != 0 {
		t.Fatalf("Set calls = %d, want 0 in a dry run", fake.setCalls)
	}
	wantDomains := []string{"a.example.com", "b.example.com", "c.example.com"}
	for i, want := range wantDomains {
		if got := tea.StringValue(fake.describeReqs[i].DomainName); got != want {
			t.Fatalf("Describe request %d DomainName was not the expected entry", i+1)
		}
	}
	for _, want := range []string{"Dry run", "3 CDN domains", "request-first", "current SSL status is off", cert.leaf.NotAfter.UTC().Format(time.RFC3339)} {
		if !strings.Contains(message, want) {
			t.Fatalf("dry run message does not contain the required token")
		}
	}
	if strings.Contains(message, "request-second") || strings.Contains(message, "request-third") {
		t.Fatalf("dry run message used a RequestId other than the first domain")
	}
	if strings.Contains(message, "current SSL status is on") {
		t.Fatalf("dry run message used an SSL status other than the first domain")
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
	fake := &fakeCDN{setResps: []*cdn.SetCdnDomainSSLCertificateResponse{
		setResponse("request-first"),
		setResponse("request-second"),
		setResponse("request-third"),
	}}
	handler := handlerWith(fake)

	message, err := handler.Push(context.Background(), deployRequest(values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if fake.setCalls != 3 {
		t.Fatalf("Set calls = %d, want 3", fake.setCalls)
	}
	if fake.describeCalls != 0 {
		t.Fatalf("Describe calls = %d, want 0 for a real push", fake.describeCalls)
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
		req := fake.setReqs[i]
		if got := tea.StringValue(req.DomainName); got != want {
			t.Fatalf("Set request %d DomainName was not the expected entry", i+1)
		}
		if got := tea.StringValue(req.CertType); got != "upload" {
			t.Fatalf("Set request %d CertType was not upload", i+1)
		}
		if got := tea.StringValue(req.SSLProtocol); got != "on" {
			t.Fatalf("Set request %d SSLProtocol was not on", i+1)
		}
		if got := tea.StringValue(req.CertRegion); got != regionInternational {
			t.Fatalf("Set request %d CertRegion was not the configured value", i+1)
		}
		if got := tea.StringValue(req.SSLPri); got != cert.keyPEM {
			t.Fatalf("Set request %d SSLPri does not match the private key", i+1)
		}
		if got := tea.StringValue(req.SSLPub); got != wantChain {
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
	if fake.describeCalls != 0 || fake.setCalls != 0 {
		t.Fatalf("Aliyun API was called although one domain is not covered")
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
	fake := &fakeCDN{
		setResp: setResponse("request-multi"),
		setErrAt: map[int]error{
			2: dara.NewSDKError(map[string]interface{}{
				"code":       "InternalError",
				"message":    "upstream failed for b.example.com",
				"statusCode": 500,
			}),
		},
	}
	handler := handlerWith(fake)

	message, err := handler.Push(context.Background(), deployRequest(values, cert, false))
	if message != "" {
		t.Fatalf("Push returned a message after a failure")
	}
	rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if fake.setCalls != 2 {
		t.Fatalf("Set calls = %d, want 2 and no call for the third domain", fake.setCalls)
	}
	if len(fake.setReqs) != 2 {
		t.Fatalf("recorded %d Set requests, want 2", len(fake.setReqs))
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

	fake := &fakeCDN{setResp: setResponse("request-multi")}
	fake.setHook = func(context.Context) {
		if fake.setCalls == 2 {
			cancel()
		}
	}
	handler := handlerWith(fake)

	message, err := handler.Push(ctx, deployRequest(values, cert, false))
	if message != "" {
		t.Fatalf("Push returned a message after cancellation")
	}
	rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if fake.setCalls != 2 {
		t.Fatalf("Set calls = %d, want 2 and no call for the third domain", fake.setCalls)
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
	fake := &fakeCDN{
		setErrAt: map[int]error{
			1: dara.NewSDKError(map[string]interface{}{
				"code":       "InvalidDomain.NotFound",
				"message":    "The specified domain a.example.com does not exist.",
				"statusCode": 404,
			}),
		},
	}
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
	if fake.setCalls != 1 {
		t.Fatalf("Set calls = %d, want 1", fake.setCalls)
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
		err       error
		wantField string
	}{
		{
			name:      "invalid access key id",
			err:       dara.NewSDKError(map[string]interface{}{"code": "InvalidAccessKeyId.NotFound", "message": "The specified AccessKey ID does not exist.", "statusCode": 404}),
			wantField: fieldAccessKeyID,
		},
		{
			name:      "signature mismatch",
			err:       dara.NewSDKError(map[string]interface{}{"code": "SignatureDoesNotMatch", "message": "The request signature does not match.", "statusCode": 400}),
			wantField: fieldAccessKeySecret,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeCDN{setErrAt: map[int]error{2: tc.err}}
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
			if fake.setCalls != 2 {
				t.Fatalf("Set calls = %d, want 2", fake.setCalls)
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
	fake := &fakeCDN{describeResps: []*cdn.DescribeCdnDomainDetailResponse{
		describeResponse("request-first", "a.example.com", "off"),
		describeResponse("request-second", "b.example.com", "on"),
		describeResponse("request-third", "c.example.com", "on"),
	}}
	fake.describeHook = func(context.Context) {
		time.Sleep(50 * time.Millisecond)
	}
	handler := handlerWith(fake)

	message, err := handler.Push(context.Background(), deployRequest(values, cert, true))
	if message != "" {
		t.Fatalf("Push returned a message after the overall timeout")
	}
	rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if fake.describeCalls != 1 {
		t.Fatalf("Describe calls = %d, want 1 and no later domains", fake.describeCalls)
	}
	if fake.setCalls != 0 {
		t.Fatalf("Set calls = %d, want 0 in a dry run", fake.setCalls)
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
	fake := &fakeCDN{
		setResps: []*cdn.SetCdnDomainSSLCertificateResponse{setResponse("request-first")},
		setErrAt: map[int]error{
			2: dara.NewSDKError(map[string]interface{}{
				"code":       "InvalidDomain.NotFound",
				"message":    "The specified domain b.example.com does not exist.",
				"statusCode": 404,
			}),
		},
	}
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
	if fake.setCalls != 2 {
		t.Fatalf("Set calls = %d, want 2", fake.setCalls)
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
	fake := &fakeCDN{
		describeResps: []*cdn.DescribeCdnDomainDetailResponse{
			describeResponse("request-first", "a.example.com", "off"),
		},
		describeErrAt: map[int]error{
			2: dara.NewSDKError(map[string]interface{}{
				"code":       "InvalidDomain.NotFound",
				"message":    "The specified domain b.example.com does not exist.",
				"statusCode": 404,
			}),
		},
	}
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
	if fake.describeCalls != 2 {
		t.Fatalf("Describe calls = %d, want 2", fake.describeCalls)
	}
	if fake.setCalls != 0 {
		t.Fatalf("Set calls = %d, want 0 in a dry run", fake.setCalls)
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

	fake := &fakeCDN{describeResps: []*cdn.DescribeCdnDomainDetailResponse{
		describeResponse("request-first", "a.example.com", "off"),
		describeResponse("request-second", "b.example.com", "on"),
		describeResponse("request-third", "c.example.com", "on"),
	}}
	fake.describeHook = func(context.Context) {
		if fake.describeCalls == 2 {
			cancel()
		}
	}
	handler := handlerWith(fake)

	message, err := handler.Push(ctx, deployRequest(values, cert, true))
	if message != "" {
		t.Fatalf("Push returned a message after cancellation")
	}
	rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if fake.describeCalls != 2 {
		t.Fatalf("Describe calls = %d, want 2 and no call for the third domain", fake.describeCalls)
	}
	if fake.setCalls != 0 {
		t.Fatalf("Set calls = %d, want 0 in a dry run", fake.setCalls)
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

func TestPushDefaultsRegionToCnHangzhou(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	fake := &fakeCDN{setResp: setResponse("request-default-region")}
	handler := handlerWith(fake)

	if _, err := handler.Push(context.Background(), deployRequest(validConfigValues(), cert, false)); err != nil {
		t.Fatalf("Push returned %v", err)
	}
	if got := tea.StringValue(fake.setReq.CertRegion); got != regionDefault {
		t.Fatalf("CertRegion was not the default value")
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
	if fake.describeCalls != 0 || fake.setCalls != 0 {
		t.Fatalf("Aliyun API was called for an invalid key pair")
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
	if fake.describeCalls != 0 || fake.setCalls != 0 {
		t.Fatalf("Aliyun API was called although the certificate does not cover the domain")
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
	if fake.describeCalls != 0 || fake.setCalls != 0 {
		t.Fatalf("Aliyun API was called with an empty config")
	}
}

func TestPushRejectsUnknownKind(t *testing.T) {
	fake := &fakeCDN{}
	handler := handlerWith(fake)

	req := deployRequest(validConfigValues(), testCert{}, false)
	req.Kind = "not-aliyun-cdn"

	_, err := handler.Push(context.Background(), req)
	assertRPCErrorCode(t, err, protocol.CodeInvalidParams)
	if fake.describeCalls != 0 || fake.setCalls != 0 {
		t.Fatalf("Aliyun API was called for an unknown kind")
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
		err        error
		wantCode   int
		wantField  string
		remoteText string
	}{
		{
			name:      "invalid access key id",
			err:       dara.NewSDKError(map[string]interface{}{"code": "InvalidAccessKeyId.NotFound", "message": "The specified AccessKey ID does not exist.", "statusCode": 404}),
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldAccessKeyID,
		},
		{
			name:      "invalid access key secret",
			err:       dara.NewSDKError(map[string]interface{}{"code": "InvalidAccessKeySecret", "message": "The specified AccessKey Secret is invalid.", "statusCode": 400}),
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldAccessKeySecret,
		},
		{
			name:      "signature mismatch",
			err:       dara.NewSDKError(map[string]interface{}{"code": "SignatureDoesNotMatch", "message": "The request signature does not match.", "statusCode": 400}),
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldAccessKeySecret,
		},
		{
			name:      "tea signature mismatch",
			err:       tea.NewSDKError(map[string]interface{}{"code": "SignatureDoesNotMatch", "message": "The request signature does not match.", "statusCode": 400}),
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldAccessKeySecret,
		},
		{
			name:      "forbidden with a domain in the remote message",
			err:       dara.NewSDKError(map[string]interface{}{"code": "Forbidden", "message": "You are not authorized to manage domain cdn.example.com.", "statusCode": 403}),
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldAccessKeyID,
		},
		{
			name:      "domain not found",
			err:       dara.NewSDKError(map[string]interface{}{"code": "InvalidDomain.NotFound", "message": "The specified domain does not exist.", "statusCode": 404}),
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldCDNDomain,
		},
		{
			name:      "invalid domain name",
			err:       dara.NewSDKError(map[string]interface{}{"code": "InvalidDomainName.NotFound", "message": "The domain name is not found.", "statusCode": 400}),
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldCDNDomain,
		},
		{
			name:      "invalid parameter that mentions a domain",
			err:       dara.NewSDKError(map[string]interface{}{"code": "InvalidParameter", "message": "The domain cdn.example.com is invalid.", "statusCode": 400}),
			wantCode:  protocol.CodeInvalidConfig,
			wantField: fieldCDNDomain,
		},
		{
			name:       "internal error that mentions a domain",
			err:        dara.NewSDKError(map[string]interface{}{"code": "InternalError", "message": "upstream failed for domain cdn.example.com", "statusCode": 500}),
			wantCode:   protocol.CodeInternalError,
			remoteText: "upstream failed",
		},
		{
			name:       "invalid parameter with a server error and a domain",
			err:        dara.NewSDKError(map[string]interface{}{"code": "InvalidParameter", "message": "server failed for domain cdn.example.com", "statusCode": 500}),
			wantCode:   protocol.CodeInternalError,
			remoteText: "server failed",
		},
		{
			name:       "other failure",
			err:        dara.NewSDKError(map[string]interface{}{"code": "InternalError", "message": "temporary upload failure", "statusCode": 500}),
			wantCode:   protocol.CodeInternalError,
			remoteText: "temporary upload failure",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeCDN{setErr: tc.err}
			handler := handlerWith(fake)
			_, err := handler.Push(context.Background(), deployRequest(values, cert, false))
			if tc.wantCode == protocol.CodeInvalidConfig {
				assertInvalidConfigError(t, err, tc.wantField)
				assertNoSecrets(t, err.Error(), akID, akSecret, domain, values[fieldCertRegion], cert.keyPEM, cert.certPEM, cert.chainPEM)
				return
			}
			rpcErr := assertRPCErrorCode(t, err, tc.wantCode)
			if strings.Contains(rpcErr.Message, "\n") || strings.Contains(rpcErr.Message, "\r") {
				t.Fatalf("internal message is not one line")
			}
			if tc.remoteText != "" && strings.Contains(rpcErr.Message, tc.remoteText) {
				t.Fatalf("internal message echoed the remote message")
			}
			assertNoSecrets(t, rpcErr.Message, akID, akSecret, domain, values[fieldCertRegion], cert.keyPEM, cert.certPEM, cert.chainPEM)
		})
	}

	fake := &fakeCDN{setErr: dara.NewSDKError(map[string]interface{}{
		"code":       "InternalError",
		"message":    "upload failed with " + akSecret + " and " + domain + "\nretry later",
		"statusCode": 500,
	})}
	handler := handlerWith(fake)
	_, err := handler.Push(context.Background(), deployRequest(values, cert, false))
	rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
	assertNoSecrets(t, rpcErr.Message, akID, akSecret, domain, values[fieldCertRegion], cert.keyPEM, cert.certPEM, cert.chainPEM)
	if strings.Contains(rpcErr.Message, "upload failed") || strings.Contains(rpcErr.Message, "retry later") {
		t.Fatalf("internal message leaked remote text")
	}
	if strings.Contains(rpcErr.Message, "[redacted]") {
		t.Fatalf("internal message still contains redaction markers; remote text must be omitted entirely")
	}
	if strings.Contains(rpcErr.Message, "\n") {
		t.Fatalf("internal message is not one line")
	}
}

func TestPushDryRunMapsDescribeError(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := validConfigValues()
	fake := &fakeCDN{
		describeErr: dara.NewSDKError(map[string]interface{}{
			"code":       "InvalidAccessKeyId.NotFound",
			"message":    "The specified AccessKey ID does not exist.",
			"statusCode": 404,
		}),
	}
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
	if fake.setCalls != 0 {
		t.Fatalf("Set was called during a failed dry run")
	}
}

func TestPushRejectsEmptyCertificate(t *testing.T) {
	fake := &fakeCDN{}
	handler := handlerWith(fake)

	req := deployRequest(validConfigValues(), testCert{}, false)
	_, err := handler.Push(context.Background(), req)
	assertRPCErrorCode(t, err, protocol.CodeInvalidParams)
	if fake.describeCalls != 0 || fake.setCalls != 0 {
		t.Fatalf("Aliyun API was called with an empty certificate")
	}
}

func TestPushWithCanceledContextDoesNotCallAliyun(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := validConfigValues()
	fake := &fakeCDN{}
	handler := handlerWith(fake)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := handler.Push(ctx, deployRequest(values, cert, false))
	assertRPCErrorCode(t, err, protocol.CodeInternalError)
	if fake.describeCalls != 0 || fake.setCalls != 0 {
		t.Fatalf("Aliyun API was called although the request context was already canceled")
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
		name   string
		dryRun bool
	}{
		{name: "dry run", dryRun: true},
		{name: "real push", dryRun: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			fake := &fakeCDN{}
			if tc.dryRun {
				fake.describeResp = describeResponse("request-canceled", "cdn.example.com", "off")
				fake.describeHook = func(context.Context) { cancel() }
			} else {
				fake.setResp = setResponse("request-canceled")
				fake.setHook = func(context.Context) { cancel() }
			}
			handler := handlerWith(fake)

			message, err := handler.Push(ctx, deployRequest(values, cert, tc.dryRun))
			if message != "" {
				t.Fatalf("Push returned a success message after cancellation")
			}
			rpcErr := assertRPCErrorCode(t, err, protocol.CodeInternalError)
			if !strings.Contains(rpcErr.Message, "canceled or timed out while contacting Aliyun CDN") {
				t.Fatalf("unexpected cancellation message")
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
	fake := &fakeCDN{setResp: &cdn.SetCdnDomainSSLCertificateResponse{}}
	handler := handlerWith(fake)

	message, err := handler.Push(context.Background(), deployRequest(values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v for an empty response body", err)
	}
	if fake.setCalls != 1 {
		t.Fatalf("Set calls = %d, want 1", fake.setCalls)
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
}

func TestPushNilSetResponseIsStillSuccess(t *testing.T) {
	cert := makeTestCertificate(t, []string{"cdn.example.com"})
	values := validConfigValues()
	fake := &fakeCDN{setResp: nil}
	handler := handlerWith(fake)

	message, err := handler.Push(context.Background(), deployRequest(values, cert, false))
	if err != nil {
		t.Fatalf("Push returned %v for a nil response", err)
	}
	if fake.setCalls != 1 {
		t.Fatalf("Set calls = %d, want 1", fake.setCalls)
	}
	if !strings.Contains(message, cert.leaf.NotAfter.UTC().Format(time.RFC3339)) {
		t.Fatalf("success message does not contain the expiry")
	}
	assertNoSecrets(t, message,
		values[fieldAccessKeyID],
		values[fieldAccessKeySecret],
		values[fieldCDNDomain],
		"example.com",
		cert.keyPEM,
		cert.certPEM,
		cert.chainPEM,
	)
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

			fake := &fakeCDN{
				describeResp: describeResponse("request-name", "a.example.com", "off"),
				setResp:      setResponse("request-name"),
			}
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
