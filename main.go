package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	cdn "github.com/alibabacloud-go/cdn-20180510/v10/client"
	"github.com/alibabacloud-go/tea/tea"
	sdk "github.com/nginxui/plugin-sdk-go"
)

func main() {
	sdk.Serve(sdk.Plugin{Deploy: newDeployHandler()})
}

type clientFactory func(cfg config) (cdnAPI, error)

// deployHandler implements sdk.DeployHandler and sdk.DeployValidator for the
// aliyun-cdn target kind.
type deployHandler struct {
	newClient clientFactory
}

func newDeployHandler() *deployHandler {
	return &deployHandler{newClient: newCDNClient}
}

func (h *deployHandler) clientFor(cfg config) (cdnAPI, error) {
	if h.newClient != nil {
		return h.newClient(cfg)
	}
	return newCDNClient(cfg)
}

// Validate checks the target configuration without contacting Aliyun.
func (h *deployHandler) Validate(_ context.Context, kind string, values map[string]string) error {
	if kind != targetKind {
		return sdk.InvalidParams(fmt.Sprintf("unsupported deploy target kind %q", kind))
	}
	_, err := parseConfig(values)
	return err
}

// Push uploads the certificate to the configured Aliyun CDN accelerated
// domain, or, for a dry run, only verifies the credentials and the domain.
func (h *deployHandler) Push(ctx context.Context, req sdk.DeployRequest) (string, error) {
	if req.Kind != targetKind {
		return "", sdk.InvalidParams(fmt.Sprintf("unsupported deploy target kind %q", req.Kind))
	}

	cfg, err := parseConfig(req.Config)
	if err != nil {
		return "", err
	}
	leaf, err := validateCertificate(req.Certificate, cfg)
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", sdk.Internal("deploy request was canceled before contacting Aliyun CDN")
	}

	sdk.Infof("deploy push kind=%s dry_run=%t", targetKind, req.DryRun)

	client, err := h.clientFor(cfg)
	if err != nil {
		return "", aliyunFailure(err, cfg)
	}

	if req.DryRun {
		return h.dryRun(ctx, client, cfg, leaf)
	}

	return h.push(ctx, client, cfg, req.Certificate, leaf)
}

func (h *deployHandler) dryRun(ctx context.Context, client cdnAPI, cfg config, leaf *x509.Certificate) (string, error) {
	resp, err := client.DescribeCdnDomainDetail(ctx, &cdn.DescribeCdnDomainDetailRequest{
		DomainName: tea.String(cfg.CDNDomain),
	})
	if ctx.Err() != nil {
		return "", sdk.Internal("deploy request canceled or timed out while contacting Aliyun CDN")
	}
	if err != nil {
		return "", aliyunFailure(err, cfg)
	}
	if resp == nil || resp.Body == nil || resp.Body.GetDomainDetailModel == nil {
		return "", sdk.Internal("Aliyun CDN returned an empty domain detail response")
	}

	requestID := tea.StringValue(resp.Body.RequestId)
	status := tea.StringValue(resp.Body.GetDomainDetailModel.ServerCertificateStatus)
	sdk.Infof("deploy dry run succeeded request_id=%s", requestID)
	return dryRunMessage(leaf.NotAfter, status, requestID), nil
}

func (h *deployHandler) push(ctx context.Context, client cdnAPI, cfg config, cert sdk.DeployCertificate, leaf *x509.Certificate) (string, error) {
	resp, err := client.SetCdnDomainSSLCertificate(ctx, &cdn.SetCdnDomainSSLCertificateRequest{
		DomainName:  tea.String(cfg.CDNDomain),
		CertType:    tea.String("upload"),
		SSLProtocol: tea.String("on"),
		SSLPub:      tea.String(fullChainPEM(cert)),
		SSLPri:      tea.String(cert.PrivateKeyPEM),
		CertRegion:  tea.String(cfg.CertRegion),
	})
	if ctx.Err() != nil {
		return "", sdk.Internal("deploy request canceled or timed out while contacting Aliyun CDN")
	}
	if err != nil {
		return "", aliyunFailure(err, cfg)
	}

	requestID := ""
	if resp != nil && resp.Body != nil {
		requestID = tea.StringValue(resp.Body.RequestId)
	} else {
		sdk.Warnf("deploy push returned an empty response body from Aliyun CDN; treating it as success")
	}
	sdk.Infof("deploy push succeeded request_id=%s", requestID)
	return successMessage(leaf.NotAfter, requestID), nil
}

// validateCertificate proves that the certificate and private key form a
// pair, parses the leaf and checks that it covers the CDN domain.
func validateCertificate(cert sdk.DeployCertificate, cfg config) (*x509.Certificate, error) {
	if strings.TrimSpace(cert.CertificatePEM) == "" {
		return nil, sdk.InvalidParams("certificate_pem is empty")
	}
	if strings.TrimSpace(cert.PrivateKeyPEM) == "" {
		return nil, sdk.InvalidParams("private_key_pem is empty")
	}

	pair, err := tls.X509KeyPair([]byte(cert.CertificatePEM), []byte(cert.PrivateKeyPEM))
	if err != nil {
		return nil, sdk.InvalidParams("certificate_pem and private_key_pem are not a valid certificate and private key pair")
	}
	if len(pair.Certificate) == 0 {
		return nil, sdk.InvalidParams("certificate_pem does not contain a certificate")
	}

	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, sdk.InvalidParams("certificate_pem is not a valid X.509 certificate")
	}
	if !certificateCoversDomain(leaf, cfg.CDNDomain) {
		return nil, sdk.InvalidConfig(fieldCDNDomain,
			"The certificate does not cover the configured CDN domain. Add the exact hostname or a matching single-level wildcard to the certificate")
	}
	return leaf, nil
}

// fullChainPEM returns the leaf followed by the intermediates and ends with a
// newline, which is what Aliyun CDN expects in SSLPub.
func fullChainPEM(cert sdk.DeployCertificate) string {
	chain := sdk.FullChainPEM(cert)
	if chain != "" && !strings.HasSuffix(chain, "\n") {
		chain += "\n"
	}
	return chain
}

func dryRunMessage(notAfter time.Time, sslStatus, requestID string) string {
	var b strings.Builder
	b.WriteString("Dry run: Aliyun CDN credentials and target verified; would upload the certificate")
	fmt.Fprintf(&b, " (expires %s) with SSL enabled", notAfter.UTC().Format(time.RFC3339))
	if sslStatus != "" {
		fmt.Fprintf(&b, "; current SSL status is %s", sslStatus)
	}
	b.WriteString(". No changes were made")
	if requestID != "" {
		fmt.Fprintf(&b, " (RequestId: %s)", requestID)
	}
	b.WriteString(".")
	return b.String()
}

func successMessage(notAfter time.Time, requestID string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Certificate deployed to the Aliyun CDN target with SSL enabled; expires %s",
		notAfter.UTC().Format(time.RFC3339))
	if requestID != "" {
		fmt.Fprintf(&b, "; RequestId: %s", requestID)
	}
	b.WriteString(".")
	return b.String()
}
