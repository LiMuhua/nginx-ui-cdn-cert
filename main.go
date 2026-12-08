package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	cdn "github.com/alibabacloud-go/cdn-20180510/v10/client"
	"github.com/alibabacloud-go/tea/tea"
	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"
)

func main() {
	sdk.Serve(sdk.Plugin{Deploy: newDeployHandler()})
}

type clientFactory func(cfg config) (cdnAPI, error)

var deployTotalTimeout = 4 * time.Minute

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
	ctx, cancel := context.WithTimeout(ctx, deployTotalTimeout)
	defer cancel()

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
	requestID := ""
	status := ""
	for i, domain := range cfg.CDNDomains {
		resp, err := client.DescribeCdnDomainDetail(ctx, &cdn.DescribeCdnDomainDetailRequest{
			DomainName: tea.String(domain),
		})
		if ctx.Err() != nil {
			return "", sdk.Internal("deploy request canceled or timed out while contacting Aliyun CDN")
		}
		if err != nil {
			return "", withDomainEntry(aliyunFailure(err, cfg), i+1, len(cfg.CDNDomains))
		}
		if resp == nil || resp.Body == nil || resp.Body.GetDomainDetailModel == nil {
			return "", sdk.Internal("Aliyun CDN returned an empty domain detail response")
		}
		if i == 0 {
			requestID = tea.StringValue(resp.Body.RequestId)
			status = tea.StringValue(resp.Body.GetDomainDetailModel.ServerCertificateStatus)
		}
	}

	sdk.Infof("deploy dry run succeeded domains=%d request_id=%s", len(cfg.CDNDomains), requestID)
	return dryRunMessage(len(cfg.CDNDomains), leaf.NotAfter, status, requestID), nil
}

func (h *deployHandler) push(ctx context.Context, client cdnAPI, cfg config, cert sdk.DeployCertificate, leaf *x509.Certificate) (string, error) {
	requestID := ""
	for i, domain := range cfg.CDNDomains {
		resp, err := client.SetCdnDomainSSLCertificate(ctx, &cdn.SetCdnDomainSSLCertificateRequest{
			DomainName:  tea.String(domain),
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
			return "", withDomainEntry(aliyunFailure(err, cfg), i+1, len(cfg.CDNDomains))
		}

		if resp != nil && resp.Body != nil {
			if i == 0 {
				requestID = tea.StringValue(resp.Body.RequestId)
			}
		} else {
			sdk.Warnf("deploy push returned an empty response body from Aliyun CDN; treating it as success")
		}
	}

	sdk.Infof("deploy push succeeded domains=%d request_id=%s", len(cfg.CDNDomains), requestID)
	return successMessage(len(cfg.CDNDomains), leaf.NotAfter, requestID), nil
}

// withDomainEntry annotates an InvalidConfig error for the cdn_domain field
// with the one-based entry index and total count. It never includes the
// domain value. Other errors pass through unchanged.
func withDomainEntry(err error, entry, total int) error {
	var rpcErr *protocol.Error
	if !errors.As(err, &rpcErr) || rpcErr.Code != protocol.CodeInvalidConfig {
		return err
	}
	data, ok := rpcErr.Data.(protocol.InvalidConfigData)
	if !ok || data.Field != fieldCDNDomain {
		return err
	}
	return &protocol.Error{
		Code:    rpcErr.Code,
		Message: fmt.Sprintf("%s (entry %d of %d)", rpcErr.Message, entry, total),
		Data:    rpcErr.Data,
	}
}

// validateCertificate proves that the certificate and private key form a
// pair, parses the leaf and checks that it covers every CDN domain.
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
	for i, domain := range cfg.CDNDomains {
		if !certificateCoversDomain(leaf, domain) {
			return nil, sdk.InvalidConfig(fieldCDNDomain,
				fmt.Sprintf("The certificate does not cover CDN domain entry %d of %d. Add the exact hostname or a matching single-level wildcard to the certificate",
					i+1, len(cfg.CDNDomains)))
		}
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

func dryRunMessage(domainCount int, notAfter time.Time, sslStatus, requestID string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Dry run: Aliyun CDN credentials and %s verified; would upload the certificate", domainCountLabel(domainCount))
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

func successMessage(domainCount int, notAfter time.Time, requestID string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Certificate deployed to %s on the Aliyun CDN target with SSL enabled; expires %s",
		domainCountLabel(domainCount), notAfter.UTC().Format(time.RFC3339))
	if requestID != "" {
		fmt.Fprintf(&b, "; RequestId: %s", requestID)
	}
	b.WriteString(".")
	return b.String()
}

func domainCountLabel(count int) string {
	if count == 1 {
		return "1 CDN domain"
	}
	return fmt.Sprintf("%d CDN domains", count)
}
