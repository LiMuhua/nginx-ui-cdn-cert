package deploy

import (
	"fmt"
	"strings"
	"time"
)

func dryRunMessage(label string, domainCount int, notAfter time.Time, sslStatus, domainStatus, requestID string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Dry run: %s credentials and %s verified; would upload the certificate", label, domainCountLabel(domainCount))
	fmt.Fprintf(&b, " (expires %s) with SSL enabled", notAfter.UTC().Format(time.RFC3339))
	if sslStatus != "" {
		fmt.Fprintf(&b, "; current SSL status is %s", sslStatus)
	}
	if domainStatus != "" {
		fmt.Fprintf(&b, "; current domain status is %s", domainStatus)
	}
	b.WriteString(". No changes were made")
	if requestID != "" {
		fmt.Fprintf(&b, " (RequestId: %s)", requestID)
	}
	b.WriteString(".")
	return b.String()
}

func successMessage(label string, domainCount int, notAfter time.Time, requestID string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Certificate deployed to %s on the %s target with SSL enabled; expires %s",
		domainCountLabel(domainCount), label, notAfter.UTC().Format(time.RFC3339))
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
