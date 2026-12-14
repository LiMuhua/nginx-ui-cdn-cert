package deploy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	sdk "github.com/nginxui/plugin-sdk-go"
	"github.com/nginxui/plugin-sdk-go/protocol"

	"github.com/limuhua/cdn-cert/internal/provider/aliyun"
	"github.com/limuhua/cdn-cert/internal/providertest"
	"github.com/limuhua/cdn-cert/internal/target"
)

// contractLocales is the exact host locale set the plugin supports.
var contractLocales = []string{
	"en", "zh_CN", "zh_TW", "fr_FR", "es", "de_DE", "ru_RU", "vi_VN",
	"ko_KR", "tr_TR", "ar", "uk_UA", "ja_JP", "pt_PT", "it_IT",
}

func invalidConfigDetail(t *testing.T, err error) string {
	t.Helper()

	var rpcErr *protocol.Error
	if !errors.As(err, &rpcErr) {
		t.Fatalf("expected *protocol.Error, got %T: %v", err, err)
	}
	if rpcErr.Code != protocol.CodeInvalidConfig {
		t.Fatalf("expected code %d, got %d: %s", protocol.CodeInvalidConfig, rpcErr.Code, rpcErr.Message)
	}
	data, ok := rpcErr.Data.(protocol.InvalidConfigData)
	if !ok {
		t.Fatalf("expected InvalidConfigData, got %T", rpcErr.Data)
	}
	if data.Field != target.FieldCDNDomain {
		t.Fatalf("expected field %q, got %q", target.FieldCDNDomain, data.Field)
	}
	return rpcErr.Message
}

func TestDetailCatalogCoversContractLocales(t *testing.T) {
	for _, locale := range contractLocales {
		messages, ok := detailCatalogs[locale]
		if !ok {
			t.Fatalf("catalog is missing locale %q", locale)
		}
		if messages.requiredDomains == "" {
			t.Fatalf("%s: required-domain detail is empty", locale)
		}
		details := map[string]string{
			"sanUncovered":         messages.sanUncovered,
			"sanWildcardUncovered": messages.sanWildcardUncovered,
		}
		for name, detail := range details {
			if strings.Count(detail, "%d") != 2 {
				t.Fatalf("%s.%s: detail does not carry exactly two numbers: %q", locale, name, detail)
			}
			rendered := fmt.Sprintf(detail, 2, 7)
			if strings.Contains(rendered, "%!") {
				t.Fatalf("%s.%s: detail does not format: %q", locale, name, rendered)
			}
			for _, number := range []string{"2", "7"} {
				if !strings.Contains(rendered, number) {
					t.Fatalf("%s.%s: rendered detail lost %q: %q", locale, name, number, rendered)
				}
			}
		}
	}

	if got := messagesForLocale(""); got != englishDetailMessages {
		t.Fatalf("empty locale did not fall back to English")
	}
	if got := messagesForLocale("zh-CN"); got != englishDetailMessages {
		t.Fatalf("zh-CN must not be treated as zh_CN")
	}
	if got := messagesForLocale("xx_YY"); got != englishDetailMessages {
		t.Fatalf("unknown locale did not fall back to English")
	}
}

func TestValidateLocalizesCoverageDetail(t *testing.T) {
	cases := []struct {
		name   string
		locale string
		want   string
	}{
		{"simplified chinese", "zh_CN", fmt.Sprintf(detailCatalogs["zh_CN"].sanUncovered, 2, 2)},
		{"traditional chinese", "zh_TW", fmt.Sprintf(detailCatalogs["zh_TW"].sanUncovered, 2, 2)},
		{"english", "en", fmt.Sprintf(englishDetailMessages.sanUncovered, 2, 2)},
		{"empty", "", fmt.Sprintf(englishDetailMessages.sanUncovered, 2, 2)},
		{"unknown", "xx_YY", fmt.Sprintf(englishDetailMessages.sanUncovered, 2, 2)},
		{"hyphenated chinese", "zh-CN", fmt.Sprintf(englishDetailMessages.sanUncovered, 2, 2)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeProvider{
				kind:    "fake-kind",
				label:   "Fake CDN",
				domains: []string{"a.example.com", "b.example.com"},
			}
			handler := handlerWith(fake)

			err := handler.ValidateWithCertificate(context.Background(), protocol.DeployValidateParams{
				Kind:        "fake-kind",
				Config:      map[string]string{},
				Certificate: &sdk.DeployCertificateContext{Domains: []string{"a.example.com"}},
				Locale:      tc.locale,
			})
			if got := invalidConfigDetail(t, err); got != tc.want {
				t.Fatalf("detail = %q, want %q", got, tc.want)
			}
			for _, domain := range []string{"a.example.com", "b.example.com"} {
				if strings.Contains(err.Error(), domain) {
					t.Fatalf("detail leaked the domain %q", domain)
				}
			}
		})
	}
}

func TestValidateLocalizesWildcardCoverageDetail(t *testing.T) {
	fake := &fakeProvider{
		kind:    "fake-kind",
		label:   "Fake CDN",
		domains: []string{"*.example.team"},
	}
	handler := handlerWith(fake)

	err := handler.ValidateWithCertificate(context.Background(), protocol.DeployValidateParams{
		Kind:        "fake-kind",
		Config:      map[string]string{},
		Certificate: &sdk.DeployCertificateContext{Domains: []string{"*.example.top"}},
		Locale:      "zh_CN",
	})
	want := fmt.Sprintf(detailCatalogs["zh_CN"].sanWildcardUncovered, 1, 1)
	if got := invalidConfigDetail(t, err); got != want {
		t.Fatalf("detail = %q, want %q", got, want)
	}
	if strings.Contains(err.Error(), "*.example.team") {
		t.Fatalf("detail leaked the configured wildcard")
	}
}

func TestValidateLocalizesRequiredDomains(t *testing.T) {
	cases := []struct {
		name   string
		locale string
		want   string
	}{
		{"simplified chinese", "zh_CN", detailCatalogs["zh_CN"].requiredDomains},
		{"traditional chinese", "zh_TW", detailCatalogs["zh_TW"].requiredDomains},
		{"english", "en", englishDetailMessages.requiredDomains},
		{"empty", "", englishDetailMessages.requiredDomains},
		{"unknown", "xx_YY", englishDetailMessages.requiredDomains},
		{"hyphenated chinese", "zh-CN", englishDetailMessages.requiredDomains},
	}

	for _, tc := range cases {
		t.Run("backstop "+tc.name, func(t *testing.T) {
			fake := &fakeProvider{
				kind:    "fake-kind",
				label:   "Fake CDN",
				domains: []string{},
			}
			handler := handlerWith(fake)

			err := handler.ValidateWithCertificate(context.Background(), protocol.DeployValidateParams{
				Kind:   "fake-kind",
				Config: map[string]string{},
				Locale: tc.locale,
			})
			if got := invalidConfigDetail(t, err); got != tc.want {
				t.Fatalf("detail = %q, want %q", got, tc.want)
			}
		})

		t.Run("parse "+tc.name, func(t *testing.T) {
			handler := handlerWith(aliyun.New())

			err := handler.ValidateWithCertificate(context.Background(), protocol.DeployValidateParams{
				Kind: aliyun.Kind,
				Config: map[string]string{
					target.FieldAccessKeyID:     "test-id",
					target.FieldAccessKeySecret: "dummy",
					target.FieldCDNDomain:       "",
				},
				Locale: tc.locale,
			})
			if got := invalidConfigDetail(t, err); got != tc.want {
				t.Fatalf("detail = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestValidateLegacyStaysEnglish(t *testing.T) {
	fake := &fakeProvider{
		kind:    "fake-kind",
		label:   "Fake CDN",
		domains: []string{},
	}
	handler := handlerWith(fake)

	err := handler.Validate(context.Background(), "fake-kind", map[string]string{})
	if got := invalidConfigDetail(t, err); got != englishDetailMessages.requiredDomains {
		t.Fatalf("legacy Validate detail = %q, want English %q", got, englishDetailMessages.requiredDomains)
	}
}

func TestPushLocalizesCoverageDetail(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com"})
	fake := &fakeProvider{
		kind:    "fake-kind",
		label:   "Fake CDN",
		domains: []string{"a.example.com", "b.example.com"},
	}
	handler := handlerWith(fake)

	req := providertest.DeployRequest("fake-kind", map[string]string{}, cert, false)
	req.Locale = "zh_CN"
	_, err := handler.Push(context.Background(), req)
	want := fmt.Sprintf(detailCatalogs["zh_CN"].sanUncovered, 2, 2)
	if got := invalidConfigDetail(t, err); got != want {
		t.Fatalf("detail = %q, want %q", got, want)
	}
	if fake.pushes != 0 {
		t.Fatalf("provider was pushed although the certificate does not cover the entry")
	}
	for _, domain := range []string{"a.example.com", "b.example.com"} {
		if strings.Contains(err.Error(), domain) {
			t.Fatalf("detail leaked the domain %q", domain)
		}
	}
}

func TestPushLocalizesRequiredDomains(t *testing.T) {
	fake := &fakeProvider{
		kind:    "fake-kind",
		label:   "Fake CDN",
		domains: []string{},
	}
	handler := handlerWith(fake)

	req := providertest.DeployRequest("fake-kind", map[string]string{}, providertest.Cert{}, false)
	req.Locale = "zh_TW"
	_, err := handler.Push(context.Background(), req)
	if got := invalidConfigDetail(t, err); got != detailCatalogs["zh_TW"].requiredDomains {
		t.Fatalf("detail = %q, want %q", got, detailCatalogs["zh_TW"].requiredDomains)
	}
	if fake.pushes != 0 {
		t.Fatalf("provider was pushed without domains")
	}
}

func TestPushFallsBackToEnglishForUnknownLocale(t *testing.T) {
	cert := providertest.MakeCertificate(t, []string{"a.example.com"})
	fake := &fakeProvider{
		kind:    "fake-kind",
		label:   "Fake CDN",
		domains: []string{"a.example.com", "b.example.com"},
	}
	handler := handlerWith(fake)

	req := providertest.DeployRequest("fake-kind", map[string]string{}, cert, false)
	req.Locale = "zh-CN"
	_, err := handler.Push(context.Background(), req)
	want := fmt.Sprintf(englishDetailMessages.sanUncovered, 2, 2)
	if got := invalidConfigDetail(t, err); got != want {
		t.Fatalf("detail = %q, want English %q", got, want)
	}
}
