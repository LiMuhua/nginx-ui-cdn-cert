package deploy

import (
	"strings"
	"testing"

	pluginv1 "github.com/nginxui/plugin-sdk-go/pb"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// TestGRPCDeployValidateCarriesCertificate proves that the vendored SDK uses
// the host protobuf descriptor: field 3 survives proto marshal and the
// protojson form the gRPC transport hands to the JSON-RPC handler.
func TestGRPCDeployValidateCarriesCertificate(t *testing.T) {
	field := pluginv1.File_nginxui_plugin_v1_deploy_proto.
		Messages().ByName("DeployValidateRequest").
		Fields().ByName("certificate")
	if field == nil {
		t.Fatal("DeployValidateRequest has no certificate field")
	}
	if field.Number() != 3 {
		t.Fatalf("certificate is field %d, want 3", field.Number())
	}

	in := &pluginv1.DeployValidateRequest{
		Kind:   "fake-kind",
		Config: map[string]string{"cdn_domain": "cdn.example.com"},
		Certificate: &pluginv1.DeployCertificateContext{
			Name:           "cert",
			Domains:        []string{"cdn.example.com"},
			CertificatePem: "pem",
			NotAfter:       "2030-01-01T00:00:00Z",
		},
	}
	raw, err := proto.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var out pluginv1.DeployValidateRequest
	if err := proto.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	cert := out.GetCertificate()
	if cert == nil {
		t.Fatal("certificate was dropped by proto marshal")
	}
	if cert.GetName() != "cert" || cert.GetCertificatePem() != "pem" ||
		cert.GetNotAfter() != "2030-01-01T00:00:00Z" ||
		len(cert.GetDomains()) != 1 || cert.GetDomains()[0] != "cdn.example.com" {
		t.Fatalf("certificate fields changed in the round trip: %+v", cert)
	}

	jsonRaw, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&out)
	if err != nil {
		t.Fatalf("protojson marshal: %v", err)
	}
	for _, want := range []string{`"certificate"`, `"name"`, `"domains"`, `"certificate_pem"`, `"not_after"`} {
		if !strings.Contains(string(jsonRaw), want) {
			t.Fatalf("protojson output does not contain %s: %s", want, jsonRaw)
		}
	}
}

// TestGRPCDeployValidateCarriesLocale proves that locale is field 4 of the
// host protobuf descriptor and survives both proto and protojson round trips,
// including the JSON form the gRPC transport hands to the JSON-RPC handler.
func TestGRPCDeployValidateCarriesLocale(t *testing.T) {
	field := pluginv1.File_nginxui_plugin_v1_deploy_proto.
		Messages().ByName("DeployValidateRequest").
		Fields().ByName("locale")
	if field == nil {
		t.Fatal("DeployValidateRequest has no locale field")
	}
	if field.Number() != 4 {
		t.Fatalf("locale is field %d, want 4", field.Number())
	}

	in := &pluginv1.DeployValidateRequest{
		Kind:   "fake-kind",
		Locale: "zh_CN",
		Certificate: &pluginv1.DeployCertificateContext{
			Name:    "cert",
			Domains: []string{"cdn.example.com"},
		},
	}
	raw, err := proto.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var out pluginv1.DeployValidateRequest
	if err := proto.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.GetLocale() != "zh_CN" {
		t.Fatalf("locale = %q after proto round trip, want zh_CN", out.GetLocale())
	}

	jsonRaw, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&out)
	if err != nil {
		t.Fatalf("protojson marshal: %v", err)
	}
	if !strings.Contains(string(jsonRaw), `"locale":"zh_CN"`) {
		t.Fatalf("protojson output does not contain the locale: %s", jsonRaw)
	}

	var fromJSON pluginv1.DeployValidateRequest
	if err := protojson.Unmarshal(jsonRaw, &fromJSON); err != nil {
		t.Fatalf("protojson unmarshal: %v", err)
	}
	if fromJSON.GetLocale() != "zh_CN" {
		t.Fatalf("locale = %q after protojson round trip, want zh_CN", fromJSON.GetLocale())
	}
}

// TestGRPCDeployPushCarriesLocale proves that locale is field 5 of the host
// protobuf descriptor and survives both proto and protojson round trips.
func TestGRPCDeployPushCarriesLocale(t *testing.T) {
	field := pluginv1.File_nginxui_plugin_v1_deploy_proto.
		Messages().ByName("DeployPushRequest").
		Fields().ByName("locale")
	if field == nil {
		t.Fatal("DeployPushRequest has no locale field")
	}
	if field.Number() != 5 {
		t.Fatalf("locale is field %d, want 5", field.Number())
	}

	in := &pluginv1.DeployPushRequest{
		Kind:   "fake-kind",
		Locale: "zh_TW",
		DryRun: true,
		Certificate: &pluginv1.DeployCertificate{
			Name:           "cert",
			Domains:        []string{"cdn.example.com"},
			CertificatePem: "pem",
			PrivateKeyPem:  "key",
		},
	}
	raw, err := proto.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var out pluginv1.DeployPushRequest
	if err := proto.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.GetLocale() != "zh_TW" {
		t.Fatalf("locale = %q after proto round trip, want zh_TW", out.GetLocale())
	}
	if !out.GetDryRun() {
		t.Fatal("dry_run was dropped by proto marshal")
	}

	jsonRaw, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&out)
	if err != nil {
		t.Fatalf("protojson marshal: %v", err)
	}
	if !strings.Contains(string(jsonRaw), `"locale":"zh_TW"`) {
		t.Fatalf("protojson output does not contain the locale: %s", jsonRaw)
	}

	var fromJSON pluginv1.DeployPushRequest
	if err := protojson.Unmarshal(jsonRaw, &fromJSON); err != nil {
		t.Fatalf("protojson unmarshal: %v", err)
	}
	if fromJSON.GetLocale() != "zh_TW" {
		t.Fatalf("locale = %q after protojson round trip, want zh_TW", fromJSON.GetLocale())
	}
}
