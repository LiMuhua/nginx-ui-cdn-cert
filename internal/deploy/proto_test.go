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
