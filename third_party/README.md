# Vendored plugin SDK

This directory contains a local fork of the upstream Go plugin SDK.

- Upstream: `github.com/nginxui/plugin-sdk-go` v0.1.2
- License: GNU Affero General Public License v3.0 (AGPL-3.0), see `plugin-sdk-go/LICENSE`
- Module path: unchanged (`github.com/nginxui/plugin-sdk-go`)

## Why it is vendored

Upstream v0.1.2 predates the host `deploy.validate` certificate context.
The host sends `DeployValidateParams.certificate` as protobuf field 3 on both
JSON-RPC and gRPC transports, but the upstream hand-written protocol type and
generated `pb/deploy.pb.go` descriptor have no such field. On gRPC the host's
field 3 would be dropped while decoding, so a plugin would silently lose the
certificate context. This fork keeps the context and lets the plugin validate
the target configuration against the certificate that will be served.

## Changes against v0.1.2

- `protocol/deploy.go`: added `DeployCertificateContext` and the
  `Certificate` field of `DeployValidateParams`.
- `deploy.go`: added the optional `DeployValidatorWithCertificate` interface
  and made `registerDeploy` prefer it over `DeployValidator`. The old
  `DeployValidator` interface is unchanged.
- `pb/deploy.pb.go`: replaced with the host-generated file from
  `internal/plugin/protocol/pb/deploy.pb.go` (nginx-ui), so the protobuf
  descriptor carries `DeployValidateRequest.certificate` (field 3) and
  `DeployCertificateContext`. `pb/deploy_grpc.pb.go` is unchanged upstream
  output; the RPC signatures did not change.
- `protocol/manifest.go`: added `ConfigurationFieldList = "list"` to mirror
  the host's field type values.
- `protocol/alignment_test.go`: added the `DeployCertificateContext`
  alignment entry for the new proto message.

## Updating

1. Copy a newer upstream release over this directory, keeping the root
   `LICENSE`, `go.mod`, `go.sum`, and all Go sources.
2. Re-apply the changes listed above. For `pb/deploy.pb.go`, replace it with
   the host-generated file, which is the source of truth for the new field.
3. Run `go test ./...` in the plugin repository. The plugin's root `go.mod`
   must keep the `replace` directive pointing at this directory.

Do not edit upstream files beyond the changes above without also updating
this file.
