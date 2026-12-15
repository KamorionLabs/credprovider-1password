# 1Password credential provider for Agent Substrate

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

A [substrate](https://github.com/agent-substrate/substrate) credential provider
backed by [1Password](https://1password.com). It implements substrate's
`CredentialProvider` gRPC API (`api/credprovider/v1`) for egress credential
injection: given an `ate-secret://1password.com/...` URI, it reads one field of
one 1Password item with a
[service account](https://developer.1password.com/docs/service-accounts/) and
returns it to the egress gateway, which puts it in the actor's outbound
request. The actor never holds the secret, so it never lands in an actor
snapshot.

Built on the model of
[credprovider-gcp-secret-manager](https://github.com/agent-substrate-plugins/credprovider-gcp-secret-manager).
Not affiliated with 1Password or the Agent Substrate project.

## Endpoint

| | |
|---|---|
| Provider name | `1password.com`, the host of its `ate-secret://` credential URIs |
| Address | `op-credential-provider.ate-system.svc:50051` |
| API | `substrate.credprovider.v1.CredentialProvider/FetchSecret` over mutual TLS |

## Credential URIs

```
ate-secret://1password.com/vaults/<vault-id>/items/<item-id>/fields/<field-id>
```

IDs only: vault and item IDs are the 26-character 1Password IDs, the field is
its field ID (`credential` for the main field of an API Credential item,
`password` for a Login). Titles are refused: a title can be renamed or
duplicated, and resolving one costs more 1Password requests.

Find the IDs with the 1Password CLI:

```bash
op vault list
op item get "<item title>" --vault "<vault>" --format json | jq '{id, vault: .vault.id, fields: [.fields[] | {id, label}]}'
```

User information, queries, fragments and percent-encoding are refused.

## Authorization

Two checks, both default deny:

1. **Caller.** The provider serves mutual TLS and admits only a client
   certificate chaining to the trust bundle and carrying the egress gateway's
   SPIFFE ID (`--injector-identity`).
2. **Actor.** The gateway passes the actor's SPIFFE ID,
   `spiffe://substrate-actor.local/actor/<atespace>/<name>`. The provider
   resolves a URI only if its vault is listed for the actor's atespace in the
   vault policy (ConfigMap `op-credential-provider-vault-policy`):

   ```yaml
   policies:
   - atespace: team-a
     allowedVaults: [xxxxxxxxxxxxxxxxxxxxxxxxxx]
   ```

The 1Password service account is the outer bound: give it read access to
dedicated agent vaults only, never to the vaults people use.

The URI an actor's requests carry is chosen by its `EgressPolicy`, not by the
actor: whoever writes egress policies decides which actor gets which secret,
within the vault policy.

## Responses and errors

`FetchSecret` returns the field's value verbatim in `opaque_bytes`. Errors map
to the codes the gateway expects:

| Case | Code | Gateway |
|---|---|---|
| Malformed URI | `InvalidArgument` | 403 |
| Vault not allowed for the atespace, unusable actor identity | `PermissionDenied` | 403 |
| Vault, item or field not found, or empty field | `NotFound` | 403 |
| 1Password slow (`--fetch-timeout`) | `DeadlineExceeded` | 503, retried |
| Any other 1Password error | `Unavailable` | 503, retried |

The 1Password SDK has no typed errors: not-found cases are recognized by their
message (`internal/provider/provider.go`), checked against
onepassword-sdk-go v0.5.0.

## Caching

A resolved value is kept in memory for `--secret-cache-ttl` (default 5 min),
and concurrent reads of one field share one 1Password request. 1Password
rate-limits service accounts, by the hour and by the day depending on the
plan: the cache keeps an agent calling an API in a loop from spending that
budget. A rotated secret takes up to the TTL to show.

## Session renewal

The 1Password Go SDK (v0.5.0) does not renew an expired service account
session: past about an hour, every read of a long-lived client fails. The
provider therefore replaces its session in the background when it reaches
`--session-max-age` (default 30 min), and at once when a read reports an
expired session, retrying that read once. The token stays in process memory
for this, as it does in the SDK; it is removed from the environment.

## Logs

One JSON line per request: actor, vault, item, field, outcome, and whether it
came from the cache. Never the value. A failed 1Password read is logged with
the SDK's message, which names the reference but never a value; the gateway
gets only the gRPC code.

## Install

1. Create a 1Password service account with read access to the agent vaults,
   and store its token in the cluster:

   ```bash
   kubectl create secret generic op-credential-provider-token -n ate-system \
     --from-literal=token="$OP_SERVICE_ACCOUNT_TOKEN"
   ```

   or with External Secrets Operator, from your secret manager.

2. Set the vault policy in `config/vault-policy.yaml`, then deploy:

   ```bash
   kubectl apply -k config/
   ```

3. Point substrate's egress gateway at the provider, next to any other
   provider it serves:

   ```bash
   ate-setup deploy atenet --credential-provider='[{"name":"k8s.io"},{"name":"1password.com","address":"op-credential-provider.ate-system.svc:50051"}]'
   ```

4. Reference a field from an actor's egress policy:

   ```yaml
   rules:
   - https:
       hostnames: ["api.example.com"]
       effects:
         replaceHeaders:
         - header: Authorization
           prefix: "Bearer "
           credentialUri: ate-secret://1password.com/vaults/<vault-id>/items/<item-id>/fields/credential
   ```

   The actor sends the header with any placeholder value
   (`Authorization: placeholder`); the gateway replaces it.

The NetworkPolicy in `config/` admits only the egress gateway's pods, and lets
the provider reach DNS and HTTPS on public addresses (1Password).

## Image

Released images are built by GitHub Actions for `linux/amd64` and
`linux/arm64`, with SBOM and provenance attestations, and signed with cosign
(keyless):

```bash
cosign verify ghcr.io/kamorionlabs/credprovider-1password:<version> \
  --certificate-identity-regexp '^https://github.com/KamorionLabs/credprovider-1password/.github/workflows/release.yaml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Development

```bash
go test ./...
go run ./cmd/op-credential-provider --help
```

## License

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
