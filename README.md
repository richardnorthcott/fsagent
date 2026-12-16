# fsagent

`fsagent` is a small, auditable, read-only monitoring agent for servers. It
exposes host health, service status, constrained log access, and security audit
results over HTTPS and MCP.

This repository is the open-source monitoring component used by FrontierStack.
It contains no FrontierStack licensing implementation, private signing keys,
hosted-service credentials, privileged remote-control actions, or self-update
mechanism.

## Security properties

- HTTPS with a unique, locally generated ECDSA certificate. TLS 1.2 minimum,
  with hybrid post-quantum key exchange (X25519MLKEM768) offered by default.
- Bearer authentication on every endpoint except `/health`.
- Optional FS1 signed requests with replay protection. Keys are hybrid by
  default: each request carries both an Ed25519 and an ML-DSA-65 (FIPS 204)
  signature, and both must verify.
- Read-only HTTP and MCP surfaces: no arbitrary-command endpoint, service
  mutation, reboot, configuration mutation, or remote update endpoint. Fixed,
  bounded diagnostics may invoke operating-system utilities and fixed shell
  templates; caller input is never accepted as a command.
- Logs are selected through constrained sources and line counts.
- Runtime state and credentials are excluded from version control.
- Binds to `127.0.0.1:8799` by default. Expose it only through a trusted network,
  overlay VPN, or authenticated reverse proxy.

See [SECURITY.md](SECURITY.md) for reporting and deployment guidance.

## Build

Requires Go 1.27 or newer (for `crypto/mldsa` and post-quantum TLS defaults):

```sh
go test ./...
go build -trimpath -o bin/fsagent .
```

## Run

```sh
export FSAGENT_TOKEN="$(openssl rand -hex 32)"
./bin/fsagent
```

Then query the local endpoint:

```sh
curl --cacert /var/lib/fsagent/agent-cert.pem \
  -H "Authorization: Bearer $FSAGENT_TOKEN" \
  https://127.0.0.1:8799/metrics
```

Configuration may be supplied with environment variables or a local
`agent.conf` file:

```ini
listen=127.0.0.1:8799
token=replace-with-a-random-secret
name=web-prod
state=/var/lib/fsagent
require_sign=false
```

Never commit that file. It is ignored by this repository.

## Endpoints

| Endpoint | Authentication | Purpose |
|---|---|---|
| `GET /health` | none | Minimal liveness, schema, and version only |
| `GET /metrics` | required | CPU, memory, disks, networking and GPU metrics |
| `GET /services` | required | Detected service and firewall status |
| `GET /audit` | required | Read-only host security checks |
| `GET /logs` | required | Constrained log tail |
| `GET /events` | required | Buffered monitoring events |
| `POST /mcp` | required | Read-only MCP tools |

## Remote listeners and request signing

Non-loopback listeners fail closed unless FS1 request signing is required and
at least one signing key has already been enrolled locally. Enrollment does not
require opening an unauthenticated network route.

A client key is a pair: an Ed25519 key and an ML-DSA-65 key. With OpenSSL 3.5
or newer, create them on the client and export the raw public keys:

```sh
openssl genpkey -algorithm ed25519 -out client-ed25519.pem
openssl genpkey -algorithm ML-DSA-65 -out client-mldsa.pem
ED25519_PUBLIC=$(openssl pkey -in client-ed25519.pem -pubout -outform DER | tail -c 32 | openssl base64 -A)
MLDSA_PUBLIC=$(openssl pkey -in client-mldsa.pem -pubout -outform DER | tail -c 1952 | openssl base64 -A)
```

Enroll both public keys on the host:

```sh
export FSAGENT_STATE=/var/lib/fsagent
sudo -u fsagent /usr/local/bin/fsagent enroll-key \
  --public-key "$ED25519_PUBLIC" --mldsa-public-key "$MLDSA_PUBLIC" \
  --label "operator controller"
```

Then set `FSAGENT_REQUIRE_SIGN=1`. The Linux installer can perform both steps
with `FSAGENT_SIGNING_PUBLIC_KEY` and `FSAGENT_SIGNING_MLDSA_PUBLIC_KEY`, and
refuses a non-loopback install without a signing key. An Ed25519-only key can
be enrolled with `--allow-classical` (installer: `FSAGENT_ALLOW_CLASSICAL=1`),
but it has no protection against a future quantum computer. Once a key has an
ML-DSA-65 key, requests signed with Ed25519 alone are refused. All enrolled
public keys are read-only; there is no mutation API.

### Signing a request

Each signed request sends these headers:

| Header | Value |
|---|---|
| `X-FS-Key` | Key ID: the first 16 bytes of SHA-256 of the raw Ed25519 public key, as 32 lower-case hex characters |
| `X-FS-Timestamp` | Unix time in seconds; must be within 60 seconds of the host's clock |
| `X-FS-Nonce` | 8–128 characters from `A-Z a-z 0-9 - _`, never reused |
| `X-FS-Sign` | Base64 Ed25519 signature of the canonical string |
| `X-FS-Sign-PQ` | Base64 ML-DSA-65 signature (pure, empty context) of the same canonical string |

The canonical string is six lines joined by `\n`, with no trailing newline:
`FS1`, the upper-case method, the request path and query exactly as sent, the
timestamp, the nonce, and the lower-case hex SHA-256 of the request body (of
the empty string when there is no body). For example:

```sh
KEY_ID=$(openssl pkey -in client-ed25519.pem -pubout -outform DER | tail -c 32 | openssl dgst -sha256 -r | cut -c1-32)
TS=$(date +%s); NONCE=$(openssl rand -hex 16)
BODY_SHA=$(printf '' | openssl dgst -sha256 -r | cut -d' ' -f1)
printf 'FS1\nGET\n/metrics\n%s\n%s\n%s' "$TS" "$NONCE" "$BODY_SHA" > canonical.txt
curl --cacert agent-cert.pem \
  -H "X-FS-Key: $KEY_ID" -H "X-FS-Timestamp: $TS" -H "X-FS-Nonce: $NONCE" \
  -H "X-FS-Sign: $(openssl pkeyutl -sign -rawin -inkey client-ed25519.pem -in canonical.txt | openssl base64 -A)" \
  -H "X-FS-Sign-PQ: $(openssl pkeyutl -sign -rawin -inkey client-mldsa.pem -in canonical.txt | openssl base64 -A)" \
  https://agent-host:8799/metrics
```

The self-signed certificate contains SANs only for `localhost`, `127.0.0.1`,
and `::1`. For remote connections, obtain the SHA-256 fingerprint locally (the
agent prints it at startup, and the installer prints it after installation),
verify it over an independent channel, and pin the exact leaf certificate in
the client. The unauthenticated `/health` response deliberately does not expose
the fingerprint or host metadata.

## Scope

The open-source agent deliberately excludes remote mutations and commercial
entitlement enforcement. The FrontierStack application consumes this API but
is maintained separately.

## License

MIT. See [LICENSE](LICENSE).
