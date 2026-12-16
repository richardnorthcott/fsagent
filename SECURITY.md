# Security policy

## Reporting a vulnerability

Please do not open a public issue for a suspected vulnerability. Report it to
**support at enfour dot com** (written this way to deter address harvesting) with:

- affected version and platform;
- reproduction steps or a proof of concept;
- expected security impact;
- any suggested mitigation.

Please avoid accessing data that is not yours or disrupting production systems.
We will acknowledge a complete report as promptly as practical and coordinate
disclosure after a fix is available.

## Deployment

`fsagent` defaults to loopback. If you expose it beyond the host:

- use a private LAN or overlay VPN;
- use a random token of at least 256 bits;
- pin the locally generated TLS certificate;
- enroll an approved hybrid signing key (Ed25519 + ML-DSA-65) locally, then
  require FS1 request signing before enabling a non-loopback listener;
- firewall the port to intended clients;
- protect the state directory and configuration with operating-system
  permissions.

The `/health` endpoint intentionally requires no authentication and returns only
a boolean liveness value, the agent version, and a schema number. It does not
return the hostname, operating system, architecture, mode, uptime, or TLS
fingerprint. All monitoring data requires authentication.

The generated certificate has SANs for loopback names and addresses only. For
remote access, retrieve its SHA-256 fingerprint on the host, verify that value
over an independent channel, and configure the client to pin the exact leaf
certificate. Do not learn or refresh a pin from `/health` or another response on
the connection being authenticated.

`require_sign=true` is fail-closed: startup fails when no approved key is stored.
Use the local `fsagent enroll-key` command (or the installer environment variables
`FSAGENT_SIGNING_PUBLIC_KEY` and `FSAGENT_SIGNING_MLDSA_PUBLIC_KEY`) before enabling
that setting. A key enrolled with an ML-DSA-65 key never accepts an Ed25519-only
signature, and a build that cannot verify ML-DSA-65 refuses such a key rather than
falling back. Signing headers,
request bodies, replay state, request rates, and concurrent connections are all
bounded.

## Trust model

The host administrator is trusted. A root or administrator user can inspect,
modify, or replace the running agent. The project does not claim to enforce
licensing or policy against the owner of the host.

The packaged service does not receive passwordless sudo. Diagnostics that need
more privilege are reported as unavailable, and package-update checks use only
the package manager's local cache.
