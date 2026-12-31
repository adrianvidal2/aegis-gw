# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.x` / `main` | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability

If you discover a security vulnerability in **aegis-gw** (including Tier-0 bypasses, Vault/crypto flaws, IFC Lethal Trifecta escapes, MCP Firewall bypasses, DLP Zip-Bomb edge cases, or RBAC/auth issues):

1. **Do NOT open a public GitHub issue** with exploit details.
2. Use GitHub **Private Vulnerability Reporting** on `https://github.com/adrianvidal2/aegis-gw/security/advisories/new` (or contact the maintainer privately).
3. Include a minimal reproduction (config snippet, payload, expected vs. actual verdict) and affected commit/tag.

We aim to acknowledge reports within **48 hours** and provide a verified fix and regression test promptly.

## Production Security Invariants (`profile = "production"`)

Aegis-GW enforces fail-closed startup checks in `server.profile = "production"`:
- `auth.require_auth = true` with at least one resolved Data Plane credential (`[[auth.keys]]`, OIDC, or mTLS CA).
- `admin_auth.require_auth = true` with at least one resolved `role = "admin"` credential.
- `telemetry.inspect_local = false` (zero plaintext prompt retention in RAM).
- `dlp.allow_unreadable_attachments = false` by default (rejects scanned/encrypted attachments without extractable text).
- Query-string credentials (`?key=`) are rejected with `HTTP 400` on Gemini routes.
- Model bundles downloaded via `aegis-gw model pull` or checked with `aegis-gw model verify` require exact SHA-256 verification before loading.

## Verifying Releases, SBOM & Container Signatures (Supply-Chain)

Every tagged release (`v1.2.0+`) publishes multi-architecture tarballs (`linux-x86_64`, `linux-arm64`, `darwin-arm64`), an **SPDX SBOM**, **GitHub SLSA Build Provenance Attestations**, and a multi-arch (`linux/amd64`, `linux/arm64`) Distroless OCI image on GHCR signed keyless with **Sigstore Cosign (OIDC)**:

```bash
# 1. Verify release tarball checksums
sha256sum -c SHA256SUMS

# 2. Verify GitHub SLSA Build Provenance on any release tarball
gh attestation verify aegis-gw-v1.2.0-linux-x86_64.tar.gz --repo adrianvidal2/aegis-gw

# 3. Verify keyless Sigstore Cosign signature on the GHCR Distroless container
cosign verify ghcr.io/adrianvidal2/aegis-gw:v1.2.0 \
  --certificate-identity-regexp="^https://github.com/adrianvidal2/aegis-gw/" \
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com"

# 4. Verify SLSA provenance directly on the OCI container
gh attestation verify oci://ghcr.io/adrianvidal2/aegis-gw:v1.2.0 --repo adrianvidal2/aegis-gw
```
