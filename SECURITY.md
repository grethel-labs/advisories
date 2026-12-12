# Security

## Reporting a vulnerability

Please report privately: on the repository page, open **Security** and choose
**Report a vulnerability**. If that button is missing, open an issue that says
only that you have a security report, without details, and a maintainer
arranges a private channel.

Say which version or image digest you used, what you did and what happened.
A request that shows the problem helps most.

Supported is the newest release of the newest major version. Fixes are
released as a new patch or minor release of it; older releases are not
patched. Whether a release keeps the interfaces of the one before is said in
[docs/compatibility.md](docs/compatibility.md).

## What to expect from the service

The measures and their limits are described in
[docs/architecture.md](docs/architecture.md#what-the-service-defends-against).
In short:

- Every endpoint except `/healthz` and `/readyz` needs an API key. Keys are
  stored as SHA-256 hashes.
- The service connects only to its configured data hosts
  (`storage.googleapis.com`, `www.cisa.gov`, `epss.empiricalsecurity.com`,
  `security.archlinux.org` while `Arch Linux` is mirrored, and,
  for questions about source repositories, `api.osv.dev` and `api.github.com`;
  `ADVISORIES_REPOSITORIES=false` leaves those two out unless forwarding is
  switched on). It never fetches a URL that came in a request; of a question
  about a repository only its owner and name, checked against GitHub's rules,
  become part of a path on those fixed hosts.
- Downloaded archives and bundles are treated as untrusted input.
- Without TLS settings the service speaks plain HTTP. With
  `ADVISORIES_TLS_AUTO=true` it serves HTTPS with an authority and certificate
  it makes itself; `advisories connection` prints the authority for clients.

## Checking a release

Images are signed in the release workflow with cosign and the identity of
that workflow. To check one:

```sh
cosign verify ghcr.io/grethel-labs/advisories:<version>@<digest> \
  --certificate-identity https://github.com/grethel-labs/advisories/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Releases up to 1.1.0 were signed by the release workflow of their tag: for them the
identity ends in `@refs/tags/v<version>` instead of `@refs/heads/main`.

Each release has a CycloneDX SBOM of the linux/amd64 image attached. The SBOM
(`cosign verify-attestation --type cyclonedx`) and the build provenance
(`gh attestation verify oci://ghcr.io/grethel-labs/advisories@<digest> --repo grethel-labs/advisories`)
are also attached to the image. The workflow `verify-release` runs these
three checks and the image test for a version given by hand.
