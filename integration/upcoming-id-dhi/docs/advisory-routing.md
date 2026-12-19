# Advisory Routing

The upcoming model routes DHI base-layer OS packages to generated DHI advisory
data. `ID_LIKE` identifies the Alpine or Debian package family behind the DHI
image, but it is not the advisory namespace for DHI-owned packages.

The exact ecosystem and version-dispatch contract is defined in
[Package identity and versioning](package-identity-and-versioning.md).

## Official DHI Images

For an official DHI image as published by Docker, exact package-and-version
membership in its Docker-issued SBOM establishes that an OS package is part of
the DHI product. Route those packages to DHI advisory data using the
package PURL type, lineage, release, and native version semantics described
below.

### Obtaining The Docker-Issued SBOM

The SBOM used for product membership is the full SPDX or CycloneDX attestation
attached to the official image through OCI referrers:

1. Resolve the scanned image to its platform-manifest digest.
2. List OCI referrers for that digest.
3. Select the attached SPDX or CycloneDX SBOM attestation.
4. Match scanner-observed packages to the exact package and version identities
   in that SBOM.

Attachment to the resolved DHI platform-manifest digest establishes Docker
issuance for the online integration contract. Do not substitute a
scanner-generated inventory or `/opt/docker/sbom/.spdx.json`: that embedded file
is a product-level shim, not the full OS package SBOM.

If the attached SBOM is unavailable in an **online** scan, membership is not
established; do not apply generated DHI advisory data from the DHI PURL
namespace alone. For **offline or airgapped** environments where OCI referrers
are unavailable at scan time (such as `docker save` tarballs or offline mirrors),
use the [offline scanning procedure](offline-scanning.md), which establishes
layer boundaries from `com.docker.dhi.chain-id` and native package databases and
explicitly documents the intake-trust versus cryptographic-verification boundary.

## Routing Inputs

| Input | Meaning |
| --- | --- |
| `/etc/os-release` `ID=dhi` | The image is using the new DHI OS identity model. |
| `/etc/os-release` `ID_LIKE=alpine` or `debian` | The underlying package manager family and version semantics. |
| `/etc/os-release` `VERSION_ID` | The underlying Alpine or Debian distribution version, for example `3.24` or `13`; this release partitions the OSV ecosystem. |
| SBOM package PURL | The concrete package identity that scanner findings and VEX products must match. |
| Docker-issued SBOM | The full SPDX or CycloneDX OCI-referrer attestation attached to the resolved DHI platform-manifest digest. For an official image, it establishes membership when the exact package and version appear in the SBOM. |
| DHI chain ID and package layer attribution | For a derived image, identifies the DHI base-layer boundary and packages inherited from those layers. |
| Verified DHI base SBOM | Provides another way to establish derived-image membership after the base repository, digest, and platform are resolved and verified against the derived rootfs. |

## Package Routing

| Package | Advisory routing |
| --- | --- |
| Exact `pkg:apk/dhi/<name>@<version>...` package and version in an official image's Docker-issued SBOM, or attributed to a DHI base in a derived image | Generated DHI OSV data, APK version comparison. |
| Exact `pkg:deb/dhi/<name>@<version>...` package and version in an official image's Docker-issued SBOM, or attributed to a DHI base in a derived image | Generated DHI OSV data, Debian version comparison. |
| OS package whose DHI product membership is not established | Normalize to the corresponding upstream Alpine or Debian package identity and use normal upstream advisory coverage with APK or dpkg version comparison. Do not apply generated DHI advisory data merely because the scanner emits a `pkg:apk/dhi/...` or `pkg:deb/dhi/...` PURL. |

## Derived Images

These additional checks apply when a customer or other producer adds layers to
an official DHI image. Current scanner behavior derives OS package PURLs from
the final image OS identity, so any OS package visible in an image whose
`/etc/os-release` reports `ID=dhi` can appear as `pkg:apk/dhi/...` or
`pkg:deb/dhi/...`.

That DHI PURL is the package identity to use for exact finding and VEX product
matching. It is not, by itself, proof that Docker built or shipped that package,
or that Docker's advisory data covers it.

For a derived image, establish package membership using either of the existing
DHI origin checks:

1. Read `com.docker.dhi.chain-id`, calculate the image's ordered rootfs chain
   IDs, locate the matching DHI base-layer boundary `k`, and attribute packages
   by comparing the native package database at layer prefix `0..k` against the
   final database at `0..N-1` (or by inspecting owned package file layers —
   do not rely solely on the final package DB file's layer ID, because `apk add`
   and `apt-get install` rewrite the DB into the top customer layer). See
   [Offline scanning](offline-scanning.md) for full details across base,
   derived, customization, and derived-from-customization images.
2. Resolve a candidate DHI base repository, digest, and platform from the
   derived image's SLSA provenance. Verify
   the base `rootfs.diff_ids` as an exact prefix and require its ChainID to
   match the labeled boundary. Then retrieve its Docker-issued SBOM and compare
   exact package and version identities.

The chain ID identifies a layer boundary; it is not an image digest or an OCI
referrer lookup key. Standard OCI image metadata does not provide a parent
manifest lookup. See the shared
[derived-image base-discovery procedure](../../derived-image-base-discovery.md)
for the deterministic provenance path and requirement. If neither method
establishes DHI origin, normalize the package to the upstream family and release
from `ID_LIKE` and `VERSION_ID`, then use normal upstream Alpine or Debian
advisory coverage with the native package manager's version semantics. Do not
apply generated DHI advisory data from the package namespace alone.

The [derived-image fixture](../examples/e2e-alpine-layer-package-namespace/README.md)
demonstrates this boundary with two packages in one final `ID=dhi` image.
`coreutils` is present at the exact version in the recorded base snapshot and
its package files remain in the base-layer prefix, so it is eligible for
generated DHI OSV matching. `jq` is absent from that snapshot and its package
files come from later layers, so it is not eligible even though the scanner
emits a `pkg:apk/dhi/jq@...` PURL; it routes to normal upstream Alpine
coverage. The fixture models membership comparison and layer attribution; it
does not retrieve an OCI-referrer SBOM or verify its attachment to a
platform-manifest digest.

### Missing Origin Evidence

Both derived-image methods above require a chain-ID label that matches the
actual base-layer boundary. The verified-base-SBOM method is not a workaround
for a missing label or rewritten base layers. See
[missing labels or flattened images](../../derived-image-base-discovery.md#missing-labels-or-flattened-images)
for export/import, multi-stage file copying, metadata rewriting, and squashing
cases.

If the image cannot be established as an official Docker-published image and
the derived-image checks cannot establish a package's DHI origin, treat its
origin as unknown. Normalize the OS package to the upstream Alpine or Debian
identity using `ID_LIKE` and `VERSION_ID`, and use normal upstream coverage with
native APK or dpkg version semantics. This routing choice does not prove that
the customer added the package, nor does it reproduce Docker's assessment of
an unverified DHI package.

This fallback applies when product membership is not established. It does not
apply when an established DHI package has no matching DHI OSV entry; that case
remains a no-matching-vulnerability result under this model.

## Component Package Provenance

An embedded language package such as `pkg:pypi/setuptools@...` can explain why
the DHI OS package `pkg:apk/dhi/python-3.12@...` is in scope. Generated OSV and
VEX publish the DHI package named in the advisory as the product. They do not
publish that component provenance as OSV `database_specific.component_packages`
or VEX `subcomponents`.

The examples retain the component PURL in fixture metadata and the SBOM's
parent-child relationship. It does not replace the DHI OS package PURL as the
advisory match key. If the same language package also appears independently in
the SBOM, evaluate it separately using its ecosystem-specific advisory source
and version semantics. Do not infer DHI advisory coverage from the component
relationship.

## OSV Shape

OSV records use the `DHI-` advisory ID prefix. Affected package entries use the
exact DHI ecosystem variant derived from PURL type, lineage, and release.
The affected package PURL is versionless. Coverage can enumerate exact
`versions`, provide native `ECOSYSTEM` `ranges`, or provide both:

```json
{
  "package": {
    "ecosystem": "Docker Hardened Images:Alpine:3.24",
    "name": "coreutils",
    "purl": "pkg:apk/dhi/coreutils"
  },
  "ranges": [
    {
      "type": "ECOSYSTEM",
      "events": [
        { "introduced": "0" },
        { "fixed": "9.11-r1" }
      ]
    }
  ],
  "versions": ["9.11-r0"]
}
```

For an `under_investigation` package assessment, the generated affected entry
retains known versions in `affected[].versions` and, when eligible, adds an
`ECOSYSTEM` range starting at the safe suffix boundary. When present, it has no upper bound, so unlisted versions at or above the lower bound, including future
releases, also match. Coverage stays scoped to the exact DHI package identity,
lineage, and base release; it does not apply to other packages or releases.
A scanner reports the OSV match even without consuming VEX. VEX adds unresolved
assessment context only for its exact known products.

## Scanner-Observed PURLs

Scanner output may include scanner-specific qualifiers. Recorded pre-cutover
observations include package PURLs like:

```text
pkg:apk/dhi/coreutils@9.11-r0?arch=aarch64&distro=dhi-3.24
```

For OSV package queries, the PURL type, `ID_LIKE`, and `VERSION_ID` select the
`Docker Hardened Images:Alpine:3.24` ecosystem. Within it, match the feed's
qualifier-free package PURL `pkg:apk/dhi/coreutils` by type, namespace, and
name. VEX products such as `pkg:apk/dhi/coreutils@9.11-r0?distro=dhi-3.24`
match this scanner PURL directly by the OpenVEX subset rule; see
[VEX context](vex-context.md).

## Advisory Availability

Publication of an official image with `ID=dhi` is the readiness signal for the
upcoming model. Docker will not publish the cutover image until generated DHI
advisory data is available for that image and its contents. Image publication
and advisory availability are therefore atomic from the scanner integration's
perspective; scanners do not need a separate readiness marker.

For an eligible DHI package, query the release-scoped DHI ecosystem and evaluate
the package version against the generated affected entry. A version is affected
if it is listed in `affected[].versions` or falls within any
`affected[].ranges`. If neither matches, interpret the result as no matching
vulnerability. Do not fall back to current-production or upstream Alpine or
Debian matching for that DHI package. Under-investigation package ranges
cover unlisted versions at or above that boundary within the same identity, lineage, and base release.

Before a production image cuts over, this repository provides local fixtures
for the expected OSV and VEX shape. After cutover, scanners should use the
published DHI advisory surfaces.

The scanner-facing shape is:

```text
Official DHI image
  -> resolve platform-manifest digest
  -> retrieve attached SPDX or CycloneDX OCI-referrer SBOM
  -> pkg:(apk|deb)/dhi/... package PURLs
  -> generated DHI OSV exact-version and range evaluation
  -> finding or no finding
  -> matching generated DHI VEX context for findings

Derived image
  -> establish DHI origin using chain-ID/layer attribution
     or exact comparison with a known base's Docker-issued SBOM
  -> yes: evaluate DHI OSV
  -> no: normalize to upstream Alpine or Debian identity
         and use normal upstream advisory coverage
```

## Feed Layout

Generated DHI advisory records are published in two trees, one for OSV and one
for OpenVEX, with one file per advisory:

```text
<osv-tree>/<YYYY>/<DHI-id>.json
<vex-tree>/<YYYY>/<DHI-id>.json
```

`YYYY` is the UTC year of the advisory's first VEX publication. It is set once
and never changes, so updating or republishing an advisory in a later year does
not move its files. The OSV record and the VEX document for one advisory ID are
always in the same year directory, even when the OSV `published` year is
different. The year is a layout detail only: advisory IDs, the OSV `id` and
`published` fields, and the OpenVEX `@id` do not depend on it.

The generated feed carries OS-package records only. Image-level DHI context
stays in the existing `vex/` tree.

Integration expectations:

- Read each tree recursively. Do not assume a flat directory or work out a
  file's year from the advisory's content.
- Identify records by advisory ID, not by path. The file name stem is the
  advisory ID.
- Exclude a withdrawn OSV record, one with `withdrawn` set, from active
  matching. An importer that retains earlier records must apply the
  withdrawal by advisory ID, removing or deactivating the entry it imported
  before. A withdrawn record may have no `affected` entries, which OSV
  allows; an empty or absent `affected` list must not fail the import. A
  database rebuilt from scratch can omit the withdrawn record.
- Checksum and signature sidecars (`.asc`, `.sha256`, `.sha256.asc`,
  `.sha512`, `.sha512.asc`), when published, sit beside their artifact. Their
  checksum lines name the full repository-relative path, including the year
  directory.

The examples and validation checks in this guide store fixtures in flat
`osv/` and `vex/` directories for readability. Only the published feed uses
year directories.

Generated artifacts are signed; see
[Verifying published artifacts](artifact-verification.md) for how to confirm an
artifact was published by Docker at the path it was fetched from.
