# Package Identity and Versioning

The `ID=dhi` cutover changes how DHI operating-system packages are namespaced.
It does not replace the package manager's version grammar or ordering.

This document defines the target package identity and version contract for
generated DHI OSV records and scanner integrations. The contract applies after
an image has cut over to `/etc/os-release` `ID=dhi`.

## Contract

| Base lineage and release | OSV ecosystem | OSV package PURL | VEX product PURL | Installed package PURL | Version comparison |
| --- | --- | --- | --- | --- | --- |
| Alpine 3.24 | `Docker Hardened Images:Alpine:3.24` | `pkg:apk/dhi/<name>` | `pkg:apk/dhi/<name>@<version>?distro=dhi-3.24` | `pkg:apk/dhi/<name>@<version>?...` | APK |
| Debian 13 | `Docker Hardened Images:Debian:13` | `pkg:deb/dhi/<name>` | `pkg:deb/dhi/<name>@<version>?distro=dhi-13` | `pkg:deb/dhi/<name>@<version>?...` | Debian/dpkg |

Identity rules:

- **The OSV package PURL is versionless and carries no qualifiers.** The
  release appears only in the ecosystem, so route OSV matching by ecosystem.
- **The release is the image's `VERSION_ID`:** the Alpine major and minor
  version, such as `3.24`, or the Debian major version, such as `13`. It never
  carries a point release.
- **A VEX product carries exactly one qualifier, `distro=dhi-<release>`.** This
  is the form Syft and Grype report for packages in `ID=dhi` images; see
  [VEX context](vex-context.md#vex-product-identity) for matching.
- **Encoding.** PURLs follow the PURL specification's percent-encoding: `+`
  is encoded as `%2B`, while `:` and `~` stay raw. For example, Debian version
  `1:1.3.dfsg+really1.3.1-1+dhi1` appears as
  `@1:1.3.dfsg%2Breally1.3.1-1%2Bdhi1`. The OSV `name`, `versions`, and range
  events carry the raw values.
- **The package name can identify a source/origin package**, such as `glibc`,
  whose installed binary is `libc6`.
  Do not assume that every binary has a separate advisory entry.
- **No generated DHI record carries `os_*` qualifiers.** A consumer that
  encounters one must check that it agrees with the ecosystem and reject the
  entry if it does not.
- **`arch` is reserved.** No current record carries it. A future OSV entry may
  carry an `arch` qualifier to narrow it to one architecture, so consumers must
  not reject an entry because of it.

Generated DHI OSV records enumerate affected versions and include `ECOSYSTEM`
ranges when the assessment defines an affected interval. A version is affected
if it is listed in `affected[].versions` or falls within any
`affected[].ranges`, matching the
[OSV evaluation algorithm](https://ossf.github.io/osv-schema/#affected-fields).
The ecosystem suffix has two roles:

- `Alpine` or `Debian` selects the package lineage and native comparator;
- the final segment, such as `3.24` or `13`, partitions matching by base
  release.

## Image And Package Identity

Cutover images report:

```text
ID=dhi
ID_LIKE=alpine   # or debian
VERSION_ID=<underlying distribution version>
```

`ID=dhi` identifies the image as DHI. `ID_LIKE` and `VERSION_ID` supply the
base lineage and release. Together with the package PURL type, they select the
release-scoped OSV ecosystem and native version comparator. Syft and Grype
already report the release on each package as `distro=dhi-<VERSION_ID>`.

## Native Version Semantics

### APK

DHI APK packages retain native APK version semantics. Current DHI `coreutils`
definitions read `pkgver` and `pkgrel` from Alpine's `APKBUILD`; `pkgver=9.11`
and `pkgrel=0` produce installed version `9.11-r0`. `pkgrel` is APK's package
release number, not a DHI-specific suffix.

APK ordering must determine that:

```text
9.11-r0 < 9.11-r1
```

Implementations must also preserve APK's native handling of pre-release
markers and `pkgrel`. These versions must not be interpreted as SemVer.

### Debian

DHI Debian packages retain native dpkg version semantics. Debian-source-derived
DHI definitions commonly append a DHI package-release suffix, `+dhiN`, to the
Debian version. Current `coreutils` appends `+dhi3` to Debian version `9.7-3`,
producing installed version `9.7-3+dhi3`. Not every DHI Debian package uses
this convention, so consumers must implement complete dpkg version semantics
rather than depend on this suffix.

Debian ordering must handle the complete `[epoch:]upstream-version[-revision]`
shape, including `~`, Debian revisions, and DHI package-release suffixes such
as `+dhiN`. For example:

```text
9.7-3 < 9.7-3+dhi1 < 9.7-3+dhi3
```

## Matching Process

Evaluate the installed binary identity and any explicitly associated DHI
source/origin identity supplied by the Docker-issued SBOM (or, in offline mode
without an OCI-referrer SBOM, derived directly from `o:` in
`/lib/apk/db/installed` or `Source:` in `/var/lib/dpkg/status`, preserving
explicit `Source: <name> (<version>)` versions and dpkg epochs; see
[Offline scanning](offline-scanning.md#purl-and-sbom-consistency)). Preserve
both identities; use each identity's own version, since source and binary
versions can differ. Apply the following membership and matching checks to each:

1. Establish DHI product membership. For an official image online, confirm that
   the exact package and version appear in the Docker-issued OCI-referrer SBOM.
   For an offline scan or a derived image, use DHI chain-ID prefix DB
   attribution ([Offline scanning](offline-scanning.md)) or exact comparison
   with a verified Docker-issued base SBOM resolved through the shared
   [derived-image base-discovery procedure](../../derived-image-base-discovery.md).
   If membership is not established, normalize the package to the upstream
   family and release from `ID_LIKE` and `VERSION_ID`, use normal upstream
   advisory coverage with native APK or dpkg version semantics, and stop this
   DHI matching process.
2. Parse the PURL and require namespace `dhi`.
3. Read the base lineage and release from `ID_LIKE` and `VERSION_ID`.
4. Require PURL type `apk` for Alpine or `deb` for Debian.
5. Construct the release-scoped OSV ecosystem key:
   `Docker Hardened Images:Alpine:<release>` for APK packages or
   `Docker Hardened Images:Debian:<release>` for Debian packages.
6. Match an OSV affected package whose ecosystem equals that key and whose PURL
   has the same type, namespace, and name. Feed PURLs carry no qualifiers, so
   compare without the scanner's qualifiers.
7. Check whether that identity's version exactly equals an entry in
   `affected[].versions`. Independently evaluate every `ECOSYSTEM` range with
   the corresponding APK or dpkg version comparator.
8. Report a finding when either exact-version membership or native range
   inclusion matches. If neither matches, do not report a finding for that
   advisory/package/version.

For example, the Debian canary's registry SBOM contains `libc6` with
`upstream=glibc` and a separate `glibc` identity, both at
`2.41-12+deb13u5+dhi0`. An advisory for `pkg:deb/dhi/glibc` in
`Docker Hardened Images:Debian:13` matches the source identity; it does not
require a separate `libc6` entry. Keep the installed binary associated with
the source finding, and avoid counting the same advisory/source/version
finding twice within that image and release.

An `upstream` qualifier expresses a source association. It does not establish
DHI membership, select the upstream distro feed, or authorize arbitrary
renaming of binary packages. If the source identity or its version cannot be
established, do not invent it from the binary name or version.

Feed PURLs and scanner-observed PURLs therefore reach the same OSV entry:

```text
feed:    pkg:apk/dhi/coreutils in Docker Hardened Images:Alpine:3.24
scanner: pkg:apk/dhi/coreutils@9.11-r0?arch=aarch64&distro=dhi-3.24
  -> Docker Hardened Images:Alpine:3.24
  -> APK comparator

feed:    pkg:deb/dhi/coreutils in Docker Hardened Images:Debian:13
scanner: pkg:deb/dhi/coreutils@9.7-3%2Bdhi3?arch=arm64&distro=dhi-13
  -> Docker Hardened Images:Debian:13
  -> dpkg comparator
```

The OSV package query identity is versionless. A VEX product names the exact
version of that package identity and the release, and matches its PURL by the
OpenVEX subset rule described in [VEX context](vex-context.md#vex-product-identity):

```text
pkg:apk/dhi/coreutils@9.11-r0?distro=dhi-3.24
```

## OSV Examples

`affected[].versions` and `affected[].ranges` have union semantics. Exact
versions remain useful alongside `ECOSYSTEM` ranges because consumers without
the package manager's native comparator can still perform precise equality
matching. For an `under_investigation` package assessment, generated DHI OSV
retains known versions and may add an open-ended `ECOSYSTEM` range from a safe
suffix. Without known exclusions this is the native earliest covered version. Unlisted versions at or above that boundary also match within the same package,
lineage, and base release; no fixed boundary is claimed.

APK affected entry:

```json
{
  "package": {
    "ecosystem": "Docker Hardened Images:Alpine:3.24",
    "name": "coreutils",
    "purl": "pkg:apk/dhi/coreutils"
  },
  "ranges": [{
    "type": "ECOSYSTEM",
    "events": [
      { "introduced": "0" },
      { "fixed": "9.11-r1" }
    ]
  }],
  "versions": ["9.11-r0"]
}
```

Debian affected entry:

```json
{
  "package": {
    "ecosystem": "Docker Hardened Images:Debian:13",
    "name": "coreutils",
    "purl": "pkg:deb/dhi/coreutils"
  },
  "ranges": [{
    "type": "ECOSYSTEM",
    "events": [
      { "introduced": "0" },
      { "fixed": "9.7-3+dhi4" }
    ]
  }],
  "versions": ["9.7-3+dhi3"]
}
```

Alpine `under_investigation` entry with known versions and an open-ended range
covering versions from the earliest known covered version within its lineage and base release:

```json
{
  "package": {
    "ecosystem": "Docker Hardened Images:Alpine:3.23",
    "name": "python-3.12",
    "purl": "pkg:apk/dhi/python-3.12"
  },
  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "3.12.13-r7"}]}],
  "versions": ["3.12.13-r7"]
}
```

### Separate Python version lines already have separate package identities

The published [OSV record for `DHI-3czz-efwu-b2ii-jquo`](https://github.com/docker-hardened-images/advisories/blob/d1572e5f00b10cc8204dd9e67ebd43057940a129/dhi/osv/2026/DHI-3czz-efwu-b2ii-jquo.json)
(`PSF-2018-8`), pinned to commit `d1572e5f`, contains six Python package
entries. Two examples in `Docker Hardened Images:Alpine:3.23` are:

| Package PURL | Enumerated versions in this snapshot |
| --- | ---: |
| `pkg:apk/dhi/python-3.11` | 23 |
| `pkg:apk/dhi/python-3.12` | 23 |

The [paired VEX record](https://github.com/docker-hardened-images/advisories/blob/d1572e5f00b10cc8204dd9e67ebd43057940a129/dhi/vex/2026/DHI-3czz-efwu-b2ii-jquo.json)
has separate `under_investigation` statements for those packages, each naming
its own 23 exact products. The published OSV snapshot enumerates versions and
contains no ranges for these entries. This change preserves those existing
identities and adds an independent open-ended range to each package, starting
at that package's eligible native safe suffix. With no exclusions this is its
earliest covered version; a historical unmarked record remains enumerated until
rematerialized. A range on `python-3.11`
does not match `python-3.12`, even in the same ecosystem.

No version-line inference or new package identity is needed for this Python
case. This does not assume that every package encodes its version line in its
name: parallel lines sharing one package identity remain conservatively covered
unless vulnerability-specific evidence supports refinement.

### Why this under-investigation boundary is safe for the DHI universe

The producer's working package set is complete for the DHI package universe
within the same package identity, lineage and base release. An advisory-aware
resolver can select a subset using positive applicability evidence. The
materializer compares complete and retained versions, then chooses the native
earliest retained release strictly after every known exclusion. No exclusions
means the native minimum. Retained `r0,r2` with excluded `r1` publishes explicit
`r0,r2` plus an open range from `r2`. Retained `r0,r1` with excluded `r2` has no
safe suffix and stays enumerated. An exclusion below the proposed start does
not move it. Native APK/dpkg ordering includes epochs and revisions; versions
are not ordered lexically.

Missing or inconsistent comparison evidence leaves exact enumeration. Historical
records without pinned eligibility also remain enumerated until rematerialized.
Consumers match the published ranges and versions as a union; they must not
invent a range from the smallest listed version. Older explicit releases below
a published suffix still match. This uses existing DHI inventory evidence and
makes no assertion about upstream versions or other package scopes.

The boundary represents DHI coverage, not the actual introduction of the
vulnerability. Broad unresolved coverage above it is intentional: a new release
at or above the boundary matches before explicit enumeration catches up. A new
or backfilled DHI version below the current boundary requires regeneration.
Earlier unlisted versions do not match this entry; that is not a general claim
that older upstream versions are safe. If the producer can no longer guarantee
complete inventory, this lower-bound policy must be revisited.

Refine coverage only with positive vulnerability-specific evidence: an explicit
assessment or a verified mapping from advisory evidence to DHI package
versions. Definition metadata can identify parallel version lines, but does not
establish each line's affected cutoff. Version gaps and missing matches alone
must not narrow coverage or manufacture a fix. Where evidence is absent, broad
coverage is preferred to a scanning blind spot.

Comparator-equivalent spellings use a deterministic lexical tie-break.
Exact version strings pass through unchanged to OSV `versions[]` and VEX
products, including spellings the native comparator cannot order. Native ordering
is required to derive or compare range boundaries. When a new safe suffix cannot
be derived, the producer publishes exact versions only, without inventing a
boundary. Passing through an exact version does not alter an already justified
range or another package's coverage.
