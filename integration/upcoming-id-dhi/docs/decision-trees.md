# Decision Trees

## Image Model Detection

```mermaid
flowchart TD
  A[Read /etc/os-release] --> B{ID=dhi?}
  B -->|Yes| C[Use upcoming ID=dhi model]
  B -->|No| D{ID=alpine or ID=debian with DHI image evidence?}
  D -->|Yes| E[Use current-production DHI model]
  D -->|No| F[Use normal scanner model]
  C --> G[Use PURL type, ID_LIKE, and VERSION_ID to derive lineage and release]
  E --> H[Use current DHI detection and VEX overlay guide]
```

## Package Advisory Routing

Apply this tree to the binary identity and each explicitly associated DHI
source/origin identity, using its own version. See the
[matching process](package-identity-and-versioning.md#matching-process).

```mermaid
flowchart TD
  A[Package from SBOM] --> B{PURL namespace}
  B -->|pkg:apk/dhi or pkg:deb/dhi| C{Image kind}
  B -->|pkg:apk/alpine or pkg:deb/debian| E[Normal upstream distro matching]
  B -->|other PURL type| F[Use normal scanner matching]
  C -->|Official DHI| M{Exact package and version in attached Docker-issued SBOM?}
  C -->|Derived DHI| N{DHI origin established?}
  C -->|Unknown image origin| J
  M -->|No| J[Normalize to upstream Alpine or Debian package identity]
  M -->|Yes| D{PURL type}
  N -->|No| J
  N -->|Chain-ID/layer attribution or verified base SBOM match| D
  J --> R[Use normal upstream matching with APK or dpkg version rules]
  D -->|apk| K[Resolve Alpine release from VERSION_ID, reported as distro=dhi-release]
  D -->|deb| L[Resolve Debian release from VERSION_ID, reported as distro=dhi-release]
  K --> G[Exact DHI Alpine release ecosystem, APK version rules]
  L --> H[Exact DHI Debian release ecosystem, dpkg version rules]
  G --> O{Exact version or affected range matches?}
  H --> O
  O -->|No| P[No matching vulnerability; no upstream fallback]
  O -->|Yes| I[Report DHI OSV finding]
  I --> Q[Published paired VEX is optional to consume]
```

Resolving a derived image's base SBOM requires more than its ChainID. Follow
the shared
[derived-image base-discovery procedure](../../derived-image-base-discovery.md)
to obtain a candidate digest from provenance and verify the DHI rootfs prefix.
Both documented derived-image methods require a matching chain-ID label.
A missing label does not identify an official image or prove customer-added
packages. If official-image identity and DHI package origin cannot be
established, take the unknown-origin path and use upstream coverage. See
[missing origin evidence](advisory-routing.md#missing-origin-evidence). For
offline or airgapped scans without OCI-referrer access (covering base, derived,
customization, and derived-from-customization images), see
[Offline scanning](offline-scanning.md).

## VEX Context

```mermaid
flowchart TD
  A[Finding matched from DHI OSV] --> B{Consume paired VEX context?}
  B -->|No| C[Report the OSV finding]
  B -->|Yes| J{Paired VEX document available?}
  J -->|No| E[Report OSV finding and feed-integrity error]
  J -->|Yes| D{Product PURL matches after canonicalization?}
  D -->|No| K{Version explicitly listed in matching OSV affected entry?}
  K -->|Yes| E
  K -->|No - range-only match| L[Report OSV finding without exact-product VEX context]
  D -->|Yes| F{Status}
  F -->|affected| G[Report vulnerable with DHI status notes]
  F -->|under_investigation| H[Report under investigation with DHI status notes]
  F -->|not_affected or fixed| I[Report OSV/VEX state mismatch for generated data]
```

For an `under_investigation` assessment, generated DHI OSV retains known
versions and may publish an open-ended safe suffix. Unlisted versions match
only an actual published range; a version-only entry is valid. Listed versions
below a suffix still match. The VEX branch labels an
existing OSV finding as unresolved when an exact-product statement is present;
it does not create the finding. With the paired document present, missing
exact-product context is expected for a range-only match, but is an integrity
error for an explicitly listed version. Do not extrapolate VEX status across
versions.

## Mixed Production Cutover

```mermaid
flowchart LR
  A[Image family A still current-production] --> B[current-production guide]
  C[Image family B cut over to ID=dhi] --> D[upcoming-id-dhi guide]
  B --> E[Scanner report]
  D --> E
  F[Do not route by date alone] --> E
```
