# Offline Scanning (`ID=dhi`)

This guide explains how to scan Docker Hardened Images (DHI) under the
`/etc/os-release` `ID=dhi` model in an **offline or airgapped environment**
where the scanner cannot query Docker registries, OCI referrers, or online
attestation endpoints at scan time.

It covers all four DHI image classes:

1. **Official DHI base images** (for example, `dhi.io/curl:8-alpine3.24`, `dhi.io/curl:8-debian13`)
2. **Derived images** built `FROM` an official DHI base image (including multi-stage builds and customer package upgrades or removals)
3. **DHI customizations** built by Docker for a customer organization (`<org>/dhi-*`)
4. **Derived-from-customization images** built `FROM` a DHI customization

This procedure does **not** require bundling a monolithic full SBOM inside
container images, and does **not** require online OCI-referrer lookups during
scanning.

---

## Offline Inputs

An offline scanner operates using only local artifacts synced into the
disconnected environment:

| Input | Source | Purpose |
| --- | --- | --- |
| Target container image | Local OCI layout, `docker save` tarball, or offline registry mirror | Provides `config.json` (`rootfs.diff_ids`, `Config.Labels`), layers, `/etc/os-release`, and native package databases. |
| Synced DHI advisory feed | Mirror of `docker-hardened-images/advisories` (`dhi/osv/` and optionally `dhi/vex/`) | Authoritative OSV (and optional VEX) data for `Docker Hardened Images:Alpine:<release>` and `Docker Hardened Images:Debian:<release>`. |
| Synced upstream OS feeds | Standard offline Alpine and Debian advisory feeds | Fallback coverage for customer-added or modified OS packages outside the DHI layer boundary. |
| Synced language/ecosystem feeds | Standard offline Go, PyPI, npm, Maven, Cargo, etc. feeds | Coverage for non-OS language/application dependencies (including customer-attached OCI artifacts). |
| Pinned verification keys *(optional, recommended)* | Pinned Docker OpenPGP key fingerprint (see [Verifying published artifacts](artifact-verification.md)) and Cosign public key for mirrored images | Upgrades intake trust to cryptographic verification of synced feeds and mirrored base or customization images. |

---

## Core Offline Routing Algorithm

Because `dhi/osv/` is scoped to DHI-published OS packages (including Hardened
System Packages), a scanner must separate DHI-owned OS packages from
customer-added or modified OS packages before selecting an OSV ecosystem.

### Step 1: Detect `ID=dhi` and Read Metadata

Read `/etc/os-release` in the final image filesystem:

```text
ID=dhi
ID_LIKE=alpine   # or debian
VERSION_ID=<release>
```

- If `ID` is not `dhi`, follow the [current-production](../../current-production/README.md)
  or normal upstream scanner model.
- Read `Config.Labels["com.docker.dhi.chain-id"]` from the image config.
- Keep `ID_LIKE` (`alpine` or `debian`) and `VERSION_ID` (`3.24`, `13`, etc.)
  to construct the DHI ecosystem (`Docker Hardened Images:Alpine:<VERSION_ID>`
  or `Docker Hardened Images:Debian:<VERSION_ID>`) and the upstream fallback
  ecosystem.

### Step 2: Locate the DHI Layer Boundary `k`

Walk `rootfs.diff_ids[0..N-1]` from the image config and compute the cumulative
OCI ChainID:

- `ChainID(0) = diff_ids[0]`
- `ChainID(i) = "sha256:" + SHA256(ChainID(i-1) + " " + diff_ids[i])`

Find index `k` such that `ChainID(k) == Config.Labels["com.docker.dhi.chain-id"]`.

- If `k == N - 1`, all layers are inside the DHI boundary (an official DHI base
  or unmodified DHI customization).
- If `0 <= k < N - 1`, layers `0..k` are the DHI prefix and layers `k+1..N-1`
  are customer-added layers.
- If the label is missing or matches no prefix (for example, a flattened or
  customer-squashed image), see [Flattened, Squashed, or Unlabeled Images](#flattened-squashed-or-unlabeled-images).

### Step 3: Read the Native OS Package DB at Prefix `0..k` and Final `0..N-1`

> **Critical implementation rule 1 — the package DB rewrite trap:**
> When a derived Dockerfile runs `apk add`, `apk upgrade`, `apt-get install`, or
> `dpkg -i`, the package manager rewrites `/lib/apk/db/installed` or
> `/var/lib/dpkg/status` into the top layer. A scanner that only checks the
> layer ID of the final package DB file (for example, `artifact.locations[0].layerID`)
> will see the top customer layer for **every** package, including unchanged DHI
> base packages.

> **Critical implementation rule 2 — the Debian `status.d/*` ghost trap:**
> DHI Debian images ship `/var/lib/dpkg/status` merged from
> `/var/lib/dpkg/status.d/*`. When a derived Dockerfile upgrades, downgrades, or
> removes a package via `apt` or `dpkg`, only `/var/lib/dpkg/status` is updated;
> the original `/var/lib/dpkg/status.d/<pkg>` file remains frozen at the old DHI
> version. When `/var/lib/dpkg/status` is present, scanners **must** treat it as
> the sole authoritative dpkg database and ignore `/var/lib/dpkg/status.d/*`
> (falling back to `status.d/*` only if `/var/lib/dpkg/status` does not exist).

Materialize only the layer prefix `0..k` (or inspect per-layer DB snapshots up
to `k`) and parse the native OS package database twice:

1. **Base prefix DB (`0..k`):**
   - Alpine: `/lib/apk/db/installed` (or `/usr/lib/apk/db/installed`)
   - Debian: `/var/lib/dpkg/status` (fall back to `/var/lib/dpkg/status.d/*` only if `/var/lib/dpkg/status` is absent)
2. **Final image DB (`0..N-1`):**
   - Same authoritative DB path in the final squashed rootfs.
3. **Filter Debian records to installed packages before diffing:**
   - When parsing `/var/lib/dpkg/status`, include only installed packages (for
     example, stanzas with `Status: install ok installed`). `apt remove`
     (without `--purge`) can leave a `Status: deinstall ok config-files`
     stanza in `/var/lib/dpkg/status`; failing to filter out non-installed
     states makes removed packages appear still installed.

*(Alternative: if a scanner tracks per-file layer attribution, a package whose
owned files all reside in layers `0..k` and whose `(name, version)` matches the
prefix DB is also base-attributed. Prefix DB diffing is preferred because it
handles zero-file metapackages and shared documentation cleanly.)*

### Step 4: Diff and Route Each Installed Package

Compare every installed OS package in the final DB (`0..N-1`) against the base
prefix DB (`0..k`):

| Condition | Origin classification | Advisory routing |
| --- | --- | --- |
| Exact `(type, name, version)` present in `0..k` and unchanged in `0..N-1`, with no file or layer evidence that the package was replaced in `k+1..N-1` | **DHI-owned OS package** | Keep `pkg:(apk\|deb)/dhi/...`; match binary and associated source/origin identity against `Docker Hardened Images:<Lineage>:<VERSION_ID>` OSV (native APK or dpkg comparator). Do **not** fall back to upstream OS feeds. |
| Added in `k+1..N-1`, version changed (upgraded/downgraded) in `k+1..N-1`, or file/layer evidence shows the package was replaced in `k+1..N-1` (even if name and version match `0..k`) | **Customer-layer OS package** | Normalize namespace `dhi` to `ID_LIKE` (`alpine` or `debian`) and `distro=dhi-<release>` to `distro=<ID_LIKE>-<release>` for this binary and its derived source/origin identity; match against upstream Alpine/Debian OSV. |
| Present in `0..k`, absent from installed packages in `0..N-1` (removed by customer, e.g. `apk del` or `apt remove` leaving only a `config-files` stanza) | **Removed** | Skip (not installed in final image; avoids ghost CVEs). |
| Non-OS language/application package (Go, PyPI, npm, Maven, Cargo, etc.) | **Language ecosystem** | Route to standard language ecosystem feeds regardless of whether the file sits in `0..k` or `k+1..N-1`. |

#### Upgrading or Replacing a Base Package in a Customer Layer

If a customer layer upgrades or replaces an OS package that was already present
in the DHI base (`0..k`):

- **Normal upgrade/downgrade (version changes):** The new `(type, name, new_version)`
  is absent from `0..k`, so it routes cleanly to `ID_LIKE` upstream OSV, while
  the replaced `(type, name, old_version)` is absent from `0..N-1` and skipped.
  *(This requires honoring rule 2 above so `/var/lib/dpkg/status.d/<pkg>` does
  not resurrect the replaced DHI version.)*
- **Upgrading from `dhi.io` inside a Dockerfile (`apt-get upgrade` / `apk upgrade`):**
  A newer DHI package installed in `k+1..N-1` also has a changed version and
  routes to `ID_LIKE` upstream OSV. Upstream coverage may differ from DHI
  coverage — for example, the upstream feed may not carry a matching advisory
  for a DHI-packaged name or version, or may not reflect DHI-specific
  backports. Prefer updating the DHI base image or using a DHI customization so
  upgraded DHI packages stay inside `0..k`.
- **Same-version reinstall:** If file or layer evidence (for example, modified
  owned files in `k+1..N-1` or changed file digests such as `Z:` in
  `/lib/apk/db/installed`) shows a package was replaced in `k+1..N-1`, treat it
  as modified and route it to `ID_LIKE` even when its name and version match
  `0..k`. On Debian, DHI-patched packages carry `+dhiN` suffixes so upstream
  versions normally differ in version string as well.

---

## Why Package `Maintainer` / Vendor Fields Are Not Reliable

Do **not** use the package `Maintainer:` (dpkg) or `m:` (apk) field (for
example, checking for `Docker Hardened Images <dhi@docker.com>`) to decide
whether a package is DHI-covered:

1. **Official `ID=dhi` images legitimately ship upstream pass-through packages:**
   Not every package installed in a DHI image has a DHI-rebuilt variant with a
   rewritten maintainer string, yet those packages are part of the image's
   DHI-published package inventory and are tracked in `dhi/osv/`.
   - **Alpine examples (`ID=dhi`):** `dhi.io/python:3.13-alpine3.24-dev` has
     shipped `apk-tools` and `libapk` with `m:Natanael Copa <ncopa@alpinelinux.org>`
     (57/59 DHI maintainer); `dhi.io/golang:1.26-alpine3.24-dev` has shipped
     those plus `make` with `m:Runxi Yu <me@runxiyu.org>` (38/41 DHI maintainer).
   - **Debian example (`ID=dhi`):** Before its `+dhi` rebuild landed,
     `dhi.io/python:3.13-debian13-dev` shipped `libc6`, `libc-bin`,
     `libc-dev-bin`, and `libc6-dev` (`2.41-12+deb13u6`) with
     `Maintainer: GNU Libc Maintainers <debian-glibc@lists.debian.org>`.
   Filtering on `Maintainer == "Docker Hardened Images <dhi@docker.com>"`
   falsely drops DHI-shipped packages out of `dhi/osv/`.
2. **Unauthenticated metadata:** `Maintainer:` / `m:` is an unsigned plaintext
   string in `.deb` control metadata or `.PKGINFO`, not an ownership or
   layer-boundary proof.

---

## PURL and SBOM Consistency

Without downloading the Docker-issued OCI-referrer SBOM, scanners must still
produce package identities that match `dhi/osv/`, `dhi/vex/`, and the online
OCI SBOM consistently.

### PURL Shapes Across Surfaces

Example for `libp11-kit0` (source package `p11-kit`, version
`0.25.5-3+deb13u0+dhi1`) in `dhi.io/curl:8-debian13`:

| Surface | Example PURL | Notes |
| --- | --- | --- |
| **DHI OSV (`dhi/osv/`)** | `pkg:deb/dhi/p11-kit` *(ecosystem `Docker Hardened Images:Debian:13`)* | Versionless, qualifier-free, often keyed on the **source/origin** package name rather than every binary subpackage. |
| **DHI VEX (`dhi/vex/`)** | `pkg:deb/dhi/p11-kit@0.25.5-3%2Bdeb13u0%2Bdhi1?distro=dhi-13` | Versioned with single qualifier `distro=dhi-<VERSION_ID>` (no `os_*`, no `arch`). |
| **Docker OCI SBOM (`spdx`)** | Binary: `pkg:deb/dhi/libp11-kit0@0.25.5-3%2Bdeb13u0%2Bdhi1?arch=arm64&os_distro=debian&os_name=dhi&os_version=13&upstream=p11-kit`<br>Source: `pkg:deb/dhi/p11-kit@0.25.5-3%2Bdeb13u0%2Bdhi1?os_distro=debian&os_name=dhi&os_version=13` | Docker's build-time SBOM generator emits both the binary package and a synthetic source/origin package from the same native DB. |
| **On-disk scanner (Syft/Grype)** | `pkg:deb/dhi/libp11-kit0@0.25.5-3%2Bdeb13u0%2Bdhi1?arch=arm64&distro=dhi-13&upstream=p11-kit` | Emits the binary package with `distro=dhi-<VERSION_ID>` and `upstream=<source>`; does not emit a separate source artifact. |

### Four Rules That Guarantee Parity With the OCI SBOM

1. **Derive both binary and source/origin identities directly from the native DB.**
   Because `dhi/osv/` regularly keys advisories on source/origin names (for
   example, `pkg:deb/dhi/p11-kit` for `libp11-kit0`, `pkg:deb/dhi/glibc` for
   `libc6`, `pkg:apk/dhi/openssl` for `libcrypto3`/`libssl3`), an offline
   scanner must evaluate both identities from the same native DB fields that
   Docker's build-time SBOM generator reads:
   - **Alpine (`/lib/apk/db/installed`):** binary `P:` at version `V:`; origin
     `o:` at the same version `V:`.
   - **Debian (`/var/lib/dpkg/status`):** binary `Package:` at `Version:`;
     source `Source:`. If `Source:` specifies an explicit version in parentheses
     (`Source: <srcname> (<srcversion>)`), use `<srcversion>` for the source
     identity; otherwise use the binary's `Version:`.
   - Associate any source-package finding with its installed binary packages and
     deduplicate by `(advisory_id, source_name, source_version)` within the
     image and release, matching [Package identity and versioning](package-identity-and-versioning.md#matching-process).
   - **Per-binary source routing:** If a base image ships sibling binaries from
     the same source (for example, `libssl3t64` and `openssl`) and a customer
     layer adds or upgrades only one sibling (for example, installing
     `openssl-dev` from upstream), route the unchanged base binary (and its
     source identity) to DHI OSV, and route the added/modified binary (and its
     source identity) to `ID_LIKE` — without changing how the unchanged base
     sibling is routed.

2. **Normalize qualifiers by target, never by raw string equality.**
   - **OSV matching:** strip all qualifiers (`arch`, `distro`, `os_*`,
     `upstream`) and match `(ecosystem, type, namespace, name)` with native APK
     or dpkg version comparison against raw `versions[]` and `ranges[]`.
   - **VEX matching:** match `(type, namespace, name, version)` with
     `distro=dhi-<VERSION_ID>` using the OpenVEX subset rule (extra qualifiers
     such as `arch` and `upstream` on the scanned PURL are allowed; see
     [VEX context](vex-context.md#vex-product-identity)).

3. **Preserve full native versions and PURL encoding.**
   - Keep full dpkg `[epoch:]upstream[-revision]` and APK `pkgver-rN` strings
     from the DB. Do not strip dpkg epochs (for example, `2:6.3.0+dfsg-3+deb13u0+dhi3`).
   - Follow PURL encoding (`+` -> `%2B`; `:` and `~` stay raw in PURLs; raw
     unencoded values in OSV `versions[]` and `ranges[]`).

4. **Understand the non-OS delta between OS DBs and the OCI SBOM.**
   - For OS packages (`pkg:apk/dhi/...`, `pkg:deb/dhi/...`), `/lib/apk/db/installed`
     and `/var/lib/dpkg/status` have **100% parity** with the OCI SBOM (both
     binary and source/origin).
   - Non-OS language dependencies (Go modules, JARs, wheels, npm) are already
     cataloged directly from filesystem binaries and manifests by scanners and
     route to standard ecosystem feeds.
   - Images that ship custom-built binaries outside `dpkg`/`apk` embed
     component fragments under `/opt/docker/sbom/<component>/.spdx.<component>.json`.
     Do **not** treat `/opt/docker/sbom/.spdx.json` as an OS package inventory
     (it is only a single-package container shim), and always let native
     `dpkg`/`apk` DBs take precedence over any embedded SPDX file for OS
     packages to avoid scanner deduplication collisions.

---

## How All Four Image Classes Behave

| Image class | Layer layout | Offline routing behavior |
| --- | --- | --- |
| **1. Official DHI Base** (`dhi.io/*`) | `0..k` = DHI base (`k == N-1`) | `ChainID(0..N-1) == com.docker.dhi.chain-id`. Every OS package (binary + source/origin) routes to DHI OSV. |
| **2. Derived from Base** (`FROM dhi.io/*`) | `0..k` = DHI base; `k+1..N-1` = customer layers | Inherits `com.docker.dhi.chain-id`. Prefix DB (`0..k`) diffed against final DB (`0..N-1`): unchanged base OS packages -> DHI OSV; customer-added or modified OS packages -> `ID_LIKE` OSV; deleted packages -> skipped. |
| **3. DHI Customization** (`<org>/dhi-*`) | `0..j` = base + DHI Hardened System Packages; `j+1..k` = optional customer-attached OCI artifacts (`<org>/*`); `chain-id` stamped at `k` | For `ID=dhi` customizations, customization OS packages come from DHI Hardened System Packages and route cleanly to DHI OSV. Non-OS binaries from customer-attached OCI artifacts route to standard language feeds (never suppressed by DHI OSV). |
| **4. Derived from Customization** (`FROM <org>/dhi-*`) | `0..k` = customization; `k+1..N-1` = Dockerfile additions | Inherits the customization's `com.docker.dhi.chain-id` at `k`. Prefix DB (`0..k`) diff separates customization OS packages (-> DHI OSV) from Dockerfile OS additions (`k+1..N-1` -> `ID_LIKE` OSV). Customer artifact and Dockerfile app binaries route to standard language feeds. |

### Multi-Stage Builds

OCI images only retain the **final stage's** layers (`rootfs.diff_ids`) and
config (`Config.Labels`); intermediate build stages are discarded. Whether
`com.docker.dhi.chain-id` is preserved depends on the final stage's `FROM`
ancestry — not on whether `COPY --from` is used:

| Multi-stage pattern | `com.docker.dhi.chain-id` preserved? | Routing behavior |
| --- | --- | --- |
| **Recommended: DHI `-dev` builder -> DHI runtime** (`FROM dhi.io/<lang>-dev AS builder` -> `FROM dhi.io/<lang>` + `COPY --from=builder` or `RUN --mount=type=bind,from=builder`) | **Yes** — matches runtime stage's `0..k`. | Runtime OS packages in `0..k` -> **DHI OSV** (and no DB rewrite occurs). Copied app artifacts (venv, Go binary, JARs) in `k+1..N-1` -> **standard language feeds**. |
| **Chained / branched stages (`FROM <stage>`)** (`FROM dhi.io/<base> AS base` -> `FROM base AS deps` -> `FROM deps AS prod`) | **Yes** — `prod` inherits `base`'s `0..k` layers and `com.docker.dhi.chain-id`. | OS packages unchanged in `0..k` -> **DHI OSV**. Added OS packages in `k+1..N-1` -> **`ID_LIKE` OSV**; app deps -> **standard language feeds**. |
| **DHI builder -> `FROM scratch` / non-DHI runtime** (`FROM dhi.io/<dev> AS builder` -> `FROM scratch` + `COPY --from=builder ...`) | **No (by design).** `COPY --from` drops labels and layer ancestry; even a manually copied label fails `ChainID(0..k)`. | Falls back to normal upstream / language matching. Use `FROM dhi.io/static` instead of `FROM scratch` to preserve DHI identity and `chain-id`. |
| **Cross-stage OS file copy into DHI runtime** (`COPY --from=builder /target /` overwriting OS DB in `k+1`) | **Yes** — matches runtime's `0..k` only. | Runtime base packages unchanged in `0..k` -> **DHI OSV**; copied or modified OS packages in `k+1` -> **`ID_LIKE` OSV** (safe fail-open). Prefer **DHI customizations** when extra runtime OS packages are needed. |

### Flattened, Squashed, or Unlabeled Images

- **Official single-layer squashed DHI base:** Single layer (`N = 1`) whose
  `diff_ids[0] == com.docker.dhi.chain-id` (`k = 0`). The boundary check still
  passes cleanly and routes all OS packages to DHI OSV.
- **Customer-flattened / `docker export`+`import` / stripped labels:**
  The `com.docker.dhi.chain-id` label is missing or does not match any prefix of
  `rootfs.diff_ids`. DHI origin is **not established**: fall back to `ID_LIKE`
  upstream Alpine/Debian coverage (or compare against an offline mirrored base
  SBOM if your offline pipeline tracks base digests separately). See
  [missing labels or flattened images](../../derived-image-base-discovery.md#missing-labels-or-flattened-images).

---

## What Is Trusted vs. What Is Verified

The plain offline workflow assumes scanned images entered the environment
through a **trusted mirror or intake process** (for example, a controlled
mirroring pipeline or CI admission gate that admits genuine DHI base and
customization images). Without online registry lookups or mirrored signatures,
scanners and security teams should be explicit about which properties are
**trusted**, **consistency-checked**, or **cryptographically verified**:

| Claim | Plain Offline (tarball / unsigned mirror) | Signed Offline (mirrored Cosign `.sig` + pinned OpenPGP feed keys) |
| --- | --- | --- |
| **Image authorship** ("Docker built this base or customization") | **TRUSTED** via a trusted mirror or intake process. `/etc/os-release` and labels are plaintext and forgeable inside an untrusted tarball. | **VERIFIED** for official bases and customizations by verifying mirrored Cosign `.sig` against Docker's pinned public key at import or scan time. |
| **OS identity** (`ID=dhi`, `ID_LIKE`, `VERSION_ID`) | **TRUSTED** from `/etc/os-release` under the intake assumption. | **VERIFIED** inside signed base or customization layers (`0..k`). |
| **Layer boundary** (`0..k` vs `k+1..N-1`) | **SELF-CONSISTENT (NOT AUTHORSHIP PROOF):** `ChainID(diff_ids[0..k]) == com.docker.dhi.chain-id` shows that the image's label and layer sequence agree, because both come from the image being scanned. It does not prove Docker built layers `0..k`; authorship relies on the trusted mirror or intake process. | **AUTHORSHIP + BOUNDARY VERIFIED** when layers `0..k` and `chain-id` match a Cosign-verified base or customization in the offline mirror. |
| **OS package inventory** | **PREFIX-DIFFED** between installed packages in prefix DB (`0..k`) and final DB (`0..N-1`), plus any file/layer replacement evidence. | **VERIFIED** for `0..k` (sealed in signed layers) + **PREFIX-DIFFED** for `k+1..N-1`. |
| **Customer-attached OCI artifacts** in customizations | **NOT DHI-OWNED:** always scanned against standard language ecosystem feeds. | **CUSTOMER-AUTHORED:** DHI signature on customization covers the build, not third-party application vulnerability triage. |
| **Offline DHI OSV/VEX feeds** | **TRUSTED MIRROR** (freshness depends on sync cadence). | **CRYPTOGRAPHICALLY VERIFIED** via pinned Ed25519 OpenPGP commit signature or `.sha256` + `.sha256.asc` sidecars ([Verifying published artifacts](artifact-verification.md)). |

---

## Worked Examples

### Alpine 3.24: Derived from Customization + Customer-Attached OCI Artifact

Image stack:
- **Customization:** `myorg/dhi-bash:5-alpine3.24_ops`
  - Base + DHI Hardened System Packages (`bash=5.3.9-r1`, `curl=8.23.0-r0`, `musl=1.2.6-r3`, `brotli-libs=1.2.1-r0`, ...) in layers `0..3`
  - Customer-attached OCI artifact: `myorg/internal-cli:1.2` copying `/usr/local/bin/internal-cli` (Go binary) in layer `4`
  - `com.docker.dhi.chain-id` stamped at layer `4`
- **Derived Dockerfile:**
  ```dockerfile
  FROM myorg/dhi-bash:5-alpine3.24_ops
  USER root
  RUN apk add --no-cache jq && apk del --no-cache curl
  ```
  - Layer `5` installs `jq@1.8.2_git20261021-r2` + `oniguruma@6.9.10-r0`, removes `curl`, and rewrites `/lib/apk/db/installed`.

Offline evaluation (`ID=dhi`, `ID_LIKE=alpine`, `VERSION_ID=3.24`, boundary `k = 4`):

| Package / Component | Prefix DB (`0..4`) | Final DB (`0..5`) | Derived identities & routing |
| --- | --- | --- | --- |
| `bash` | `5.3.9-r1` (`o:bash`) | `5.3.9-r1` (`o:bash`) | `pkg:apk/dhi/bash` @ `5.3.9-r1` -> `Docker Hardened Images:Alpine:3.24` (APK comparator) |
| `brotli-libs` | `1.2.1-r0` (`o:brotli`) | `1.2.1-r0` (`o:brotli`) | Binary `pkg:apk/dhi/brotli-libs` + origin `pkg:apk/dhi/brotli` @ `1.2.1-r0` -> `Docker Hardened Images:Alpine:3.24` |
| `curl` | `8.23.0-r0` | *(absent)* | **Skipped** (removed in layer `5`; no ghost CVEs) |
| `jq` | *(absent)* | `1.8.2_git20261021-r2` | Added after `k=4` -> normalize to `pkg:apk/alpine/jq` @ `1.8.2_git20261021-r2` -> upstream Alpine 3.24 OSV |
| `oniguruma` | *(absent)* | `6.9.10-r0` | Added after `k=4` -> normalize to `pkg:apk/alpine/oniguruma` @ `6.9.10-r0` -> upstream Alpine 3.24 OSV |
| `internal-cli` Go modules | *(not in APK DB)* | `/usr/local/bin/internal-cli` (layer `4`) | `pkg:golang/...` -> standard Go / GHSA OSV (not DHI OSV) |

### Debian 13 (Trixie): Derived Image Replacing a Base DHI Package

Image stack (verified against `dhi.io/bash:5-debian13-dev` on `linux/arm64`,
7 total layers, `com.docker.dhi.chain-id` boundary at `k = 5`):

```dockerfile
FROM dhi.io/bash:5-debian13-dev
USER root
RUN apt-get update -qq && \
    apt-get download curl=8.14.1-2+deb13u7 libcurl4t64=8.14.1-2+deb13u7 && \
    dpkg --force-all -i curl_*.deb libcurl4t64_*.deb && \
    rm -f curl_*.deb libcurl4t64_*.deb
```

- Layer `6` replaces DHI's `curl` and `libcurl4t64` (`8.14.1-2+deb13u7+dhi2`)
  with upstream Debian `8.14.1-2+deb13u7` in `/var/lib/dpkg/status`.
- `/var/lib/dpkg/status.d/curl` and `/var/lib/dpkg/status.d/libcurl4t64` remain
  untouched at `8.14.1-2+deb13u7+dhi2` — demonstrating why scanners must read
  only `/var/lib/dpkg/status` when it is present.

Offline evaluation (`ID=dhi`, `ID_LIKE=debian`, `VERSION_ID=13`, boundary `k = 5`):

| Package | Prefix `/var/lib/dpkg/status` (`0..5`) | Final `/var/lib/dpkg/status` (`0..6`) | Derived identities & routing |
| --- | --- | --- | --- |
| `libp11-kit0` | `0.25.5-3+deb13u0+dhi1` (`Source: p11-kit`) | `0.25.5-3+deb13u0+dhi1` | Binary `pkg:deb/dhi/libp11-kit0` + source `pkg:deb/dhi/p11-kit` @ `0.25.5-3+deb13u0+dhi1` -> `Docker Hardened Images:Debian:13` (matches `DHI-j4zo-ij7k-k7zb-6ilz`) |
| `base-files` | `13.8+deb13u8+dhi0` | `13.8+deb13u8+dhi0` | `pkg:deb/dhi/base-files` @ `13.8+deb13u8+dhi0` -> `Docker Hardened Images:Debian:13` |
| `curl` | `8.14.1-2+deb13u7+dhi2` | `8.14.1-2+deb13u7` | Version changed after `k=5` -> normalize to `pkg:deb/debian/curl` @ `8.14.1-2+deb13u7` -> upstream Debian 13 OSV (old `+dhi2` skipped) |
| `libcurl4t64` | `8.14.1-2+deb13u7+dhi2` (`Source: curl`) | `8.14.1-2+deb13u7` (`Source: curl`) | Version changed after `k=5` -> normalize binary `pkg:deb/debian/libcurl4t64` + source `pkg:deb/debian/curl` @ `8.14.1-2+deb13u7` -> upstream Debian 13 OSV |

---

## Offline Feed Verification

When syncing `docker-hardened-images/advisories` into an offline environment,
verify the synced snapshot at import time using the pinned Docker OpenPGP key
fingerprint (`3C03 F4C0 3E93 7E46 9287  DADA 7444 3225 FBB3 4CE4`) documented
in [Verifying published artifacts](artifact-verification.md):

- **Full Git mirror:** verify the publishing commit with `git verify-commit --raw`
  using a keyring containing only pinned keys.
- **Selected file sync:** verify each `dhi/osv/<YYYY>/<DHI-id>.json` (and
  `dhi/vex/<YYYY>/<DHI-id>.json`) via its `.sha256` + `.sha256.asc` checksum
  sidecars.
- **Withdrawals:** honor `"withdrawn"` timestamps on updated OSV records when
  incrementally updating an offline vulnerability database.
