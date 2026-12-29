# Component manifest v1 policy

Brigade ships a standalone component manifest contract for Phase 1 native tools. It is separate
from `brigade.station.v1` and `station_manifest.load`.

## Unified-release components

A unified Brigade release publishes ten native components across 47 native assets
(seven default five-platform components = 35 assets, two standalone five-platform Rust CLI
components `brigade` and `brigade-hook` = 10 assets, plus the opt-in Linux-only `brigade-hub` = 2 assets),
together with `component-manifest-v1.json` and `checksums.txt` for 49 total release files.
The bundled compatibility manifest on `main` carries `agent-notify`, `brigade-evidence-gitlog`,
and `brigade-verify` with **empty/unpublished** assets until the next release publishes them (`brigade-hub` is opt-in and
omitted from default setup unless requested with `--component`; `brigade` and `brigade-hook` are standalone
release binaries and are never installed by `brigade setup`). Stable validation
stays strict and requires every published component to carry its full
platform matrix with matching digests and provenance.

| Component id | Executable | Native release status |
| --- | --- | --- |
| `agent-notify` | `agent-notify` | 5 platforms; built from the tagged Brigade commit (empty/unpublished in bundled compatibility manifest on `main`) |
| `brigade` | `brigade` | 5 platforms; standalone Rust CLI release binary (not installed by `brigade setup`); built from the tagged Brigade commit |
| `brigade-code-graph` | `brigade-code-graph` | 5 platforms; built from the tagged Brigade commit |
| `brigade-code-graph-mcp` | `brigade-code-graph-mcp` | 5 platforms; built from the tagged Brigade commit |
| `brigade-evidence` | `brigade-evidence` | 5 platforms; built from the tagged Brigade commit |
| `brigade-evidence-gitlog` | `brigade-evidence-gitlog` | 5 platforms; built from the tagged Brigade commit (empty/unpublished in bundled compatibility manifest on `main`) |
| `brigade-hook` | `brigade-hook` | 5 platforms; standalone Rust hook runner release binary (not installed by `brigade setup`); built from the tagged Brigade commit |
| `brigade-verify` | `brigade-verify` | 5 platforms; built from the tagged Brigade commit (empty/unpublished in bundled compatibility manifest on `main`) |
| `sessionfind` | `sessionfind` | 5 platforms; built from the tagged Brigade commit |
| `brigade-hub` | `brigade-hub` | 2 Linux platforms (`linux-amd64`, `linux-arm64`), opt-in (`--component brigade-hub`); built from the tagged Brigade commit |

`brigade-verify` is a default component because `brigade work verify run` delegates to it. A plain
`brigade setup` installs it, and `BRIGADE_VERIFY_BIN` overrides the managed copy. The Rust `brigade`
CLI and `brigade-hook` binaries ship as standalone five-platform release assets in
`component-manifest-v1.json` (kept out of `DEFAULT_COMPONENT_IDS` and `OPT_IN_COMPONENT_IDS` so
`brigade setup` does not install them), while `brigade-guard` remains an internal crate rather than
a release component. Note: already-released `v0.38.2` installs running `brigade update --channel beta`
against a newer stable release manifest will reject `brigade` and `brigade-hook` as unknown ids in
compatible-manifest mode until updated to a release containing the updated `KNOWN_COMPONENT_IDS`
(adding a new top-level manifest field instead would fail `v0.38.2` in both strict and compatible
modes because schema v1 sets `additionalProperties: false` at the top level).

Every component records the immutable 40-character tagged Brigade commit in `component_revision`.
Every `source.repository` is the release repository (`escoffier-labs/brigadestack`, or `escoffier-labs/brigade`
for pre-rename releases), and every `source.release_tag` is the same
immutable Brigade tag. The package template is replaced with the generated manifest before its wheel
and sdist are built. Schema version remains v1.

## Platform matrix

All Phase 1 components share one fixed support matrix:

- `linux-amd64`
- `linux-arm64`
- `darwin-amd64`
- `darwin-arm64`
- `windows-amd64`

Unsupported host platforms fail with the resolved key and the supported keys. Brigade never invents
a filename and never falls back to Cargo builds.

## Asset filenames

Go-style platform keys drive asset names:

- Linux and macOS: `<executable>-<platform-key>` with no suffix (`brigade-evidence-linux-amd64`)
- Windows: same pattern with a `.exe` suffix (`brigade-evidence-windows-amd64.exe`)

Each asset records `asset_name`, `byte_size`, lowercase 64-hex `sha256`, and an immutable
`download_url` whose final path segment equals `asset_name` over HTTPS with no query or fragment.
The JSON Schema constrains URL shape and Go-style asset names. Brigade runtime validation also
requires the download URL final segment to match `asset_name` exactly.

## Schema and runtime validation

`docs/component-manifest-v1.schema.json` is the structural contract for manifest authorship and
review. Unified release and update validation enforce the same platform matrix, asset naming rules,
download URL invariants, and a 40-character lowercase `component_revision` for every component.
The revision must equal the immutable target commit of the resolved Brigade release. Unknown
component ids remain a soft diagnostic. malformed known components are a hard failure.

`scripts/generate_component_manifest.py` derives the release
manifest in deterministic order from the tag, commit, and all 47 native assets (seven five-platform
default components, two five-platform standalone Rust CLI components `brigade` and `brigade-hook`,
plus two Linux `brigade-hub` assets), recording byte sizes and SHA-256 values.
The bundled compatibility manifest on `main` carries empty/unpublished assets for components not yet
present in the bundled template (`agent-notify`, `brigade-evidence-gitlog`, and `brigade-verify`). The script also writes
`checksums.txt`, which contains all 47 native assets and `component-manifest-v1.json` (48 entries,
for 49 total release files including `checksums.txt`).

The release gate runs `scripts/verify_component_manifest_provenance.py` after creating the release.
It requires one accepted repository (`escoffier-labs/brigadestack` or pre-rename `escoffier-labs/brigade`)
and one tag for all ten components, the complete platform matrix for each component (5 platforms for
default and standalone components, 2 Linux platforms for `brigade-hub`), exactly 47 native assets plus the manifest and
checksum file (49 release files total; historical v0.31/v0.32 rename-window releases also carried 15 legacy
alias assets), matching release API digests, the complete checksum map, matching fetched `checksums.txt`
bytes, and a release-page manifest byte-for-byte equal to the packaged manifest. It does not apply to the
bundled compatibility manifest, whose `agent-notify`, `brigade-evidence-gitlog`, and `brigade-verify` assets remain
empty/unpublished. It uses injected fetchers in unit tests. Attestation verification is deliberately performed by `gh
attestation verify` in the release workflow rather than represented by an API boolean.

## Pre-pin beta window

Stable validation remains strict: every published component on a stable manifest must carry the full
five-platform matrix with matching digests and provenance.

Beta is the intentional development channel for the `0.33` preview line. It installs the newest
non-yanked `brigadestack==0.33.0.devYYYYMMDD` wheel from PyPI into the existing user-global pipx
environment, but reuses the last verified stable component manifest for native bytes, so beta and
stable cannot install different native assets from two manifests at once.

During a pre-pin window before a newly added component (such as `agent-notify`, `brigade-evidence-gitlog`, or `brigade-verify`)
first appears on a stable manifest, `main` may list it as a known component with empty assets in the
bundled compatibility manifest. `brigade setup` on beta skips a component explicitly unpublished on `main`
until a stable manifest publishes real assets for it. Stable releases never ship with empty asset sets for
a listed component.

## User-local path invariants

Components install under the user data root, never under a repo `.brigade` directory:

- Data root defaults: Linux `XDG_DATA_HOME` or `~/.local/share`, macOS
  `~/Library/Application Support`, Windows `%LOCALAPPDATA%`
- Cache root defaults: Linux `XDG_CACHE_HOME` or `~/.cache`, macOS `~/Library/Caches`,
  Windows `%LOCALAPPDATA%`

Layout:

- `<data-root>/brigade/components/` - component metadata directory
- `<data-root>/brigade/bin/<executable>` - managed executables
- `<data-root>/brigade/installed.json` - installed component state written by setup
  ([writer](../src/brigade/component_install.py), [schema](../src/brigade/component_state.py))
- `<cache-root>/brigade/components/<sha256>/<asset_name>` - verified download cache

Brigade reads existing legacy indexes and evidence archives in place. New indexes use
`.brigade/code-graph/code-graph.db`. new archives use the `brigade/evidence` leaf.

## Forward compatibility

- Unknown `schema_version` values are a hard failure naming received and supported versions.
- Unknown component ids listed in a v1 manifest are ignored for known-component operations and
  emit a deterministic diagnostic. The manifest is not rejected.
- Malformed known components or assets are a hard failure naming component, platform, and field.

## Current boundaries

This policy owns one release and update contract. `brigade update --channel stable` resolves the
latest immutable Brigade release, installs that exact CLI version, and runs setup against its
verified manifest. Beta resolves the exact non-yanked PyPI `0.33.0.devYYYYMMDD` wheel while
retaining the verified stable release manifest. `brigade setup` resolves the running CLI's exact
release manifest. offline automatic setup requires a verified exact-release cache. The bundled
legacy manifest is available only with `--manifest-source standalone`.

## Rename window

From v0.31, manifest writers pin canonical keys, executables and assets only.
Readers accept either spelling through v0.32 and reject both spellings in one
family. Releases keep building and attesting all 40 assets through v0.32.
Setup writes canonical state even when a compatible older manifest supplies
legacy assets. It creates legacy hardlinks in managed bin, using verified
copies on Windows or when linking fails. Setup and rollback remove only
compatibility files that match the recorded digest. Published manifests and
attestations stay unchanged. The release build copies the generated manifest
into the package template before packaging, preserving byte equality.
