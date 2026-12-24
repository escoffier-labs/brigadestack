# BrigadeStack distributions

`brigadestack` is the real package on PyPI and on npm. On PyPI the root `pyproject.toml`
builds it, and it contains the whole CLI. On npm [`npm/feasibility`](../../npm/feasibility/README.md)
builds it: a launcher that bundles the same wheel and a managed Python runtime.

`brigade-cli` (PyPI) is the final migration stub under the old name, and `@escoffier-labs/brigade`
(npm) is a compatibility package. Starting with 0.38.0 the release build publishes `brigade-cli`
from [`distribution/brigade-cli/pypi`](../brigade-cli/pypi/README.md) with no `brigadestack`
dependency; its `brigade`, `brigade-cli`, and `brigade-hook` entry points print
`pipx uninstall brigade-cli` and `pipx install brigadestack` to stderr and exit with status `1`.
The npm package depends on exactly `brigadestack` at the same version and declares its own
`brigade` command, so `npm update --global @escoffier-labs/brigade` keeps a working `brigade`.
Its source is [`distribution/escoffier-labs-brigade/npm`](../escoffier-labs-brigade/npm/README.md).

| Package | Contains | Commands |
| --- | --- | --- |
| PyPI `brigadestack` | the CLI | `brigade`, `brigadestack`, `brigade-hook` |
| PyPI `brigade-cli` | final migration stub (no `brigadestack` dependency; exits 1) | `brigade`, `brigade-cli`, `brigade-hook` |
| npm `brigadestack` | launcher, bundled `brigadestack` wheel, uv companions | `brigade`, `brigadestack` |
| npm `@escoffier-labs/brigade` | launcher only, `brigadestack@<version>` | `brigade` |

Install only one package per ecosystem globally: the real package and its old-name or compatibility
package both link a `brigade` command. Documentation lives at
[brigadestack.com](https://brigadestack.com/docs). The source repository is
[escoffier-labs/brigadestack](https://github.com/escoffier-labs/brigadestack/tree/main/distribution/brigadestack).

## Publishing the Python distributions

Both distributions publish from `publish.yml` on a stable `vX.Y.Z` tag, through two jobs so that
the build runs without OIDC credentials:

1. `build-python-dist` (no `id-token`) builds the root project as `brigadestack` and builds the
   final `brigade-cli` migration stub from `distribution/brigade-cli/pypi`, both into one `dist/`
   directory. It checks that exactly those four files carry the tag's version, records a SHA-256
   manifest of `dist/` as a job output, and uploads `dist/` as the `python-dist` artifact,
   exposing its artifact ID and digest as outputs.
2. `build-and-publish` (environment `pypi`, `id-token: write`) needs `build-python-dist`, downloads
   the artifact by the same ID, verifies that `dist/` holds exactly the files in the build job's
   manifest with matching hashes and nothing extra, and only then uploads all four files in one
   trusted-publishing step. Job outputs cannot be changed by a later job, and a replaced artifact
   has a different ID.

The tag check in `validate-release` covers both `pyproject.toml` and
`distribution/brigade-cli/pypi/pyproject.toml`. PyPI matches a trusted publisher on the workflow
file and the environment, not the job name.

Each PyPI project needs a trusted publisher for this workflow. Configure these exact
fields on `brigadestack` and on `brigade-cli`:

| PyPI publisher field | Value |
| --- | --- |
| Owner | `escoffier-labs` |
| Repository name | `brigadestack` |
| Workflow name | `publish.yml` |
| Environment name | `pypi` |

`brigadestack` also needs the same publisher for `publish-dev.yml`, which uploads the
daily `X.Y.Z.devYYYYMMDD` wheels of the root project. The one-time workflow that
published the 0.31.0 `brigadestack` alias (`brigadestack-publish.yml`) is retired.

## Publishing the npm packages

Both npm packages publish from `npm-publish.yml`, dispatched on `main` with the reviewed
`expected_sha` and the stable `release_tag`, through npm trusted publishing (GitHub OIDC).
No npm token exists. The workflow publishes in this order:

1. The five uv companions and `brigadestack` (the `publish` job, through `npm/feasibility/publish.cjs`).
2. Native registry acceptance of `brigadestack@<version>` on five platforms.
3. `@escoffier-labs/brigade@<version>` (the `publish-compat` job), after it checks that
   `brigadestack@<version>` is on npm, that the compatibility version equals the version in
   `npm/feasibility/runtime.json`, and that it is above the current `latest`. It packs the
   tarball from `distribution/escoffier-labs-brigade/npm`, checks that it holds only
   `LICENSE`, `README.md`, `launcher.cjs` and `package.json`, installs it with the real
   dependency, checks `brigade --version`, and publishes it with provenance.

npm accepts one trusted publisher per package, and every package names this workflow and the
`npm` environment:

| npm trust field | Value |
| --- | --- |
| Package | each of `brigadestack`, `@escoffier-labs/brigade` and the five `@escoffier-labs/brigade-uv-*` companions |
| Repository | `escoffier-labs/brigadestack` |
| Workflow file | `npm-publish.yml` |
| Environment | `npm` |

`npm trust list <package>` shows the entry. The one-time bridge workflow that published the
0.31.0 `brigadestack` alias (`brigadestack-npm-publish.yml`) is retired, so `brigadestack`
needs its trust entry replaced. From a logged-in maintainer session:

```sh
npm trust list brigadestack
npm trust revoke brigadestack --id <id of the brigadestack-npm-publish.yml entry>
npm trust github brigadestack --repo escoffier-labs/brigadestack \
  --file npm-publish.yml --env npm --allow-publish
```

If only the final `latest` confirmation of `publish-compat` fails, the package may already be
published. Check `npm view @escoffier-labs/brigade dist-tags` before dispatching again; a second
run stops at the "already on npm" check once the version exists.
