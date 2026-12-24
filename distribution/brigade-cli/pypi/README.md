# brigade-cli

`brigade-cli` is the old PyPI name of [`brigadestack`](https://pypi.org/project/brigadestack/),
the Brigade CLI. Starting with 0.38.0, `brigade-cli` is the final migration stub: it ships no
`brigade` library code and has no dependency on `brigadestack`.

Migrate an existing `brigade-cli` installation to `brigadestack`:

```sh
pipx uninstall brigade-cli
pipx install brigadestack
brigadestack --version
```

The stub provides the `brigade`, `brigade-cli`, and `brigade-hook` console scripts so that any
existing launcher or hook invocation surfaces the migration instructions rather than failing with
an import error. Every entry point prints the `pipx uninstall brigade-cli` and
`pipx install brigadestack` commands to stderr and exits with status `1`.

Install only `brigadestack` for new setups.

Requires Python 3.11 or newer.

[Homepage](https://brigadestack.com) |
[Documentation](https://brigadestack.com/docs) |
[Source](https://github.com/escoffier-labs/brigadestack) |
[Issues](https://github.com/escoffier-labs/brigadestack/issues)
