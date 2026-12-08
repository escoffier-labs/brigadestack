# Try the Fleet Hub on Linux

For a persistent loopback-only systemd installation, see [Fleet Hub on
standalone Linux](runbooks/fleet-hub-linux.md). The [Proxmox
LXC](runbooks/fleet-hub-proxmox.md) and preview [container hosting
recipes](runbooks/fleet-hub-containers.md) cover the other hosting shapes.

Use Bash, Python 3 and curl to try the default Python Hub as your regular
user. Use `brigadestack` for the pipx bridge. If your installation exposes
`brigade`, set `hub_cli=brigade` in the block below.

```bash
(
  umask 077
  hub_cli=brigadestack
  hub_dir="$(mktemp -d)" || exit 1
  trap 'rm -rf -- "$hub_dir"' EXIT
  cd "$hub_dir" || exit 1
  token_file="$hub_dir/admin.token"
  python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > "$token_file" || exit 1
  hub_env=(env -i PATH="$PATH" HOME="$hub_dir" BRIGADE_NO_UPDATE_CHECK=1)
  "${hub_env[@]}" "$hub_cli" fleet serve --help || exit 1
  printf 'Token file: %s\n' "$token_file"
  "${hub_env[@]}" "$hub_cli" fleet serve --host localhost --port 0 \
    --db "$hub_dir/fleet-hub.db" --token-file "$token_file"
)
```

The OS picks a free port. In a second terminal, replace `HUB_ADDRESS` with the host and port from
the Hub's listening message and `TOKEN_FILE` with the printed token file path. The status command pipes
the authorization header to curl over stdin.

```bash
(
  set -o pipefail
  hub_url='http://HUB_ADDRESS'
  token_file='TOKEN_FILE'
  curl -q --noproxy '*' --fail --silent --show-error "$hub_url/health" || exit 1
  python3 -c 'from pathlib import Path; import sys; sys.stdout.write("Authorization: Bearer " + Path(sys.argv[1]).read_text().strip() + "\n")' "$token_file" |
    curl -q --noproxy '*' --fail --silent --show-error --header @- "$hub_url/status"
)
```

Health should return `{"ok": true, "service": "brigade-fleet-hub"}`. Status
should return an empty `runs` list on this fresh database. The Hub requires
node tokens for event and claim writes by default.

Press Ctrl+C in the first terminal to stop the Hub and remove its temporary
database and token file. See the [Fleet trust model](fleet-sync.md#trust-model)
for how admin and node identities work.
