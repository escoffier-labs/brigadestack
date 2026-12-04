# Runbooks

Operator procedures that are safe to follow as written:

- [Fleet hub on a Proxmox LXC](fleet-hub-proxmox.md), provisioning and operating the Tailscale-bound Phase 2 hub.
- [Fleet Hub container preview](fleet-hub-containers.md), non-root OCI, Compose, and Linux Podman Quadlet recipes.
- [Dogfood hub from the Compose recipe](fleet-hub-dogfood.md), the holder namespace layout, retrieval mode setup, backups and the restore tool, with its [host actions](../../ops/fleet-hub/HOST-ACTIONS.md).
- [Fleet Hub on standalone Linux](fleet-hub-linux.md), the Python Fleet Hub as a loopback-only systemd service on a generic Linux host.
- [Rust hub cutover and rollback](fleet-hub-rust-engine.md), moving an existing Fleet Hub from the Python engine to the Rust hub and back.
- [Hyper-V native acceptance](hyper-v-native-acceptance.md), the maintainer-operated Windows acceptance gate.
- [Research live acceptance](research-live-acceptance.md), live checks for first-class multi-lane research.
- [Cold-start release gate](cold-start-gate.json), the receipt-backed release smoke test and its [shell wrapper](cold-start-gate.sh).
- [CI runner pilot](ci-runner-pilot.md), merge-group classification and one optional Linux canary.
- [GitHub webhook relay](github-webhook-relay.md), the separate relay Worker that accepts signed repository events and serves them to Brigade nodes.
- [Assisted native T3 result closeout](native-t3-assisted-closeout.md), closing out one accepted child result under its parent.
