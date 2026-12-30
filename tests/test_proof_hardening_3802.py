"""Parity tests for issue #3802 proof hardening items (Python CLI & modules)."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from brigade import cli
from brigade.proof import policy as proof_policy
from brigade.proof import receipt as proof_receipt
from brigade.proof.adapters import kani

FIXTURE_ROOT = Path(__file__).resolve().parent / "fixtures" / "proof" / "kani-ledger"
_WITNESS_CMD = f"{shlex.quote(Path(sys.executable).as_posix())} -c 'import sys; sys.exit(3)'"


def _git(cwd: Path, *args: str) -> None:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"git {args} failed: {proc.stderr}"


def _make_repo(tmp_path: Path, *, unicode_spec: str | None = None) -> Path:
    repo = tmp_path / "repo"
    shutil.copytree(FIXTURE_ROOT, repo)
    if unicode_spec is not None:
        spec_path = repo / unicode_spec
        spec_path.parent.mkdir(parents=True, exist_ok=True)
        spec_path.write_text("// locked unicode spec\n", encoding="utf-8")
        policy_path = repo / ".brigade" / "proof-policy.json"
        doc = json.loads(policy_path.read_text(encoding="utf-8"))
        doc["spec_globs"] = ["src/kani_proofs.rs", "specs/**/*.rs"]
        policy_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "fixture@example.invalid")
    _git(repo, "config", "user.name", "Fixture")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "fixture")
    _git(repo, "checkout", "-q", "-b", "work")
    return repo


def _stub_kani(
    monkeypatch,
    *,
    clean_rc: int = 0,
    clean_timeout: bool = False,
) -> list[list[str]]:
    calls: list[list[str]] = []

    def fake_runner(argv: list[str], timeout: float, cwd: Path, runner: Any | None) -> subprocess.CompletedProcess[str]:
        calls.append(list(argv))
        if argv == ["cargo", "clean"]:
            if clean_timeout:
                raise subprocess.TimeoutExpired(argv, timeout, output="", stderr="")
            return subprocess.CompletedProcess(
                argv,
                clean_rc,
                stdout="",
                stderr="" if clean_rc == 0 else "clean failed\n",
            )
        if argv[:3] == ["cargo", "kani", "--version"]:
            return subprocess.CompletedProcess(argv, 0, stdout="cargo-kani 0.61.0\n", stderr="")
        if argv[:2] == ["rustc", "--version"]:
            return subprocess.CompletedProcess(argv, 0, stdout="rustc 1.86.0 (stub)\n", stderr="")
        return subprocess.CompletedProcess(
            argv,
            0,
            stdout=(
                "Checking harness kani_proofs::balance_never_underflows...\n"
                " ** 0 of 12 failed\n"
                "VERIFICATION:- SUCCESSFUL\n"
            ),
            stderr="",
        )

    monkeypatch.setattr(kani, "_runner_call", fake_runner)
    return calls


def _run_cli(capsys, args: list[str]) -> tuple[int, str, str]:
    code = cli.main(args)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_clean_mode_fails_when_cargo_clean_fails_or_times_out(tmp_path: Path, monkeypatch, capsys) -> None:
    repo = _make_repo(tmp_path)

    # 1. cargo clean exits non-zero while verifier would otherwise pass.
    calls = _stub_kani(monkeypatch, clean_rc=7)
    code, out, _err = _run_cli(capsys, ["proof", "check", "--clean", "--target", str(repo), "--json"])
    assert code == 1
    payload = json.loads(out)
    assert payload["results"][0]["status"] == "POLICY_VIOLATION"
    assert "cargo_clean_failed: exit_code=7" in payload["results"][0]["policy_violations"]
    receipt_doc = json.loads((repo / payload["results"][0]["receipt"]).read_text(encoding="utf-8"))
    assert receipt_doc["cache_mode"] == "incremental"
    assert [cmd["argv"] for cmd in receipt_doc["commands"]] == [["cargo", "clean"]]
    assert receipt_doc["commands"][0]["exit_code"] == 7
    assert not any(argv[:2] == ["cargo", "kani"] and "--exact" in argv for argv in calls)

    gate_code, gate_out, _ = _run_cli(capsys, ["proof", "gate", "--target", str(repo)])
    assert gate_code == 1
    assert "GATE: FAIL" in gate_out

    # 2. cargo clean times out -> TIMEOUT and cache_mode stays incremental.
    _stub_kani(monkeypatch, clean_timeout=True)
    code, out, _err = _run_cli(capsys, ["proof", "check", "--clean", "--timeout", "1", "--target", str(repo), "--json"])
    assert code == 1
    payload = json.loads(out)
    assert payload["results"][0]["status"] == "TIMEOUT"
    receipt_doc = json.loads((repo / payload["results"][0]["receipt"]).read_text(encoding="utf-8"))
    assert receipt_doc["cache_mode"] == "incremental"

    # 3. cargo clean succeeds -> PROVED and cache_mode == clean.
    _stub_kani(monkeypatch, clean_rc=0)
    code, out, _err = _run_cli(capsys, ["proof", "check", "--clean", "--target", str(repo), "--json"])
    assert code == 0
    payload = json.loads(out)
    assert payload["results"][0]["status"] == "PROVED"
    receipt_doc = json.loads((repo / payload["results"][0]["receipt"]).read_text(encoding="utf-8"))
    assert receipt_doc["cache_mode"] == "clean"
    gate_code, gate_out, _ = _run_cli(capsys, ["proof", "gate", "--target", str(repo)])
    assert gate_code == 0
    assert "GATE: PASS" in gate_out


def test_unchanged_unicode_locked_spec_passes_lock_check(tmp_path: Path, monkeypatch, capsys) -> None:
    rel = "specs/sp\u00e9c_\u65e5\u672c\u8a9e.rs"
    repo = _make_repo(tmp_path, unicode_spec=rel)
    _stub_kani(monkeypatch)

    policy = proof_policy.load_policy(repo)
    lock = proof_policy.lock_violations(repo, policy, base_ref="main")
    assert lock.ok is True
    assert lock.spec_violations == []

    code, out, _ = _run_cli(capsys, ["proof", "check", "--target", str(repo), "--json"])
    assert code == 0
    assert json.loads(out)["results"][0]["status"] == "PROVED"

    gate_code, gate_out, _ = _run_cli(capsys, ["proof", "gate", "--target", str(repo)])
    assert gate_code == 0
    assert "GATE: PASS" in gate_out

    # Modifying the tracked Unicode spec must still be caught as a lock violation.
    (repo / rel).write_text("// modified unicode spec\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "edit unicode spec")
    gate_code, gate_out, _ = _run_cli(capsys, ["proof", "gate", "--target", str(repo)])
    assert gate_code == 1
    assert f"spec_lock_violation: {rel} changed in spec_globs" in gate_out


def test_unresolved_spec_challenge_blocks_gate_and_verify_fresh_until_repin(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    repo = _make_repo(tmp_path)
    _stub_kani(monkeypatch)

    code, out, _ = _run_cli(
        capsys,
        [
            "proof",
            "challenge",
            "balance_never_underflows",
            "--summary",
            "spec is too weak",
            "--witness-cmd",
            _WITNESS_CMD,
            "--target",
            str(repo),
            "--json",
        ],
    )
    assert code == 0
    assert json.loads(out)["status"] == "SPEC_CHALLENGE"
    shutil.rmtree(repo / ".codex", ignore_errors=True)
    time.sleep(1.1)

    # Normal check writes a newer PROVED receipt, which must not bypass the challenge.
    code, out, _ = _run_cli(capsys, ["proof", "check", "--target", str(repo)])
    assert code == 0
    assert "STATUS: PROVED" in out

    for gate_args in (
        ["proof", "gate", "--target", str(repo)],
        ["proof", "gate", "--verify-fresh", "--target", str(repo)],
    ):
        gate_code, gate_out, _ = _run_cli(capsys, gate_args)
        assert gate_code == 1
        assert "spec_challenge: balance_never_underflows" in gate_out
        assert "verify_fresh_requires_clean_worktree" not in gate_out

    # Doctor also keeps reporting MANUAL / SPEC_CHALLENGE.
    doc_code, doc_out, _ = _run_cli(capsys, ["proof", "doctor", "--target", str(repo), "--offline", "--json"])
    assert doc_code == 0
    doc_payload: dict[str, Any] = json.loads(doc_out)
    receipts_check = next(c for c in doc_payload["checks"] if c["name"] == "proof: receipts")
    assert receipts_check["status"] == "MANUAL"
    assert "SPEC_CHALLENGE" in receipts_check["detail"]

    # Explicit human re-pin resolves the challenge.
    gate_code, gate_out, _ = _run_cli(
        capsys, ["proof", "gate", "--verify-fresh", "--allow-repin", "--target", str(repo)]
    )
    assert gate_code == 0
    assert "GATE: PASS" in gate_out

    # A second challenge blocks again until locked spec/policy changes.
    time.sleep(1.1)
    code, _, _ = _run_cli(
        capsys,
        [
            "proof",
            "challenge",
            "balance_never_underflows",
            "--summary",
            "second challenge",
            "--witness-cmd",
            _WITNESS_CMD,
            "--target",
            str(repo),
        ],
    )
    assert code == 0
    shutil.rmtree(repo / ".codex", ignore_errors=True)
    time.sleep(1.1)
    gate_code, gate_out, _ = _run_cli(capsys, ["proof", "gate", "--verify-fresh", "--target", str(repo)])
    assert gate_code == 1
    assert "spec_challenge: balance_never_underflows" in gate_out
    assert "verify_fresh_requires_clean_worktree" not in gate_out

    # Updating the locked spec on main changes spec_digest and resolves the challenge.
    _git(repo, "checkout", "-q", "main")
    spec = repo / "src" / "kani_proofs.rs"
    spec.write_text(spec.read_text(encoding="utf-8") + "\n// human re-pinned spec\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "repin spec")
    _git(repo, "checkout", "-q", "work")
    _git(repo, "merge", "-q", "main")
    gate_code, gate_out, _ = _run_cli(capsys, ["proof", "gate", "--verify-fresh", "--target", str(repo)])
    assert gate_code == 0
    assert "GATE: PASS" in gate_out
    latest = proof_receipt.latest_receipt(repo, target_id="balance_never_underflows", exclude_kinds=("sanity",))
    assert latest is not None
    assert latest["status"] == "PROVED"


def test_challenge_handoff_repro_cmd_is_shell_quoted(tmp_path: Path, capsys) -> None:
    repo = _make_repo(tmp_path)
    summary = r"""bad $(touch pwned) `touch pwned2` "spec" 'quote' ; echo $HOME"""
    witness = r"""sh -c 'echo "hi $HOME" $(uname); exit 3'"""
    code, out, _ = _run_cli(
        capsys,
        [
            "proof",
            "challenge",
            "balance_never_underflows",
            "--summary",
            summary,
            "--witness-cmd",
            witness,
            "--target",
            str(repo),
            "--json",
        ],
    )
    assert code == 0
    handoff_rel = json.loads(out)["handoff"]
    assert handoff_rel is not None
    handoff_text = (repo / handoff_rel).read_text(encoding="utf-8")
    repro_lines = [
        line[len("- repro_cmd: ") :] for line in handoff_text.splitlines() if line.startswith("- repro_cmd: ")
    ]
    assert len(repro_lines) == 1
    repro_cmd = repro_lines[0]

    expected_argv = [
        "brigade",
        "proof",
        "challenge",
        "balance_never_underflows",
        "--summary",
        summary,
        "--witness-cmd",
        witness,
        "--target",
        ".",
    ]
    assert shlex.split(repro_cmd) == expected_argv

    sh_bin = shutil.which("sh")
    if os.name != "nt" and sh_bin:
        eval_dir = tmp_path / "eval"
        eval_dir.mkdir()
        script = f'brigade() {{ printf "%s\\0" "$@"; }}\n{repro_cmd}\n'
        proc = subprocess.run(
            [sh_bin, "-c", script],
            cwd=str(eval_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
        assert not (eval_dir / "pwned").exists()
        assert not (eval_dir / "pwned2").exists()
        got_args = [part.decode("utf-8") for part in proc.stdout.split(b"\x00") if part]
        assert got_args == expected_argv[1:]


def test_older_challenge_not_dropped_by_newer_challenge_on_other_inputs(tmp_path: Path, monkeypatch, capsys) -> None:
    repo = _make_repo(tmp_path)
    _stub_kani(monkeypatch)

    # Challenge 1 on original locked inputs D1.
    code, _, _ = _run_cli(
        capsys,
        [
            "proof",
            "challenge",
            "balance_never_underflows",
            "--summary",
            "challenge on D1",
            "--witness-cmd",
            _WITNESS_CMD,
            "--target",
            str(repo),
        ],
    )
    assert code == 0
    shutil.rmtree(repo / ".codex", ignore_errors=True)
    time.sleep(1.1)

    # Temporarily alter locked spec to D2 and record Challenge 2, then revert to D1.
    spec = repo / "src" / "kani_proofs.rs"
    orig_spec = spec.read_text(encoding="utf-8")
    spec.write_text(orig_spec + "\n// alt D2\n", encoding="utf-8")
    code, _, _ = _run_cli(
        capsys,
        [
            "proof",
            "challenge",
            "balance_never_underflows",
            "--summary",
            "challenge on D2",
            "--witness-cmd",
            _WITNESS_CMD,
            "--target",
            str(repo),
        ],
    )
    assert code == 0
    shutil.rmtree(repo / ".codex", ignore_errors=True)
    spec.write_text(orig_spec, encoding="utf-8")
    time.sleep(1.1)

    # A plain PROVED check on D1 must NOT pass the gate: Challenge 1 on D1 is still unresolved.
    code, _, _ = _run_cli(capsys, ["proof", "check", "--target", str(repo)])
    assert code == 0
    gate_code, gate_out, _ = _run_cli(capsys, ["proof", "gate", "--target", str(repo)])
    assert gate_code == 1
    assert "spec_challenge: balance_never_underflows" in gate_out


def test_same_second_repin_resolves_spec_challenge(tmp_path: Path, monkeypatch, capsys) -> None:
    repo = _make_repo(tmp_path)
    _stub_kani(monkeypatch)

    code, _, _ = _run_cli(
        capsys,
        [
            "proof",
            "challenge",
            "balance_never_underflows",
            "--summary",
            "same-second challenge",
            "--witness-cmd",
            _WITNESS_CMD,
            "--target",
            str(repo),
        ],
    )
    assert code == 0
    shutil.rmtree(repo / ".codex", ignore_errors=True)
    # No sleep: both challenge and check emit microsecond UTC timestamps.
    gate_code, gate_out, _ = _run_cli(
        capsys, ["proof", "gate", "--verify-fresh", "--allow-repin", "--target", str(repo)]
    )
    assert gate_code == 0
    assert "GATE: PASS" in gate_out

    # Inverse (fail-closed): a challenge recorded immediately after a repin in the
    # same UTC second must NOT be silently resolved by the earlier repin.
    code, _, _ = _run_cli(
        capsys,
        [
            "proof",
            "challenge",
            "balance_never_underflows",
            "--summary",
            "same-second challenge after repin",
            "--witness-cmd",
            _WITNESS_CMD,
            "--target",
            str(repo),
        ],
    )
    assert code == 0
    shutil.rmtree(repo / ".codex", ignore_errors=True)
    gate_code, gate_out, _ = _run_cli(capsys, ["proof", "gate", "--target", str(repo)])
    assert gate_code == 1
    assert "spec_challenge: balance_never_underflows" in gate_out


def test_same_second_ambiguous_challenge_timestamps_fail_closed(tmp_path: Path) -> None:
    def _write_pair(
        root: Path,
        *,
        repin_run_id: str,
        repin_ts: str,
        challenge_run_id: str,
        challenge_ts: str,
    ) -> dict[str, Any] | None:
        base_digests = {
            "policy_digest": "sha256:" + "a" * 64,
            "spec_digest": "sha256:" + "b" * 64,
            "build_config_digest": "sha256:" + "c" * 64,
            "impl_digest": "sha256:" + "d" * 64,
        }
        git_id = {"head": "0" * 40, "tree_fingerprint": "sha256:" + "e" * 64, "dirty": False}
        repin_doc = proof_receipt.build_receipt(
            {
                "started_at": repin_ts,
                "completed_at": repin_ts,
                "harness_result": "successful",
                "checks_summary": {"total": 1, "succeeded": 1, "failed": 0, "unreachable": 0, "undetermined": 0},
                "repin": True,
                "lock_mode": "repin",
                "receipt_kind": "check",
            },
            run_id=repin_run_id,
            target_id="balance_never_underflows",
            status="PROVED",
            digests_input=base_digests,
            git=git_id,
            environ={},
        )
        proof_receipt.write_receipt(root, repin_doc)
        challenge_doc = proof_receipt.build_receipt(
            {
                "started_at": challenge_ts,
                "completed_at": challenge_ts,
                "receipt_kind": "challenge",
            },
            run_id=challenge_run_id,
            target_id="balance_never_underflows",
            status="SPEC_CHALLENGE",
            digests_input=base_digests,
            git=git_id,
            environ={},
        )
        proof_receipt.write_receipt(root, challenge_doc)
        return proof_receipt.latest_receipt(root, target_id="balance_never_underflows", exclude_kinds=("sanity",))

    # 1. Mixed precision: fractional repin at .500000Z vs whole-second challenge at Z -> fail closed.
    mixed = _write_pair(
        tmp_path / "mixed",
        repin_run_id="20261230-120000-proof-kani-111111",
        repin_ts="2026-12-30T12:00:00.500000Z",
        challenge_run_id="20261230-120000-proof-challenge-222222",
        challenge_ts="2026-12-30T12:00:00Z",
    )
    assert mixed is not None
    assert mixed["status"] == "SPEC_CHALLENGE"

    # 2. Identical whole-second tie (even though 'proof-kani' > 'proof-challenge') -> fail closed.
    tied = _write_pair(
        tmp_path / "tied",
        repin_run_id="20261230-120100-proof-kani-111111",
        repin_ts="2026-12-30T12:01:00Z",
        challenge_run_id="20261230-120100-proof-challenge-222222",
        challenge_ts="2026-12-30T12:01:00Z",
    )
    assert tied is not None
    assert tied["status"] == "SPEC_CHALLENGE"

    # 3. Sub-microsecond (>6 fractional digits) strictly later repin -> resolves challenge.
    sub_us = _write_pair(
        tmp_path / "sub_us",
        repin_run_id="20261230-120200-proof-kani-111111",
        repin_ts="2026-12-30T12:02:00.1234567Z",
        challenge_run_id="20261230-120200-proof-challenge-222222",
        challenge_ts="2026-12-30T12:02:00.123456Z",
    )
    assert sub_us is not None
    assert sub_us["status"] == "PROVED"
