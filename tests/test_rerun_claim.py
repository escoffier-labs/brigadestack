"""Tests for the bounded rerun claim reader in scripts/ci_rerun_claim.py.

Descriptions are built in memory. Nothing runs a command or touches the network.
"""

from __future__ import annotations

import copy
import hashlib
import json
from typing import Any

import pytest

from brigade.work_cmd import rerun_compare as rc
from scripts import ci_rerun_claim as cl

HEAD = "c" * 40
# A generic absolute path: the claim must refuse absolute paths of any kind.
ABSOLUTE_FIXTURE_ROOT = "/example-fixture"
TREE = "a" * 40
OUTCOMES = {
    "passed": 12,
    "failed": 0,
    "errors": 0,
    "skipped": 1,
    "xfailed": 0,
    "xpassed": 0,
    "deselected": 0,
    "no_tests_ran": False,
}
CLAIM: dict[str, Any] = {
    "head": HEAD,
    "receipt_sha256": "d" * 64,
    "tree_fingerprint": TREE,
    "snapshot_tree": TREE,
    "argv": ["python3", "-m", "pytest", "tests/test_b.py", "tests/test_a.py", "-q"],
    "required_files": ["tests/test_b.py", "tests/test_a.py"],
    "inherited_test_env": {"pythonpath_set": False},
    "exit_code": 0,
    "test_outcomes": OUTCOMES,
}


def _claim(**over: Any) -> dict[str, Any]:
    claim = copy.deepcopy(CLAIM)
    claim.update(over)
    return claim


def _fenced(body: str, fence: str = "brigade-rerun-claim") -> str:
    return f"Summary\n\n```{fence}\n{body}\n```\n\nMore text\n"


def _desc(claim: dict[str, Any] | None = None) -> str:
    return _fenced(json.dumps(CLAIM if claim is None else claim, indent=2))


def _reject(description: object, reason: cl._Reason, key: str | None = None, head: object = HEAD) -> None:
    result = cl._parse_description(description, head)
    assert result.status is cl._Status.REJECTED
    assert result.reason is reason
    assert result.key == key
    assert result.claim is None and result.snapshot is None


def test_valid_claim_is_read_and_bound_to_head() -> None:
    result = cl._parse_description(_desc(), HEAD)
    assert result.status is cl._Status.VALID
    claim = result.claim
    assert claim is not None and result.snapshot is not None
    assert claim.head == HEAD
    assert claim.argv[-1] == "-q"
    assert claim.required_files == ("tests/test_a.py", "tests/test_b.py")
    assert claim.reused_from is None
    assert claim.test_outcomes == (12, 0, 0, 1, 0, 0, 0)
    body = json.dumps(CLAIM, indent=2).encode() + b"\n"
    assert result.snapshot.data == body
    assert (
        result.snapshot.digest
        == hashlib.sha256(b"brigade-rerun-claim\x00" + HEAD.encode() + b"\x00" + body).hexdigest()
    )


def test_snapshot_is_deterministic_and_head_bound() -> None:
    first = cl._parse_description(_desc(), HEAD)
    second = cl._parse_description("noise\n" + _desc(), HEAD)
    assert first.snapshot == second.snapshot
    other = "e" * 40
    moved = cl._parse_description(_desc(_claim(head=other)), other)
    assert moved.snapshot is not None and first.snapshot is not None
    assert moved.snapshot.digest != first.snapshot.digest


def test_snapshot_preserves_original_line_endings() -> None:
    digests = set()
    for separator in ("\n", "\r\n", "\r"):
        result = cl._parse_description(_desc().replace("\n", separator), HEAD)
        assert result.snapshot is not None
        expected = (json.dumps(CLAIM, indent=2) + "\n").replace("\n", separator)
        assert result.snapshot.data == expected.encode()
        digests.add(result.snapshot.digest)
    assert len(digests) == 3


def test_reused_from_and_py_set_and_env_strings_are_accepted() -> None:
    env = {"pythonpath_set": True, "py_set": True, "PYTEST_ADDOPTS": "-p no:cacheprovider", "PYTEST_PLUGINS": "xdist"}
    result = cl._parse_description(_desc(_claim(reused_from="run-1", inherited_test_env=env, snapshot_tree=None)), HEAD)
    assert result.claim is not None
    assert result.claim.reused_from == "run-1"
    assert result.claim.py_set and result.claim.pythonpath_set
    assert result.claim.pytest_addopts == "-p no:cacheprovider"
    assert result.claim.snapshot_tree is None


@pytest.mark.parametrize("description", [None, "", "no fence here", "```json\n{}\n```", "```python\nx = 1\n```\n"])
def test_absent_is_normal(description: object) -> None:
    result = cl._parse_description(description, HEAD)
    assert result.status is cl._Status.ABSENT
    assert result.claim is None and result.snapshot is None and result.reason is None


def test_fence_inside_another_fence_is_not_a_claim() -> None:
    inner = "````md\n```brigade-rerun-claim\n{}\n```\n````\n"
    assert cl._parse_description(inner, HEAD).status is cl._Status.ABSENT


def test_other_fences_around_the_claim_are_ignored() -> None:
    text = '```json\n{"a": 1}\n```\n' + _desc() + "~~~\nplain\n~~~\n"
    assert cl._parse_description(text, HEAD).status is cl._Status.VALID


@pytest.mark.parametrize(
    "text",
    [
        "```brigade-rerun-claim\textra\n{}\n```",
        "```brigade-rerun-claim extra\n{}\n```",
        " ```brigade-rerun-claim\n{}\n```",
        "~~~brigade-rerun-claim\n{}\n~~~",
        "````brigade-rerun-claim\n{}\n````",
    ],
)
def test_lookalike_fence_is_ambiguous(text: str) -> None:
    _reject(text, cl._Reason.FENCE)
    _reject(_desc() + text, cl._Reason.FENCE)


def test_two_approved_fences_are_ambiguous() -> None:
    _reject(_desc() + _desc(), cl._Reason.DUPLICATE_FENCE)


def test_unterminated_approved_fence_is_rejected() -> None:
    _reject("```brigade-rerun-claim\n" + json.dumps(CLAIM), cl._Reason.UNTERMINATED_FENCE)


def test_unterminated_other_fence_is_ignored() -> None:
    assert cl._parse_description("```json\n{", HEAD).status is cl._Status.ABSENT


@pytest.mark.parametrize("head", [None, "", "C" * 40, "c" * 39, "c" * 41, 5, "g" * 40])
def test_bad_supplied_head(head: object) -> None:
    _reject(_desc(), cl._Reason.BAD_HEAD, head=head)


def test_claim_head_must_equal_supplied_head() -> None:
    _reject(_desc(_claim(head="e" * 40)), cl._Reason.HEAD_MISMATCH, "head")
    _reject(_desc(_claim(head="e" * 64)), cl._Reason.HEAD_MISMATCH, "head")
    _reject(_desc(_claim(head="C" * 40)), cl._Reason.BAD_VALUE, "head")


@pytest.mark.parametrize(
    "body",
    ["", "{", "[]", "1", "null", '{"head": NaN}', '{"a": Infinity}', "{'head': 1}", '{"head": 1} trailing', "[" * 5000],
)
def test_malformed_json(body: str) -> None:
    result = cl._parse_description(_fenced(body), HEAD)
    assert result.status is cl._Status.REJECTED
    assert result.reason in (cl._Reason.NOT_JSON, cl._Reason.NOT_OBJECT)


def test_duplicate_keys_are_rejected_at_any_depth() -> None:
    top = json.dumps(CLAIM)[:-1] + ', "exit_code": 1}'
    _reject(_fenced(top), cl._Reason.DUPLICATE_KEY)
    nested = json.dumps(CLAIM).replace('"pythonpath_set": false', '"pythonpath_set": false, "pythonpath_set": true')
    _reject(_fenced(nested), cl._Reason.DUPLICATE_KEY)


def test_extra_and_missing_keys() -> None:
    _reject(_desc(_claim(extra=1)), cl._Reason.UNKNOWN_KEY)
    _reject(
        _desc(_claim(inherited_test_env={"pythonpath_set": False, "HOME": "x"})),
        cl._Reason.UNKNOWN_KEY,
        "inherited_test_env",
    )
    _reject(_desc(_claim(test_outcomes={**OUTCOMES, "extra": 1})), cl._Reason.UNKNOWN_KEY, "test_outcomes")
    for key in cl._REQUIRED:
        claim = _claim()
        del claim[key]
        _reject(_desc(claim), cl._Reason.MISSING_KEY, key)
    _reject(_desc(_claim(inherited_test_env={})), cl._Reason.MISSING_KEY, "inherited_test_env")
    partial = {k: v for k, v in OUTCOMES.items() if k != "skipped"}
    _reject(_desc(_claim(test_outcomes=partial)), cl._Reason.MISSING_KEY, "test_outcomes")


@pytest.mark.parametrize(
    ("key", "value", "reason"),
    [
        ("receipt_sha256", "d" * 63, cl._Reason.BAD_VALUE),
        ("receipt_sha256", "D" * 64, cl._Reason.BAD_VALUE),
        ("receipt_sha256", 1, cl._Reason.BAD_VALUE),
        ("tree_fingerprint", None, cl._Reason.BAD_TYPE),
        ("tree_fingerprint", "a" * 41, cl._Reason.BAD_VALUE),
        ("snapshot_tree", "z" * 40, cl._Reason.BAD_VALUE),
        ("argv", "pytest", cl._Reason.BAD_TYPE),
        ("argv", [], cl._Reason.BAD_VALUE),
        ("argv", ["pytest", 1], cl._Reason.BAD_TYPE),
        ("argv", ["pytest", ""], cl._Reason.BAD_VALUE),
        ("argv", ["x"] * 65, cl._Reason.BAD_VALUE),
        ("argv", ["x" * 513], cl._Reason.BAD_VALUE),
        ("required_files", ["a", "a"], cl._Reason.BAD_VALUE),
        ("required_files", ["a"] * 257, cl._Reason.BAD_VALUE),
        ("required_files", "a", cl._Reason.BAD_TYPE),
        ("exit_code", True, cl._Reason.BAD_TYPE),
        ("exit_code", 0.0, cl._Reason.BAD_TYPE),
        ("exit_code", "0", cl._Reason.BAD_TYPE),
        ("exit_code", None, cl._Reason.BAD_TYPE),
        ("exit_code", 256, cl._Reason.BAD_VALUE),
        ("exit_code", -256, cl._Reason.BAD_VALUE),
        ("reused_from", 5, cl._Reason.BAD_TYPE),
        ("reused_from", "", cl._Reason.BAD_VALUE),
        ("reused_from", "run id", cl._Reason.BAD_VALUE),
        ("reused_from", "../x", cl._Reason.BAD_VALUE),
        ("test_outcomes", [], cl._Reason.BAD_TYPE),
        ("inherited_test_env", [], cl._Reason.BAD_TYPE),
    ],
)
def test_invalid_field_values(key: str, value: object, reason: cl._Reason) -> None:
    _reject(_desc(_claim(**{key: value})), reason, key)


@pytest.mark.parametrize(
    "env",
    [
        {"pythonpath_set": 1},
        {"pythonpath_set": "yes"},
        {"pythonpath_set": False, "py_set": False},
        {"pythonpath_set": False, "py_set": 1},
        {"pythonpath_set": False, "PYTEST_ADDOPTS": 5},
        {"pythonpath_set": False, "PYTEST_ADDOPTS": "x" * 2049},
        {"pythonpath_set": False, "PYTEST_PLUGINS": ["a"]},
    ],
)
def test_invalid_environment_is_rejected(env: dict[str, Any]) -> None:
    result = cl._parse_description(_desc(_claim(inherited_test_env=env)), HEAD)
    assert result.status is cl._Status.REJECTED
    assert result.key == "inherited_test_env"


def test_environment_value_at_the_writer_cut_is_accepted() -> None:
    env = {"pythonpath_set": False, "PYTEST_ADDOPTS": "x" * rc._ENV_VALUE_LIMIT}
    assert cl._parse_description(_desc(_claim(inherited_test_env=env)), HEAD).status is cl._Status.VALID


@pytest.mark.parametrize(
    "outcomes",
    [
        {**OUTCOMES, "passed": -1},
        {**OUTCOMES, "passed": True},
        {**OUTCOMES, "passed": 1.5},
        {**OUTCOMES, "passed": cl._COUNT_LIMIT + 1},
        {**OUTCOMES, "no_tests_ran": True},
        {**OUTCOMES, "no_tests_ran": 0},
        {**dict.fromkeys(rc._COUNT_KEYS, 0), "no_tests_ran": False},
    ],
)
def test_invalid_outcomes_are_rejected(outcomes: dict[str, Any]) -> None:
    _reject(_desc(_claim(test_outcomes=outcomes)), cl._Reason.BAD_VALUE, "test_outcomes")


def test_zero_tests_flag_must_agree() -> None:
    none = {**dict.fromkeys(rc._COUNT_KEYS, 0), "no_tests_ran": True}
    result = cl._parse_description(_desc(_claim(test_outcomes=none)), HEAD)
    assert result.claim is not None and result.claim.no_tests_ran


@pytest.mark.parametrize(
    "path",
    [
        "/etc/passwd",
        ABSOLUTE_FIXTURE_ROOT + "/repo/tests/a.py",
        "~/tests/a.py",
        "C:/work/a.py",
        "c:\\work\\a.py",
        "\\\\host\\share\\a.py",
        "tests\\a.py",
        "../a.py",
        "tests/../../a.py",
        "tests//a.py",
        "./tests/a.py",
        "tests/",
        "tests/.",
    ],
)
def test_nonportable_or_private_required_files(path: str) -> None:
    _reject(_desc(_claim(required_files=[path])), cl._Reason.UNSAFE_PATH, "required_files")


@pytest.mark.parametrize(
    "arg",
    [
        "/usr/bin/python3",
        "~/x.py",
        "--rootdir=" + ABSOLUTE_FIXTURE_ROOT,
        "--basetemp=~/t",
        "../tests/a.py",
        "tests/../a.py",
        "C:\\x\\a.py",
        "tests\\a.py",
    ],
)
def test_nonportable_or_private_argv(arg: str) -> None:
    _reject(_desc(_claim(argv=["python3", arg])), cl._Reason.UNSAFE_PATH, "argv")


@pytest.mark.parametrize(
    "text",
    [
        "a;b",
        "a|b",
        "a&b",
        "a`b`",
        "$(x)",
        "a>b",
        "a<b",
        "tab\there",
        "new\nline",
        "nul\x00",
        "bell\x07",
        "caf\u00e9",
        "\u202egnp",
    ],
)
def test_unsafe_text_is_rejected(text: str) -> None:
    result = cl._parse_description(_desc(_claim(argv=["python3", text])), HEAD)
    assert result.status is cl._Status.REJECTED
    assert result.key == "argv"
    assert result.reason is cl._Reason.UNSAFE_TEXT


def test_plain_option_and_expression_arguments_are_accepted() -> None:
    argv = [
        "python3",
        "-m",
        "pytest",
        "-k",
        "alpha and not beta",
        "-p",
        "no:cacheprovider",
        "--maxfail=2",
        "tests/test_a.py::test_x[1]",
    ]
    result = cl._parse_description(_desc(_claim(argv=argv)), HEAD)
    assert result.claim is not None and result.claim.argv == tuple(argv)


def test_size_bounds() -> None:
    _reject("x" * (cl._DESCRIPTION_LIMIT + 1), cl._Reason.TOO_LARGE)
    big = _fenced(" " * (cl._BODY_LIMIT + 1) + json.dumps(CLAIM))
    _reject(big, cl._Reason.TOO_LARGE)


def test_deep_nesting_is_rejected_not_raised() -> None:
    nested = "[" * 3000 + "]" * 3000
    body = json.dumps(CLAIM).replace(json.dumps(CLAIM["tree_fingerprint"]), nested, 1)
    assert len(body.encode("utf-8")) + 1 <= cl._BODY_LIMIT
    result = cl._parse_description(_fenced(body), HEAD)
    assert result.status is cl._Status.REJECTED
    # Decoders with a lower nesting limit reject JSON before field validation.
    assert (result.reason, result.key) in ((cl._Reason.NOT_JSON, None), (cl._Reason.BAD_TYPE, "tree_fingerprint"))


def test_non_string_description_is_rejected() -> None:
    _reject(b"```brigade-rerun-claim\n{}\n```", cl._Reason.BAD_VALUE)
    _reject(5, cl._Reason.BAD_VALUE)


def test_lone_surrogate_is_rejected() -> None:
    body = json.dumps(_claim(argv=["python3", "\ud800"]))
    result = cl._parse_description(_fenced(body), HEAD)
    assert result.status is cl._Status.REJECTED
    assert (result.reason, result.key) == (cl._Reason.UNSAFE_TEXT, "argv")


def test_rejections_never_echo_description_text() -> None:
    secret = ABSOLUTE_FIXTURE_ROOT + "/very-private-checkout"
    result = cl._parse_description(_desc(_claim(required_files=[secret])), HEAD)
    assert result.status is cl._Status.REJECTED
    assert secret not in repr(result)
    bad = cl._parse_description(_fenced(secret), HEAD)
    assert secret not in repr(bad)


def test_claim_shares_comparison_parsers_not_copies() -> None:
    assert cl._rc is rc
    assert cl._rc._read_env is rc._read_env and cl._rc._read_outcomes is rc._read_outcomes
