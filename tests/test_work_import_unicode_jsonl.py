"""Regression tests for JSONL record splitting on literal Unicode line separators (#3769)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from brigade import work_cmd
from brigade.work_cmd import ledger

# str.splitlines() treats each of these as a record boundary. U+2028, U+2029 and
# U+0085 are valid raw inside JSON strings; U+000B, U+000C, U+001C, U+001D and
# U+001E are control characters that JSON requires escaped, so their escaped forms
# are the valid input there.
RAW_UNICODE_LINE_SEPARATORS = [
    pytest.param("\u2028", id="u2028-line-separator"),
    pytest.param("\u2029", id="u2029-paragraph-separator"),
    pytest.param("\u0085", id="u0085-next-line"),
]
CONTROL_LINE_SEPARATORS = [
    pytest.param("\u000b", id="u000b-vertical-tab"),
    pytest.param("\u000c", id="u000c-form-feed"),
    pytest.param("\u001c", id="u001c-file-separator"),
    pytest.param("\u001d", id="u001d-group-separator"),
    pytest.param("\u001e", id="u001e-record-separator"),
]
ALL_UNICODE_LINE_SEPARATORS = [
    pytest.param("\u2028", id="u2028-line-separator"),
    pytest.param("\u2029", id="u2029-paragraph-separator"),
    pytest.param("\u0085", id="u0085-next-line"),
    pytest.param("\u000b", id="u000b-vertical-tab"),
    pytest.param("\u000c", id="u000c-form-feed"),
    pytest.param("\u001c", id="u001c-file-separator"),
    pytest.param("\u001d", id="u001d-group-separator"),
    pytest.param("\u001e", id="u001e-record-separator"),
]
_RAW_SEPARATOR_VALUES = {"\u2028", "\u2029", "\u0085"}


def _init_git_repo(path: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=path, check=True)


def _expected_record(separator: str, item: str = "invoice") -> dict[str, object]:
    return {
        "text": f"Review{separator}{item}",
        "kind": "finding",
        "source": "scanner",
        "metadata": {"note": f"before{separator}after"},
    }


def _raw_line(separator: str, item: str = "invoice") -> str:
    return json.dumps(_expected_record(separator, item), ensure_ascii=False)


def _escaped_line(separator: str, item: str = "invoice") -> str:
    return json.dumps(_expected_record(separator, item), ensure_ascii=True)


def _valid_input_lines(separator: str) -> list[str]:
    # Two distinct records so ingest counts both instead of deduplicating one.
    if separator in _RAW_SEPARATOR_VALUES:
        return [_raw_line(separator, "invoice"), _escaped_line(separator, "receipt")]
    return [_escaped_line(separator, "invoice"), _escaped_line(separator, "receipt")]


@pytest.mark.parametrize("separator", RAW_UNICODE_LINE_SEPARATORS)
def test_parse_import_jsonl_keeps_raw_unicode_separators_inside_json_strings(separator: str) -> None:
    raw_line = _raw_line(separator)
    assert separator in raw_line
    assert "\n" not in raw_line
    assert json.loads(raw_line) == _expected_record(separator)

    assert ledger._parse_import_jsonl(raw_line + "\n") == ([_expected_record(separator)], [])


@pytest.mark.parametrize("separator", ALL_UNICODE_LINE_SEPARATORS)
def test_parse_import_jsonl_decodes_escaped_unicode_separators(separator: str) -> None:
    escaped_line = _escaped_line(separator)
    assert separator not in escaped_line
    assert json.loads(escaped_line) == _expected_record(separator)

    assert ledger._parse_import_jsonl(escaped_line + "\n") == ([_expected_record(separator)], [])


@pytest.mark.parametrize("separator", CONTROL_LINE_SEPARATORS)
def test_parse_import_jsonl_does_not_split_records_on_raw_control_characters(separator: str) -> None:
    invalid = '{"text": "Review' + separator + 'invoice", "kind": "finding"}'
    text = "\n".join([_raw_line("\u2028"), invalid, _raw_line("\u2029")]) + "\n"

    records, errors = ledger._parse_import_jsonl(text)

    assert records == [_expected_record("\u2028"), _expected_record("\u2029")]
    assert len(errors) == 1
    assert errors[0].startswith("line 2: invalid JSON: Invalid control character")


@pytest.mark.parametrize("line_ending", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize(
    "trailing",
    ["", "\n", "\r", "\r\n"],
    ids=["no-trailing-newline", "trailing-lf", "trailing-cr", "trailing-crlf"],
)
def test_parse_import_jsonl_handles_line_endings_blank_lines_and_trailing_newlines(
    line_ending: str, trailing: str
) -> None:
    first = _raw_line("\u2028")
    second = _raw_line("\u2029")
    text = line_ending.join([first, "", "   ", second]) + trailing

    records, errors = ledger._parse_import_jsonl(text)

    assert errors == []
    assert records == [_expected_record("\u2028"), _expected_record("\u2029")]


def test_parse_import_jsonl_handles_mixed_lf_and_crlf_records() -> None:
    text = "\r\n".join([_raw_line("\u2028"), _raw_line("\u0085")]) + "\n" + _raw_line("\u2029") + "\r\n"

    records, errors = ledger._parse_import_jsonl(text)

    assert errors == []
    assert records == [
        _expected_record("\u2028"),
        _expected_record("\u0085"),
        _expected_record("\u2029"),
    ]


@pytest.mark.parametrize("text", ["", "\n", "\r\n", "\n\r\n   \n"], ids=["empty", "lf", "crlf", "blanks"])
def test_parse_import_jsonl_empty_input_has_no_records_or_errors(text: str) -> None:
    assert ledger._parse_import_jsonl(text) == ([], [])


def test_parse_import_jsonl_rejects_bare_cr_inside_json_string() -> None:
    invalid = '{"text": "Review\rinvoice", "kind": "finding"}'
    text = "\n".join([_raw_line("\u2028"), invalid, _raw_line("\u2029")]) + "\n"

    records, errors = ledger._parse_import_jsonl(text)

    assert records == [_expected_record("\u2028"), _expected_record("\u2029")]
    assert len(errors) == 1
    assert errors[0].startswith("line 2: invalid JSON: Invalid control character")


def test_parse_import_jsonl_rejects_cr_only_records() -> None:
    text = _raw_line("\u2028") + "\r" + _raw_line("\u2029")

    records, errors = ledger._parse_import_jsonl(text)

    assert records == []
    assert len(errors) == 1
    assert errors[0].startswith("line 1: invalid JSON: Extra data")


@pytest.mark.parametrize(
    ("data", "expected_records", "expected_errors"),
    [
        pytest.param(
            (
                "\n".join(
                    [
                        _raw_line("\u2028"),
                        '{"text": "Review\rinvoice", "kind": "finding"}',
                        _raw_line("\u2029"),
                    ]
                )
                + "\n"
            ).encode("utf-8"),
            [_expected_record("\u2028"), _expected_record("\u2029")],
            ["line 2: invalid JSON: Invalid control character"],
            id="bare-cr-inside-json-string",
        ),
        pytest.param(
            (_raw_line("\u2028") + "\r" + _raw_line("\u2029")).encode("utf-8"),
            [],
            ["line 1: invalid JSON: Extra data"],
            id="cr-between-records",
        ),
        pytest.param(
            (_raw_line("\u2028") + "\r" + _raw_line("\u2029") + "\r\n").encode("utf-8"),
            [],
            ["line 1: invalid JSON: Extra data"],
            id="cr-between-records-crlf-terminated",
        ),
    ],
)
def test_load_import_jsonl_preserves_raw_line_endings(
    tmp_path: Path,
    data: bytes,
    expected_records: list[dict[str, object]],
    expected_errors: list[str],
) -> None:
    parsed = ledger._parse_import_jsonl(data.decode("utf-8"))
    assert parsed[0] == expected_records
    assert len(parsed[1]) == len(expected_errors)
    for error, expected_prefix in zip(parsed[1], expected_errors, strict=True):
        assert error.startswith(expected_prefix)

    path = tmp_path / "raw-line-endings.jsonl"
    path.write_bytes(data)

    assert ledger._load_import_jsonl(path) == parsed


@pytest.mark.parametrize("line_ending", ["\n", "\r\n"], ids=["lf", "crlf"])
def test_parse_import_jsonl_reports_lf_line_numbers_across_unicode_records_and_blank_lines(
    line_ending: str,
) -> None:
    lines = [
        _raw_line("\u2028"),  # line 1: valid
        "",  # line 2: blank
        "{not json",  # line 3: invalid JSON
        json.dumps({"text": "   ", "kind": "finding"}),  # line 4: validation error
        _raw_line("\u0085"),  # line 5: valid
    ]

    records, errors = ledger._parse_import_jsonl(line_ending.join(lines) + line_ending)

    assert records == [_expected_record("\u2028"), _expected_record("\u0085")]
    assert errors == [
        "line 3: invalid JSON: Expecting property name enclosed in double quotes",
        "line 4: text must be a non-empty string",
    ]


@pytest.mark.parametrize("separator", ALL_UNICODE_LINE_SEPARATORS)
def test_load_import_jsonl_reads_unicode_separators_from_utf8_file(tmp_path: Path, separator: str) -> None:
    path = tmp_path / "unicode.jsonl"
    data = "\r\n".join(_valid_input_lines(separator)) + "\n"
    path.write_bytes(data.encode("utf-8"))

    records, errors = ledger._load_import_jsonl(path)

    assert errors == []
    assert records == [_expected_record(separator, "invoice"), _expected_record(separator, "receipt")]


@pytest.mark.parametrize("separator", ALL_UNICODE_LINE_SEPARATORS)
def test_import_validate_and_dry_run_ingest_accept_unicode_separators(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], separator: str
) -> None:
    _init_git_repo(tmp_path)
    import_file = tmp_path / "unicode.jsonl"
    import_file.write_bytes(("\n".join(_valid_input_lines(separator)) + "\r\n").encode("utf-8"))

    assert work_cmd.import_validate(input_path=import_file, json_output=True) == 0
    validation = json.loads(capsys.readouterr().out)
    assert validation["valid"] is True
    assert validation["errors"] == []
    assert validation["records"] == 2

    assert work_cmd.import_ingest(target=tmp_path, input_path=import_file, dry_run=True, json_output=True) == 0
    ingested = json.loads(capsys.readouterr().out)
    assert ingested["dry_run"] is True
    assert ingested["invalid"] == 0
    assert ingested["imported"] == 2
    assert [item["text"] for item in ingested["imports"]] == [
        f"Review{separator}invoice",
        f"Review{separator}receipt",
    ]
    assert not work_cmd.helpers._imports_path(tmp_path).exists()


@pytest.mark.parametrize("separator", ALL_UNICODE_LINE_SEPARATORS)
def test_import_ingest_persists_unicode_separator_record_and_lists_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], separator: str
) -> None:
    _init_git_repo(tmp_path)
    import_file = tmp_path / "unicode.jsonl"
    import_file.write_bytes((_valid_input_lines(separator)[0] + "\r\n").encode("utf-8"))

    assert work_cmd.import_ingest(target=tmp_path, input_path=import_file, json_output=True) == 0
    ingested = json.loads(capsys.readouterr().out)
    assert ingested["created"] == 1

    assert [item["text"] for item in ledger._read_imports(tmp_path)] == [f"Review{separator}invoice"]
    assert work_cmd.import_list(target=tmp_path, json_output=True) == 0
    listed = json.loads(capsys.readouterr().out)
    assert [item["text"] for item in listed["imports"]] == [f"Review{separator}invoice"]
