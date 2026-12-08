"""Deprecation diagnostics leave stdout and protocol output unchanged."""

from brigade import component_bins, engine_paths


def test_canonical_environment_is_silent(tmp_path, capsys):
    component_bins.resolve("brigade-code-graph", env={"HOME": str(tmp_path), "PATH": ""})
    engine_paths.code_graph_db(tmp_path, env={engine_paths.CODE_GRAPH_DB_ENV: "explicit.db"})
    assert capsys.readouterr().err == ""
