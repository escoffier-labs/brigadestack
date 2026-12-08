"""Pytest fixture registration for native Orca CLI test modules."""

import pytest

from tests.native_orca_cli_helpers import Coordinator


@pytest.fixture
def coordinator(tmp_path, capsys):
    return Coordinator(tmp_path, capsys)
