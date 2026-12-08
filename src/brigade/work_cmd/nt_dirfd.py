"""Historical import path for :mod:`brigade.nt_dirfd`.

Both paths share a module object so callers and monkeypatches see the same
Windows descriptor backend.
"""

from __future__ import annotations

import sys

from .. import nt_dirfd as _nt_dirfd
from ..nt_dirfd import *  # noqa: F401,F403 - static re-export for type checkers
from ..nt_dirfd import (  # noqa: F401 - private helpers used by other modules
    _DIRECTORY_MODIFY_ACCESS,
    _FILE_ATTRIBUTE_DIRECTORY,
    _FILE_ATTRIBUTE_NORMAL,
    _FILE_CREATE,
    _FILE_DIRECTORY_FILE,
    _FILE_NON_DIRECTORY_FILE,
    _FILE_OPEN,
    _FILE_OPEN_IF,
    _FILE_OPEN_REPARSE_POINT,
    _FILE_READ_ACCESS,
    _FILE_READ_DATA,
    _FILE_SHARE_DELETE,
    _FILE_SHARE_READ,
    _FILE_SYNCHRONOUS_IO_NONALERT,
    _FILE_WRITE_ACCESS,
    _FILE_WRITE_DATA,
    _FileDispositionInformation,
    _SHARE_ALL,
    _handle_from_fd,
    _handle_to_fd,
    _nt_create,
    _nt_set_info,
    _reject_reparse,
    _require_api,
    _win_error,
)

sys.modules[__name__] = _nt_dirfd
