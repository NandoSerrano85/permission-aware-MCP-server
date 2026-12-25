"""SQLite's locks must survive the server opening its own state file again."""

from __future__ import annotations

import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from ticketmcp.adapters.state_sqlite import PerThreadState, SqliteState
from ticketmcp.domain.audit import first_problem

pytest.importorskip("fcntl")  # POSIX locks; there are none to lose on Windows

# Run as another process: whether anyone holds SQLite's shared lock on the database. The
# range is SQLite's SHARED_FIRST and SHARED_SIZE, above its 1 GiB pending byte.
PROBE = """
import fcntl, os, sys
descriptor = os.open(sys.argv[1], os.O_RDWR)
try:
    fcntl.lockf(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB, 510, 0x40000002)
    print("free")
except OSError:
    print("held")
"""


def lock_on(path: Path) -> str:
    done = subprocess.run(
        [sys.executable, "-c", PROBE, str(path)], capture_output=True, text=True, check=True
    )
    return done.stdout.strip()


def append(state: SqliteState | PerThreadState, outcome: str) -> None:
    state.append_audit(1.0, "session", "alice", "get_ticket", "hash", outcome, "detail")


@pytest.mark.parametrize("opened_by", ["another thread", "another connection"])
def test_a_second_open_keeps_the_first_connections_lock(tmp_path: Path, opened_by: str) -> None:
    path = tmp_path / "state.sqlite"
    with PerThreadState(path) as server:
        append(server, "first")
        assert lock_on(path) == "held"
        if opened_by == "another thread":  # how a tool call reaches the store
            thread = threading.Thread(target=append, args=(server, "second"))
            thread.start()
            thread.join()
        else:
            with SqliteState(path) as again:
                append(again, "second")
        assert lock_on(path) == "held"


def test_entries_written_by_another_process_are_kept(tmp_path: Path) -> None:
    """What the lost lock did on Linux: the other process's entry vanished, and the chain
    still verified."""
    path = tmp_path / "state.sqlite"
    writer = (
        "import sys; from pathlib import Path; "
        "from ticketmcp.adapters.state_sqlite import SqliteState; "
        "s = SqliteState(Path(sys.argv[1])); "
        "s.append_audit(1.0, 's', 'bob', 'get_ticket', 'hash', 'other', 'detail'); s.close()"
    )
    with PerThreadState(path) as server:
        append(server, "first")
        thread = threading.Thread(target=append, args=(server, "second"))
        thread.start()
        thread.join()
        subprocess.run([sys.executable, "-c", writer, str(path)], check=True)
        append(server, "third")
    with SqliteState(path) as state:
        entries, head = state.audit_snapshot()
    assert [entry.outcome for entry in entries] == ["first", "second", "other", "third"]
    assert first_problem(entries, head) is None


def test_a_new_file_in_use_by_another_process_is_waited_for(tmp_path: Path) -> None:
    """Two servers starting at once on a new file: SQLite refuses the switch to write-ahead
    logging at once, instead of waiting, while the other holds the write lock."""
    path = tmp_path / "state.sqlite"
    other = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
    other.execute("BEGIN IMMEDIATE")
    release = threading.Timer(0.3, other.execute, args=("COMMIT",))
    began = time.monotonic()
    release.start()
    with SqliteState(path) as state:
        append(state, "first")
    assert time.monotonic() - began >= 0.25
    release.join()
    other.close()
