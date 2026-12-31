import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fixo import server  # noqa: E402


@pytest.fixture(autouse=True)
def clean_state(monkeypatch):
    """Each test starts with no open jobs, no sessions and fresh rate limits."""
    from fixo import security
    monkeypatch.delenv("FIXO_PASSWORD", raising=False)
    monkeypatch.delenv("FIXO_READ_ONLY", raising=False)
    monkeypatch.delenv("FIXO_ALLOWED_IPS", raising=False)
    server.JOBS.clear()
    server.SESSIONS.items.clear()
    for limiter in (security.LOGIN_FAILS, security.LOGIN_FAILS_GLOBAL, security.JOB_STARTS):
        limiter.events.clear()
    yield
    server.JOBS.clear()


