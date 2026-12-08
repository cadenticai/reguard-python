import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)


@pytest.fixture(autouse=True)
def _no_settings_from_the_shell(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each test sets the variables it needs: none leak in from the shell, under either name (REGUARD_* before 0.15)."""
    for name in list(os.environ):
        if name.startswith(("INVARITY_", "REGUARD_")):
            monkeypatch.delenv(name)
