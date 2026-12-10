"""Shared infrastructure for the unit suite.

The hook lives here and not in the test module because pytest ignores
``pytest_runtest_makereport`` outside a plugin or a conftest -- silently, which
is how it cost a round: the fixture below read a stash that was never written,
decided every failing test had passed, and reported a leak that did not exist.
"""

import sys
import threading
import warnings

import pytest

import priestsh

CALL_REPORT = pytest.StashKey()


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    """Remember the call phase, so the fixture can tell a leak from a
    consequence of a failure.

    Only the call phase: the fixture reads this from teardown, which runs after
    the teardown phase's own report has been made."""
    outcome = yield
    report = outcome.get_result()
    if report.when == "call":
        item.stash[CALL_REPORT] = report


class _TrackedForward:
    """A forward that remembers whether it was entered and torn down.

    A test that fails before its own ``cm.__exit__()`` leaves the generator for
    the interpreter's shutdown GC. Nothing should depend on what that does --
    ``priestsh`` guards both teardowns against finalisation -- but a forward left
    open holds a thread and an fd for the life of the session, and a test that
    *passed* while leaking one is the kind of thing that is invisible for months.
    """

    def __init__(self, cm):
        self._cm = cm
        self.entered = False
        self.exited = False

    def __enter__(self):
        result = self._cm.__enter__()
        # A failed set-up never had a forward open: two tests here are about
        # __enter__ raising, and counting those as leaks made the fixture warn
        # about forwards that never existed.
        self.entered = True
        return result

    def __exit__(self, *exc):
        result = self._cm.__exit__(*exc)
        self.exited = True
        return result


@pytest.fixture(autouse=True)
def torn_down_forwards(request):
    """Every forward a test opens is torn down, whether the test passed or not."""
    live = []

    def track(factory):
        def wrapper(*args, **kwargs):
            cm = _TrackedForward(factory(*args, **kwargs))
            live.append(cm)
            return cm
        return wrapper

    module = request.node.module if hasattr(request.node, "module") else None
    targets = [(priestsh, "local_forward"), (priestsh, "reverse_forward")]
    if module is not None and hasattr(module, "real_reverse_forward"):
        # The suite imports reverse_forward under its own name.
        targets.append((module, "real_reverse_forward"))
    saved = [(obj, name, getattr(obj, name)) for obj, name in targets]
    for obj, name in targets:
        setattr(obj, name, track(getattr(obj, name)))
    try:
        yield live
    finally:
        for obj, name, original in saved:
            setattr(obj, name, original)

    for cm in reversed(live):
        if cm.exited or not cm.entered:
            continue
        # A test that *passed* and still left a forward open is the leak worth
        # failing on: a warning nobody fails on is how a false one was read as a
        # real leak for a round. A test that failed before its own __exit__ left
        # one as a consequence, and turning that into a second failure would bury
        # the failure it was written to report.
        report = request.node.stash.get(CALL_REPORT, None)
        message = (f"{request.node.name} left a forward open: it keeps a thread "
                   f"and an fd for the life of the session")
        if report is not None and report.failed:
            warnings.warn(message + " (the test had already failed)", stacklevel=2)
        else:
            pytest.fail(message)