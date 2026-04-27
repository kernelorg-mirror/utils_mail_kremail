# SPDX-License-Identifier: GPL-2.0-only

import pytest

from kremail.kremaild import kremaild
from kremail.utils import logger


class FakeConfig:
    def __init__(self, maildir):
        self.maildir = str(maildir)


@pytest.fixture
def daemon(tmp_path, monkeypatch):
    """
    Construct a kremaild against a real on-disk maildir without claiming
    process-wide signal handlers (which would interfere with pytest).
    """
    maildir = tmp_path / "maildir"
    (maildir / "new").mkdir(parents=True)

    monkeypatch.setattr(kremaild, "siginstall", lambda self: None)

    log = logger(use_syslog=False, verbose=False)
    d = kremaild(str(tmp_path / "kremail.yaml"), log)
    d.config = FakeConfig(maildir)  # type: ignore[assignment]
    yield d, maildir
    if d.inotifier:
        d.stop_inotifier()


class TestInstallStop:
    def test_install_creates_watch(self, daemon):
        d, maildir = daemon
        d.install_inotifier()
        assert d.inotifier is not None
        assert d.watch_dir == (maildir / "new").resolve()

    def test_stop_clears_state(self, daemon):
        d, _ = daemon
        d.install_inotifier()
        d.stop_inotifier()
        assert d.inotifier is None
        assert d.watch_dir is None

    def test_stop_safe_when_not_installed(self, daemon):
        d, _ = daemon
        d.stop_inotifier()
        assert d.inotifier is None


class TestEvents:
    def test_create_event_queues_new_mail(self, daemon):
        d, maildir = daemon
        d.install_inotifier()
        msg = maildir / "new" / "msg"
        msg.write_text("dummy")
        d.process_events()
        assert str(msg.resolve()) in d.newmails

    def test_moved_to_event_queues_new_mail(self, daemon):
        # Maildir delivery pattern: MTAs write to tmp/, then rename into
        # new/ for atomic visibility. The watch must catch IN_MOVED_TO,
        # not just IN_CREATE.
        d, maildir = daemon
        d.install_inotifier()
        src = maildir / "tmp" / "msg"
        src.parent.mkdir()
        src.write_text("dummy")
        dst = maildir / "new" / "msg"
        src.rename(dst)
        d.process_events()
        assert str(dst.resolve()) in d.newmails

    def test_process_events_safe_when_no_inotifier(self, daemon):
        d, _ = daemon
        d.process_events()
        assert d.newmails == []
