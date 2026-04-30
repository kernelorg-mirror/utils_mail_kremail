# SPDX-License-Identifier: GPL-2.0-only

from email.message import EmailMessage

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


class _FakeList:
    """Stand-in maillist for process_msg tests.

    Configurable to either claim or refuse a destination, and to either
    succeed, fail, or raise during process_mail. The real maillist class
    pulls in a lot of config plumbing we don't need here; process_msg
    only touches .enabled, .get_destination(), and .process_mail().
    """

    def __init__(self, enabled=True, dest="dest", result=True, raise_exc=None):
        self.enabled = enabled
        self._dest = dest
        self._result = result
        self._raise_exc = raise_exc

    def get_destination(self, msg):
        return self._dest

    def process_mail(self, msg, dest):
        if self._raise_exc:
            raise self._raise_exc
        return self._result


class TestProcessMsg:
    """
    process_msg returning 1 with no log message is a usability trap:
    kremail-pipe exits 1 silently, operators have no breadcrumb, and
    the most common cause (envelope vs. To-header domain mismatch) is
    invisible. Make sure the unclaimed path leaves a warning.
    """

    def _msg(self, to_addr):
        msg = EmailMessage()
        msg["To"] = to_addr
        return msg

    def test_no_list_claims_logs_warning(self, daemon):
        d, _ = daemon
        d.mailinglists = [_FakeList(enabled=True, dest=None)]

        rc = d.process_msg(self._msg("nobody@example.com"), "/dev/null")
        assert rc == 1
        assert "No enabled list claimed" in d.logger.warnings
        assert "nobody@example.com" in d.logger.warnings

    def test_disabled_list_does_not_silence_warning(self, daemon):
        # A disabled list must not be allowed to mask the warning by
        # appearing to "match" -- get_destination on a disabled list is
        # never even called.
        d, _ = daemon
        d.mailinglists = [_FakeList(enabled=False, dest="would-match")]

        rc = d.process_msg(self._msg("nobody@example.com"), "/dev/null")
        assert rc == 1
        assert "No enabled list claimed" in d.logger.warnings

    def test_claimed_and_processed_no_warning(self, daemon):
        d, _ = daemon
        d.mailinglists = [_FakeList(enabled=True, dest="ok", result=True)]

        rc = d.process_msg(self._msg("list@example.com"), "/dev/null")
        assert rc == 0
        assert "No enabled list claimed" not in d.logger.warnings

    def test_claimed_but_failed_no_unclaimed_warning(self, daemon):
        # A list that claims and returns falsy from process_mail yields
        # exit 2; that's a separate failure mode, and we shouldn't tag
        # it with "no list claimed" -- a list did claim.
        d, _ = daemon
        d.mailinglists = [_FakeList(enabled=True, dest="ok", result=False)]

        rc = d.process_msg(self._msg("list@example.com"), "/dev/null")
        assert rc == 2
        assert "No enabled list claimed" not in d.logger.warnings

    def test_claimed_but_raised_no_unclaimed_warning(self, daemon):
        # An exception during process_mail is logged via log_exception
        # already; the unclaimed warning would be misleading.
        d, _ = daemon
        d.mailinglists = [
            _FakeList(enabled=True, dest="ok", raise_exc=RuntimeError("boom"))
        ]

        rc = d.process_msg(self._msg("list@example.com"), "/dev/null")
        assert rc == 1
        assert "No enabled list claimed" not in d.logger.warnings
        assert "RuntimeError" in d.logger.exceptions
        assert "boom" in d.logger.exceptions
