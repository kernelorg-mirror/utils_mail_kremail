# SPDX-License-Identifier: GPL-2.0-only

from kremail.mail import (
    email_addr_valid,
    get_raw_email_addr,
    msg_from_string,
    msg_is_autoreply,
    msg_set_header,
    msg_strip_html,
)


class TestEmailAddrValid:
    def test_simple_address(self):
        assert email_addr_valid("user@example.com")

    def test_dotted_address(self):
        assert email_addr_valid("first.last@example.com")

    def test_subdomain(self):
        assert email_addr_valid("user@mail.example.com")

    def test_invalid_no_at(self):
        assert not email_addr_valid("userexample.com")

    def test_invalid_no_domain(self):
        assert not email_addr_valid("user@")


class TestGetRawEmailAddr:
    def test_bare_address(self):
        assert get_raw_email_addr("user@example.com") == "user@example.com"

    def test_with_name(self):
        assert get_raw_email_addr("User Name <user@example.com>") == "user@example.com"

    def test_quoted_name(self):
        assert (
            get_raw_email_addr('"Last, First" <user@example.com>') == "user@example.com"
        )


class TestMsgSetHeader:
    def test_set_new_header(self):
        msg = msg_from_string("Subject: test\n\nbody")
        msg_set_header(msg, "X-Custom", "value")
        assert msg["X-Custom"] == "value"

    def test_replace_header(self):
        msg = msg_from_string("Subject: old\n\nbody")
        msg_set_header(msg, "Subject", "new")
        assert msg["Subject"] == "new"

    def test_strips_newlines(self):
        msg = msg_from_string("Subject: test\n\nbody")
        msg_set_header(msg, "X-Custom", "line1\nline2\r\n")
        assert "\n" not in msg["X-Custom"]
        assert "\r" not in msg["X-Custom"]


class TestMsgIsAutoreply:
    def test_normal_mail(self):
        msg = msg_from_string(
            "From: user@example.com\nReturn-Path: <user@example.com>\n\nbody"
        )
        assert not msg_is_autoreply(msg)

    def test_auto_submitted(self):
        msg = msg_from_string(
            "Auto-Submitted: auto-replied\nReturn-Path: <user@example.com>\n\nbody"
        )
        assert msg_is_autoreply(msg)

    def test_auto_submitted_no(self):
        msg = msg_from_string(
            "Auto-Submitted: no\nReturn-Path: <user@example.com>\n\nbody"
        )
        assert not msg_is_autoreply(msg)

    def test_empty_return_path(self):
        msg = msg_from_string("From: user@example.com\nReturn-Path: <>\n\nbody")
        assert msg_is_autoreply(msg)

    def test_no_return_path(self):
        msg = msg_from_string("From: user@example.com\n\nbody")
        assert msg_is_autoreply(msg)

    def test_precedence_auto_reply(self):
        msg = msg_from_string(
            "Precedence: auto-reply\nReturn-Path: <user@example.com>\n\nbody"
        )
        assert msg_is_autoreply(msg)

    def test_noreply_address(self):
        msg = msg_from_string(
            "Reply-To: noreply@example.com\nReturn-Path: <noreply@example.com>\n\nbody"
        )
        assert msg_is_autoreply(msg)

    def test_ms_auto_response(self):
        msg = msg_from_string(
            "X-Auto-Response-Suppress: All\nReturn-Path: <user@example.com>\n\nbody"
        )
        assert msg_is_autoreply(msg)


class TestMsgStripHtml:
    def test_strips_html_from_alternative(self):
        raw = (
            'Content-Type: multipart/alternative; boundary="bound"\n'
            "MIME-Version: 1.0\n\n"
            "--bound\n"
            "Content-Type: text/plain\n\n"
            "plain text\n"
            "--bound\n"
            "Content-Type: text/html\n\n"
            "<p>html</p>\n"
            "--bound--\n"
        )
        msg = msg_from_string(raw)
        msg_strip_html(msg)
        assert msg.get_content_type() != "multipart/alternative"

    def test_noop_on_plain(self):
        msg = msg_from_string("Content-Type: text/plain\n\nplain text")
        msg_strip_html(msg)
        assert msg.get_content_type() == "text/plain"
