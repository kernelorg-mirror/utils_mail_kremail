.. SPDX-License-Identifier: GPL-2.0

.. _kremail_installation:

Installation
============

General
-------

kremail can be installed directly from the source tree using pip::

    pip install .

Migrating from remail
^^^^^^^^^^^^^^^^^^^^^

If you are moving from an existing remail deployment, use the migration
tool shipped with the source tree::

    tools/remail-config-migrate.py /path/to/remail-config /path/to/kremail-config

This copies the remail config tree to a new location and rewrites YAML
files to the kremail schema. Key material is not migrated by
``remail-config-migrate.py``; for each list directory in the result,
run::

    tools/remail-keyring-migrate.py /path/to/kremail-config/lists/<listname>

That converts the legacy ``.gnupg/pubring.kbx`` keyring into kremail's
per-fingerprint ``.pgpkeys/<FPR>.asc`` layout under each list directory
and renames the original ``.gnupg`` directory to ``.legacy-gnupg`` so
the daemon cannot accidentally pick up the old keyring. The list's own
secret key, if this directory was the source of truth, must be exported
into the *base* configuration's ``.pgpkeys/<list-addr>.asc`` by hand
--- not into the per-list ``.pgpkeys/`` (which is shared with the list
admin team via git).


Protecting the system
---------------------

Run the list daemon on a machine which is not publicly accessible and
ensure that no untrusted users can access it. It can be run in a VM with
the sole purpose of running the encrypted mailing list. As the private keys
of the list are stored on that machine the setup requires deep
understanding of IT security. It is outside the scope of this documentation
to provide guidance on this.


Dependencies
------------

kremail requires Python 3.10 or later and depends on the following Python
packages:

  - ``cryptography`` -- S/MIME encryption and decryption
  - ``pysequoia`` -- OpenPGP encryption and decryption via Sequoia PGP
  - ``flufl.bounce`` -- bounce message detection
  - ``ruamel.yaml`` -- YAML configuration parsing
  - ``inotify_simple`` -- inotify-based maildir watching (daemon mode)

These are installed automatically when using pip.

The system additionally needs:

  - A mail transport agent (e.g. postfix, exim) which handles delivery of
    outgoing mail to an SMTP relay.

  - A mail retrieval agent or other mechanism (e.g. getmail, fetchmail)
    which fetches incoming mail and delivers it to kremail's maildir.
    Only required for daemon mode; in :ref:`pipe mode <kremail_pipe_mode>`
    the MTA invokes kremail-pipe directly per message.


Delivery modes
--------------

kremail supports two delivery modes for incoming mail:

  - :ref:`Daemon mode <kremail_daemon_mode>` -- a long-running service
    watches a maildir and processes messages as they arrive.
  - :ref:`Pipe mode <kremail_pipe_mode>` -- the MTA invokes
    ``kremail-pipe`` once per message.

Both modes use the same configuration file and produce the same outgoing
mail. Pick whichever fits the existing mail infrastructure: daemon mode is
convenient when an MRA already pulls mail into a maildir, while pipe mode
integrates naturally on a host where the MTA receives list mail directly.


.. _kremail_daemon_mode:

Daemon-mode delivery
--------------------

In daemon mode, ``kremail-daemon`` runs as a long-running service that
watches a maildir for new messages, decrypts them, and re-encrypts and
delivers them to subscribers. A separate mail retrieval agent is
responsible for placing incoming list mail into that maildir.

The contract is:

  - ``kremail-daemon`` watches its work directory's incoming maildir using
    :program:`inotify`.
  - For each new message it selects the matching list using the recipient
    headers and the ``listaccount`` entries in the configuration.
  - The daemon stays running until stopped; configuration reloads can be
    triggered by sending it a ``SIGHUP``.

The daemon is not started automatically after installation; it must be
configured and enabled explicitly.


Mail retrieval
^^^^^^^^^^^^^^

A mail retrieval agent or local MTA delivers incoming list mail to the
kremail user's maildir. Common choices are :program:`getmail` or
:program:`fetchmail` pulling from a public-facing IMAP/POP account, or a
local MTA configured to drop list mail into the maildir directly. The
exact tool does not matter as long as the result is messages landing in
kremail's incoming maildir.


Service unit
^^^^^^^^^^^^

The source tree ships a sample systemd unit file
(:file:`kremail.service`) that runs ``kremail-daemon`` as the ``kremail``
user. Adjust the user, work directory, and configuration file path to
match your installation, copy it into :file:`/etc/systemd/system/`, then
enable and start it::

    systemctl enable --now kremail.service

See :doc:`man1/kremail-daemon` for the daemon's command-line options.


.. _kremail_pipe_mode:

Pipe-mode delivery
------------------

In pipe mode the MTA invokes ``kremail-pipe`` directly for each incoming
message. This removes the need for a long-running daemon and reuses tools
the MTA host already has (procmail, maildrop, sieve, ``.forward``, etc.)
for any pre-filtering.

The contract is small:

  - ``kremail-pipe`` reads a single RFC 5322 message from standard input.
  - It selects the matching list using the recipient headers and the
    ``listaccount`` entries in the configuration.
  - It exits with a status code (see :doc:`man1/kremail-pipe`) which the
    caller can use to decide what to do with the input on failure.

``inotify_simple`` is not used in this mode, and no mail retrieval agent
is required because the MTA hands the message to kremail directly.


MTA configuration
^^^^^^^^^^^^^^^^^

The MTA on the kremail host needs to do two things: (a) accept mail for
each list address and (b) deliver it locally through a pipeline that
eventually invokes ``kremail-pipe``.

For postfix, configure local delivery to run a per-message pipeline tool
in :file:`main.cf`::

    mailbox_command = /bin/procmail -a "$EXTENSION"

Each list address must alias to the local kremail user, for example via
:file:`/etc/aliases`::

    hardware-security:  kremail
    evasive-earwig:     kremail
    # ... one entry per managed list

The same idea applies to other MTAs: route the list addresses to a local
account and let the local delivery agent invoke kremail-pipe.


Procmail example
^^^^^^^^^^^^^^^^

The following :file:`~/.procmailrc` for the kremail user (a) sequesters
auto-generated mail before it reaches kremail, (b) keeps a copy of every
incoming message in a maildir for forensic purposes, (c) feeds the message
to kremail and waits for its exit status, and (d) routes anything that
exits non-zero into a separate maildir for inspection::

    MAILDIR=$HOME/Mail
    LOGFILE=$HOME/Mail/procmail.log
    LOCKFILE=$HOME/Mail/.lockmail

    # Sequester bounces and autoresponders before kremail sees them
    :0
    * ^FROM_DAEMON
    from-daemon/

    # Keep a copy of every raw incoming message
    :0 c
    archive/

    # Hand to kremail and wait for the exit status
    :0 w
    |/usr/local/bin/kremail-pipe-wrapper.sh

    # On non-zero exit, divert for inspection
    :0 e
    cruft/

The ``:0 w`` recipe blocks until ``kremail-pipe`` exits, so ``:0 e``
reliably catches any failure. The ``:0 c`` clone before the pipe means the
raw message is preserved even if kremail-pipe crashes mid-way.


Wrapper script
^^^^^^^^^^^^^^

When kremail is installed in a virtualenv, a small wrapper activates the
environment and invokes ``kremail-pipe`` with the desired flags::

    #!/bin/bash
    source /usr/local/kremail/.venv/bin/activate
    exec kremail-pipe --syslog "$@" /etc/kremail/kremail.yaml

Adjust the venv path and the configuration file path to match your
installation. The ``--syslog`` flag routes kremail's log output to syslog
rather than stderr, which is usually what you want under procmail.
