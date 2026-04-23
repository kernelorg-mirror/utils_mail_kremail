.. SPDX-License-Identifier: GPL-2.0

.. _kremail_installation:

Installation
============

General
-------

kremail can be installed directly from the source tree using pip::

    pip install .

By default the daemon is disabled as it requires configuration.

Migrating from remail
^^^^^^^^^^^^^^^^^^^^^

If you are moving from an existing remail deployment, use the migration
tool shipped with the source tree::

    tools/remail-config-migrate.py /path/to/remail-config /path/to/kremail-config

This copies the remail config tree to a new location and rewrites YAML
files to the kremail schema. Key material is not migrated; the tool
prints instructions for exporting keys from the legacy GnuPG keyring
into the ``.pgpkeys/`` layout that kremail expects.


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
  - ``pyinotify`` -- inotify-based maildir watching (daemon mode)

These are installed automatically when using pip.

The system additionally needs:

  - A mail transport agent (e.g. postfix, exim) which handles delivery of
    outgoing mail to an SMTP relay.

  - A mail retrieval agent or other mechanism (e.g. getmail, fetchmail)
    which fetches incoming mail and delivers it to kremail's maildir.
