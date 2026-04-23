.. SPDX-License-Identifier: GPL-2.0

.. _kremail_installation:

Installation
============

General
-------

kremail can be installed directly from the source tree using pip::

    pip install .

To include the optional pysequoia PGP backend::

    pip install .[sequoia]

By default the daemon is disabled as it requires configuration.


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
  - ``python-gnupg`` -- PGP encryption via GnuPG (default PGP backend)
  - ``flufl.bounce`` -- bounce message detection
  - ``ruamel.yaml`` -- YAML configuration parsing
  - ``pyinotify`` -- inotify-based maildir watching (daemon mode)

These are installed automatically when using pip.

Optional dependencies:

  - ``pysequoia`` -- alternative PGP backend using the Sequoia PGP library.
    Does not require a ``gpg`` binary on the system. Install with
    ``pip install .[sequoia]``.

When using the default ``gnupg`` PGP backend, the system also needs:

  - GnuPG (``gpg`` or ``gpg2`` binary)

The system additionally needs:

  - A mail transport agent (e.g. postfix, exim) which handles delivery of
    outgoing mail to an SMTP relay.

  - A mail retrieval agent or other mechanism (e.g. getmail, fetchmail)
    which fetches incoming mail and delivers it to kremail's maildir.
