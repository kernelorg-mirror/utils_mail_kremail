.. SPDX-License-Identifier: GPL-2.0

.. _kremail_operation:

kremail operation related information
=====================================

Mails to list administrators
----------------------------

kremail sends mail to the list administrators in case of failures or email
related issues. The mails are either incoming mails or mails composed from
the template_admin file.

The mail subject is marked with a prefix depending on the nature of the
issue:

 - [MODERATED]

   The mail which is sent to the moderator is an incoming list mail from a
   non-subscribed sender. Subject and content are kept intact. The mail is
   sent encrypted.

 - [AUTOREPLY]

   Auto-replies like out of office notifications are catched and forwarded
   to the list administrator. There is no policy to disable subscribers
   built in. This has to be handled by the administrator.

 - [TEMPFAIL]

   Temporary delivery failures which are bounced back from a MTA. The
   affected subscriber account is not disabled. This is informational.

 - [FROZEN]

   A permanent delivery failure or a encryption problem happened.

   The affected subscriber account is frozen due to that. See
   :ref:`subscriber_status` below.

 - Subject taken from the template_admin file

   Mails which are composed from the template file contain internal error
   information about issues which the mail processing triggered. Likely
   causes are encryption/decryption failures.

Mails to senders
----------------

When kremail can't decrypt an incoming mail, it doesn't send the mail to
the list. The administrators get the error details as described above.

kremail also sends a short notice to the sender, so the sender knows that
the mail never reached the list. The notice comes from the list-owner
address and contains the Message-ID and the subject of the failed mail.
Like all list mail, it is encrypted to the sender's key or certificate.

kremail only sends this notice to subscribers and administrators of the
list, also when they use one of their aliases. Mails from unknown senders
get no notice, because the From: header is easy to forge.

.. _ocb_troubleshooting:

Mails encrypted with GnuPG's OCB format
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

GnuPG can encrypt with the OCB format from LibrePGP. This format is not
part of the OpenPGP standard (RFC 9580), and kremail can't decrypt it. The
administrators see this error::

  KremailOpenPGPLibrePGPException: Message uses the LibrePGP OCB format. Check that the list key does not advertise AEAD

GnuPG 2.4 uses OCB when every recipient key advertises AEAD support. For
mail to the list, the recipient is the list key, so the fix is usually on
the list side, not on the sender side. Keys made with GnuPG 2.3 or newer
often advertise AEAD.

Not every GnuPG 2.4 does this. Some distributions, for example Fedora and
recent Debian releases, patch GnuPG so that it doesn't use OCB by default.
Others, for example Ubuntu 24.04, ship GnuPG as it comes from upstream. So
the problem can show up for only some of the senders.

Check the list key
""""""""""""""""""

kremail checks this itself, and only looks at the newest self-signatures,
like GnuPG does:

 - ``kremail-chkcfg`` shows a ``warning`` line in the list's block, right
   under the fingerprint of the list key. With ``-q``, it prints the warning
   on a line that starts with the name of the list.
 - The list daemon writes the warning to its log when it starts the list.
   It doesn't mail it to the administrators.

The warnings start with ``OpenPGP list key ... advertises AEAD``.

To check the key by hand, look at the preferences in the list key::

  gpg --list-packets list@list.domain.asc | grep -E 'features|pref-aead'

The key advertises AEAD if ``features`` has the ``0x02`` bit set (for
example ``features: 07``), or if there is a ``pref-aead-algos`` line.

Fix the list key
""""""""""""""""

Import the list's secret key into a temporary GnuPG home directory, and set
the preferences again without AEAD::

  gpg --edit-key list@list.domain
  gpg> setpref AES256 AES192 AES128 SHA512 SHA384 SHA256 ZLIB BZIP2 ZIP Uncompressed
  gpg> save

This was tested with the GnuPG in Fedora. Then check the key again as
described above: the ``pref-aead-algos`` line must be gone and
``features`` must not have the ``0x02`` bit (for example ``features:
05``).

Export the updated key to the base ``.pgpkeys/`` directory, and send the
new public key to the subscribers. When a subscriber imports it, GnuPG
uses the newest self-signature, so they don't need to delete the old key
first.

Check what a sender's GnuPG sends
"""""""""""""""""""""""""""""""""

After importing the updated list key, the sender can run this command::

  echo test | gpg -e -r list@list.domain 2>/dev/null \
      | gpg --list-packets 2>/dev/null | grep -E '^:(encrypted|aead)'

The output must show ``:encrypted data packet:``. If it still shows
``:aead encrypted packet:``, check these things:

 - The mail client uses the same keyring as the ``gpg`` command.
   Some clients, for example Thunderbird, have their own keyring.
 - The ``force-ocb`` option (older name: ``force-aead``) is not in
   ``~/.gnupg/gpg.conf`` or ``/etc/gnupg/gpg.conf``. This option makes
   GnuPG use OCB for every key.

Fatal issues in the list daemon like failures to connect to the local host
SMTP daemon, file system errors or bugs in the list code which trigger an
exception are not sent to the administrators of a mailing list. These
issues are reported verbosely in syslog and the base administrator needs to
take care of them.

.. _subscriber_status:

Subscriber status
-----------------

kremail has subscriber state tracking for each mailing list. The tracking
status is maintained in the file tracking.yaml which is managed by kremail
in the mailing list specific directory.

The states are stored in a subscriber email-address mapping. The possible
states are:

  - DISABLED

    The subscriber is disabled in the configuration file.

  - REGISTERED

    The subscriber is enabled in the configuration file, but no welcome
    mail has been sent to the subscriber.

  - ENABLED

    The subscriber is enabled in the configuration file. The welcome
    mail has been sent to the subscriber.

  - FROZEN

    The subscriber is enabled in the configuration file, but the account is
    frozen due to a permanent delivery failure or an internal encryption
    problem.

Unfreeze
^^^^^^^^

To unfreeze a subscriber the subscriber account has to be disabled in the
list configuration file and the list daemon configuration has to be
reloaded. After this the subscriber state is set to DISABLED. Re-enabling
the subscriber in the configuration file and reloading the daemon
configuration re-enables the account.

This is a bit tedious and could be handled by a command mail which is sent
from the list administrator to the list, but that's not yet implemented.

