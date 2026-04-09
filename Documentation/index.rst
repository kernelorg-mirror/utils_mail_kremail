.. SPDX-License-Identifier: GPL-2.0

remail documentation
====================

remail is an encrypted mailing list processor. It receives encrypted
email (GPG or S/MIME), decrypts it with the list's private key, and
re-encrypts it individually for each subscriber before delivery.

.. toctree::
   :maxdepth: 2
   :caption: Contents

   introduction
   installation
   configuration
   operation
   contribute
   license-rules

.. toctree::
   :maxdepth: 1
   :caption: Man pages

   man1/remail_daemon
   man1/remail_pipe
   man1/remail_chkcfg
   man5/remail.config
