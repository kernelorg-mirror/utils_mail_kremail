.. SPDX-License-Identifier: GPL-2.0

kremail documentation
=====================

kremail is an encrypted mailing list processor. It receives encrypted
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

   man1/kremail-daemon
   man1/kremail-pipe
   man1/kremail-chkcfg
   man5/kremail.config
