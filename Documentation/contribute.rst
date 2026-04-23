.. SPDX-License-Identifier: GPL-2.0

.. _kremail_contribute:

Contributing
============

Repository
----------

kremail is hosted on git.kernel.org:

  https://git.kernel.org/pub/scm/linux/kernel/git/mricon/kremail.git/


Running the tests
-----------------

kremail uses pytest for testing. To run the test suite::

    pip install .[test,sequoia]
    pytest tests/

The test suite covers the mail processing utilities, S/MIME operations
(using the ``cryptography`` library), PGP operations (both the ``gnupg``
and ``sequoia`` backends), mailing list logic, and configuration parsing.

Tests generate real keys and certificates and perform actual
encryption/decryption round-trips. No mocking of crypto operations.


Reporting issues
----------------

Please report bugs and feature requests via the issue tracker or by
sending mail to the maintainers.
