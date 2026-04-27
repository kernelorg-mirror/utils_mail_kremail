.. SPDX-License-Identifier: GPL-2.0

.. _kremail-daemon_man:

kremail-daemon manual page
==========================

Synopsis
--------

**kremail-daemon** [*options*] config_file

Description
-----------

:program:`kremail-daemon`, The daemon for running an encrypted mailing
list. The configuration file name is handed in as command line argument.


Options
-------

-h, --help
   Show this help message and exit

-s syslog, --syslog
   Use syslog for logging. Default is stderr

-v, --verbose
   Enable verbose logging.

-V, --version
   Display version information


Configuration file
------------------

kremail-daemon reads the configuration file which was handed in as command
line argument.  The configuration file is a simple yaml file. Non-mandatory
configuration options which are not in the configuration file are set to
the default values.

See the configuration file man page for detailed information.


Work directory
--------------

kremail daemon assumes that the configuration file is in the work directory
which has a defined layout and content. The directory structure is
documented in the full kremail documentation along with hints how to manage
documentation.


See also
--------
:manpage:`kremail.config(5)`
