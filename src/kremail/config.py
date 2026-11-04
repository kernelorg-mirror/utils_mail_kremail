#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-only
# Copyright Thomas Gleixner <tglx@linutronix.de>
#
# Configuration items

import os

from kremail.mail import email_addr_valid


class KremailException(Exception):
    pass


class KremailConfigException(KremailException):
    pass


class KremailListConfigException(KremailException):
    pass


def get_mandatory(key, cfgdict, base):
    res = cfgdict.get(key)
    if not res:
        txt = "Missing config entry: %s.%s" % (base, key)
        raise KremailListConfigException(txt)
    return res


def get_optional(key, defdict, cfgdict):
    return cfgdict.get(key, defdict[key])


def set_defaults(obj, defdict, cfgdict):
    if not cfgdict:
        cfgdict = {}
    for key, val in defdict.items():
        val = cfgdict.get(key, val)
        setattr(obj, key, val)


def show_attrs(obj, attrdict, indent):
    for attr in attrdict:
        print("%*s%-40s: %s" % (indent, "", attr, getattr(obj, attr)))


# Legacy remail config keys that are rejected outright. We point the
# user at the migration tool rather than silently accepting them.
_LEGACY_REMAIL_KEYS = {
    "gpg": 'renamed to "openpgp"',
    "gpg_plain": 'renamed to "openpgp_plain"',
    "pgp_backend": "obsolete; kremail only ships the Sequoia OpenPGP backend",
    "gpgbinary": "obsolete; kremail does not invoke the gpg binary",
    "always_trust": "obsolete; kremail does not use a GnuPG trust DB",
}


def check_legacy_remail_keys(cfgdict, location):
    """Reject legacy remail config keys with a pointer to the migration tool."""
    if not cfgdict:
        return
    for key, reason in _LEGACY_REMAIL_KEYS.items():
        if key in cfgdict:
            txt = (
                'Legacy remail config key "%s" in %s: %s.\n'
                "Run tools/remail-config-migrate.py to migrate the config."
                % (key, location, reason)
            )
            raise KremailConfigException(txt)


account_defaults = {
    "enabled": False,
    "fingerprint": None,
    "use_smime": False,
    "use_transport": False,
    "openpgp_plain": False,
    "strict_uid": True,
}


class account_config:
    def __init__(self, cfgdict, addr, base):
        base = base + ".addr"
        # Do at least minimal checks for a valid email address
        if not email_addr_valid(addr):
            txt = "Invalid email address: %s" % addr
            raise KremailListConfigException(txt)

        check_legacy_remail_keys(cfgdict, "%s (%s)" % (base, addr))

        self.addr = addr
        self.name = get_mandatory("name", cfgdict, base)
        set_defaults(self, account_defaults, cfgdict)

        # Normalise the OpenPGP fingerprint to lowercase. pysequoia's
        # Cert.fingerprint is lowercase, so the cert dict in
        # openpgp_crypt is keyed lowercase; configs traditionally
        # write fingerprints uppercase (matches gpg --with-colons and
        # keyserver output). Without this normalisation, the lookup
        # certs.get(account.fingerprint) misses every subscriber. Cast
        # via str() because ruamel.yaml parses all-digit fingerprints
        # as ints unless they are quoted.
        fpr = getattr(self, "fingerprint", None)
        if fpr is not None:
            self.fingerprint = str(fpr).lower()

        # Valdiate transport options to be coherent
        if self.use_smime and self.use_transport:
            txt = "use_smime and use_transport cannot both be set for %s" % addr
            raise KremailListConfigException(txt)

        # Get the optional aliases to allow sending from
        # different accounts when the list is moderated
        aliases = cfgdict.get("aliases")
        if not aliases:
            self.aliases = []
        else:
            self.aliases = aliases

    def show(self, indent, all=True):
        print("%*s%-40s: %s" % (indent, "", self.name, self.addr))
        indent += 2
        if all:
            show_attrs(self, account_defaults, indent)
            txt = ""
            for alias in self.aliases:
                txt += "%s " % alias
            print("%*s%-40s: %s" % (indent, "", "aliases", txt))
        else:
            print("%*s%-40s: %s" % (indent, "", "fingerprint", self.fingerprint))


class accounts_config:
    def __init__(self, cfgdict, base):
        self.accounts = {}
        for addr, cfg in cfgdict.items():
            account = account_config(cfg, addr, base)
            self.accounts[addr] = account

    def __len__(self):
        return len(self.accounts)

    def find(self, addr):
        """Return the account for @addr or one of its aliases, or None."""
        for account in self.accounts.values():
            if account.addr == addr or addr in account.aliases:
                return account
        return None

    def has_account(self, addr):
        return self.find(addr) is not None

    def get(self, addr):
        return self.accounts.get(addr)

    def keys(self):
        return self.accounts.keys()

    def values(self):
        return self.accounts.values()

    def show(self, indent):
        for _addr, acc in self.accounts.items():
            acc.show(indent)

    def pop(self):
        addr, acc = self.accounts.popitem()
        return acc


def list_account_config(cfgdict, base):
    laccs = accounts_config(cfgdict, base)
    if len(laccs) != 1:
        txt = "% entry for %s" % base
        raise KremailListConfigException(txt)
    return laccs.pop()


def build_listheaders(mailaddr, listid):
    addr, domain = mailaddr.split("@")
    headers = {}
    headers["List-Id"] = "<%s>" % listid
    headers["List-Owner"] = "<mailto:%s-owner@%s>" % (addr, domain)
    headers["List-Post"] = "<mailto:%s>" % mailaddr
    return headers


class destination:
    def __init__(self, toadmin, accounts):
        self.toadmin = toadmin
        self.accounts = accounts


class listaddrs:
    """
    Build an object with the valid list addresses
    addr@domain, addr-owner@domain, addr-bounce@domain
    """

    def __init__(self, mailaddr):
        addr, domain = mailaddr.split("@")
        self.post = mailaddr
        self.owner = "%s-owner@%s" % (addr, domain)
        self.bounce = "%s-bounce@%s" % (addr, domain)
        # Dictionary to lookup an incoming address
        # and to establish to which target it goes
        # Entry is true if the target is admins
        self.addrs = {}
        self.addrs[self.post] = False
        self.addrs[self.owner] = True
        self.addrs[self.bounce] = True

    def get_destination(self, msgto, admins, subscribers):
        if msgto not in self.addrs:
            return None

        if self.addrs[msgto]:
            return destination(True, admins)
        return destination(False, subscribers)

    def show(self, indent):
        print("%*slistaddrs:" % (indent, ""))
        indent += 2
        print("%*s%-40s: %s" % (indent, "", "post", self.post))
        print("%*s%-40s: %s" % (indent, "", "owner", self.owner))
        print("%*s%-40s: %s" % (indent, "", "bounce", self.bounce))


class archive_config:
    def __init__(self, aopts, listdir):
        self.incoming = aopts.incoming
        self.plain = aopts.plain
        self.mdir = aopts.use_maildir
        if self.mdir:
            self.m_encr = os.path.join(listdir, "archive_encr/")
            self.m_admin = os.path.join(listdir, "archive_admin/")
            self.m_list = os.path.join(listdir, "archive_list/")
        else:
            self.m_encr = os.path.join(listdir, "archive_encr.mbox")
            self.m_admin = os.path.join(listdir, "archive_admin.mbox")
            self.m_list = os.path.join(listdir, "archive_list.mbox")

    def show(self, indent):
        print("%*s%-40s: %s" % (indent, "", "use_maildir", self.mdir))
        if self.incoming:
            print("%*s%-40s: %s" % (indent, "", "incoming", self.m_encr))
        if self.plain:
            print("%*s%-40s: %s" % (indent, "", "plain_admin", self.m_admin))
            print("%*s%-40s: %s" % (indent, "", "plain_list", self.m_list))


smime_defaults = {
    "enabled": True,
    "verify": True,
    "sign": True,
}


class smime_config:
    def __init__(self, listdir, cfgdict):
        set_defaults(self, smime_defaults, cfgdict)
        self.global_certs = ".certs"
        self.ca_certs = os.path.join(self.global_certs, "cacert.pem")
        self.list_certs = os.path.normpath(os.path.join(listdir, ".certs"))

    def show(self, indent):
        print("%*sS/MIME:" % (indent, ""))
        indent += 2
        show_attrs(self, smime_defaults, indent)
        print("%*s%-40s: %s" % (indent, "", "global_certs", self.global_certs))
        print("%*s%-40s: %s" % (indent, "", "ca_certs", self.ca_certs))
        print("%*s%-40s: %s" % (indent, "", "list_certs", self.list_certs))


openpgp_defaults = {
    "sign": True,
}


class openpgp_config:
    def __init__(self, listdir, cfgdict):
        check_legacy_remail_keys(cfgdict, "openpgp block")
        set_defaults(self, openpgp_defaults, cfgdict)
        # Public OpenPGP keys (subscribers and the list's own pubkey).
        # Lives in the per-list config directory, which is normally a
        # git checkout shared with the list admin team.
        self.keydir = os.path.normpath(os.path.join(listdir, ".pgpkeys"))
        # Private OpenPGP keys (one .asc per list, bearing secret
        # material). Lives at the base config directory so secret keys
        # stay out of any per-list git checkout.
        self.private_keydir = ".pgpkeys"

    def show(self, indent):
        print("%*sOpenPGP:" % (indent, ""))
        indent += 2
        show_attrs(self, openpgp_defaults, indent)
        print("%*s%-40s: %s" % (indent, "", "keydir", self.keydir))
        print("%*s%-40s: %s" % (indent, "", "private_keydir", self.private_keydir))


class tracking_config:
    def __init__(self, listdir):
        self.tracking_file = os.path.join(listdir, "tracking.yaml")

    def show(self, indent):
        print("%*s%-40s: %s" % (indent, "", "tracking_file", self.tracking_file))


class template_config:
    def __init__(self, listdir):
        self.welcome = os.path.join(listdir, "template_welcome")
        self.admin = os.path.join(listdir, "template_admin")

    def show(self, indent):
        print("%*stemplates:" % (indent, ""))
        indent += 2
        print("%*s%-40s: %s" % (indent, "", "welcome", self.welcome))
        print("%*s%-40s: %s" % (indent, "", "admin", self.admin))


archive_defaults = {
    "incoming": True,
    "plain": True,
    "use_maildir": False,
}


class archive_options:
    def __init__(self, cfgdict):
        set_defaults(self, archive_defaults, cfgdict)


list_defaults = {
    "enabled": False,
    "moderated": False,
    "attach_sender_info": False,
}


class list_config:
    def __init__(self, name, cfgdict, maincfgdict=None):
        if maincfgdict is None:
            maincfgdict = {}

        base = "base.lists.%s" % name
        self.base = base
        self.name = name
        check_legacy_remail_keys(cfgdict, base)
        set_defaults(self, list_defaults, cfgdict)

        self.listdir = os.path.join("lists", name)
        self.listcfg = os.path.join(self.listdir, "list.yaml")
        self.tracking = tracking_config(self.listdir)
        self.templates = template_config(self.listdir)
        aopts = archive_options(cfgdict.get("archive", {}))
        self.archives = archive_config(aopts, self.listdir)

        acc = get_mandatory("listaccount", cfgdict, base)
        self.listaccount = list_account_config(acc, base + ".listaccount")

        self.listaddrs = listaddrs(self.listaccount.addr)
        listid = cfgdict.get("listid", self.listaccount.addr.replace("@", "."))
        self.listheaders = build_listheaders(self.listaccount.addr, listid)

        self.smime = smime_config(self.listdir, maincfgdict.get("smime"))
        self.openpgp = openpgp_config(self.listdir, maincfgdict.get("openpgp"))

        self.admins = accounts_config(get_mandatory("admins", cfgdict, base), base)
        self.subscribers = accounts_config({}, base)

    def config_subscribers(self, cfgdict):
        self.subscribers = accounts_config(cfgdict, self.base)

    def show(self, indent, warnings=()):
        print("%*s%s" % (indent, "", self.name))
        indent += 2
        show_attrs(self, list_defaults, indent)
        print("%*s%-40s: %s" % (indent, "", "listdir", self.listdir))
        print("%*s%-40s: %s" % (indent, "", "listcfg", self.listcfg))
        self.tracking.show(indent)
        print("%*sarchive:" % (indent, ""))
        self.archives.show(indent + 2)
        self.smime.show(indent)
        self.openpgp.show(indent)
        print("%*slistaccount:" % (indent, ""))
        self.listaccount.show(indent + 2, all=False)
        # Right under the list key's fingerprint, which they are about
        for txt in warnings:
            print("%*s%-40s: %s" % (indent + 4, "", "warning", txt))
        self.listaddrs.show(indent)
        print("%*slistheaders:" % (indent, ""))
        for h, v in self.listheaders.items():
            print("%*s%-40s: %s" % (indent + 2, "", h, v))

        print("%*sadmins:" % (indent, ""))
        self.admins.show(indent + 2)
        print("%*ssubscribers:" % (indent, ""))
        self.subscribers.show(indent + 2)


main_defaults = {
    "enabled": False,
    "use_smtp": False,
}


class main_config:
    def __init__(self, cfgdict):
        check_legacy_remail_keys(cfgdict, "main config")
        set_defaults(self, main_defaults, cfgdict)
        self.maildir = "maildir"
        self.mailfrozen = "maildir.frozen"
        self.lockfile = "lock"

        self.smime = smime_config(".", cfgdict.get("smime"))
        self.openpgp = openpgp_config(".", cfgdict.get("openpgp"))

        # Configure the lists
        self.lists = []
        for name, lcfg in cfgdict.get("lists", {}).items():
            self.lists.append(list_config(name, lcfg, cfgdict))

    def show(self, list_warnings):
        show_attrs(self, main_defaults, 2)
        print("  %-40s: %s" % ("maildir", self.maildir))
        self.smime.show(4)
        self.openpgp.show(4)
        print("  lists:")
        for ml in self.lists:
            ml.show(4, list_warnings.get(ml.name, ()))
