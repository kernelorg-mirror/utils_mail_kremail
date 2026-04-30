#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright Konstantin Ryabitsev <konstantin@linuxfoundation.org>
#
# OpenPGP mail encryption/decryption using pysequoia

import os

from pysequoia import ArmorKind, Cert, armor, decrypt, encrypt

from kremail.mail import (
    get_raw_email_addr,
    msg_from_string,
    msg_get_payload_as_string,
    msg_set_header,
    msg_set_openpgp_payload,
    msg_set_payload,
)


class KremailOpenPGPException(Exception):
    pass


class KremailOpenPGPKeyException(Exception):
    pass


class openpgp_sender_info:
    def __init__(self, cert, sigs):
        self.cert = cert
        self.sigs = sigs

    def get_info(self):
        info = ""
        if self.cert:
            info += "Fingerprint:  %s\n" % self.cert.fingerprint
            for uid in self.cert.user_ids:
                info += "User ID:      %s\n" % uid

        if info == "":
            info = "No further information available\n"
        return "OpenPGP\n" + info

    def get_file(self):
        if self.cert:
            try:
                for uid in self.cert.user_ids:
                    email = get_raw_email_addr(str(uid))
                    if email:
                        fname = email + ".asc"
                        key = armor(bytes(self.cert), ArmorKind.PublicKey)
                        return fname, key, "plain", "text"
            except Exception:
                pass
        return None, None, None, None


def _load_certs_from_dir(keydir):
    """Load all certificates from .asc files in a directory.

    A single .asc file may contain more than one armored block, and an
    operator may concatenate a transferable secret key with the matching
    public key in the same file. Cert.split_file then returns two Cert
    objects sharing the same fingerprint -- one with secret keys and one
    without. Prefer the secret-bearing copy so that ordering inside the
    .asc file does not silently disable the account at runtime.
    """
    certs: dict[str, Cert] = {}
    if not os.path.isdir(keydir):
        return certs
    for fname in os.listdir(keydir):
        if not fname.endswith(".asc"):
            continue
        path = os.path.join(keydir, fname)
        try:
            for cert in Cert.split_file(path):
                existing = certs.get(cert.fingerprint)
                if existing is not None and existing.has_secret_keys:
                    continue
                certs[cert.fingerprint] = cert
        except Exception:
            continue
    return certs


class openpgp_crypt:
    def __init__(self, cfg, account, checkkey=True):
        self.config = cfg
        self.account = account
        # Public certs come from the per-list keydir (in the list's git
        # checkout); secret-bearing certs come from private_keydir at the
        # base config dir. Loading public first and then private means
        # the secret-bearing copy of the list's own cert wins over the
        # public-only copy that may also live in the per-list dir.
        self.certs = _load_certs_from_dir(self.config.keydir)
        self.certs.update(_load_certs_from_dir(self.config.private_keydir))

        if not checkkey:
            return

        self._check_key(self.certs, self.account)
        # Verify that the private key is there as well
        self._check_key(self.certs, self.account, private=True)

    def _check_key_addr(self, cert, addr, strict=True):
        maddr = "<%s>" % addr
        maddr = maddr.lower()
        for uid in cert.user_ids:
            uid_str = str(uid).lower()
            if "<" in uid_str:
                if maddr in uid_str:
                    return
            elif uid_str == addr.lower():
                return

        uids = " ".join(str(u) for u in cert.user_ids)
        txt = "Account address/alias %s" % addr
        txt += " not in OpenPGP key %s\nuids:  %s" % (cert.fingerprint, uids)
        if strict:
            raise KremailOpenPGPKeyException(txt)
        txt += "\n  strict_uid is off, continuing anyway"
        print(txt)

    def _check_key_expiry(self, cert, addr):
        exp = cert.expiration
        if not exp:
            return
        import datetime

        now = datetime.datetime.now(datetime.timezone.utc)
        if now < exp:
            return

        txt = "Account %s" % addr
        txt += " OpenPGP key %s expired" % cert.fingerprint
        raise KremailOpenPGPKeyException(txt)

    def _check_key(self, certs, account, private=False):
        cert = certs.get(account.fingerprint)
        if not cert:
            if private:
                txt = "No private key found for %s" % account.addr
            else:
                txt = "No public key found for %s" % account.addr
            raise KremailOpenPGPKeyException(txt)

        if private and not cert.has_secret_keys:
            txt = "No private key found for %s" % account.addr
            raise KremailOpenPGPKeyException(txt)

        # Validate that it's the right one
        self._check_key_addr(cert, account.addr, account.strict_uid)
        for alias in account.aliases:
            self._check_key_addr(cert, alias, account.strict_uid)
        self._check_key_expiry(cert, account.addr)

    def check_key(self, account):
        cert = self.certs.get(account.fingerprint)
        if not cert:
            txt = "No public key found for %s" % account.addr
            raise KremailOpenPGPKeyException(txt)
        self._check_key_addr(cert, account.addr, account.strict_uid)
        for alias in account.aliases:
            self._check_key_addr(cert, alias, account.strict_uid)
        self._check_key_expiry(cert, account.addr)

    def _get_signer(self):
        if not self.config.sign:
            return None
        cert = self.certs.get(self.account.fingerprint)
        if cert and cert.secrets:
            return cert.secrets.signer()
        return None

    def _do_encrypt(self, payload, recipient_cert):
        """Encrypt a payload blob for a single recipient cert."""
        if isinstance(payload, str):
            payload = payload.encode()

        signer = self._get_signer()
        enc = encrypt(payload, recipients=[recipient_cert], signer=signer, armor=True)
        return enc.decode() if isinstance(enc, bytes) else str(enc)

    def _set_sender_info(self, sinfo, decrypted):
        """Fill sinfo.info from a successful decryption result."""
        sigs = decrypted.valid_sigs
        cert = None
        if sigs:
            # Try to find the signer cert among the loaded certs
            for sig in sigs:
                fpr = sig.issuer_fpr
                if fpr and fpr in self.certs:
                    cert = self.certs[fpr]
                    break
        sinfo.info = openpgp_sender_info(cert, sigs)

    def _do_decrypt(self, data):
        """Decrypt a ciphertext blob using the account's secret key."""
        account_cert = self.certs.get(self.account.fingerprint)
        if not account_cert or not account_cert.secrets:
            raise KremailOpenPGPException("No private key available for decryption")

        if isinstance(data, str):
            data = data.encode()

        return decrypt(data, decryptor=account_cert.secrets.decryptor())

    def _decrypt_plain(self, msg, sinfo):
        """
        Try to decrypt inline plain/text

        If decryption fails with no PGP data, treat the message as
        unencrypted plain text.
        """
        pl = msg.get_payload(decode=True)
        try:
            decrypted = self._do_decrypt(pl)
            plaintext = decrypted.bytes
            if plaintext:
                msg_set_payload(msg, msg_from_string(plaintext.decode()))
                self._set_sender_info(sinfo, decrypted)
                if decrypted.valid_sigs:
                    sig = decrypted.valid_sigs[0]
                    uid = sig.signers_user_id
                    if uid:
                        msg_set_header(msg, "Signature-Id", uid)
        except Exception as ex:
            # Check for an empty return path which is a good indicator
            # for a mail server message.
            txt = str(ex)
            if (
                "no data" in txt.lower()
                or "not a pgp" in txt.lower()
                or "unexpected eof" in txt.lower()
            ):
                pass
            else:
                rp = msg.get("Return-path")
                if rp and rp != "<>":
                    raise KremailOpenPGPException("Decryption failed: %s" % ex) from ex
        return msg

    def _decrypt_enveloped(self, msg, sinfo):
        """
        Try to decrypt a PGP/MIME multipart/encrypted message.
        """
        contents = msg.get_payload()
        proto = msg.get_param("protocol")
        if proto != "application/pgp-encrypted":
            raise KremailOpenPGPException("PGP wrong protocol %s" % proto)
        if len(contents) != 2:
            raise KremailOpenPGPException("PGP content length %d" % len(contents))
        ct = contents[0].get_content_type()
        if ct != "application/pgp-encrypted":
            raise KremailOpenPGPException("PGP wrong app type %s" % ct)
        ct = contents[1].get_content_type()
        if ct != "application/octet-stream":
            raise KremailOpenPGPException("PGP wrong app type %s" % ct)

        data = contents[1].get_payload(decode=True)
        decrypted = self._do_decrypt(data)
        plaintext = decrypted.bytes
        if not plaintext:
            raise KremailOpenPGPException("Decryption returned no data")

        self._set_sender_info(sinfo, decrypted)
        if decrypted.valid_sigs:
            sig = decrypted.valid_sigs[0]
            uid = sig.signers_user_id
            if uid:
                msg_set_header(msg, "Signature-Id", uid)

        pl = msg_from_string(plaintext.decode())
        msg_set_payload(msg, pl)
        return msg

    def decrypt(self, msg, sinfo):
        """
        Decrypt an incoming message. Returns the decrypted message, or
        the passthrough original if it wasn't actually encrypted.
        """
        msgout = msg_from_string(msg.as_string())
        ct = msg.get_content_type()

        if ct == "text/plain":
            return self._decrypt_plain(msgout, sinfo)

        elif ct == "multipart/encrypted":
            return self._decrypt_enveloped(msgout, sinfo)

        # There might be inline PGP with no mentioning in the content type
        if not msg.is_multipart():
            return msgout

        payloads = msgout.get_payload()
        payldecr = []
        for pl in payloads:
            pl = self.decrypt(pl, sinfo)
            payldecr.append(pl)
        msgout.set_payload(payldecr)
        return msgout

    def encrypt(self, msg, account):
        """
        Encrypt a message for a recipient.
        """
        recipient_cert = self.certs.get(account.fingerprint)
        if not recipient_cert:
            raise KremailOpenPGPException("No key found for %s" % account.addr)

        payload = msg.get_payload()

        # Use inline OpenPGP if requested by the account and possible.
        isplain = msg.get_content_type() == "text/plain"
        if account.openpgp_plain and isinstance(payload, str) and isplain:
            encpl = self._do_encrypt(payload, recipient_cert)
            msg_set_payload(msg, msg_from_string(encpl))
            return msg

        # Otherwise wrap as PGP/MIME (multipart/encrypted).
        payload = msg_get_payload_as_string(msg)
        encpl = self._do_encrypt(payload, recipient_cert)
        msg_set_openpgp_payload(msg, encpl, account.addr)
        return msg
