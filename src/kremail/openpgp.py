#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright Konstantin Ryabitsev <konstantin@linuxfoundation.org>
#
# OpenPGP mail encryption/decryption using pysequoia

import os

from pysequoia import ArmorKind, Cert, armor, decrypt, encrypt
from pysequoia import packet as pgp_packet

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


class KremailOpenPGPLibrePGPException(KremailOpenPGPException):
    """The sender used LibrePGP's OCB packet, which sequoia can't decrypt."""

    pass


def _uses_librepgp_ocb(data):
    """Check whether @data carries an OCB Encrypted Data packet (tag 20).

    Only LibrePGP (GnuPG) emits this packet. RFC 9580 uses SEIPDv2 for
    AEAD instead, so sequoia rejects tag 20. Checking the packet is
    more reliable than matching sequoia's error text.
    """
    try:
        pile = pgp_packet.PacketPile.from_bytes(data)
    except RuntimeError:
        return False
    return any(p.tag == pgp_packet.Tag.AED for p in pile)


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


def _all_user_ids(cert):
    """Return every UID string physically present on the cert.

    cert.user_ids is filtered by sequoia's StandardPolicy: a UID whose
    only binding signature uses a hash algorithm sequoia considers
    weak (notably SHA-1, which dominates self-signatures from the
    pre-2018 GnuPG era) is invisible at the high-level API even when
    the UID packet is right there in the cert.

    For kremail's address-matching check that filtering is too strict.
    The trust anchor for a subscriber's cert is the configured
    fingerprint, not the UID-binding signature, and matching the
    operator-declared subscriber address against the cert's UID list
    is purely a typo/mis-config guard. So we expose every UID, valid
    binding or not, by reparsing the cert at the packet level.

    Returns a list of UID strings. If the cert can't be re-parsed for
    any reason, returns an empty list -- the caller will fall back to
    its existing failure message instead of crashing.
    """
    try:
        pile = pgp_packet.PacketPile.from_bytes(bytes(cert))
    except Exception:
        return []
    return [
        p.user_id
        for p in pile
        if p.tag == pgp_packet.Tag.UserID and p.user_id is not None
    ]


# Signature subpacket type and the LibrePGP feature bit that makes
# GnuPG 2.4 encrypt with OCB. RFC 9580 reserves 0x02 and uses 0x08
# (SEIPDv2) instead, which GnuPG 2.4 ignores.
_SUBPACKET_FEATURES = 30
_FEATURE_LIBREPGP_AEAD = 0x02

_CERTIFICATION_TYPES = (
    pgp_packet.SignatureType.GenericCertification,
    pgp_packet.SignatureType.PersonaCertification,
    pgp_packet.SignatureType.CasualCertification,
    pgp_packet.SignatureType.PositiveCertification,
)


def _v4_hashed_subpackets(body):
    """Yield (type, data) for each hashed subpacket of a v4 signature.

    pysequoia has no accessor for the features subpacket, so parse the
    raw body (RFC 4880, section 5.2.3). Other versions yield nothing:
    GnuPG 2.4 can't use v6 keys, and LibrePGP v5 keys are rare.
    """
    # Version, signature type, key algorithm, hash algorithm, then the
    # two-octet length of the hashed subpacket area.
    if len(body) < 6 or body[0] != 4:
        return
    pos = 6
    end = min(pos + int.from_bytes(body[4:6], "big"), len(body))
    while pos < end:
        first = body[pos]
        if first < 192:
            length, pos = first, pos + 1
        elif first < 255:
            length, pos = ((first - 192) << 8) + body[pos + 1] + 192, pos + 2
        else:
            length, pos = int.from_bytes(body[pos + 1 : pos + 5], "big"), pos + 5
        if length == 0:
            return
        # The high bit only marks the subpacket as critical.
        yield body[pos] & 0x7F, body[pos + 1 : pos + length]
        pos += length


def _is_pref_self_sig(sig, fpr, on_uid):
    """Check whether GnuPG reads key preferences from @sig.

    These are the primary key's own certifications of a user ID, and its
    direct key signatures before the first user ID.
    """
    if (sig.issuer_fingerprint or "").lower() != fpr:
        return False
    if on_uid:
        return sig.signature_type in _CERTIFICATION_TYPES
    return sig.signature_type == pgp_packet.SignatureType.DirectKey


def _advertises_aead(cert):
    """Check whether GnuPG 2.4 would encrypt to @cert with OCB.

    GnuPG uses the newest self-signature of each user ID, so only those
    count, plus the newest direct key signature. Older ones may still
    have the AEAD bit after the admin fixed the key.
    """
    fpr = cert.fingerprint.lower()
    # Key: "direct" or the user ID the signatures belong to; None after
    # the first subkey, whose binding signatures carry no preferences.
    newest: dict[str, pgp_packet.Packet] = {}
    group: str | None = "direct"
    for p in pgp_packet.PacketPile.from_bytes(bytes(cert)):
        if p.tag == pgp_packet.Tag.UserID:
            group = "uid:%s" % p.user_id
            continue
        if p.tag in (pgp_packet.Tag.PublicSubkey, pgp_packet.Tag.SecretSubkey):
            group = None
            continue
        if p.tag != pgp_packet.Tag.Signature or group is None:
            continue
        if not _is_pref_self_sig(p, fpr, on_uid=group != "direct"):
            continue
        if group not in newest or p.signature_created > newest[group].signature_created:
            newest[group] = p

    for sig in newest.values():
        for sptype, data in _v4_hashed_subpackets(sig.body):
            if (
                sptype == _SUBPACKET_FEATURES
                and data
                and data[0] & _FEATURE_LIBREPGP_AEAD
            ):
                return True
    return False


def _policy_user_ids(cert):
    """Return the policy-valid UID strings on the cert.

    When the primary key itself has no policy-valid binding signature
    (every self-signature SHA-1), Cert.user_ids raises RuntimeError
    rather than returning an empty list. Such a cert has no
    policy-valid UIDs, so return [] and let the packet-level fallback
    (_all_user_ids) match the address.
    """
    try:
        return [str(u) for u in cert.user_ids]
    except RuntimeError:
        return []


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

    def list_key_warnings(self):
        """Return warnings about the list's own key.

        These problems don't stop the list, because it still works for
        most senders. So they are returned instead of printed: the caller
        shows them where they belong, for example in the list's block of
        the kremail-chkcfg output.
        """
        cert = self.certs.get(self.account.fingerprint) if self.account else None
        if cert is None or not _advertises_aead(cert):
            return []
        return [
            "OpenPGP list key %s advertises AEAD. GnuPG 2.4 then encrypts "
            "mail to the list with LibrePGP's OCB format, which kremail "
            "can't decrypt. Remove AEAD from the key preferences, see "
            '"Mails encrypted with GnuPG\'s OCB format" in the kremail '
            "documentation." % cert.fingerprint
        ]

    def _check_key_addr(self, cert, addr, strict=True):
        maddr = "<%s>" % addr
        maddr = maddr.lower()

        def _addr_matches(uid_str):
            uid_low = uid_str.lower()
            if "<" in uid_low:
                return maddr in uid_low
            return uid_low == addr.lower()

        strong_uids = _policy_user_ids(cert)
        for uid in strong_uids:
            if _addr_matches(uid):
                return

        # The address wasn't found in the policy-validated UID list, but
        # the cert may carry additional UID packets whose binding
        # signatures sequoia rejects (typically SHA-1 self-signatures on
        # legacy GnuPG keys). Fall back to the raw packet view: matching
        # there is enough for a configuration sanity check, since the
        # actual trust anchor is the configured fingerprint.
        legacy_uids = [uid for uid in _all_user_ids(cert) if uid not in strong_uids]
        for uid_str in legacy_uids:
            if _addr_matches(uid_str):
                print(
                    "OpenPGP key %s: address %s matched only via a UID with "
                    "a weak binding signature (typically SHA-1). Ask the "
                    "keyholder to rebind their UIDs with a modern hash."
                    % (cert.fingerprint, addr)
                )
                return

        uids = " ".join(strong_uids)
        if legacy_uids:
            uids += "  (plus weakly-bound: %s)" % " ".join(legacy_uids)
        txt = "Account address/alias %s" % addr
        txt += " not in OpenPGP key %s\nuids:  %s" % (cert.fingerprint, uids)
        if strict:
            raise KremailOpenPGPKeyException(txt)
        txt += "\n  strict_uid is off, continuing anyway"
        print(txt)

    def _check_key_expiry(self, cert, addr):
        try:
            exp = cert.expiration
        except RuntimeError:
            # Same SHA-1-only primary binding as in _policy_user_ids:
            # expiry can't be evaluated under StandardPolicy, and the
            # encryption probe reports this cert with a rebind hint.
            return
        if not exp:
            return
        import datetime

        now = datetime.datetime.now(datetime.timezone.utc)
        if now < exp:
            return

        txt = "Account %s" % addr
        txt += " OpenPGP key %s expired" % cert.fingerprint
        raise KremailOpenPGPKeyException(txt)

    def _check_key_encryption(self, cert, addr):
        """Probe whether sequoia can pick a policy-valid encryption subkey.

        pysequoia.encrypt() applies StandardPolicy internally when
        selecting which subkey to encrypt to. A cert whose only
        encryption-capable subkey has a binding signature using a
        weak hash (typically SHA-1, common for pre-2018 GnuPG keys
        that have never had their subkeys rebound) silently fails
        that policy, and encrypt() raises "No suitable encryption
        subkey" at delivery time -- inside the per-recipient loop in
        maillist, far from any operator-visible context.

        Probe with a tiny payload at config-check time so the failure
        surfaces with a clear, actionable message instead.
        """
        try:
            encrypt(b"", recipients=[cert], armor=False)
        except RuntimeError as ex:
            if "No suitable encryption subkey" not in str(ex):
                raise
            txt = (
                "Account address/alias %s OpenPGP key %s has no "
                "encryption-capable subkey with a policy-valid binding "
                "signature (typically because the binding signature uses "
                "SHA-1). Ask the keyholder to rebind their encryption "
                "subkey with a modern hash."
            ) % (addr, cert.fingerprint)
            raise KremailOpenPGPKeyException(txt) from ex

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
        # Encryption probe runs once per cert; the public-path call is
        # sufficient (the same cert is used regardless of private=).
        if not private:
            self._check_key_encryption(cert, account.addr)

    def check_key(self, account):
        cert = self.certs.get(account.fingerprint)
        if not cert:
            txt = "No public key found for %s" % account.addr
            raise KremailOpenPGPKeyException(txt)
        self._check_key_addr(cert, account.addr, account.strict_uid)
        for alias in account.aliases:
            self._check_key_addr(cert, alias, account.strict_uid)
        self._check_key_expiry(cert, account.addr)
        self._check_key_encryption(cert, account.addr)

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
        try:
            enc = encrypt(
                payload, recipients=[recipient_cert], signer=signer, armor=True
            )
        except RuntimeError as ex:
            # Typically a recipient cert with no policy-valid encryption
            # subkey. maillist only catches our exception types, so a
            # bare RuntimeError would abort delivery to every subscriber
            # after this one instead of freezing just this account.
            raise KremailOpenPGPException("Encryption failed: %s" % ex) from ex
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

        try:
            return decrypt(data, decryptor=account_cert.secrets.decryptor())
        except Exception as ex:
            # Only parse the packets after a failure: it costs time and
            # the result only matters for the error report.
            if _uses_librepgp_ocb(data):
                raise KremailOpenPGPLibrePGPException(
                    "Message uses the LibrePGP OCB format. Check that the "
                    "list key does not advertise AEAD"
                ) from ex
            raise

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
        except KremailOpenPGPLibrePGPException:
            raise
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
