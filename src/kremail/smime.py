#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright Thomas Gleixner <tglx@linutronix.de>
#
# S/MIME decrypt/encrypt functionality

import os
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs7

from kremail.mail import (
    get_raw_email_addr,
    msg_from_bytes,
    msg_from_string,
    msg_get_payload_as_string,
    msg_set_header,
    msg_set_payload,
)


class KremailSmimeException(Exception):
    pass

class smime_sender_info:
    def __init__(self, cert):
        if cert:
            self.subject = cert.subject.rfc4514_string()
            self.pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        else:
            self.subject = None
            self.pem = None

    def get_info(self):
        if self.subject:
            info = '%s\n' % self.subject
        else:
            info = 'No further information available\n'
        return 'S/MIME\n' + info

    def get_file(self):
        if self.pem:
            # Extract email from subject for filename
            fname = self.subject
            for attr in ('emailAddress=', 'E='):
                if attr in fname:
                    fname = fname.split(attr)[-1].split(',')[0].strip()
                    break
            fname += '.crt'
            return fname, self.pem, 'application', 'octet-stream'
        return None, None, None, None

def _load_cert(path):
    '''Load an X.509 certificate from a PEM file'''
    with open(path, 'rb') as f:
        return x509.load_pem_x509_certificate(f.read())

def _load_private_key(path):
    '''Load a private key from a PEM file'''
    with open(path, 'rb') as f:
        return serialization.load_pem_private_key(f.read(), password=None)

def _get_email_from_cert(cert):
    '''Extract emailAddress from certificate subject'''
    for attr in cert.subject:
        if attr.oid == x509.oid.NameOID.EMAIL_ADDRESS:
            return attr.value
    return None

class smime_crypt:
    def __init__(self, smime_cfg, account, checkkey=True):
        self.config = smime_cfg
        self.account = account

        if not checkkey:
            return

        # Make it explode right away if the account key is missing, broken ...
        try:
            self._load_account_key()
        except Exception as ex:
            txt = 'key or crt of %s not loadable. %s' % (self.account.addr, ex)
            raise KremailSmimeException(txt) from ex

    def check_cert(self, account):
        addr = account.addr
        crt_path = os.path.join(self.config.list_certs, addr + '.crt')
        try:
            cert = _load_cert(crt_path)
            subj = cert.subject.rfc4514_string()
            nbef = cert.not_valid_before_utc
            naft = cert.not_valid_after_utc
        except Exception as ex:
            txt = 'Account %s. ' % account.addr
            txt += 'S/MIME cert %s not loadable' % crt_path
            raise KremailSmimeException(txt) from ex

        email_addr = _get_email_from_cert(cert)
        if not email_addr or email_addr != account.addr:
            txt = 'Account %s. ' % account.addr
            txt += 'S/MIME cert %s is not matching: %s' % (crt_path, subj)
            raise KremailSmimeException(txt)

        now = time.time()
        if now < nbef.timestamp():
            txt = 'Account %s. ' % account.addr
            txt += 'S/MIME cert %s not yet valid: %s' % (crt_path, nbef)
            raise KremailSmimeException(txt)

        if now >= naft.timestamp():
            txt = 'Account %s. ' % account.addr
            txt += 'S/MIME cert %s expired: %s' % (crt_path, naft)
            raise KremailSmimeException(txt)

    def _load_account_key(self):
        addr = self.account.addr
        key_path = os.path.join(self.config.global_certs, addr + '.key')
        crt_path = os.path.join(self.config.list_certs, addr + '.crt')
        self._private_key = _load_private_key(key_path)
        self._certificate = _load_cert(crt_path)

    def smime_is_multipart_signed(self, msg):
        '''
        Check whether the message is signed and must be verified and decoded
        '''
        ct = msg.get_content_type()
        if ct == 'multipart/signed':
            proto = msg.get_param('protocol', '')
            if proto == 'application/x-pkcs7-signature':
                return True
            if proto == 'application/pkcs7-signature':
                return True
        return False

    def smime_must_verify(self, msg):
        '''
        Check whether the message is signed and must be verified and decoded
        '''
        ct = msg.get_content_type()
        if ct == 'application/x-pkcs7-mime' or ct == 'application/pkcs7-mime':
            if msg.get_param('smime-type', '') == 'signed-data':
                return True
        else:
            return self.smime_is_multipart_signed(msg)
        return False

    def _extract_certs(self, data):
        '''
        Try to extract certificates from PKCS7 data (PEM or DER).
        Returns a list of certs, or empty list on failure.
        '''
        try:
            return pkcs7.load_pem_pkcs7_certificates(data)
        except Exception:
            pass
        try:
            return pkcs7.load_der_pkcs7_certificates(data)
        except Exception:
            pass
        return []

    def smime_verify(self, msg, sinfo):
        '''
        Handle S/MIME signed message: extract signer cert and return
        the payload as email.message.

        Note: cryptographic signature verification is not currently
        performed. The signer certificate is extracted for sender
        identification purposes.
        '''
        mfrom = get_raw_email_addr(msg['From'])

        certs = []
        if self.smime_is_multipart_signed(msg):
            # For multipart/signed, the signature is in the second part
            payloads = msg.get_payload()
            if payloads and len(payloads) >= 2:
                sig_part = payloads[1]
                sig_data = sig_part.get_payload(decode=True)
                if sig_data:
                    certs = self._extract_certs(sig_data)

                sinfo.info = smime_sender_info(certs[0] if certs else None)
                msg_set_header(msg, 'Signature-Id', mfrom)
                return msg_from_bytes(payloads[0].as_bytes())
        else:
            # For application/pkcs7-mime signed-data, the whole payload
            # is the PKCS7 structure
            payload = msg.get_payload(decode=True)
            if payload:
                certs = self._extract_certs(payload)

        sinfo.info = smime_sender_info(certs[0] if certs else None)
        msg_set_header(msg, 'Signature-Id', mfrom)
        return msg_from_bytes(msg.as_bytes())

    def smime_decrypt(self, msg, sinfo):
        '''
        Decrypt SMIME message and replace the payload of the original message
        '''
        self._load_account_key()
        msg_bytes = msg.as_bytes()
        plaintext = pkcs7.pkcs7_decrypt_smime(
            msg_bytes, self._certificate, self._private_key, []
        )
        msg_plain = msg_from_bytes(plaintext)

        # If the message is signed as well get the content
        if self.smime_must_verify(msg_plain):
            msg_set_payload(msg, msg_plain)
            msg_plain = self.smime_verify(msg, sinfo)

        msg_set_payload(msg, msg_plain)

    def do_decrypt(self, msg, sinfo):
        '''
        Try to handle received mail with S/MIME. Return the decoded mail or None
        '''
        if self.smime_is_multipart_signed(msg):
            payload = self.smime_verify(msg, sinfo)
            msg_set_payload(msg, payload)

        ct = msg.get_content_type()
        if ct == 'application/pkcs7-mime' or ct == 'application/x-pkcs7-mime':
            msgout = msg_from_string(msg.as_string())
            self.smime_decrypt(msgout, sinfo)
            return msgout

        elif self.smime_must_verify(msg):
            msgout = msg_from_string(msg.as_string())
            payload = self.smime_verify(msgout, sinfo)
            msg_set_payload(msgout, payload)
            return msgout

        return None

    def decrypt(self, msg, sinfo):
        try:
            envto = msg.get('To', None)
            msgid = msg.get('Message-Id', None)
            res = self.do_decrypt(msg, sinfo)
            # If the message was S/MIME encrypted but not signed
            # set an empty S/MIME sender info
            if res and not sinfo.info:
                sinfo.info = smime_sender_info(None)
            return res
        except Exception as ex:
            txt = 'Error when decrypting message '
            txt += '%s to %s: %s' % (msgid, envto, ex)
            raise KremailSmimeException(txt) from ex

    def smime_encrypt(self, msg, to):
        '''
        Encrypt a message for a recipient
        '''
        # Extract payload for encryption
        payload = msg_get_payload_as_string(msg).encode()

        # Sign the content if a signer is set
        if self.config.sign:
            self._load_account_key()
            signed = (
                pkcs7.PKCS7SignatureBuilder()
                .set_data(payload)
                .add_signer(self._certificate, self._private_key,
                            hashes.SHA256())
                .sign(serialization.Encoding.SMIME, [])
            )
            payload = signed

        # Load target cert to encrypt to.
        crt_path = os.path.join(self.config.list_certs, to + '.crt')
        recipient_cert = _load_cert(crt_path)

        # Build and encrypt the envelope
        builder = (
            pkcs7.PKCS7EnvelopeBuilder()
            .set_data(payload if isinstance(payload, bytes) else payload.encode())
            .add_recipient(recipient_cert)
        )
        encrypted = builder.encrypt(serialization.Encoding.SMIME, [])
        encmsg = msg_from_bytes(encrypted)

        # Get rid of the old style x-pkcs7 type
        ct = encmsg.get('Content-Type', '')
        if 'application/x-pkcs7-mime' in ct:
            ct = ct.replace('application/x-pkcs7-mime', 'application/pkcs7-mime')
            msg_set_header(encmsg, 'Content-Type', ct)

        msg_set_payload(msg, encmsg)

    def encrypt(self, msg, account):
        '''
        Encrypt a message for a recipient
        '''
        try:
            msgid = msg.get('Message-Id', None)
            self.smime_encrypt(msg, account.addr)
        except Exception as ex:
            txt = 'Error when encrypting message '
            txt += '%s to %s: %s' % (msgid, account.addr, ex)
            raise KremailSmimeException(txt) from ex
