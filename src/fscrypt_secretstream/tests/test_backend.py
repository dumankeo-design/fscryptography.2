"""Tests para el backend SecretStream."""

import pytest
from nacl.secret import SecretStream
from nacl.utils import random
from nacl.exceptions import CryptoError

from fscrypt_secretstream import SecretStreamBackend


@pytest.fixture
def key():
    return random(SecretStreamBackend.KEY_SIZE)


def test_roundtrip_single_segment(key):
    enc = SecretStreamBackend()
    header = enc.init_encrypt(key)
    ct = enc.encrypt_segment(b"hola mundo", final=True)

    dec = SecretStreamBackend()
    dec.init_decrypt(key, header)
    pt, is_final = dec.decrypt_segment(ct)

    assert pt == b"hola mundo"
    assert is_final is True


def test_roundtrip_multi_segment(key):
    enc = SecretStreamBackend()
    header = enc.init_encrypt(key)

    chunks = [b"part1", b"part2", b"part3-final"]
    cts = [enc.encrypt_segment(c, final=(i == len(chunks) - 1)) for i, c in enumerate(chunks)]

    dec = SecretStreamBackend()
    dec.init_decrypt(key, header)
    results = []
    for ct in cts:
        pt, is_final = dec.decrypt_segment(ct)
        results.append(pt)
        if is_final:
            break

    assert b"".join(results) == b"part1part2part3-final"


def test_wrong_key_fails(key):
    enc = SecretStreamBackend()
    header = enc.init_encrypt(key)
    ct = enc.encrypt_segment(b"secret", final=True)

    dec = SecretStreamBackend()
    dec.init_decrypt(random(32), header)
    with pytest.raises(CryptoError):
        dec.decrypt_segment(ct)


def test_ad_mismatch_fails(key):
    enc = SecretStreamBackend()
    header = enc.init_encrypt(key)
    ct = enc.encrypt_segment(b"data", ad=b"file1.txt", final=True)

    dec = SecretStreamBackend()
    dec.init_decrypt(key, header)
    with pytest.raises(CryptoError):
        dec.decrypt_segment(ct, ad=b"file2.txt")


def test_header_size(key):
    enc = SecretStreamBackend()
    header = enc.init_encrypt(key)
    assert len(header) == 24


def test_ciphertext_size(key):
    enc = SecretStreamBackend()
    enc.init_encrypt(key)
    ct = enc.encrypt_segment(b"12345", final=True)
    assert len(ct) == 5 + 17


def test_context_manager(key):
    with SecretStreamBackend() as enc:
        header = enc.init_encrypt(key)
        enc.encrypt_segment(b"ctx", final=True)
    assert enc._stream is None   
