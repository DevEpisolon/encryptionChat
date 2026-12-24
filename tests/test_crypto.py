import pytest

from crypto_utils import DecryptionError, decrypt, derive_key, encrypt


@pytest.fixture(scope="module")
def key():
    return derive_key("correct horse")


def test_round_trip(key):
    message = "Hello, Bob! 👋"
    assert decrypt(key, encrypt(key, message)) == message


def test_same_password_gives_same_256_bit_key(key):
    assert derive_key("correct horse") == key
    assert len(key) == 32


def test_wrong_password_fails(key):
    data = encrypt(key, "secret")
    with pytest.raises(DecryptionError):
        decrypt(derive_key("wrong password"), data)


@pytest.mark.parametrize("position", [0, 12, -1], ids=["nonce", "ciphertext", "tag"])
def test_tampered_message_fails(key, position):
    data = bytearray(encrypt(key, "pay Bob 10"))
    data[position] ^= 1  # flip a single bit
    with pytest.raises(DecryptionError):
        decrypt(key, bytes(data))


@pytest.mark.parametrize("data", [b"", b"short", b"x" * 20])
def test_too_short_message_fails(key, data):
    with pytest.raises(DecryptionError):
        decrypt(key, data)


def test_same_message_encrypts_differently_each_time(key):
    assert encrypt(key, "hi") != encrypt(key, "hi")
