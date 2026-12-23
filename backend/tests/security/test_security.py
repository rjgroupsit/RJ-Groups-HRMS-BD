from app.core.security import (
    create_access_token,
    decode_access_token,
    generate_refresh_token,
    hash_password,
    hash_refresh_token,
    verify_password,
)


def test_password_hashing():
    password = "Test@123"
    hashed_password = hash_password(password)

    assert hashed_password != password
    assert hashed_password.startswith("$argon2")
    assert verify_password(password, hashed_password) is True
    assert verify_password("Wrong@123", hashed_password) is False


def test_access_token_roundtrip():
    token = create_access_token({"sub": "42"})
    payload = decode_access_token(token)

    assert payload is not None
    assert payload["sub"] == "42"
    assert payload["type"] == "access"
    assert decode_access_token("invalid.jwt.token") is None


def test_refresh_token_generation_and_hashing():
    raw_token = generate_refresh_token()
    token_hash = hash_refresh_token(raw_token)

    assert raw_token != token_hash
    assert len(token_hash) == 64
    assert hash_refresh_token(raw_token) == token_hash
