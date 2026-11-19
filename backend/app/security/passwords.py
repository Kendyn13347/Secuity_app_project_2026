"""Password hashing (argon2id) and password rules."""
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_hasher = PasswordHasher()  # argon2id with library-recommended parameters

MIN_LENGTH = 12
MAX_LENGTH = 128

# Small built-in deny-list. A production system would check a breached-password
# list (e.g. the Have I Been Pwned k-anonymity API).
_COMMON = {
    "password", "password1", "password123", "123456789012", "qwertyuiop", "letmein",
    "iloveyou", "welcome", "admin", "changeme", "passw0rd", "qwerty123456",
    "password1234", "123456789", "1234567890", "abc123456789", "studentpassword",
}

# Used to keep login timing the same whether or not an email exists.
_DUMMY_HASH = _hasher.hash("timing-equaliser-not-a-real-password")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)


def burn_time(password: str) -> None:
    verify_password(_DUMMY_HASH, password)


def password_problems(password: str, email: str | None = None) -> list[str]:
    """Return a list of rule violations (empty list = OK).

    Rules follow NIST SP 800-63B: length matters most, block common passwords,
    no forced symbol soup, allow spaces/passphrases.
    """
    problems = []
    if len(password) < MIN_LENGTH:
        problems.append(f"Password must be at least {MIN_LENGTH} characters.")
    if len(password) > MAX_LENGTH:
        problems.append(f"Password must be at most {MAX_LENGTH} characters.")
    lowered = password.lower()
    if lowered in _COMMON or len(set(password)) < 4:
        problems.append("Password is too common or too simple.")
    if email:
        local = email.split("@")[0].lower()
        if len(local) >= 4 and local in lowered:
            problems.append("Password must not contain your email name.")
    return problems
