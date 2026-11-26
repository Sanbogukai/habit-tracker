from datetime import UTC, datetime

import pyotp

from app.security import hash_recovery_code, mask_email, new_recovery_codes, totp_step

NOW = datetime(2026, 11, 26, 12, 0, 0)
SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"


def code_at(seconds_from_now: int) -> str:
    return pyotp.TOTP(SECRET).at(int(NOW.replace(tzinfo=UTC).timestamp()) + seconds_from_now)


def test_current_and_neighbouring_codes_match():
    assert totp_step(SECRET, code_at(0), NOW, 0) is not None
    assert totp_step(SECRET, code_at(-30), NOW, 0) is not None
    assert totp_step(SECRET, code_at(30), NOW, 0) is not None


def test_old_codes_do_not_match():
    assert totp_step(SECRET, code_at(-90), NOW, 0) is None


def test_used_step_is_refused():
    step = totp_step(SECRET, code_at(0), NOW, 0)
    assert totp_step(SECRET, code_at(0), NOW, step) is None


def test_spaces_are_ignored_and_junk_refused():
    code = code_at(0)
    assert totp_step(SECRET, f"{code[:3]} {code[3:]}", NOW, 0) is not None
    assert totp_step(SECRET, "12345", NOW, 0) is None
    assert totp_step(SECRET, "abcdef", NOW, 0) is None


def test_recovery_codes_are_ten_and_distinct():
    codes = new_recovery_codes()
    assert len(set(codes)) == 10
    assert all(len(code) == 11 and code[5] == "-" for code in codes)


def test_recovery_code_hash_ignores_case_spaces_and_dash():
    assert hash_recovery_code("abcde-fghjk") == hash_recovery_code(" ABCDE FGHJK ")


def test_mask_email():
    assert mask_email("ann@example.com") == "a•••@example.com"
