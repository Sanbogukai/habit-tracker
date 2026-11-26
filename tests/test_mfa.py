from .helpers import (PASSWORD, csrf_from, last_link, login, register, submit_code, totp,
                      turn_on_mfa)


def sign_out(client):
    client.post("/logout", data={"csrf": csrf_from(client, "/")})


def test_turning_on_needs_the_password(client):
    register(client)
    token = csrf_from(client, "/settings")
    res = client.post("/settings/mfa/start", data={"csrf": token, "password": "not my password"})
    assert res.status_code == 400
    assert "That password is wrong." in res.text


def test_setup_refuses_a_wrong_code(client):
    register(client)
    token = csrf_from(client, "/settings")
    client.post("/settings/mfa/start", data={"csrf": token, "password": PASSWORD})
    res = client.post("/settings/mfa/setup", data={"csrf": token, "code": "000000"})
    assert res.status_code == 400
    assert "Off." in client.get("/settings").text


def test_setup_pages_are_not_cached(client, clock):
    register(client)
    token = csrf_from(client, "/settings")
    client.post("/settings/mfa/start", data={"csrf": token, "password": PASSWORD})
    page = client.get("/settings/mfa/setup")
    assert "<svg" in page.text
    assert page.headers["cache-control"] == "no-store"


def test_sign_in_asks_for_a_code_once_on(client, clock):
    register(client)
    secret, _ = turn_on_mfa(client, clock)
    assert "10 of 10 recovery codes left" in client.get("/settings").text
    sign_out(client)

    res = login(client)
    assert res.headers["location"] == "/login/code"
    # The password alone signs nobody in.
    assert client.get("/").headers["location"] == "/login"

    clock.advance(seconds=60)
    res = submit_code(client, totp(secret, clock))
    assert res.headers["location"] == "/"
    assert client.get("/").status_code == 200


def test_a_code_works_only_once(client, clock):
    register(client)
    secret, _ = turn_on_mfa(client, clock)
    sign_out(client)
    clock.advance(seconds=60)
    code = totp(secret, clock)

    login(client)
    assert submit_code(client, code).status_code == 303
    sign_out(client)
    login(client)
    assert submit_code(client, code).status_code == 400


def test_the_setup_code_cannot_sign_in(client, clock):
    register(client)
    secret, _ = turn_on_mfa(client, clock)
    sign_out(client)
    login(client)
    assert submit_code(client, totp(secret, clock)).status_code == 400


def test_a_recovery_code_works_once(client, clock):
    register(client)
    _, codes = turn_on_mfa(client, clock)
    sign_out(client)

    login(client)
    # Case, spaces and the dash don't matter.
    assert submit_code(client, " " + codes[0].upper().replace("-", " ")).status_code == 303
    assert "9 of 10 recovery codes left" in client.get("/settings").text
    sign_out(client)
    login(client)
    assert submit_code(client, codes[0]).status_code == 400


def test_five_wrong_codes_lock_for_15_minutes(client, clock):
    register(client)
    secret, _ = turn_on_mfa(client, clock)
    sign_out(client)
    login(client)
    for _ in range(4):
        assert submit_code(client, "000000").status_code == 400
    assert submit_code(client, "000000").status_code == 429

    clock.advance(seconds=60)
    # Even the right code is refused while locked.
    assert submit_code(client, totp(secret, clock)).status_code == 429

    clock.advance(minutes=15)
    login(client)
    assert submit_code(client, totp(secret, clock)).status_code == 303


def test_the_code_step_times_out(client, clock):
    register(client)
    secret, _ = turn_on_mfa(client, clock)
    sign_out(client)
    login(client)
    clock.advance(minutes=6)
    res = client.post("/login/code", data={"csrf": csrf_from(client, "/login"), "code": totp(secret, clock)})
    assert res.status_code == 400
    assert "That took too long" in res.text


def test_code_page_needs_the_password_first(client):
    assert client.get("/login/code").headers["location"] == "/login"
    assert client.get("/login/recover").headers["location"] == "/login"


def test_turning_off_needs_password_and_code(client, clock):
    register(client)
    secret, _ = turn_on_mfa(client, clock)
    token = csrf_from(client, "/settings")
    clock.advance(seconds=60)

    res = client.post("/settings/mfa/disable", data={"csrf": token, "password": PASSWORD, "code": "000000"})
    assert res.status_code == 400
    res = client.post("/settings/mfa/disable",
                      data={"csrf": token, "password": "not my password", "code": totp(secret, clock)})
    assert res.status_code == 400
    res = client.post("/settings/mfa/disable", data={"csrf": token, "password": PASSWORD, "code": totp(secret, clock)})
    assert res.status_code == 303
    assert "Two-step sign-in is off." in client.get("/settings").text

    sign_out(client)
    assert login(client).headers["location"] == "/"


def test_new_recovery_codes_replace_the_old(client, clock):
    register(client)
    secret, old = turn_on_mfa(client, clock)
    token = csrf_from(client, "/settings")
    clock.advance(seconds=60)
    res = client.post("/settings/mfa/codes", data={"csrf": token, "password": PASSWORD, "code": totp(secret, clock)})
    assert res.status_code == 200
    assert res.headers["cache-control"] == "no-store"
    sign_out(client)
    login(client)
    assert submit_code(client, old[1]).status_code == 400


def recover_by_email(client, outbox, target="primary"):
    """From the code step: asks for a recovery link, opens it and confirms. Returns the link path."""
    token = csrf_from(client, "/login/recover")
    res = client.post("/login/recover", data={"csrf": token, "target": target})
    assert res.status_code == 200
    path = last_link(outbox)
    assert client.get(path).status_code == 200
    # A fresh browser, as when the link is opened from the inbox.
    res = client.post(path, data={"csrf": csrf_from(client, path)})
    assert res.status_code == 200
    return path


def test_recovery_link_turns_mfa_off_after_24_hours(client, clock, outbox):
    register(client)
    turn_on_mfa(client, clock)
    sign_out(client)
    login(client)
    assert "a•••@example.com" in client.get("/login/recover").text

    path = recover_by_email(client, outbox)
    assert outbox.sent[0]["to"] == "ann@example.com"
    assert outbox.sent[-1]["subject"] == "Two-step sign-in is turning off"
    # The link works once.
    assert client.get(path).status_code == 400

    clock.advance(hours=23)
    assert login(client).headers["location"] == "/login/code"
    clock.advance(hours=1, minutes=1)
    assert login(client).headers["location"] == "/"
    assert "Off." in client.get("/settings").text


def test_signing_in_with_a_code_cancels_recovery(client, clock, outbox):
    register(client)
    secret, _ = turn_on_mfa(client, clock)
    sign_out(client)
    login(client)
    recover_by_email(client, outbox)

    clock.advance(minutes=1)
    login(client)
    assert submit_code(client, totp(secret, clock)).status_code == 303
    sign_out(client)
    clock.advance(hours=25)
    assert login(client).headers["location"] == "/login/code"


def test_recovery_emails_are_limited(client, clock, outbox):
    register(client)
    turn_on_mfa(client, clock)
    sign_out(client)
    login(client)
    token = csrf_from(client, "/login/recover")
    for _ in range(3):
        assert client.post("/login/recover", data={"csrf": token, "target": "primary"}).status_code == 200
    assert client.post("/login/recover", data={"csrf": token, "target": "primary"}).status_code == 429


def add_backup(client, email="ann.backup@example.org"):
    token = csrf_from(client, "/settings")
    return client.post("/settings/backup-email", data={"csrf": token, "email": email, "password": PASSWORD})


def test_backup_email_is_offered_once_confirmed(client, clock, outbox):
    register(client)
    turn_on_mfa(client, clock)
    assert add_backup(client).status_code == 303
    assert outbox.sent[-1]["to"] == "ann.backup@example.org"
    assert "not confirmed yet" in client.get("/settings").text

    # Not offered before it is confirmed.
    sign_out(client)
    login(client)
    assert "a•••@example.org" not in client.get("/login/recover").text

    path = last_link(outbox)
    res = client.post(path, data={"csrf": csrf_from(client, path)})
    assert "Backup email confirmed" in res.text

    login(client)
    assert "a•••@example.org" in client.get("/login/recover").text
    recover_by_email(client, outbox, target="backup")
    # The recovery link went to the backup; the warning goes to both addresses.
    assert outbox.sent[-3]["to"] == "ann.backup@example.org"
    assert {mail["to"] for mail in outbox.sent[-2:]} == {"ann@example.com", "ann.backup@example.org"}


def test_backup_email_needs_password_and_another_address(client):
    register(client)
    token = csrf_from(client, "/settings")
    res = client.post("/settings/backup-email",
                      data={"csrf": token, "email": "other@example.org", "password": "not my password"})
    assert res.status_code == 400
    res = add_backup(client, "ann@example.com")
    assert res.status_code == 400
    assert "other than the one you sign in with" in res.text


def test_link_for_a_replaced_backup_address_fails(client, outbox):
    register(client)
    add_backup(client, "first@example.org")
    old = last_link(outbox)
    add_backup(client, "second@example.org")
    res = client.post(old, data={"csrf": csrf_from(client, "/settings")})
    assert res.status_code == 400
