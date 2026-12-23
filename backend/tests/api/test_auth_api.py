from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import BigInteger, create_engine
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import settings
from app.core.database import Base, get_db
from app.core.security import (
    generate_refresh_token,
    hash_password,
    hash_refresh_token,
    utc_now,
)
from app.main import app
from app.modules.auth.models import RefreshToken, Role, User


# Compile BigInteger as INTEGER on SQLite so primary keys autoincrement in tests
@compiles(BigInteger, "sqlite")
def _compile_big_int_sqlite(type_, compiler, **kw):
    return "INTEGER"


SQLALCHEMY_TEST_DATABASE_URL = "sqlite://"

engine = create_engine(
    SQLALCHEMY_TEST_DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    expire_on_commit=False,
    bind=engine,
)


@pytest.fixture()
def db_session():
    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()

    roles = [
        Role(role_name="MD", description="Managing Director", is_active=True),
        Role(role_name="DIRECTOR", description="Company Director", is_active=True),
        Role(role_name="HR_HEAD", description="HR Head", is_active=True),
        Role(role_name="IT_HEAD", description="IT Head", is_active=True),
        Role(role_name="MANAGER", description="Manager", is_active=True),
        Role(role_name="TEAM_LEADER", description="Team Leader", is_active=True),
        Role(role_name="EMPLOYEE", description="Employee", is_active=True),
    ]
    db.add_all(roles)
    db.flush()

    role_map = {r.role_name: r for r in roles}

    md_user = User(
        email="admin@rjgroups.com",
        username="md_admin",
        password_hash=hash_password("Admin@123456"),
        role_id=role_map["MD"].id,
        is_active=True,
        is_locked=False,
        failed_login_attempts=0,
        password_changed_at=utc_now(),
    )
    director_user = User(
        email="director@rjgroups.com",
        username="director_one",
        password_hash=hash_password("Director@123"),
        role_id=role_map["DIRECTOR"].id,
        is_active=True,
        is_locked=False,
        failed_login_attempts=0,
        password_changed_at=utc_now(),
    )
    employee_user = User(
        email="employee@rjgroups.com",
        username="emp_one",
        employee_id=101,
        password_hash=hash_password("Employee@123"),
        role_id=role_map["EMPLOYEE"].id,
        is_active=True,
        is_locked=False,
        failed_login_attempts=0,
        password_changed_at=utc_now(),
    )
    db.add_all([md_user, director_user, employee_user])
    db.commit()

    try:
        yield db
    finally:
        db.close()
        Base.metadata.drop_all(bind=engine)


@pytest.fixture()
def client(db_session):
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def _login(client: TestClient, email: str, password: str):
    return client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )


def _auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# --------------------------------------------------
# POSITIVE TESTS
# --------------------------------------------------

def test_md_login_success(client: TestClient, db_session):
    response = _login(client, "admin@rjgroups.com", "Admin@123456")
    assert response.status_code == 200
    data = response.json()

    assert data["token_type"] == "bearer"
    assert "access_token" in data
    assert "refresh_token" not in data
    assert data["user"]["email"] == "admin@rjgroups.com"
    assert data["user"]["role"] == "MD"
    assert data["user"]["is_active"] is True
    assert "must_change_password" not in data["user"]
    assert settings.REFRESH_TOKEN_COOKIE_NAME in response.cookies

    stored_tokens = db_session.query(RefreshToken).all()
    assert len(stored_tokens) == 1
    assert stored_tokens[0].token_hash != response.cookies[settings.REFRESH_TOKEN_COOKIE_NAME]


def test_employee_login_success(client: TestClient):
    response = _login(client, "EMPLOYEE@rjgroups.com", "Employee@123")
    assert response.status_code == 200
    data = response.json()
    assert data["user"]["email"] == "employee@rjgroups.com"
    assert data["user"]["role"] == "EMPLOYEE"


def test_create_user_by_md_success(client: TestClient, db_session):
    md_login = _login(client, "admin@rjgroups.com", "Admin@123456")
    md_token = md_login.json()["access_token"]
    manager_role = db_session.query(Role).filter(Role.role_name == "MANAGER").first()

    response = client.post(
        "/api/v1/auth/users",
        headers=_auth_header(md_token),
        json={
            "email": "manager@rjgroups.com",
            "password": "Manager@123",
            "role_id": manager_role.id,
            "is_active": True,
        },
    )
    assert response.status_code == 201
    body = response.json()
    assert body["user"]["email"] == "manager@rjgroups.com"
    assert body["user"]["role"] == "MANAGER"
    assert "password" not in body["user"]
    assert "password_hash" not in body["user"]

    created_user = (
        db_session.query(User)
        .filter(User.email == "manager@rjgroups.com")
        .first()
    )
    assert created_user is not None
    assert created_user.created_by == md_login.json()["user"]["id"]


def test_get_current_user_profile(client: TestClient):
    emp_login = _login(client, "employee@rjgroups.com", "Employee@123")
    emp_token = emp_login.json()["access_token"]

    response = client.get("/api/v1/auth/me", headers=_auth_header(emp_token))
    assert response.status_code == 200
    profile = response.json()
    assert profile["email"] == "employee@rjgroups.com"
    assert profile["role"] == "EMPLOYEE"
    assert profile["is_active"] is True
    assert profile["employee_id"] == 101
    assert "must_change_password" not in profile


def test_director_can_change_email_only(client: TestClient):
    dir_login = _login(client, "director@rjgroups.com", "Director@123")
    dir_token = dir_login.json()["access_token"]

    response = client.put(
        "/api/v1/auth/account-credentials",
        headers=_auth_header(dir_token),
        json={
            "current_password": "Director@123",
            "new_email": "newdirector@rjgroups.com",
        },
    )
    assert response.status_code == 200

    old_login = _login(client, "director@rjgroups.com", "Director@123")
    assert old_login.status_code == 401

    new_login = _login(client, "newdirector@rjgroups.com", "Director@123")
    assert new_login.status_code == 200


def test_director_can_change_password_only(client: TestClient):
    dir_login = _login(client, "director@rjgroups.com", "Director@123")
    dir_token = dir_login.json()["access_token"]

    response = client.put(
        "/api/v1/auth/account-credentials",
        headers=_auth_header(dir_token),
        json={
            "current_password": "Director@123",
            "new_password": "NewDirector@456",
        },
    )
    assert response.status_code == 200

    assert _login(client, "director@rjgroups.com", "Director@123").status_code == 401
    assert _login(client, "director@rjgroups.com", "NewDirector@456").status_code == 200


def test_md_can_change_email_and_password_simultaneously(client: TestClient):
    md_login = _login(client, "admin@rjgroups.com", "Admin@123456")
    md_token = md_login.json()["access_token"]

    response = client.put(
        "/api/v1/auth/account-credentials",
        headers=_auth_header(md_token),
        json={
            "current_password": "Admin@123456",
            "new_email": "md.updated@rjgroups.com",
            "new_password": "UpdatedMD@789",
        },
    )
    assert response.status_code == 200

    login_after = _login(client, "md.updated@rjgroups.com", "UpdatedMD@789")
    assert login_after.status_code == 200
    assert login_after.json()["user"]["role"] == "MD"


def test_refresh_access_token_rotation(client: TestClient):
    login_res = _login(client, "employee@rjgroups.com", "Employee@123")
    assert login_res.status_code == 200
    first_cookie = login_res.cookies[settings.REFRESH_TOKEN_COOKIE_NAME]

    refresh_res = client.post("/api/v1/auth/refresh")
    assert refresh_res.status_code == 200
    data = refresh_res.json()
    assert "access_token" in data
    assert "refresh_token" not in data

    second_cookie = refresh_res.cookies[settings.REFRESH_TOKEN_COOKIE_NAME]
    assert second_cookie != first_cookie

    me_res = client.get(
        "/api/v1/auth/me",
        headers=_auth_header(data["access_token"]),
    )
    assert me_res.status_code == 200


def test_logout_revokes_token_and_clears_cookie(client: TestClient):
    login_res = _login(client, "employee@rjgroups.com", "Employee@123")
    assert login_res.status_code == 200
    old_cookie = login_res.cookies[settings.REFRESH_TOKEN_COOKIE_NAME]

    logout_res = client.post("/api/v1/auth/logout")
    assert logout_res.status_code == 200

    # Trying to reuse the cookie after logout must fail
    client.cookies.set(
        settings.REFRESH_TOKEN_COOKIE_NAME,
        old_cookie,
        path=f"{settings.API_V1_PREFIX}/auth",
    )
    refresh_res = client.post("/api/v1/auth/refresh")
    assert refresh_res.status_code == 401


def test_md_reset_user_password(client: TestClient, db_session):
    md_token = _login(client, "admin@rjgroups.com", "Admin@123456").json()["access_token"]
    emp = db_session.query(User).filter(User.email == "employee@rjgroups.com").first()
    emp.is_locked = True
    emp.failed_login_attempts = 5
    db_session.commit()

    res = client.put(
        f"/api/v1/auth/users/{emp.id}/reset-password",
        headers=_auth_header(md_token),
        json={"new_password": "TempReset@123"},
    )
    assert res.status_code == 200
    assert "TempReset@123" not in res.text

    emp_login = _login(client, "employee@rjgroups.com", "TempReset@123")
    assert emp_login.status_code == 200
    assert "must_change_password" not in emp_login.json()["user"]


def test_director_can_create_reset_and_toggle_non_md_users(client: TestClient, db_session):
    dir_token = _login(client, "director@rjgroups.com", "Director@123").json()["access_token"]
    hr_role = db_session.query(Role).filter(Role.role_name == "HR_HEAD").first()

    create_res = client.post(
        "/api/v1/auth/users",
        headers=_auth_header(dir_token),
        json={
            "email": "hrhead@rjgroups.com",
            "password": "HrHead@123",
            "role_id": hr_role.id,
            "is_active": True,
        },
    )
    assert create_res.status_code == 201
    hr_id = create_res.json()["user"]["id"]

    reset_res = client.put(
        f"/api/v1/auth/users/{hr_id}/reset-password",
        headers=_auth_header(dir_token),
        json={"new_password": "HrReset@456"},
    )
    assert reset_res.status_code == 200
    assert _login(client, "hrhead@rjgroups.com", "HrReset@456").status_code == 200

    status_res = client.patch(
        f"/api/v1/auth/users/{hr_id}/status",
        headers=_auth_header(dir_token),
        json={"is_active": False},
    )
    assert status_res.status_code == 200
    assert status_res.json()["is_active"] is False


def test_md_deactivate_and_activate_account(client: TestClient, db_session):
    md_token = _login(client, "admin@rjgroups.com", "Admin@123456").json()["access_token"]
    emp_login = _login(client, "employee@rjgroups.com", "Employee@123")
    emp_token = emp_login.json()["access_token"]
    emp = db_session.query(User).filter(User.email == "employee@rjgroups.com").first()

    deactivate_res = client.patch(
        f"/api/v1/auth/users/{emp.id}/status",
        headers=_auth_header(md_token),
        json={"is_active": False},
    )
    assert deactivate_res.status_code == 200
    assert deactivate_res.json()["is_active"] is False

    # Existing access token must be rejected on authenticated request
    assert client.get("/api/v1/auth/me", headers=_auth_header(emp_token)).status_code == 403
    assert _login(client, "employee@rjgroups.com", "Employee@123").status_code == 403

    activate_res = client.patch(
        f"/api/v1/auth/users/{emp.id}/status",
        headers=_auth_header(md_token),
        json={"is_active": True},
    )
    assert activate_res.status_code == 200
    assert activate_res.json()["is_active"] is True
    assert _login(client, "employee@rjgroups.com", "Employee@123").status_code == 200


# --------------------------------------------------
# NEGATIVE TESTS
# --------------------------------------------------

def test_login_incorrect_email(client: TestClient):
    res = _login(client, "unknown@rjgroups.com", "Admin@123456")
    assert res.status_code == 401


def test_login_incorrect_password_and_lockout(client: TestClient):
    for _ in range(settings.MAX_FAILED_LOGIN_ATTEMPTS):
        res = _login(client, "employee@rjgroups.com", "WrongPass@123")
        assert res.status_code == 401

    locked_res = _login(client, "employee@rjgroups.com", "Employee@123")
    assert locked_res.status_code == 403


def test_duplicate_email_rejected(client: TestClient, db_session):
    md_token = _login(client, "admin@rjgroups.com", "Admin@123456").json()["access_token"]
    hr_role = db_session.query(Role).filter(Role.role_name == "HR_HEAD").first()

    res = client.post(
        "/api/v1/auth/users",
        headers=_auth_header(md_token),
        json={
            "email": "employee@rjgroups.com",
            "password": "Password@123",
            "role_id": hr_role.id,
            "is_active": True,
        },
    )
    assert res.status_code == 409

    dir_token = _login(client, "director@rjgroups.com", "Director@123").json()["access_token"]
    dup_cred = client.put(
        "/api/v1/auth/account-credentials",
        headers=_auth_header(dir_token),
        json={
            "current_password": "Director@123",
            "new_email": "admin@rjgroups.com",
        },
    )
    assert dup_cred.status_code == 409


def test_inactive_account_login_rejected(client: TestClient, db_session):
    emp = db_session.query(User).filter(User.email == "employee@rjgroups.com").first()
    emp.is_active = False
    db_session.commit()

    res = _login(client, "employee@rjgroups.com", "Employee@123")
    assert res.status_code == 403


def test_locked_account_login_rejected(client: TestClient, db_session):
    emp = db_session.query(User).filter(User.email == "employee@rjgroups.com").first()
    emp.is_locked = True
    db_session.commit()

    res = _login(client, "employee@rjgroups.com", "Employee@123")
    assert res.status_code == 403


def test_non_admin_roles_cannot_manage_accounts_or_own_credentials(client: TestClient, db_session):
    emp_token = _login(client, "employee@rjgroups.com", "Employee@123").json()["access_token"]
    emp = db_session.query(User).filter(User.email == "employee@rjgroups.com").first()
    role = db_session.query(Role).filter(Role.role_name == "EMPLOYEE").first()

    # Employee cannot change own email or password
    cred_res = client.put(
        "/api/v1/auth/account-credentials",
        headers=_auth_header(emp_token),
        json={
            "current_password": "Employee@123",
            "new_password": "NewPassword@123",
        },
    )
    assert cred_res.status_code == 403

    create_res = client.post(
        "/api/v1/auth/users",
        headers=_auth_header(emp_token),
        json={
            "email": "someone@rjgroups.com",
            "password": "Password@123",
            "role_id": role.id,
        },
    )
    assert create_res.status_code == 403

    reset_res = client.put(
        f"/api/v1/auth/users/{emp.id}/reset-password",
        headers=_auth_header(emp_token),
        json={"new_password": "Password@456"},
    )
    assert reset_res.status_code == 403

    status_res = client.patch(
        f"/api/v1/auth/users/{emp.id}/status",
        headers=_auth_header(emp_token),
        json={"is_active": False},
    )
    assert status_res.status_code == 403

    # Verify HR_HEAD, IT_HEAD, MANAGER, TEAM_LEADER also cannot change credentials or manage users
    for role_name in ["HR_HEAD", "IT_HEAD", "MANAGER", "TEAM_LEADER"]:
        r = db_session.query(Role).filter(Role.role_name == role_name).first()
        u = User(
            email=f"{role_name.lower()}@rjgroups.com",
            password_hash=hash_password("RoleUser@123"),
            role_id=r.id,
            is_active=True,
            is_locked=False,
        )
        db_session.add(u)
    db_session.commit()

    for role_name in ["HR_HEAD", "IT_HEAD", "MANAGER", "TEAM_LEADER"]:
        tok = _login(client, f"{role_name.lower()}@rjgroups.com", "RoleUser@123").json()["access_token"]
        assert client.get("/api/v1/auth/me", headers=_auth_header(tok)).status_code == 200
        assert client.put(
            "/api/v1/auth/account-credentials",
            headers=_auth_header(tok),
            json={"current_password": "RoleUser@123", "new_password": "Changed@123"},
        ).status_code == 403
        assert client.post(
            "/api/v1/auth/users",
            headers=_auth_header(tok),
            json={"email": "x@rjgroups.com", "password": "Password@123", "role_id": role.id},
        ).status_code == 403


def test_director_cannot_reset_or_deactivate_md(client: TestClient, db_session):
    dir_token = _login(client, "director@rjgroups.com", "Director@123").json()["access_token"]
    md_user = db_session.query(User).filter(User.email == "admin@rjgroups.com").first()

    reset_md = client.put(
        f"/api/v1/auth/users/{md_user.id}/reset-password",
        headers=_auth_header(dir_token),
        json={"new_password": "Hijack@12345"},
    )
    assert reset_md.status_code == 403

    deactivate_md = client.patch(
        f"/api/v1/auth/users/{md_user.id}/status",
        headers=_auth_header(dir_token),
        json={"is_active": False},
    )
    assert deactivate_md.status_code == 403


def test_expired_refresh_token_rejected(client: TestClient, db_session):
    emp = db_session.query(User).filter(User.email == "employee@rjgroups.com").first()
    raw_token = generate_refresh_token()
    db_session.add(
        RefreshToken(
            user_id=emp.id,
            token_hash=hash_refresh_token(raw_token),
            expires_at=utc_now() - timedelta(minutes=1),
        )
    )
    db_session.commit()

    client.cookies.set(
        settings.REFRESH_TOKEN_COOKIE_NAME,
        raw_token,
        path=f"{settings.API_V1_PREFIX}/auth",
    )
    res = client.post("/api/v1/auth/refresh")
    assert res.status_code == 401


def test_revoked_and_reused_refresh_token_rejected(client: TestClient, db_session):
    login_res = _login(client, "employee@rjgroups.com", "Employee@123")
    first_cookie = login_res.cookies[settings.REFRESH_TOKEN_COOKIE_NAME]

    # Rotate once -> first_cookie is now revoked, second_cookie is active
    rotate_res = client.post("/api/v1/auth/refresh")
    assert rotate_res.status_code == 200
    second_cookie = rotate_res.cookies[settings.REFRESH_TOKEN_COOKIE_NAME]

    # Replay first_cookie (reused revoked token) -> must fail and revoke second_cookie too
    client.cookies.set(
        settings.REFRESH_TOKEN_COOKIE_NAME,
        first_cookie,
        path=f"{settings.API_V1_PREFIX}/auth",
    )
    reuse_res = client.post("/api/v1/auth/refresh")
    assert reuse_res.status_code == 401

    client.cookies.set(
        settings.REFRESH_TOKEN_COOKIE_NAME,
        second_cookie,
        path=f"{settings.API_V1_PREFIX}/auth",
    )
    follow_up_res = client.post("/api/v1/auth/refresh")
    assert follow_up_res.status_code == 401


def test_invalid_and_missing_access_token(client: TestClient):
    assert client.get("/api/v1/auth/me").status_code == 401
    assert (
        client.get("/api/v1/auth/me", headers=_auth_header("bad.token.value")).status_code
        == 401
    )


def test_cannot_deactivate_self_or_last_active_md(client: TestClient, db_session):
    md_login = _login(client, "admin@rjgroups.com", "Admin@123456")
    md_token = md_login.json()["access_token"]
    md_id = md_login.json()["user"]["id"]

    # Self-deactivation blocked
    self_res = client.patch(
        f"/api/v1/auth/users/{md_id}/status",
        headers=_auth_header(md_token),
        json={"is_active": False},
    )
    assert self_res.status_code == 400

    # Even another MD (if one existed) or service check cannot deactivate the last active MD
    md_role = db_session.query(Role).filter(Role.role_name == "MD").first()
    second_md = User(
        email="md2@rjgroups.com",
        password_hash=hash_password("SecondMD@123"),
        role_id=md_role.id,
        is_active=True,
        is_locked=False,
    )
    db_session.add(second_md)
    db_session.commit()

    # Deactivate first MD via second MD -> allowed because 2 active MDs exist
    second_md_token = _login(client, "md2@rjgroups.com", "SecondMD@123").json()["access_token"]
    deactivate_first = client.patch(
        f"/api/v1/auth/users/{md_id}/status",
        headers=_auth_header(second_md_token),
        json={"is_active": False},
    )
    assert deactivate_first.status_code == 200

    # Now second_md is the last active MD; self-deactivation is blocked
    deactivate_last = client.patch(
        f"/api/v1/auth/users/{second_md.id}/status",
        headers=_auth_header(second_md_token),
        json={"is_active": False},
    )
    assert deactivate_last.status_code == 400


def test_account_credentials_validation_and_removed_duplicate_routes(client: TestClient):
    dir_token = _login(client, "director@rjgroups.com", "Director@123").json()["access_token"]

    # Neither field provided
    empty_res = client.put(
        "/api/v1/auth/account-credentials",
        headers=_auth_header(dir_token),
        json={"current_password": "Director@123"},
    )
    assert empty_res.status_code == 422

    # Same password rejected
    same_pw_res = client.put(
        "/api/v1/auth/account-credentials",
        headers=_auth_header(dir_token),
        json={
            "current_password": "Director@123",
            "new_password": "Director@123",
        },
    )
    assert same_pw_res.status_code == 400

    # Legacy duplicate routes removed
    assert (
        client.put(
            "/api/v1/auth/change-username",
            headers=_auth_header(dir_token),
            json={"current_password": "Director@123", "new_username": "x"},
        ).status_code
        == 404
    )
    assert (
        client.put(
            "/api/v1/auth/change-password",
            headers=_auth_header(dir_token),
            json={"current_password": "Director@123", "new_password": "NewPassword@123"},
        ).status_code
        == 404
    )


def test_cannot_create_another_md_via_users_api(client: TestClient, db_session):
    md_token = _login(client, "admin@rjgroups.com", "Admin@123456").json()["access_token"]
    md_role = db_session.query(Role).filter(Role.role_name == "MD").first()

    res = client.post(
        "/api/v1/auth/users",
        headers=_auth_header(md_token),
        json={
            "email": "secondmd@rjgroups.com",
            "password": "Password@123",
            "role_id": md_role.id,
        },
    )
    assert res.status_code == 400


def test_refresh_csrf_untrusted_origin_rejected(client: TestClient):
    _login(client, "employee@rjgroups.com", "Employee@123")
    res = client.post(
        "/api/v1/auth/refresh",
        headers={"Origin": "https://evil.example.com"},
    )
    assert res.status_code == 403
