from sqlalchemy import func
from sqlalchemy.orm import Session, joinedload

from app.core.security import utc_now
from app.modules.auth.models import User, Role, RefreshToken


class AuthRepository:

    def __init__(self, db: Session):
        self.db = db

    # Find User by Username (optional profile field)
    def get_user_by_username(self, username: str):
        return (
            self.db.query(User)
            .options(joinedload(User.role))
            .filter(User.username == username)
            .first()
        )

    # Find User by Email (case-insensitive)
    def get_user_by_email(self, email: str):
        normalized_email = email.strip().lower()
        return (
            self.db.query(User)
            .options(joinedload(User.role))
            .filter(func.lower(User.email) == normalized_email)
            .first()
        )

    # Find User by ID
    def get_user_by_id(self, user_id: int):
        return (
            self.db.query(User)
            .options(joinedload(User.role))
            .filter(User.id == user_id)
            .first()
        )

    # Count Active Users by Role Name
    def count_active_users_by_role_name(self, role_name: str) -> int:
        return (
            self.db.query(User)
            .join(Role, User.role_id == Role.id)
            .filter(
                Role.role_name == role_name,
                User.is_active.is_(True),
            )
            .count()
        )

    # Get Role by ID
    def get_role_by_id(self, role_id: int):
        return (
            self.db.query(Role)
            .filter(Role.id == role_id)
            .first()
        )

    # Get Role by Name
    def get_role_by_name(self, role_name: str):
        return (
            self.db.query(Role)
            .filter(Role.role_name == role_name)
            .first()
        )

    # Create New User
    def create_user(self, user: User):
        self.db.add(user)
        self.db.flush()
        return user

    # Update Email
    def update_email(self, user: User, new_email: str, updated_by: int | None = None):
        user.email = new_email.strip().lower()
        if updated_by is not None:
            user.updated_by = updated_by
        user.updated_at = utc_now()
        self.db.flush()
        return user

    # Update Password
    def update_password(
        self,
        user: User,
        new_password_hash: str,
        updated_by: int | None = None,
    ):
        now = utc_now()
        user.password_hash = new_password_hash
        user.password_changed_at = now
        if updated_by is not None:
            user.updated_by = updated_by
        user.updated_at = now
        self.db.flush()
        return user

    # Update Account Status
    def update_user_status(
        self,
        user: User,
        is_active: bool,
        updated_by: int | None = None,
    ):
        user.is_active = is_active
        if updated_by is not None:
            user.updated_by = updated_by
        user.updated_at = utc_now()
        self.db.flush()
        return user

    # Update Failed Login Attempts
    def update_failed_login_attempts(
        self,
        user: User,
        attempts: int
    ):
        user.failed_login_attempts = attempts
        self.db.flush()
        return user

    # Reset Failed Login Attempts
    def reset_failed_login_attempts(self, user: User):
        user.failed_login_attempts = 0
        user.is_locked = False
        self.db.flush()
        return user

    # Update Last Login
    def update_last_login(self, user: User):
        user.last_login_at = utc_now()
        self.db.flush()
        return user

    # Store Refresh Token
    def create_refresh_token(self, token: RefreshToken):
        self.db.add(token)
        self.db.flush()
        return token

    # Find Refresh Token by Hash (including revoked, for reuse detection)
    def get_refresh_token_by_hash(self, token_hash: str):
        return (
            self.db.query(RefreshToken)
            .filter(RefreshToken.token_hash == token_hash)
            .first()
        )

    # Find Active Refresh Token
    def get_refresh_token(self, token_hash: str):
        return (
            self.db.query(RefreshToken)
            .filter(
                RefreshToken.token_hash == token_hash,
                RefreshToken.revoked_at.is_(None)
            )
            .first()
        )

    # Revoke Refresh Token
    def revoke_refresh_token(self, token: RefreshToken):
        token.revoked_at = utc_now()
        self.db.flush()
        return token

    # Revoke All User Refresh Tokens
    def revoke_all_user_tokens(self, user_id: int):
        self.db.query(RefreshToken).filter(
            RefreshToken.user_id == user_id,
            RefreshToken.revoked_at.is_(None)
        ).update(
            {"revoked_at": utc_now()},
            synchronize_session=False
        )
        self.db.flush()

    # Commit Database Changes
    def commit(self):
        self.db.commit()

    # Rollback Database Changes
    def rollback(self):
        self.db.rollback()