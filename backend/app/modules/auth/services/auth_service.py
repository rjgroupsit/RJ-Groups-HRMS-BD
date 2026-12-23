from datetime import timedelta

from fastapi import HTTPException, status

from app.core.config import settings
from app.core.security import (
    create_access_token,
    generate_refresh_token,
    hash_password,
    hash_refresh_token,
    utc_now,
    verify_password,
)
from app.modules.auth.models import RefreshToken, User
from app.modules.auth.repositories.auth_repository import AuthRepository


class AuthService:

    def __init__(self, repository: AuthRepository):
        self.repository = repository

    @staticmethod
    def _normalize_email(email: str) -> str:
        return email.strip().lower()

    @staticmethod
    def _validate_password(password: str) -> None:
        if not password or not password.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Password cannot be empty."
            )
        if len(password) < settings.MIN_PASSWORD_LENGTH:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"Password must contain at least "
                    f"{settings.MIN_PASSWORD_LENGTH} characters."
                ),
            )

    @staticmethod
    def _serialize_user_summary(user: User) -> dict:
        return {
            "id": user.id,
            "email": user.email,
            "role": user.role.role_name,
            "is_active": user.is_active,
            "username": user.username,
        }

    def _issue_session_tokens(self, user: User) -> tuple[str, str]:
        """Create JWT access token and persist a new hashed refresh token."""
        access_token = create_access_token(
            data={"sub": str(user.id)}
        )
        raw_refresh_token = generate_refresh_token()
        refresh_token_hash = hash_refresh_token(raw_refresh_token)
        expires_at = utc_now() + timedelta(
            days=settings.REFRESH_TOKEN_EXPIRE_DAYS
        )

        token_record = RefreshToken(
            user_id=user.id,
            token_hash=refresh_token_hash,
            expires_at=expires_at,
        )
        self.repository.create_refresh_token(token_record)

        return access_token, raw_refresh_token

    # --------------------------------------------------
    # LOGIN (EMAIL-BASED)
    # --------------------------------------------------

    def login(self, email: str, password: str) -> dict:
        normalized_email = self._normalize_email(email)
        user = self.repository.get_user_by_email(normalized_email)

        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password."
            )

        if not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Your account is inactive. Contact administrator."
            )

        if user.is_locked:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Your account is locked. Contact administrator."
            )

        if user.role is None or not user.role.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Your assigned role is inactive. Contact administrator."
            )

        # Verify Password
        if not verify_password(password, user.password_hash):
            try:
                attempts = user.failed_login_attempts + 1
                self.repository.update_failed_login_attempts(user, attempts)

                if attempts >= settings.MAX_FAILED_LOGIN_ATTEMPTS:
                    user.is_locked = True

                self.repository.commit()
            except Exception:
                self.repository.rollback()
                raise

            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password."
            )

        # Successful Login
        try:
            self.repository.reset_failed_login_attempts(user)
            self.repository.update_last_login(user)
            access_token, raw_refresh_token = self._issue_session_tokens(user)
            self.repository.commit()
        except Exception:
            self.repository.rollback()
            raise

        return {
            "access_token": access_token,
            "refresh_token": raw_refresh_token,
            "token_type": "bearer",
            "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            "user": self._serialize_user_summary(user),
        }

    # --------------------------------------------------
    # REFRESH TOKEN ROTATION
    # --------------------------------------------------

    def refresh_access_token(self, raw_refresh_token: str | None) -> dict:
        if not raw_refresh_token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token is missing."
            )

        token_hash = hash_refresh_token(raw_refresh_token)
        token_record = self.repository.get_refresh_token_by_hash(token_hash)

        if not token_record:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid refresh token."
            )

        # Reuse detection: revoked token presented again -> revoke all user sessions
        if token_record.revoked_at is not None:
            try:
                self.repository.revoke_all_user_tokens(token_record.user_id)
                self.repository.commit()
            except Exception:
                self.repository.rollback()
                raise
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token reuse detected. Please log in again."
            )

        if token_record.expires_at <= utc_now():
            try:
                self.repository.revoke_refresh_token(token_record)
                self.repository.commit()
            except Exception:
                self.repository.rollback()
                raise
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token has expired."
            )

        user = self.repository.get_user_by_id(token_record.user_id)
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User account not found."
            )

        if not user.is_active or user.is_locked or user.role is None or not user.role.is_active:
            try:
                self.repository.revoke_all_user_tokens(user.id)
                self.repository.commit()
            except Exception:
                self.repository.rollback()
                raise
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is inactive or locked. Contact administrator."
            )

        # Rotate refresh token transactionally
        try:
            self.repository.revoke_refresh_token(token_record)
            access_token, new_refresh_token = self._issue_session_tokens(user)
            self.repository.commit()
        except Exception:
            self.repository.rollback()
            raise

        return {
            "access_token": access_token,
            "refresh_token": new_refresh_token,
            "token_type": "bearer",
            "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        }

    # --------------------------------------------------
    # LOGOUT
    # --------------------------------------------------

    def logout(self, raw_refresh_token: str | None) -> dict:
        if raw_refresh_token:
            token_hash = hash_refresh_token(raw_refresh_token)
            token_record = self.repository.get_refresh_token_by_hash(token_hash)

            if token_record and token_record.revoked_at is None:
                try:
                    self.repository.revoke_refresh_token(token_record)
                    self.repository.commit()
                except Exception:
                    self.repository.rollback()
                    raise

        return {"message": "Logged out successfully."}

    # --------------------------------------------------
    # GET CURRENT USER PROFILE
    # --------------------------------------------------

    def get_profile(self, current_user: User) -> dict:
        return {
            "id": current_user.id,
            "email": current_user.email,
            "role": current_user.role.role_name,
            "is_active": current_user.is_active,
            "is_locked": current_user.is_locked,
            "employee_id": current_user.employee_id,
            "username": current_user.username,
            "last_login_at": current_user.last_login_at,
        }

    # --------------------------------------------------
    # CREATE USER (MD AND DIRECTOR ONLY)
    # --------------------------------------------------

    def create_user(
        self,
        email: str,
        password: str,
        role_id: int,
        is_active: bool,
        current_user: User,
        username: str | None = None,
    ) -> User:
        self._validate_password(password)

        normalized_email = self._normalize_email(email)

        if self.repository.get_user_by_email(normalized_email):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Email already exists."
            )

        clean_username = username.strip() if username and username.strip() else None
        if clean_username and self.repository.get_user_by_username(clean_username):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Username already exists."
            )

        role = self.repository.get_role_by_id(role_id)
        if not role or not role.is_active:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid or inactive role."
            )

        # MD account must only be created through initial setup.
        if role.role_name == "MD":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Creating another MD account is not allowed through this API."
            )

        new_user = User(
            username=clean_username,
            email=normalized_email,
            password_hash=hash_password(password),
            role_id=role_id,
            is_active=is_active,
            is_locked=False,
            failed_login_attempts=0,
            password_changed_at=utc_now(),
            created_by=current_user.id,
            updated_by=current_user.id,
        )

        try:
            self.repository.create_user(new_user)
            self.repository.commit()
        except Exception:
            self.repository.rollback()
            raise

        # Load role relation safely for response serialization
        created_user = self.repository.get_user_by_id(new_user.id)
        return created_user or new_user

    # --------------------------------------------------
    # CHANGE OWN EMAIL AND/OR PASSWORD
    # --------------------------------------------------

    def update_account_credentials(
        self,
        current_user: User,
        current_password: str,
        new_email: str | None = None,
        new_password: str | None = None,
    ) -> dict:
        if new_email is None and new_password is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Provide at least new_email or new_password."
            )

        if not verify_password(current_password, current_user.password_hash):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Current password is incorrect."
            )

        normalized_new_email: str | None = None
        if new_email is not None:
            normalized_new_email = self._normalize_email(new_email)
            existing_user = self.repository.get_user_by_email(normalized_new_email)
            if existing_user and existing_user.id != current_user.id:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Email already exists."
                )
            if normalized_new_email == current_user.email and new_password is None:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="New email must be different from your current email."
                )

        if new_password is not None:
            self._validate_password(new_password)
            if verify_password(new_password, current_user.password_hash):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="New password must be different from your current password."
                )

        try:
            if normalized_new_email is not None:
                self.repository.update_email(
                    current_user,
                    normalized_new_email,
                    updated_by=current_user.id,
                )

            if new_password is not None:
                self.repository.update_password(
                    current_user,
                    hash_password(new_password),
                    updated_by=current_user.id,
                )

            # Revoke all existing refresh tokens whenever credentials change
            self.repository.revoke_all_user_tokens(current_user.id)
            self.repository.commit()
        except Exception:
            self.repository.rollback()
            raise

        return {
            "message": "Account credentials updated successfully. Please log in again."
        }

    # --------------------------------------------------
    # MD / DIRECTOR RESET ANOTHER USER'S PASSWORD
    # --------------------------------------------------

    def admin_reset_password(
        self,
        target_user_id: int,
        new_password: str,
        current_user: User,
    ) -> dict:
        target_user = self.repository.get_user_by_id(target_user_id)

        if not target_user:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found."
            )

        if (
            target_user.role is not None
            and target_user.role.role_name == "MD"
            and (current_user.role is None or current_user.role.role_name != "MD")
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only MD can reset an MD account password."
            )

        self._validate_password(new_password)

        try:
            self.repository.update_password(
                target_user,
                hash_password(new_password),
                updated_by=current_user.id,
            )
            self.repository.reset_failed_login_attempts(target_user)
            self.repository.revoke_all_user_tokens(target_user.id)
            self.repository.commit()
        except Exception:
            self.repository.rollback()
            raise

        return {"message": "User password reset successfully."}

    # --------------------------------------------------
    # MD / DIRECTOR ACTIVATE / DEACTIVATE USER
    # --------------------------------------------------

    def update_user_status(
        self,
        target_user_id: int,
        is_active: bool,
        current_user: User,
    ) -> dict:
        target_user = self.repository.get_user_by_id(target_user_id)

        if not target_user:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found."
            )

        if (
            target_user.role is not None
            and target_user.role.role_name == "MD"
            and (current_user.role is None or current_user.role.role_name != "MD")
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only MD can change an MD account status."
            )

        if target_user.id == current_user.id and not is_active:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot deactivate the currently logged-in account."
            )

        if (
            not is_active
            and target_user.role is not None
            and target_user.role.role_name == "MD"
            and target_user.is_active
        ):
            active_md_count = self.repository.count_active_users_by_role_name("MD")
            if active_md_count <= 1:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Cannot deactivate the last active MD account."
                )

        try:
            self.repository.update_user_status(
                target_user,
                is_active,
                updated_by=current_user.id,
            )

            if not is_active:
                self.repository.revoke_all_user_tokens(target_user.id)

            self.repository.commit()
        except Exception:
            self.repository.rollback()
            raise

        return {
            "message": "User account status updated successfully.",
            "user_id": target_user.id,
            "is_active": target_user.is_active,
        }