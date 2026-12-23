from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, model_validator


# Login Request (Email-based)
class LoginRequest(BaseModel):

    email: EmailStr
    password: str


# User Information Response
class UserInfoResponse(BaseModel):

    id: int
    email: EmailStr
    role: str
    is_active: bool
    username: str | None = None

    model_config = ConfigDict(from_attributes=True)


# Login Response
class LoginResponse(BaseModel):

    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserInfoResponse


# Refresh Token Response
class RefreshTokenResponse(BaseModel):

    access_token: str
    token_type: str = "bearer"
    expires_in: int


# Authenticated User Profile Response (/me)
class UserProfileResponse(BaseModel):

    id: int
    email: EmailStr
    role: str
    is_active: bool
    is_locked: bool
    employee_id: int | None = None
    username: str | None = None
    last_login_at: datetime | None = None


# Account Credentials Update Request (Email and/or Password)
class AccountCredentialsUpdateRequest(BaseModel):

    current_password: str
    new_email: EmailStr | None = None
    new_password: str | None = None

    @model_validator(mode="after")
    def validate_at_least_one_field(self):
        if self.new_email is None and self.new_password is None:
            raise ValueError("Provide at least new_email or new_password.")
        return self


# Create User Request (MD and DIRECTOR only)
class CreateUserRequest(BaseModel):

    email: EmailStr
    password: str
    role_id: int
    is_active: bool = True
    username: str | None = None


# Create User Response
class CreateUserResponse(BaseModel):

    message: str
    user: UserInfoResponse


# Update User Status Request
class UpdateUserStatusRequest(BaseModel):

    is_active: bool


# User Status Update Response
class UserStatusResponse(BaseModel):

    message: str
    user_id: int
    is_active: bool


# Reset Another User's Password (MD and DIRECTOR only)
class AdminResetPasswordRequest(BaseModel):

    new_password: str


# Generic Message Response
class MessageResponse(BaseModel):

    message: str