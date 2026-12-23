from urllib.parse import urlparse

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
    Response,
    status,
)
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.core.dependencies import get_current_user, require_md_or_director

from app.modules.auth.models import User
from app.modules.auth.repositories.auth_repository import AuthRepository
from app.modules.auth.services.auth_service import AuthService

from app.modules.auth.schemas.auth_schema import (
    AccountCredentialsUpdateRequest,
    AdminResetPasswordRequest,
    CreateUserRequest,
    CreateUserResponse,
    LoginRequest,
    LoginResponse,
    MessageResponse,
    RefreshTokenResponse,
    UpdateUserStatusRequest,
    UserProfileResponse,
    UserStatusResponse,
)


router = APIRouter(
    prefix="/auth",
    tags=["Authentication"]
)

AUTH_COOKIE_PATH = f"{settings.API_V1_PREFIX}/auth"


# --------------------------------------------------
# SERVICE & COOKIE / CSRF HELPERS
# --------------------------------------------------

def get_auth_service(
    db: Session = Depends(get_db)
) -> AuthService:
    repository = AuthRepository(db)
    return AuthService(repository)


def _set_refresh_cookie(response: Response, refresh_token: str) -> None:
    response.set_cookie(
        key=settings.REFRESH_TOKEN_COOKIE_NAME,
        value=refresh_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.COOKIE_SAMESITE,
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60,
        path=AUTH_COOKIE_PATH,
    )


def _clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(
        key=settings.REFRESH_TOKEN_COOKIE_NAME,
        path=AUTH_COOKIE_PATH,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.COOKIE_SAMESITE,
    )


def _verify_cookie_csrf_origin(request: Request) -> None:
    """Reject cross-site cookie requests from untrusted browser origins."""
    origin = request.headers.get("origin")
    referer = request.headers.get("referer")

    candidate_origin = None
    if origin:
        candidate_origin = origin.rstrip("/")
    elif referer:
        parsed = urlparse(referer)
        if parsed.scheme and parsed.netloc:
            candidate_origin = f"{parsed.scheme}://{parsed.netloc}"

    if not candidate_origin:
        return

    server_origin = f"{request.url.scheme}://{request.url.netloc}"
    allowed_origins = {o.rstrip("/") for o in settings.cors_origins_list}
    allowed_origins.add(server_origin)

    if candidate_origin not in allowed_origins:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Untrusted request origin."
        )


# --------------------------------------------------
# 1. LOGIN API (EMAIL + PASSWORD)
# --------------------------------------------------

@router.post(
    "/login",
    response_model=LoginResponse
)
def login(
    request: LoginRequest,
    response: Response,
    service: AuthService = Depends(get_auth_service)
):
    result = service.login(
        email=str(request.email),
        password=request.password
    )

    refresh_token = result.pop("refresh_token")
    _set_refresh_cookie(response, refresh_token)

    return result


# --------------------------------------------------
# 2. REFRESH ACCESS TOKEN API
# --------------------------------------------------

@router.post(
    "/refresh",
    response_model=RefreshTokenResponse
)
def refresh_token(
    request: Request,
    response: Response,
    service: AuthService = Depends(get_auth_service)
):
    _verify_cookie_csrf_origin(request)
    raw_refresh_token = request.cookies.get(settings.REFRESH_TOKEN_COOKIE_NAME)

    try:
        result = service.refresh_access_token(raw_refresh_token)
    except HTTPException:
        _clear_refresh_cookie(response)
        raise

    new_refresh_token = result.pop("refresh_token")
    _set_refresh_cookie(response, new_refresh_token)

    return result


# --------------------------------------------------
# 3. LOGOUT API
# --------------------------------------------------

@router.post(
    "/logout",
    response_model=MessageResponse
)
def logout(
    request: Request,
    response: Response,
    service: AuthService = Depends(get_auth_service)
):
    _verify_cookie_csrf_origin(request)
    raw_refresh_token = request.cookies.get(settings.REFRESH_TOKEN_COOKIE_NAME)

    result = service.logout(raw_refresh_token)
    _clear_refresh_cookie(response)

    return result


# --------------------------------------------------
# 4. GET CURRENT USER PROFILE
# --------------------------------------------------

@router.get(
    "/me",
    response_model=UserProfileResponse
)
def get_my_profile(
    current_user: User = Depends(get_current_user),
    service: AuthService = Depends(get_auth_service)
):
    return service.get_profile(current_user)


# --------------------------------------------------
# 5. CHANGE OWN EMAIL AND/OR PASSWORD (MD & DIRECTOR)
# --------------------------------------------------

@router.put(
    "/account-credentials",
    response_model=MessageResponse
)
def update_account_credentials(
    request: AccountCredentialsUpdateRequest,
    response: Response,
    current_user: User = Depends(require_md_or_director),
    service: AuthService = Depends(get_auth_service)
):
    result = service.update_account_credentials(
        current_user=current_user,
        current_password=request.current_password,
        new_email=str(request.new_email) if request.new_email else None,
        new_password=request.new_password,
    )
    _clear_refresh_cookie(response)
    return result


# --------------------------------------------------
# 6. MD / DIRECTOR CREATE USER
# --------------------------------------------------

@router.post(
    "/users",
    response_model=CreateUserResponse,
    status_code=status.HTTP_201_CREATED
)
def create_user(
    request: CreateUserRequest,
    current_user: User = Depends(require_md_or_director),
    service: AuthService = Depends(get_auth_service)
):
    user = service.create_user(
        email=str(request.email),
        password=request.password,
        role_id=request.role_id,
        is_active=request.is_active,
        current_user=current_user,
        username=request.username,
    )

    return {
        "message": "User account created successfully.",
        "user": {
            "id": user.id,
            "email": user.email,
            "role": user.role.role_name,
            "is_active": user.is_active,
            "username": user.username,
        }
    }


# --------------------------------------------------
# 7. MD / DIRECTOR RESET USER PASSWORD
# --------------------------------------------------

@router.put(
    "/users/{user_id}/reset-password",
    response_model=MessageResponse
)
def reset_user_password(
    user_id: int,
    request: AdminResetPasswordRequest,
    current_user: User = Depends(require_md_or_director),
    service: AuthService = Depends(get_auth_service)
):
    return service.admin_reset_password(
        target_user_id=user_id,
        new_password=request.new_password,
        current_user=current_user,
    )


# --------------------------------------------------
# 8. MD / DIRECTOR ACTIVATE / DEACTIVATE USER
# --------------------------------------------------

@router.patch(
    "/users/{user_id}/status",
    response_model=UserStatusResponse
)
def update_user_status(
    user_id: int,
    request: UpdateUserStatusRequest,
    current_user: User = Depends(require_md_or_director),
    service: AuthService = Depends(get_auth_service)
):
    return service.update_user_status(
        target_user_id=user_id,
        is_active=request.is_active,
        current_user=current_user
    )