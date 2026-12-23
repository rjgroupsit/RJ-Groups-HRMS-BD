from fastapi import Depends

from app.core.authentication import get_current_user
from app.core.permissions import md_access, md_or_director_access, require_roles
from app.modules.auth.models import User


# Get Authenticated User
def get_authenticated_user(
    current_user: User = Depends(get_current_user),
) -> User:
    return current_user


# Get Current User Role
def get_current_user_role(
    current_user: User = Depends(get_current_user),
) -> str:
    return current_user.role.role_name


# Check Whether User Is MD
def require_md(
    current_user: User = Depends(md_access),
) -> User:
    return current_user


# Check Whether User Is MD or DIRECTOR
def require_md_or_director(
    current_user: User = Depends(md_or_director_access),
) -> User:
    return current_user


__all__ = [
    "get_current_user",
    "get_authenticated_user",
    "get_current_user_role",
    "require_md",
    "require_md_or_director",
    "require_roles",
]