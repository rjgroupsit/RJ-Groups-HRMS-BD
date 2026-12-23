from fastapi import Depends, HTTPException, status

from app.core.authentication import get_current_user
from app.modules.auth.models import User


# Check whether user has one of the required roles (loaded from DB)
def require_roles(*allowed_roles: str):
    """Return a FastAPI dependency that enforces database-backed role membership."""

    def role_checker(
        current_user: User = Depends(get_current_user),
    ) -> User:

        current_role = current_user.role.role_name if current_user.role else None

        if current_role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to perform this action."
            )

        return current_user

    return role_checker


# Backward-compatible alias
check_roles = require_roles


# Role-specific Dependencies
def md_access(
    current_user: User = Depends(require_roles("MD")),
) -> User:
    return current_user


def director_access(
    current_user: User = Depends(require_roles("DIRECTOR")),
) -> User:
    return current_user


def md_or_director_access(
    current_user: User = Depends(require_roles("MD", "DIRECTOR")),
) -> User:
    return current_user


def hr_access(
    current_user: User = Depends(require_roles("HR_HEAD")),
) -> User:
    return current_user


def it_access(
    current_user: User = Depends(require_roles("IT_HEAD")),
) -> User:
    return current_user


def manager_access(
    current_user: User = Depends(require_roles("MANAGER")),
) -> User:
    return current_user


def team_leader_access(
    current_user: User = Depends(require_roles("TEAM_LEADER")),
) -> User:
    return current_user


def employee_access(
    current_user: User = Depends(require_roles("EMPLOYEE")),
) -> User:
    return current_user