from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from app.core.database import Base


class User(Base):

    __tablename__ = "users"

    # Primary Key
    id = Column(
        BigInteger,
        primary_key=True,
        autoincrement=True
    )

    # Role Reference
    role_id = Column(
        BigInteger,
        ForeignKey("roles.id"),
        nullable=False,
        index=True
    )

    # Employee Reference (Optional)
    employee_id = Column(
        BigInteger,
        nullable=True,
        unique=True
    )

    # Optional Display / Profile Username (NOT used for login)
    username = Column(
        String(100),
        unique=True,
        nullable=True,
        index=True
    )

    # Primary Login Identifier
    email = Column(
        String(150),
        unique=True,
        nullable=False,
        index=True
    )

    password_hash = Column(
        String(255),
        nullable=False
    )

    # Account Status
    is_active = Column(
        Boolean,
        default=True,
        nullable=False
    )

    is_locked = Column(
        Boolean,
        default=False,
        nullable=False
    )

    failed_login_attempts = Column(
        Integer,
        default=0,
        nullable=False
    )

    # Login Information
    last_login_at = Column(
        DateTime,
        nullable=True
    )

    password_changed_at = Column(
        DateTime,
        nullable=True
    )

    # Account Tracking
    created_by = Column(
        BigInteger,
        ForeignKey("users.id"),
        nullable=True
    )

    updated_by = Column(
        BigInteger,
        ForeignKey("users.id"),
        nullable=True
    )

    created_at = Column(
        DateTime,
        server_default=func.now(),
        nullable=False
    )

    updated_at = Column(
        DateTime,
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False
    )

    # Relationships
    role = relationship(
        "Role",
        back_populates="users"
    )

    refresh_tokens = relationship(
        "RefreshToken",
        back_populates="user",
        cascade="all, delete-orphan"
    )