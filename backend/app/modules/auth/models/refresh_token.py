from sqlalchemy import (
    BigInteger,
    Column,
    DateTime,
    ForeignKey,
    String,
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from app.core.database import Base


class RefreshToken(Base):

    __tablename__ = "refresh_tokens"

    # Primary Key
    id = Column(
        BigInteger,
        primary_key=True,
        autoincrement=True
    )

    # User Reference
    user_id = Column(
        BigInteger,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    # Store Hashed Refresh Token
    token_hash = Column(
        String(255),
        nullable=False,
        unique=True
    )

    # Token Expiry
    expires_at = Column(
        DateTime,
        nullable=False
    )

    # Token Revocation
    revoked_at = Column(
        DateTime,
        nullable=True
    )

    # Session Information
    created_at = Column(
        DateTime,
        server_default=func.now(),
        nullable=False
    )

    user = relationship(
        "User",
        back_populates="refresh_tokens"
    )