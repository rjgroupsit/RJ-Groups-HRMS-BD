"""Alembic environment configuration for RJ Groups HRMS."""

from logging.config import fileConfig
from pathlib import Path
import sys

from alembic import context
from sqlalchemy import engine_from_config, pool

# Ensure the backend root directory is on sys.path so `app.*` imports resolve.
BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import settings
from app.core.database import Base

# Import SQLAlchemy models from all HRMS modules below once created so
# Alembic's autogenerate detects every table in Base.metadata:
# from app.modules.auth.models import *  # noqa: F401, F403
# from app.modules.dashboard.models import *  # noqa: F401, F403
# from app.modules.employees.models import *  # noqa: F401, F403
# from app.modules.departments.models import *  # noqa: F401, F403
# from app.modules.teams.models import *  # noqa: F401, F403
# from app.modules.attendance.models import *  # noqa: F401, F403
# from app.modules.leaves.models import *  # noqa: F401, F403
# from app.modules.shifts.models import *  # noqa: F401, F403
# from app.modules.payroll.models import *  # noqa: F401, F403
# from app.modules.recruitment.models import *  # noqa: F401, F403
# from app.modules.onboarding.models import *  # noqa: F401, F403
# from app.modules.offboarding.models import *  # noqa: F401, F403
# from app.modules.performance.models import *  # noqa: F401, F403
# from app.modules.tasks.models import *  # noqa: F401, F403
# from app.modules.documents.models import *  # noqa: F401, F403
# from app.modules.announcements.models import *  # noqa: F401, F403
# from app.modules.celebrations.models import *  # noqa: F401, F403
# from app.modules.reports.models import *  # noqa: F401, F403
# from app.modules.settings.models import *  # noqa: F401, F403
# from app.modules.audit_logs.models import *  # noqa: F401, F403

# Alembic Config object providing access to values within alembic.ini.
config = context.config

# Interpret the config file for Python logging.
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# Shared SQLAlchemy metadata for autogenerate support.
target_metadata = Base.metadata


def get_database_url() -> str:
    """Return the MySQL SQLAlchemy URL from application settings."""
    return settings.DATABASE_URL


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode without a live DBAPI connection."""
    url = get_database_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        compare_server_default=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode using an Engine connection."""
    configuration = config.get_section(config.config_ini_section, {})
    configuration["sqlalchemy.url"] = get_database_url()

    connectable = engine_from_config(
        configuration,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            compare_server_default=True,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
