from getpass import getpass

from email_validator import EmailNotValidError, validate_email
from sqlalchemy import func

from app.core.config import settings
from app.core.database import SessionLocal
from app.core.security import hash_password, utc_now
from app.modules.auth.models import Role, User


def create_initial_md():

    db = SessionLocal()

    try:
        # Check whether MD account already exists
        existing_md = (
            db.query(User)
            .join(Role, User.role_id == Role.id)
            .filter(Role.role_name == "MD")
            .first()
        )

        if existing_md:
            print("MD account already exists.")
            return

        # Get MD role
        md_role = (
            db.query(Role)
            .filter(Role.role_name == "MD")
            .first()
        )

        if not md_role:
            print("MD role not found. Run seed_roles.py first.")
            return

        # Get account details
        print("\n===== INITIAL MD ACCOUNT CREATION =====")

        raw_email = input("Enter MD email: ").strip()
        if not raw_email:
            print("Email is required.")
            return

        try:
            validated = validate_email(raw_email, check_deliverability=False)
            email = validated.normalized.lower()
        except EmailNotValidError as exc:
            print(f"Invalid email address: {exc}")
            return

        # Check email availability
        existing_email = (
            db.query(User)
            .filter(func.lower(User.email) == email)
            .first()
        )

        if existing_email:
            print("Email already exists.")
            return

        raw_username = input("Enter optional display username (leave blank to skip): ").strip()
        username = raw_username or None

        if username:
            existing_username = (
                db.query(User)
                .filter(User.username == username)
                .first()
            )
            if existing_username:
                print("Username already exists.")
                return

        # Get password securely
        password = getpass("Enter MD password: ")
        confirm_password = getpass("Confirm MD password: ")

        if password != confirm_password:
            print("Passwords do not match.")
            return

        if len(password) < settings.MIN_PASSWORD_LENGTH:
            print(
                f"Password must contain at least "
                f"{settings.MIN_PASSWORD_LENGTH} characters."
            )
            return

        # Hash password with Argon2
        password_hash = hash_password(password)

        # Create MD account
        md_user = User(
            username=username,
            email=email,
            password_hash=password_hash,
            role_id=md_role.id,
            is_active=True,
            is_locked=False,
            failed_login_attempts=0,
            password_changed_at=utc_now(),
            created_by=None,
            updated_by=None
        )

        db.add(md_user)
        db.commit()

        print("\nMD account created successfully!")
        print(f"Email: {email}")
        if username:
            print(f"Display Username: {username}")
        print("Password: Stored securely as Argon2 hash.")
        print("Role: MD")
        print("Account Status: Active")

    except Exception as error:
        db.rollback()
        print(f"Error creating MD account: {error}")
        raise

    finally:
        db.close()


if __name__ == "__main__":
    create_initial_md()