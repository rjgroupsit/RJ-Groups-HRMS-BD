from app.core.database import SessionLocal
from app.modules.auth.models import Role


DEFAULT_ROLES = [
    {
        "role_name": "MD",
        "description": "Managing Director"
    },
    {
        "role_name": "DIRECTOR",
        "description": "Company Director"
    },
    {
        "role_name": "HR_HEAD",
        "description": "Human Resources Department Head"
    },
    {
        "role_name": "IT_HEAD",
        "description": "IT Department Head"
    },
    {
        "role_name": "MANAGER",
        "description": "Department or Project Manager"
    },
    {
        "role_name": "TEAM_LEADER",
        "description": "Team Leader"
    },
    {
        "role_name": "EMPLOYEE",
        "description": "Company Employee"
    }
]


def seed_roles():
    db = SessionLocal()

    try:
        for role_data in DEFAULT_ROLES:

            existing_role = (
                db.query(Role)
                .filter(
                    Role.role_name == role_data["role_name"]
                )
                .first()
            )

            if not existing_role:
                role = Role(**role_data)
                db.add(role)

        db.commit()

        print("Default roles inserted successfully.")

    except Exception as error:
        db.rollback()
        print(f"Error inserting roles: {error}")
        raise

    finally:
        db.close()


if __name__ == "__main__":
    seed_roles()