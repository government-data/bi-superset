"""superset-init: run once at install and at every update, before the web
service starts (core decision 0089, point 6). Migrates Superset's metadata
database, makes or updates the Trino connection from the sql-query
provider's endpoint (QD_TRINO_URL), runs `superset init` (which makes the
connection's permission), makes the module's roles and superset-init's own
user. Every step can run twice. The shipped dashboards' import comes with
step 9. Prints names only, never a secret.

    python superset_init.py
"""

import os
import subprocess
from urllib.parse import urlsplit

# Role -> the Superset role it starts from. QD Guest gets no datasource
# permission: a guest reaches a dataset only through a chart of the
# dashboard its token names (decision 0089, V3).
ROLES = {"QD Viewer": "Gamma", "QD Author": "Alpha", "QD Guest": "Gamma"}
INIT_USER = "bi-superset-init"
# The one data source: Trino's gold catalog, read-only (core decision 0089,
# point 3). Each statement runs as the person (superset_config's mutator).
DATABASE = "Quality results"
CATALOG = "gold"


def trino_uri(url):
    """The SQLAlchemy URI of the provider's endpoint: https://<host>[:port]
    becomes trino://<host>:<port>/gold; anything else is refused."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.query:
        raise SystemExit(f"QD_TRINO_URL {url!r} is not the https:// endpoint of a sql-query provider")
    return f"trino://{parts.hostname}:{parts.port or 443}/{CATALOG}"


def trino_database(db, uri):
    """The Trino connection, made once and set to the endpoint each run: no
    DML, no CTAS, no upload, no async (no Celery)."""
    from superset.models.core import Database

    found = db.session.query(Database).filter_by(database_name=DATABASE).one_or_none()
    if found is None:
        found = Database(database_name=DATABASE)
        db.session.add(found)
    found.set_sqlalchemy_uri(uri)
    found.expose_in_sqllab = True
    for flag in ("allow_dml", "allow_ctas", "allow_cvas", "allow_file_upload", "allow_run_async",
                 "impersonate_user"):
        setattr(found, flag, False)
    print("database:", DATABASE, uri)


def trino_database_perm(db):
    from superset.models.core import Database

    return db.session.query(Database).filter_by(database_name=DATABASE).one().perm


def roles(sm, database_perm):
    for role, base in ROLES.items():
        sm.copy_role(base, role, merge=False)
    every = sm.find_permission_view_menu("all_datasource_access", "all_datasource_access")
    # Authors query the connection in SQL Lab; viewers read through datasets.
    connection = sm.find_permission_view_menu("database_access", database_perm)
    for role in ("QD Viewer", "QD Author"):
        r = sm.find_role(role)
        author = role == "QD Author"
        add = [every] + ([connection] + list(sm.find_role("sql_lab").permissions) if author else [])
        for pvm in add:
            if pvm and pvm not in r.permissions:
                r.permissions.append(pvm)


def init_user(sm):
    """The importers make the current user the owner of what they import:
    superset-init's own user, an Admin that cannot sign in."""
    user = sm.find_user(username=INIT_USER)
    if user is None:
        user = sm.add_user(INIT_USER, "superset-init", "bi-superset", "bi-superset-init@invalid.example",
                           [sm.find_role("Admin")], password=os.urandom(24).hex())
    user.active = False


def main():
    uri = trino_uri(os.environ.get("QD_TRINO_URL", ""))
    subprocess.run(["superset", "db", "upgrade"], check=True)
    from superset.app import create_app

    with create_app().app_context():
        from superset import db, security_manager as sm

        trino_database(db, uri)
        db.session.commit()
        # Its own process, as before: makes the connection's database_access.
        subprocess.run(["superset", "init"], check=True)
        db.session.expire_all()
        roles(sm, trino_database_perm(db))
        init_user(sm)
        db.session.commit()
        print("roles:", ", ".join(sorted(r.name for r in sm.get_all_roles())))


if __name__ == "__main__":
    main()
