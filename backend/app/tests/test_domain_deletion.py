"""Deleting a domain removes every linked row and nothing else."""

from datetime import date, datetime

import pytest
from sqlalchemy import Date, DateTime, Integer, event, func, select

from app.core.database import Base
from app.models.domain import Domain
from app.models.user import User
from app.models.workspace import Workspace
from app.services.workspaces import get_or_create_default_workspace

GONE = "gone.example"
KEPT = "kept.example"
OTHER = "other-workspace.example"
# History of what an import did, not data about a domain.
UNLINKED = {"mail_source_imports", "workspace_audit_logs"}


def _domain_tables():
    """Return tables that reference a domain, parents first."""
    linked = {"domains"}
    tables = []
    for table in Base.metadata.sorted_tables:
        parents = {key.column.table.name for key in table.foreign_keys}
        named = {"domain", "domain_name"} & set(table.columns.keys())
        if table.name not in linked | UNLINKED and (parents & linked or named):
            linked.add(table.name)
            tables.append(table)
    return tables


def _fill(db, table, domain, inserted):  # noqa: C901
    """Insert one row for a domain, following its foreign keys."""
    values = {}
    for column in table.columns:
        if column.primary_key:
            continue
        parent = next((key.column.table.name for key in column.foreign_keys), None)
        if parent == "domains":
            values[column.name] = domain.id
        elif parent == "workspaces":
            values[column.name] = domain.workspace_id
        elif parent == "users":
            values[column.name] = domain.workspace.users[0].id
        elif parent in inserted:
            values[column.name] = inserted[parent]
        elif parent or (column.nullable and column.name != "domain"):
            continue
        elif column.name in {"domain", "domain_name"}:
            values[column.name] = domain.name
        elif isinstance(column.type, DateTime):
            values[column.name] = datetime(2026, 1, 1)
        elif isinstance(column.type, Date):
            values[column.name] = date(2026, 1, 1)
        elif isinstance(column.type, Integer) or column.type.python_type is bool:
            values[column.name] = 1
        else:
            length = getattr(column.type, "length", None) or 30
            values[column.name] = f"{domain.id}-{column.name}"[:length]
    inserted[table.name] = db.execute(table.insert().values(**values)).inserted_primary_key[0]


def _rows(db, table, inserted):
    query = select(func.count()).select_from(table).where(table.c.id == inserted[table.name])
    return db.execute(query).scalar()


@pytest.fixture()
def linked_domains(db_session):
    """Three domains with one row in every linked table, foreign keys enforced."""

    @event.listens_for(db_session.get_bind(), "checkout")
    def enforce(connection, _record, _proxy):
        connection.execute("PRAGMA foreign_keys=ON")

    first = get_or_create_default_workspace(db_session)
    second = Workspace(slug="second", name="Second", active=True)
    db_session.add(second)
    db_session.commit()
    filled = {}
    for name, workspace in ((GONE, first), (KEPT, first), (OTHER, second)):
        domain = Domain(name=name, workspace_id=workspace.id, active=True)
        user = User(email=f"user@{name}", workspace_id=workspace.id)
        db_session.add_all([domain, user])
        db_session.flush()
        filled[name] = {}
        for table in _domain_tables():
            _fill(db_session, table, domain, filled[name])
    # The posture tables were what blocked deletion in production.
    assert {
        "domain_dns_posture_current",
        "domain_dns_posture_snapshots",
        "domain_source_daily_projections",
        "tls_report_failures",
        "health_score_snapshots",
    } <= set(filled[GONE])
    db_session.commit()
    assert db_session.connection().exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
    yield filled
    db_session.rollback()
    db_session.connection().exec_driver_sql("PRAGMA foreign_keys=OFF")


def test_delete_removes_every_linked_row_and_no_other_domain(
    authed_client, db_session, linked_domains
):
    filled = linked_domains

    response = authed_client.delete(f"/api/v1/domains/{GONE}")
    assert response.status_code == 204

    for table in _domain_tables():
        assert _rows(db_session, table, filled[GONE]) == 0, table.name
        assert _rows(db_session, table, filled[KEPT]) == 1, table.name
        assert _rows(db_session, table, filled[OTHER]) == 1, table.name
    names = {name for (name,) in db_session.query(Domain.name)}
    assert names == {KEPT, OTHER}
