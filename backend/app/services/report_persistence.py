import json
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import case, distinct, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from app.core.config import get_settings, uses_legacy_demo_fixtures
from app.models.alert import AlertHistory, MailHealthIncident
from app.models.delivery_event import DeliveryEvent
from app.models.dns_cache import DNSCache, DNSRecordChange, DNSRecordSnapshot
from app.models.dns_posture_snapshot import DomainDNSPostureCurrent, DomainDNSPostureSnapshot
from app.models.dns_zone_baseline import DNSZoneBaseline
from app.models.domain import Domain, UserDomain
from app.models.health_score_snapshot import HealthScoreSnapshot
from app.models.report import (
    DMARCReport,
    DomainSourceDailyProjection,
    ForensicReport,
    ReportRecord,
    TLSReport,
    TLSReportFailure,
)
from app.models.workspace import Workspace
from app.services.demo_data import seed_demo_report_store
from app.services.dns_posture_snapshots import request_dns_posture_refresh
from app.services.organizations import require_organization_plan_limit
from app.services.report_store import ReportStore
from app.services.source_read_projection import materialize_source_projection
from app.services.workspaces import assign_default_workspace_to_unscoped_rows


def _parse_timestamp(value: Any) -> int:
    """Return a Unix timestamp from an int-like or ISO date value."""
    if value in (None, ""):
        return 0
    if isinstance(value, (int, float)):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        pass
    try:
        return int(datetime.fromisoformat(str(value)).timestamp())
    except (TypeError, ValueError):
        return 0


def _iso_from_timestamp(value: int) -> str:
    if not value:
        return ""
    return datetime.fromtimestamp(value, tz=timezone.utc).isoformat()


def _loads_json_list(value: Optional[str]) -> Optional[List[Dict[str, Any]]]:
    if not value:
        return None
    try:
        decoded = json.loads(value)
    except (json.JSONDecodeError, TypeError):
        return None
    return decoded if isinstance(decoded, list) else None


def _loads_json_dict(value: Optional[str]) -> Optional[Dict[str, Any]]:
    if not value:
        return None
    try:
        decoded = json.loads(value)
    except (json.JSONDecodeError, TypeError):
        return None
    return decoded if isinstance(decoded, dict) else None


def _json_or_none(value: Any) -> Optional[str]:
    if value in (None, "", [], {}):
        return None
    return json.dumps(value, sort_keys=True)


def _result_text(record: Dict[str, Any], key: str) -> str:
    """Return a scalar evaluated result without discarding auth details."""
    for value in (record.get(f"{key}_result"), record.get(key)):
        if isinstance(value, str) and value:
            return value
    return "unknown"


def _policy_parts(report: Dict[str, Any]) -> Dict[str, Any]:
    policy = report.get("policy") or {}
    if isinstance(policy, str):
        return {"p": policy, "sp": "", "pct": "100"}
    if not isinstance(policy, dict):
        return {"p": "none", "sp": "", "pct": "100"}
    return {
        "p": policy.get("p", "none"),
        "sp": policy.get("sp", ""),
        "pct": str(policy.get("pct", "100")),
        "np": policy.get("np"),
        "fo": policy.get("fo"),
        "adkim": policy.get("adkim") or report.get("adkim"),
        "aspf": policy.get("aspf") or report.get("aspf"),
        "testing": policy.get("testing"),
        "discovery_method": policy.get("discovery_method"),
    }


def _record_message_count(record: Dict[str, Any]) -> int:
    try:
        count = int(record.get("count") or 0)
    except (AttributeError, TypeError, ValueError) as exc:
        raise ValueError("DMARC record count must be an integer") from exc
    if count < 0:
        raise ValueError("DMARC record count cannot be negative")
    return count


def _aggregate_message_count(report: Dict[str, Any]) -> int:
    return sum(_record_message_count(record) for record in report.get("records") or [])


def _require_message_volume_limit(
    db: Session,
    *,
    workspace_id: Optional[int],
    report: Dict[str, Any],
) -> None:
    if workspace_id is None:
        return
    increment = _aggregate_message_count(report)
    if increment <= 0:
        return
    workspace = db.query(Workspace).filter(Workspace.id == workspace_id).first()
    if workspace is None or workspace.organization is None:
        return
    require_organization_plan_limit(
        db,
        workspace.organization,
        "aggregate_messages",
        increment=increment,
    )


def report_exists(
    db: Session,
    domain_name: str,
    report_id: str,
    *,
    workspace_id: Optional[int] = None,
) -> bool:
    """Return True when the domain/report ID pair is already persisted."""
    if not report_id:
        return False
    query = (
        db.query(DMARCReport.id)
        .join(Domain, DMARCReport.domain_id == Domain.id)
        .filter(Domain.name == domain_name, DMARCReport.report_id == report_id)
    )
    if workspace_id is not None:
        query = query.filter(Domain.workspace_id == workspace_id)
    return query.first() is not None


def _get_or_create_domain(
    db: Session,
    domain_name: str,
    policy: Dict[str, Any],
    workspace_id: int,
) -> Domain:
    domain = (
        db.query(Domain)
        .filter(Domain.name == domain_name, Domain.workspace_id == workspace_id)
        # PostgreSQL serializes imports for an existing domain.  SQLite does
        # not implement row-level FOR UPDATE; its coarse transaction locking
        # remains the honest portability limit until a schema constraint can
        # be introduced after a guarded duplicate preflight.
        .with_for_update()
        .first()
    )
    if domain is None:
        candidate = Domain(name=domain_name, dmarc_policy=policy["p"], workspace_id=workspace_id)
        try:
            # Keep a possible unique-name race inside a SAVEPOINT so the
            # caller's transaction remains usable after the losing insert.
            with db.begin_nested():
                db.add(candidate)
                db.flush()
            domain = candidate
        except IntegrityError:
            domain = (
                db.query(Domain)
                .filter(Domain.name == domain_name, Domain.workspace_id == workspace_id)
                .with_for_update()
                .first()
            )
            if domain is None:
                raise
    elif policy.get("p"):
        domain.dmarc_policy = policy["p"]
    return domain


def save_parsed_report(
    db: Session,
    report: Dict[str, Any],
    *,
    workspace_id: Optional[int] = None,
) -> tuple[DMARCReport, bool]:
    """Persist a parsed DMARC report and its records.

    Returns ``(row, created)``. The caller owns the transaction and should
    commit after all related work has completed.
    """
    domain_name = report.get("domain") or "unknown"
    report_id = report.get("report_id") or ""
    policy = _policy_parts(report)
    if workspace_id is None:
        workspace = assign_default_workspace_to_unscoped_rows(db, commit=False)
        workspace_id = workspace.id

    domain = _get_or_create_domain(db, domain_name, policy, workspace_id)

    existing = (
        db.query(DMARCReport)
        .filter(DMARCReport.domain_id == domain.id, DMARCReport.report_id == report_id)
        .first()
    )
    if existing is not None:
        return existing, False

    _require_message_volume_limit(db, workspace_id=workspace_id, report=report)

    begin_ts = _parse_timestamp(report.get("begin_timestamp") or report.get("begin_date"))
    end_ts = _parse_timestamp(report.get("end_timestamp") or report.get("end_date"))
    pct = _parse_timestamp(policy.get("pct")) or 100

    db_report = DMARCReport(
        domain_id=domain.id,
        report_id=report_id,
        org_name=report.get("org_name") or "",
        begin_date=begin_ts,
        end_date=end_ts,
        source_email=report.get("email") or report.get("source_email"),
        extra_contact_info=report.get("extra_contact_info") or None,
        generator=report.get("generator") or None,
        report_errors=_json_or_none(report.get("errors")),
        policy=policy["p"],
        subdomain_policy=policy.get("sp") or None,
        non_subdomain_policy=policy.get("np") or None,
        adkim=policy.get("adkim") or None,
        aspf=policy.get("aspf") or None,
        percentage=pct,
        failure_options=policy.get("fo") or None,
        testing=policy.get("testing") or None,
        discovery_method=policy.get("discovery_method") or None,
        schema_version=report.get("schema_version") or None,
        report_variant=report.get("variant") or None,
        xml_namespace=report.get("xml_namespace") or None,
        report_extensions=_json_or_none(report.get("extensions")),
    )
    db.add(db_report)
    db.flush()

    for record in report.get("records", []):
        db.add(
            ReportRecord(
                report_id=db_report.id,
                source_ip=record.get("source_ip") or "unknown",
                count=_record_message_count(record),
                disposition=record.get("disposition") or "none",
                dkim=_result_text(record, "dkim"),
                spf=_result_text(record, "spf"),
                header_from=record.get("header_from"),
                envelope_from=record.get("envelope_from"),
                envelope_to=record.get("envelope_to"),
                dkim_auth_details=(
                    json.dumps(record.get("dkim")) if isinstance(record.get("dkim"), list) else None
                ),
                spf_auth_details=(
                    json.dumps(record.get("spf")) if isinstance(record.get("spf"), list) else None
                ),
                policy_override_reasons=_json_or_none(record.get("policy_override_reasons")),
                record_extensions=_json_or_none(record.get("extensions")),
            )
        )

    materialize_source_projection(
        db,
        report,
        domain_id=domain.id,
        db_report=db_report,
    )
    # Do not resolve DNS while importing a report. Ingest only records the
    # selector inventory and lets the coalesced posture worker collect it.
    observed_selectors = [
        item.strip() for item in (domain.dkim_selectors or "").split(",") if item.strip()
    ]
    for record in report.get("records") or []:
        for dkim in record.get("dkim") or []:
            if isinstance(dkim, dict) and str(dkim.get("selector") or "").strip():
                observed_selectors.append(str(dkim["selector"]).strip())
    request_dns_posture_refresh(
        db,
        domain=domain,
        selectors=observed_selectors,
        trigger="report_ingest",
    )

    return db_report, True


def persisted_report_to_dict(report: DMARCReport) -> Dict[str, Any]:
    """Convert persisted report rows into the parsed-report shape used by the UI."""
    records: List[Dict[str, Any]] = []
    total_count = 0
    passed_count = 0

    for record in report.records:
        count = int(record.count or 0)
        dkim_result = record.dkim or "unknown"
        spf_result = record.spf or "unknown"
        total_count += count
        if dkim_result == "pass" or spf_result == "pass":
            passed_count += count

        records.append(
            {
                "source_ip": record.source_ip,
                "count": count,
                "disposition": record.disposition or "none",
                "dkim_result": dkim_result,
                "spf_result": spf_result,
                "header_from": record.header_from or "",
                "envelope_from": record.envelope_from or "",
                "envelope_to": record.envelope_to or "",
                "dkim": _loads_json_list(record.dkim_auth_details) or [],
                "spf": _loads_json_list(record.spf_auth_details) or [],
                "policy_override_reasons": (_loads_json_list(record.policy_override_reasons) or []),
                "extensions": _loads_json_dict(record.record_extensions) or {},
                "source_evidence": _loads_json_dict(record.source_evidence) or {},
            }
        )

    failed_count = total_count - passed_count
    pass_rate = round(passed_count / total_count * 100, 1) if total_count > 0 else 0.0
    return {
        "domain": report.domain.name if report.domain else "unknown",
        "report_id": report.report_id,
        "org_name": report.org_name,
        "email": report.source_email or "",
        "extra_contact_info": report.extra_contact_info or "",
        "generator": report.generator or "",
        "errors": _loads_json_list(report.report_errors) or [],
        "variant": report.report_variant or "",
        "schema_version": report.schema_version or "",
        "xml_namespace": report.xml_namespace or "",
        "extensions": _loads_json_dict(report.report_extensions) or {},
        "begin_date": _iso_from_timestamp(report.begin_date),
        "end_date": _iso_from_timestamp(report.end_date),
        "begin_timestamp": report.begin_date,
        "end_timestamp": report.end_date,
        "policy": {
            "p": report.policy or "none",
            "sp": report.subdomain_policy or "",
            "np": report.non_subdomain_policy or "",
            "pct": str(report.percentage or 100),
            "fo": report.failure_options or "",
            "adkim": report.adkim or "",
            "aspf": report.aspf or "",
            "testing": report.testing or "",
            "discovery_method": report.discovery_method or "",
        },
        "records": records,
        "summary": {
            "total_count": total_count,
            "passed_count": passed_count,
            "failed_count": failed_count,
            "pass_rate": pass_rate,
        },
    }


def hydrate_report_store_from_db(
    db: Session,
    store: Optional[ReportStore] = None,
    *,
    workspace_id: Optional[int] = None,
) -> int:
    """Load persisted reports into ReportStore when the database has report rows."""
    if uses_legacy_demo_fixtures(get_settings()):
        return seed_demo_report_store(store)

    count_query = db.query(DMARCReport.id)
    if workspace_id is not None:
        count_query = count_query.join(Domain, DMARCReport.domain_id == Domain.id).filter(
            Domain.workspace_id == workspace_id
        )
    report_count = count_query.count()

    store = store or ReportStore.get_instance()
    if workspace_id is not None:
        store.clear()
    if report_count == 0:
        return 0

    query = db.query(DMARCReport).options(
        selectinload(DMARCReport.domain),
        selectinload(DMARCReport.records),
    )
    if workspace_id is not None:
        query = query.join(Domain, DMARCReport.domain_id == Domain.id).filter(
            Domain.workspace_id == workspace_id
        )
    else:
        store.clear()
    reports = query.order_by(DMARCReport.end_date.desc()).all()
    store.add_reports(persisted_report_to_dict(report) for report in reports)
    return len(reports)


def hydrate_domain_report_store_from_db(
    db: Session,
    store: Optional[ReportStore],
    domain_name: str,
    *,
    workspace_id: Optional[int] = None,
    days: Optional[int] = None,
    limit: Optional[int] = None,
) -> int:
    """Load persisted reports for one domain into a fresh ReportStore.

    ``days`` is used by interactive views that only need current evidence. It
    prevents a large historic report archive from being hydrated just to show a
    single domain decision.
    """
    store = store or ReportStore()
    store.clear()
    query = (
        db.query(DMARCReport)
        .join(Domain, DMARCReport.domain_id == Domain.id)
        .options(
            selectinload(DMARCReport.domain),
            selectinload(DMARCReport.records),
        )
        .filter(Domain.name == domain_name)
    )
    if workspace_id is not None:
        query = query.filter(Domain.workspace_id == workspace_id)
    if days is not None:
        # DMARCReport.end_date is persisted as a Unix timestamp.  Comparing it
        # to a datetime happens to be permissive in SQLite but fails in
        # PostgreSQL and prevents every time-scoped domain read from using its
        # database filter.
        cutoff = int(time.time()) - (max(1, int(days)) * 24 * 60 * 60)
        query = query.filter(DMARCReport.end_date >= cutoff)
    query = query.order_by(DMARCReport.end_date.desc())
    if limit is not None:
        query = query.limit(max(1, int(limit)))
    reports = query.all()
    store.add_reports(persisted_report_to_dict(report) for report in reports)
    return len(reports)


def domain_summaries_from_db(
    db: Session,
    *,
    workspace_id: Optional[int] = None,
) -> Dict[str, Dict[str, Any]]:
    """Return per-domain report aggregates without hydrating full report rows."""
    passed_count = func.coalesce(
        func.sum(
            case(
                (
                    or_(ReportRecord.dkim == "pass", ReportRecord.spf == "pass"),
                    ReportRecord.count,
                ),
                else_=0,
            )
        ),
        0,
    )
    total_count = func.coalesce(func.sum(ReportRecord.count), 0)
    query = (
        db.query(
            Domain.name.label("domain_name"),
            Domain.dmarc_policy.label("policy"),
            func.count(distinct(DMARCReport.id)).label("reports_processed"),
            total_count.label("total_count"),
            passed_count.label("passed_count"),
        )
        .outerjoin(DMARCReport, DMARCReport.domain_id == Domain.id)
        .outerjoin(ReportRecord, ReportRecord.report_id == DMARCReport.id)
        .filter(Domain.active == True)  # noqa: E712
        .group_by(Domain.id, Domain.name, Domain.dmarc_policy)
        .order_by(Domain.name)
    )
    if workspace_id is not None:
        query = query.filter(Domain.workspace_id == workspace_id)

    summaries: Dict[str, Dict[str, Any]] = {}
    for row in query.all():
        total = int(row.total_count or 0)
        passed = int(row.passed_count or 0)
        failed = max(0, total - passed)
        summaries[row.domain_name] = {
            "total_count": total,
            "passed_count": passed,
            "failed_count": failed,
            "reports_processed": int(row.reports_processed or 0),
            "compliance_rate": round((passed / total) * 100, 1) if total > 0 else 0.0,
            "policy": row.policy,
        }
    return summaries


def domain_summary_from_db(db: Session, *, domain_id: int) -> Dict[str, Any]:
    """Return one domain's report totals without hydrating report payloads."""
    passed_count = func.coalesce(
        func.sum(
            case(
                (
                    or_(ReportRecord.dkim == "pass", ReportRecord.spf == "pass"),
                    ReportRecord.count,
                ),
                else_=0,
            )
        ),
        0,
    )
    total_count = func.coalesce(func.sum(ReportRecord.count), 0)
    row = (
        db.query(
            func.count(distinct(DMARCReport.id)).label("reports_processed"),
            total_count.label("total_count"),
            passed_count.label("passed_count"),
        )
        .select_from(DMARCReport)
        .outerjoin(ReportRecord, ReportRecord.report_id == DMARCReport.id)
        .filter(DMARCReport.domain_id == domain_id)
        .one()
    )
    total = int(row.total_count or 0)
    passed = int(row.passed_count or 0)
    return {
        "total_count": total,
        "passed_count": passed,
        "failed_count": max(0, total - passed),
        "reports_processed": int(row.reports_processed or 0),
        "compliance_rate": round((passed / total) * 100, 1) if total else 0.0,
    }


def domain_reports_and_timeline_from_db(
    db: Session,
    *,
    domain_id: int,
    limit: int,
) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Read recent reports and daily compliance evidence without a ReportStore."""
    reports = (
        db.query(DMARCReport)
        .options(selectinload(DMARCReport.domain), selectinload(DMARCReport.records))
        .filter(DMARCReport.domain_id == domain_id)
        .order_by(DMARCReport.end_date.desc())
        .limit(max(1, limit))
        .all()
    )
    passed_count = func.coalesce(
        func.sum(
            case(
                (
                    or_(ReportRecord.dkim == "pass", ReportRecord.spf == "pass"),
                    ReportRecord.count,
                ),
                else_=0,
            )
        ),
        0,
    )
    total_count = func.coalesce(func.sum(ReportRecord.count), 0)
    daily_rows = (
        db.query(
            DMARCReport.begin_date.label("begin_date"),
            total_count.label("total_count"),
            passed_count.label("passed_count"),
        )
        .outerjoin(ReportRecord, ReportRecord.report_id == DMARCReport.id)
        .filter(DMARCReport.domain_id == domain_id)
        .group_by(DMARCReport.begin_date)
        .order_by(DMARCReport.begin_date.asc())
        .all()
    )
    timeline = []
    for row in daily_rows:
        total = int(row.total_count or 0)
        passed = int(row.passed_count or 0)
        failed = max(0, total - passed)
        timeline.append(
            {
                "date": _iso_from_timestamp(int(row.begin_date or 0))[:10],
                "total": total,
                "volume": total,
                "passed": passed,
                "failed": failed,
                "compliance_rate": round((passed / total) * 100, 1) if total else 0.0,
                "failure_rate": round((failed / total) * 100, 1) if total else 0.0,
            }
        )
    return [persisted_report_to_dict(report) for report in reports], timeline


def delete_persisted_report(
    db: Session,
    domain_name: str,
    report_id: str,
    *,
    workspace_id: Optional[int] = None,
) -> bool:
    """Delete a persisted report by domain/report ID."""
    query = (
        db.query(DMARCReport)
        .join(Domain, DMARCReport.domain_id == Domain.id)
        .filter(Domain.name == domain_name, DMARCReport.report_id == report_id)
    )
    if workspace_id is not None:
        query = query.filter(Domain.workspace_id == workspace_id)
    report = query.first()
    if report is None:
        return False
    # Projections combine same-day source rows across reports. Rebuild this
    # domain lazily in the background so deletion never leaves stale counters.
    db.query(DomainSourceDailyProjection).filter(
        DomainSourceDailyProjection.domain_id == report.domain_id
    ).delete(synchronize_session=False)
    db.query(DMARCReport).filter(DMARCReport.domain_id == report.domain_id).update(
        {DMARCReport.source_projection_at: None},
        synchronize_session=False,
    )
    db.delete(report)
    return True


def delete_persisted_domain(db: Session, domain_name: str, *, workspace_id: int) -> bool:
    """Delete a workspace domain with everything stored for it.

    Child rows are removed in bulk and in foreign-key order: no foreign key to
    ``domains`` cascades in the database, and loading every report to let the ORM
    cascade would read the domain's whole archive. The caller commits.
    """
    domain = (
        db.query(Domain)
        .filter(Domain.name == domain_name, Domain.workspace_id == workspace_id)
        # Wait for an import that is storing a report for this domain.
        .with_for_update()
        .first()
    )
    if domain is None:
        return False

    def remove(model: Any, *conditions: Any) -> None:
        db.query(model).filter(*conditions).delete(synchronize_session=False)

    db.flush()
    reports = select(DMARCReport.id).where(DMARCReport.domain_id == domain.id)
    tls_reports = select(TLSReport.id).where(TLSReport.domain_id == domain.id)
    remove(ReportRecord, ReportRecord.report_id.in_(reports))
    remove(TLSReportFailure, TLSReportFailure.report_id.in_(tls_reports))
    for model in (
        DMARCReport,
        TLSReport,
        ForensicReport,
        DomainSourceDailyProjection,
        DomainDNSPostureCurrent,
        DomainDNSPostureSnapshot,
        UserDomain,
    ):
        remove(model, model.domain_id == domain.id)

    # These tables have no foreign key. Domain names are unique across
    # workspaces, so rows without a workspace belong to this domain as well.
    for model in (AlertHistory, DNSCache, DNSRecordSnapshot, DNSRecordChange):
        remove(model, model.domain == domain_name)
    for model in (DeliveryEvent, DNSZoneBaseline, MailHealthIncident):
        remove(model, model.workspace_id == workspace_id, model.domain == domain_name)
    remove(
        HealthScoreSnapshot,
        HealthScoreSnapshot.workspace_id == workspace_id,
        HealthScoreSnapshot.domain_name == domain_name,
    )
    remove(Domain, Domain.id == domain.id)
    db.expire_all()
    return True
