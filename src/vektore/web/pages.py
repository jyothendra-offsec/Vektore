"""Server-rendered pages (HTML). The JSON API lives in web/api.py."""

import re
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from vektore.config import Settings
from vektore.cve import build as cve_build
from vektore.cve.candidates import confirm_candidate
from vektore.cve.db import cve_data_exists
from vektore.paths.service import ordered_paths
from vektore.rules.engine import coverage_stats, run_rules
from vektore.services.attempts import record_manual_attempt
from vektore.services.quarantine import ScopeValueError, admit_entry, discard
from vektore.services.timeline import build_timeline
from vektore.storage.evidence import EvidenceStore
from vektore.storage.models import (
    AttackPath,
    Attempt,
    AttemptResult,
    AuditLog,
    Chain,
    Credential,
    CveCandidate,
    CveConfidence,
    EntityType,
    Evidence,
    Fact,
    Host,
    Quarantine,
    QuarantineStatus,
    Service,
)
from vektore.storage.registry import (
    SLUG_RE,
    EngagementInfo,
    InvalidSlugError,
    create_engagement,
    engagement_dir,
    get_engine,
    list_engagements,
)
from vektore.web.api import (
    CredentialOut,
    _candidate_out,
    _gather_report,
    _report_summary,
    get_engagement,
    get_session,
    get_settings_dep,
    ordered_candidates,
)

router = APIRouter()
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:64].strip("-")
    return slug


def _parse_scope(text: str) -> list[str]:
    return [part.strip() for line in text.splitlines() for part in line.split(",") if part.strip()]


def _engagement_card(settings: Settings, info: EngagementInfo) -> dict:
    """One engagement summarised for the index grid: host/credential counts + last activity."""
    hosts = credentials = 0
    last_activity = None
    try:
        with Session(get_engine(settings.data_dir, info.slug)) as session:
            hosts = session.scalar(select(func.count()).select_from(Host)) or 0
            credentials = session.scalar(select(func.count()).select_from(Credential)) or 0
            latest_upload = session.scalar(select(func.max(Evidence.uploaded_at)))
            latest_audit = session.scalar(select(func.max(AuditLog.created_at)))
            latest = max((t for t in (latest_upload, latest_audit) if t), default=None)
            if latest is not None:
                last_activity = latest.date().isoformat()
    except FileNotFoundError:
        pass
    return {
        "slug": info.slug,
        "name": info.name,
        "scope": info.scope,
        "hosts": hosts,
        "credentials": credentials,
        "last_activity": last_activity,
    }


@router.get("/", response_class=HTMLResponse)
def index(
    request: Request, settings: Annotated[Settings, Depends(get_settings_dep)]
) -> HTMLResponse:
    engagements = [_engagement_card(settings, e) for e in list_engagements(settings.data_dir)]
    return templates.TemplateResponse(request, "index.html", {"engagements": engagements})


@router.get("/engagements/new", response_class=HTMLResponse)
def new_engagement_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request, "new.html", {})


@router.post("/engagements/new", response_model=None)
def create_engagement_form(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings_dep)],
    name: Annotated[str, Form()],
    scope: Annotated[str, Form()],
    description: Annotated[str | None, Form()] = None,
) -> HTMLResponse | RedirectResponse:
    def fail(message: str) -> HTMLResponse:
        return templates.TemplateResponse(
            request,
            "new.html",
            {"error": message, "name": name, "scope": scope, "description": description},
            status_code=400,
        )

    slug = _slugify(name)
    if not SLUG_RE.match(slug):
        return fail("Could not derive a valid slug from the name. Use letters or digits.")
    scope_items = _parse_scope(scope)
    if not scope_items:
        return fail("Add at least one scope entry (CIDR, IP, or domain).")
    try:
        create_engagement(settings.data_dir, slug, name, scope_items)
    except FileExistsError:
        return fail(f"An engagement with slug {slug!r} already exists.")
    except (ValueError, InvalidSlugError) as exc:
        return fail(str(exc))
    return RedirectResponse(f"/engagements/{slug}/upload", status_code=303)


@router.get("/engagements/{slug}/upload", response_class=HTMLResponse)
def upload_page(
    request: Request, engagement: Annotated[EngagementInfo, Depends(get_engagement)]
) -> HTMLResponse:
    return templates.TemplateResponse(request, "upload.html", {"engagement": engagement})


@router.get("/engagements/{slug}/missing", response_class=HTMLResponse)
def missing(
    request: Request,
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    session: Annotated[Session, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
) -> HTMLResponse:
    findings = run_rules(session, settings.rules_dir)
    weaknesses = [f for f in findings if f.kind == "weakness"]
    coverage = [f for f in findings if f.kind == "coverage"]
    checked, total = coverage_stats(session, settings.rules_dir)
    return templates.TemplateResponse(
        request,
        "missing.html",
        {
            "engagement": engagement,
            "weaknesses": weaknesses,
            "coverage": coverage,
            "coverage_checked": checked,
            "coverage_total": total,
            "coverage_pct": round(100 * checked / total) if total else 0,
            "cve_available": cve_data_exists(settings.data_dir),
        },
    )


def _recent_activity(session: Session, limit: int = 10) -> list[dict]:
    """Newest events first: file uploads and audited actions, merged."""
    events: list[dict] = []
    for ev in session.scalars(select(Evidence).order_by(Evidence.uploaded_at.desc()).limit(limit)):
        events.append(
            {
                "when": ev.uploaded_at,
                "kind": "upload",
                "text": f"Uploaded {ev.original_filename}"
                + (f" ({ev.parser_name})" if ev.parser_name else ""),
            }
        )
    for log in session.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit)):
        events.append({"when": log.created_at, "kind": "audit", "text": log.action})
    events.sort(key=lambda e: e["when"], reverse=True)
    return events[:limit]


@router.get("/engagements/{slug}/timeline", response_class=HTMLResponse)
def timeline_page(
    request: Request,
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    session: Annotated[Session, Depends(get_session)],
) -> HTMLResponse:
    timeline = build_timeline(session)
    return templates.TemplateResponse(
        request, "timeline.html", {"engagement": engagement, "timeline": timeline}
    )


def _fact_true_hosts(session: Session, key: str) -> set[int]:
    return {
        f.entity_id
        for f in session.scalars(
            select(Fact).where(Fact.entity_type == EntityType.HOST, Fact.key == key)
        )
        if f.value
    }


def _riskiest_hosts(session: Session, limit: int = 5) -> list[dict]:
    """Top hosts by exposure: confirmed/candidate CVEs, admin access, DC role."""
    dc_hosts = _fact_true_hosts(session, "ad.is_dc")
    admin_hosts = _fact_true_hosts(session, "smb.admin_access")
    cve_counts = dict(
        session.execute(
            select(CveCandidate.host_id, func.count())
            .where(CveCandidate.host_id.is_not(None))
            .group_by(CveCandidate.host_id)
        ).all()
    )
    svc_counts = dict(
        session.execute(select(Service.host_id, func.count()).group_by(Service.host_id)).all()
    )
    rows: list[dict] = []
    for host in session.scalars(select(Host)):
        cves = cve_counts.get(host.id, 0)
        is_admin = host.id in admin_hosts
        is_dc = host.id in dc_hosts
        if not (cves or is_admin or is_dc):
            continue
        rows.append(
            {
                "ip": host.ip,
                "cves": cves,
                "services": svc_counts.get(host.id, 0),
                "is_admin": is_admin,
                "is_dc": is_dc,
                "score": cves * 2 + (3 if is_dc else 0) + (2 if is_admin else 0),
            }
        )
    rows.sort(key=lambda r: (r["score"], r["cves"]), reverse=True)
    return rows[:limit]


def _chain_summary(session: Session) -> dict:
    chains = list(session.scalars(select(Chain)))
    return {
        "count": len(chains),
        "longest": max((c.length for c in chains), default=0),
        "reach_dc": sum(1 for c in chains if c.reaches_dc),
        "reach_admin": sum(1 for c in chains if c.reaches_admin),
    }


@router.get("/engagements/{slug}", response_class=HTMLResponse)
def engagement_home(
    request: Request,
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    session: Annotated[Session, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
) -> HTMLResponse:
    def count(model: type) -> int:
        return session.scalar(select(func.count()).select_from(model))

    findings = run_rules(session, settings.rules_dir)
    weaknesses = [f for f in findings if f.kind == "weakness"]
    sev = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for f in weaknesses:
        if f.severity in sev:
            sev[f.severity] += 1

    def cve_tier(tier: CveConfidence) -> int:
        return session.scalar(
            select(func.count()).select_from(CveCandidate).where(CveCandidate.confidence == tier)
        )

    checked, total = coverage_stats(session, settings.rules_dir)
    stats = {
        "hosts": count(Host),
        "services": count(Service),
        "credentials": count(Credential),
        "attempts": count(Attempt),
        "chains": count(Chain),
        "paths": count(AttackPath),
        "cve_confirmed": cve_tier(CveConfidence.CONFIRMED),
        "cve_medium": cve_tier(CveConfidence.MEDIUM),
        "cve_low": cve_tier(CveConfidence.LOW),
        "findings": sev,
        "coverage_checked": checked,
        "coverage_total": total,
        "coverage_pct": round(100 * checked / total) if total else 0,
    }
    return templates.TemplateResponse(
        request,
        "engagement.html",
        {
            "engagement": engagement,
            "stats": stats,
            "activity": _recent_activity(session),
            "riskiest": _riskiest_hosts(session),
            "chain_summary": _chain_summary(session),
            "cve_available": cve_data_exists(settings.data_dir),
        },
    )


@router.get("/engagements/{slug}/attempts", response_class=HTMLResponse)
def attempts_page(
    request: Request,
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    session: Annotated[Session, Depends(get_session)],
) -> HTMLResponse:
    attempts = list(
        session.scalars(select(Attempt).order_by(Attempt.timestamp.desc(), Attempt.id.desc()))
    )
    return templates.TemplateResponse(
        request, "attempts.html", {"engagement": engagement, "attempts": attempts}
    )


@router.post("/engagements/{slug}/attempts")
def add_attempt_form(
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    session: Annotated[Session, Depends(get_session)],
    tool: Annotated[str, Form()],
    target: Annotated[str, Form()],
    technique: Annotated[str, Form()],
    result: Annotated[AttemptResult, Form()],
    username: Annotated[str | None, Form()] = None,
    domain: Annotated[str | None, Form()] = None,
    host_ip: Annotated[str | None, Form()] = None,
    note: Annotated[str | None, Form()] = None,
) -> RedirectResponse:
    record_manual_attempt(
        session,
        tool=tool,
        target=target,
        technique=technique,
        result=result,
        username=username or None,
        domain=domain or None,
        host_ip=host_ip or None,
        note=note or None,
    )
    session.commit()
    return RedirectResponse(f"/engagements/{engagement.slug}/attempts", status_code=303)


@router.get("/engagements/{slug}/quarantine", response_class=HTMLResponse)
def quarantine_page(
    request: Request,
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    session: Annotated[Session, Depends(get_session)],
) -> HTMLResponse:
    rows = list(
        session.scalars(
            select(Quarantine)
            .where(Quarantine.status == QuarantineStatus.PENDING)
            .order_by(Quarantine.id)
        )
    )
    return templates.TemplateResponse(
        request, "quarantine.html", {"engagement": engagement, "rows": rows}
    )


@router.post("/engagements/{slug}/quarantine/{row_id}/discard")
def discard_form(
    row_id: int,
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    session: Annotated[Session, Depends(get_session)],
) -> RedirectResponse:
    discard(session, row_id)
    session.commit()
    return RedirectResponse(f"/engagements/{engagement.slug}/quarantine", status_code=303)


@router.post("/engagements/{slug}/quarantine/admit")
def admit_form(
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    session: Annotated[Session, Depends(get_session)],
    value: Annotated[str, Form()],
    reason: Annotated[str, Form()],
) -> RedirectResponse:
    try:
        admit_entry(session, value, reason)
        session.commit()
    except ScopeValueError:
        session.rollback()
    return RedirectResponse(f"/engagements/{engagement.slug}/quarantine", status_code=303)


@router.get("/engagements/{slug}/cve", response_class=HTMLResponse)
def cve_page(
    request: Request,
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    session: Annotated[Session, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
    tier: str | None = None,
) -> HTMLResponse:
    hosts = {h.id: h.ip for h in session.scalars(select(Host))}
    services = {s.id: s for s in session.scalars(select(Service))}
    rows = ordered_candidates(session)
    counts = {
        "confirmed": sum(1 for r in rows if r.confidence.value == "confirmed"),
        "medium": sum(1 for r in rows if r.confidence.value == "medium"),
        "low": sum(1 for r in rows if r.confidence.value == "low"),
    }
    if tier:
        rows = [r for r in rows if r.confidence.value == tier]
    candidates = [_candidate_out(r, hosts, services) for r in rows]
    return templates.TemplateResponse(
        request,
        "cve.html",
        {
            "engagement": engagement,
            "candidates": candidates,
            "counts": counts,
            "tier": tier,
            "cve_available": cve_data_exists(settings.data_dir),
        },
    )


@router.post("/engagements/{slug}/cve/{candidate_id}/confirm")
async def cve_confirm_form(
    candidate_id: int,
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    session: Annotated[Session, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
    file: Annotated[UploadFile, File()],
) -> RedirectResponse:
    if session.get(CveCandidate, candidate_id) is not None:
        raw = await file.read()
        if len(raw) <= settings.max_upload_bytes:
            store = EvidenceStore(engagement_dir(settings.data_dir, engagement.slug))
            evidence = store.save(session, raw, file.filename or "verification", file.content_type)
            confirm_candidate(session, candidate_id, evidence)
            session.commit()
    return RedirectResponse(f"/engagements/{engagement.slug}/cve", status_code=303)


@router.get("/engagements/{slug}/graph", response_class=HTMLResponse)
def graph_page(
    request: Request, engagement: Annotated[EngagementInfo, Depends(get_engagement)]
) -> HTMLResponse:
    return templates.TemplateResponse(request, "graph.html", {"engagement": engagement})


@router.get("/engagements/{slug}/chains", response_class=HTMLResponse)
def chains_page(
    request: Request,
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    session: Annotated[Session, Depends(get_session)],
) -> HTMLResponse:
    rows = list(
        session.scalars(
            select(Chain).order_by(
                Chain.length.desc(),
                Chain.reaches_dc.desc(),
                Chain.reaches_admin.desc(),
                Chain.id,
            )
        )
    )
    return templates.TemplateResponse(
        request, "chains.html", {"engagement": engagement, "chains": rows}
    )


@router.get("/engagements/{slug}/credentials", response_class=HTMLResponse)
def credentials_page(
    request: Request,
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    session: Annotated[Session, Depends(get_session)],
) -> HTMLResponse:
    rows = session.scalars(select(Credential).order_by(Credential.id))
    credentials = [CredentialOut.from_row(row) for row in rows]
    failed = list(
        session.scalars(
            select(Attempt)
            .where(Attempt.result == AttemptResult.FAIL)
            .order_by(Attempt.timestamp.desc(), Attempt.id.desc())
        )
    )
    return templates.TemplateResponse(
        request,
        "credentials.html",
        {"engagement": engagement, "credentials": credentials, "failed": failed},
    )


@router.get("/engagements/{slug}/report", response_class=HTMLResponse)
def report_page(
    request: Request,
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    session: Annotated[Session, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
) -> HTMLResponse:
    confirmed, waived, credentials, cve_confirmed = _gather_report(session, settings)
    summary = _report_summary(session, confirmed, credentials)
    return templates.TemplateResponse(
        request,
        "report.html",
        {
            "engagement": engagement,
            "summary": summary,
            "confirmed": confirmed,
            "waived": waived,
            "credentials": credentials,
            "cve_confirmed": cve_confirmed,
        },
    )


@router.get("/engagements/{slug}/audit", response_class=HTMLResponse)
def audit_page(
    request: Request,
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    session: Annotated[Session, Depends(get_session)],
    q: str | None = None,
) -> HTMLResponse:
    rows = list(session.scalars(select(AuditLog).order_by(AuditLog.id.desc())))
    if q:
        needle = q.lower()
        rows = [
            r for r in rows if needle in r.action.lower() or needle in str(r.detail or "").lower()
        ]
    return templates.TemplateResponse(
        request, "audit.html", {"engagement": engagement, "rows": rows, "q": q or ""}
    )


@router.get("/engagements/{slug}/paths", response_class=HTMLResponse)
def paths_page(
    request: Request,
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    session: Annotated[Session, Depends(get_session)],
) -> HTMLResponse:
    paths = ordered_paths(session)
    return templates.TemplateResponse(
        request, "paths.html", {"engagement": engagement, "paths": paths}
    )


@router.get("/cve-data", response_class=HTMLResponse)
def cve_data_page(
    request: Request, settings: Annotated[Settings, Depends(get_settings_dep)]
) -> HTMLResponse:
    status = cve_build.status(settings.data_dir)
    return templates.TemplateResponse(request, "cve_data.html", {"status": status})


@router.post("/cve-data/update")
def cve_data_update_form(
    settings: Annotated[Settings, Depends(get_settings_dep)],
) -> RedirectResponse:
    cve_build.update(settings.data_dir)
    return RedirectResponse("/cve-data", status_code=303)
