"""JSON API: engagements and uploads."""

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, Response, UploadFile
from pydantic import BaseModel, Field, field_serializer
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from vektore.config import Settings
from vektore.cve import build as cve_build
from vektore.cve.candidates import confirm_candidate, refresh_candidates
from vektore.parsers import HEAD_BYTES, detect_parser, find_parser
from vektore.parsers.base import Parser
from vektore.paths.service import ordered_paths, refresh_paths
from vektore.rules.engine import run_rules
from vektore.services.attempts import record_manual_attempt
from vektore.services.chains import refresh_chains
from vektore.services.graph import build_graph, entity_detail
from vektore.services.ingest import ingest_records
from vektore.services.masking import mask_secret
from vektore.services.quarantine import ScopeValueError, admit_entry, discard
from vektore.services.report import (
    PdfUnavailable,
    ReportCve,
    ReportSummary,
    build_graph_svg,
    build_markdown,
    build_report_html,
    render_pdf,
)
from vektore.services.scope import ScopeMatcher
from vektore.storage.evidence import EvidenceStore, InvalidDigestError
from vektore.storage.models import (
    Attempt,
    AttemptResult,
    AuditLog,
    Chain,
    Credential,
    CveCandidate,
    CveConfidence,
    EntityType,
    Evidence,
    Host,
    Quarantine,
    QuarantineStatus,
    Service,
    Waiver,
    WaiverStatus,
)
from vektore.storage.registry import (
    SLUG_RE,
    EngagementInfo,
    InvalidSlugError,
    create_engagement,
    engagement_dir,
    get_engine,
    list_engagements,
    load_engagement,
)

router = APIRouter(prefix="/api")


def as_utc(value: datetime) -> datetime:
    """Stored timestamps are naive UTC; say so on the wire."""
    return value if value.tzinfo else value.replace(tzinfo=UTC)


class ScopeItemOut(BaseModel):
    kind: str
    value: str


class EngagementOut(BaseModel):
    slug: str
    name: str
    created_at: datetime
    scope: list[ScopeItemOut]

    @field_serializer("created_at")
    def _utc(self, value: datetime) -> datetime:
        return as_utc(value)

    @classmethod
    def from_info(cls, info: EngagementInfo) -> "EngagementOut":
        return cls(
            slug=info.slug,
            name=info.name,
            created_at=info.created_at,
            scope=[ScopeItemOut(kind=s.kind, value=s.value) for s in info.scope],
        )


class EngagementCreate(BaseModel):
    slug: str = Field(pattern=SLUG_RE.pattern)
    name: str = Field(min_length=1, max_length=200)
    scope: list[str] = Field(min_length=1)


class EvidenceOut(BaseModel):
    id: int
    sha256: str
    original_filename: str
    size: int
    content_type: str | None
    parser_name: str | None
    uploaded_at: datetime

    @field_serializer("uploaded_at")
    def _utc(self, value: datetime) -> datetime:
        return as_utc(value)


class UploadOut(BaseModel):
    parser: str
    evidence: EvidenceOut
    summary: dict[str, Any]


def get_settings_dep(request: Request) -> Settings:
    return request.app.state.settings


def get_engagement(
    slug: str, settings: Annotated[Settings, Depends(get_settings_dep)]
) -> EngagementInfo:
    try:
        return load_engagement(settings.data_dir, slug)
    except (InvalidSlugError, FileNotFoundError) as exc:
        raise HTTPException(status_code=404, detail="engagement not found") from exc


def get_session(
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
) -> Iterator[Session]:
    with Session(get_engine(settings.data_dir, engagement.slug)) as session:
        yield session


@router.post("/engagements", status_code=201, response_model=EngagementOut)
def create(
    body: EngagementCreate, settings: Annotated[Settings, Depends(get_settings_dep)]
) -> EngagementOut:
    try:
        info = create_engagement(settings.data_dir, body.slug, body.name, body.scope)
    except FileExistsError as exc:
        raise HTTPException(status_code=409, detail="engagement already exists") from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return EngagementOut.from_info(info)


@router.get("/engagements", response_model=list[EngagementOut])
def list_all(settings: Annotated[Settings, Depends(get_settings_dep)]) -> list[EngagementOut]:
    return [EngagementOut.from_info(e) for e in list_engagements(settings.data_dir)]


@router.get("/engagements/{slug}", response_model=EngagementOut)
def get_one(engagement: Annotated[EngagementInfo, Depends(get_engagement)]) -> EngagementOut:
    return EngagementOut.from_info(engagement)


@router.get("/engagements/{slug}/uploads", response_model=list[EvidenceOut])
def list_uploads(session: Annotated[Session, Depends(get_session)]) -> list[Evidence]:
    return list(session.scalars(select(Evidence).order_by(Evidence.id)))


CHUNK = 1024 * 1024


async def read_detecting(
    upload: UploadFile, filename: str, server_cap: int, parser_name: str | None
) -> tuple[bytes, Parser | None]:
    """Read the upload, picking the parser from the first chunk so its own cap applies."""
    first = await upload.read(CHUNK)
    chosen = (
        find_parser(parser_name) if parser_name else detect_parser(filename, first[:HEAD_BYTES])
    )
    cap = server_cap
    parser_cap = getattr(chosen, "max_bytes", None)
    if parser_cap:
        cap = min(cap, parser_cap)
    chunks = [first]
    total = len(first)
    while True:
        if total > cap:
            raise HTTPException(status_code=413, detail=f"upload exceeds {cap} bytes")
        chunk = await upload.read(CHUNK)
        if not chunk:
            break
        total += len(chunk)
        chunks.append(chunk)
    return b"".join(chunks), chosen


@router.post("/engagements/{slug}/uploads", status_code=201, response_model=UploadOut)
async def upload(
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    session: Annotated[Session, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
    file: Annotated[UploadFile, File()],
    parser: Annotated[str | None, Form()] = None,
) -> UploadOut:
    filename = file.filename or "upload"
    raw, chosen = await read_detecting(file, filename, settings.max_upload_bytes, parser)
    if chosen is None:
        raise HTTPException(status_code=415, detail="no parser recognises this file")

    store = EvidenceStore(engagement_dir(settings.data_dir, engagement.slug))
    scope = ScopeMatcher(engagement.scope)
    path: Path | None = None
    try:
        with session.begin():
            evidence = store.save(
                session, raw, filename, file.content_type, parser_name=chosen.name
            )
            path = store.path_for(evidence.sha256)
            summary = ingest_records(session, evidence, chosen.parse(path), scope)
            refresh_candidates(session, settings.data_dir)
            refresh_chains(session)
            refresh_paths(session)
            out = UploadOut(
                parser=chosen.name,
                evidence=EvidenceOut.model_validate(evidence, from_attributes=True),
                summary=summary.to_dict(),
            )
    except ValueError as exc:
        if path is not None and not _evidence_exists(session, path.name):
            path.unlink(missing_ok=True)
        raise HTTPException(status_code=422, detail=f"parse error: {exc}") from exc
    return out


def _evidence_exists(session: Session, sha256: str) -> bool:
    return session.scalar(select(Evidence.id).where(Evidence.sha256 == sha256)) is not None


class CredentialOut(BaseModel):
    id: int
    username: str
    domain: str | None
    secret_type: str
    secret_masked: str | None
    has_secret: bool
    account_id: int | None
    validated_on: list[str]
    created_at: datetime

    @field_serializer("created_at")
    def _utc(self, value: datetime) -> datetime:
        return as_utc(value)

    @classmethod
    def from_row(cls, row: Credential) -> "CredentialOut":
        return cls(
            id=row.id,
            username=row.username,
            domain=row.domain_name,
            secret_type=row.secret_type.value,
            secret_masked=mask_secret(row.secret),
            has_secret=bool(row.secret),
            account_id=row.account_id,
            validated_on=sorted(v.host.ip or "?" for v in row.validations),
            created_at=row.created_at,
        )


class CredentialRevealed(BaseModel):
    id: int
    username: str
    domain: str | None
    secret_type: str
    secret: str | None


class AuditOut(BaseModel):
    id: int
    action: str
    entity_type: str | None
    entity_id: int | None
    detail: dict[str, Any] | None
    created_at: datetime

    @field_serializer("created_at")
    def _utc(self, value: datetime) -> datetime:
        return as_utc(value)


@router.get("/engagements/{slug}/credentials", response_model=list[CredentialOut])
def list_credentials(session: Annotated[Session, Depends(get_session)]) -> list[CredentialOut]:
    rows = session.scalars(select(Credential).order_by(Credential.id))
    return [CredentialOut.from_row(row) for row in rows]


@router.post("/engagements/{slug}/credentials/{credential_id}/reveal")
def reveal_credential(
    credential_id: int, session: Annotated[Session, Depends(get_session)]
) -> CredentialRevealed:
    """Return the secret in clear. Every call is recorded in the audit log."""
    row = session.get(Credential, credential_id)
    if row is None:
        raise HTTPException(status_code=404, detail="credential not found")
    session.add(
        AuditLog(
            action="credential.reveal",
            entity_type=EntityType.CREDENTIAL,
            entity_id=row.id,
            detail={
                "username": row.username,
                "domain": row.domain_name,
                "secret_type": row.secret_type.value,
            },
        )
    )
    session.commit()
    return CredentialRevealed(
        id=row.id,
        username=row.username,
        domain=row.domain_name,
        secret_type=row.secret_type.value,
        secret=row.secret,
    )


@router.get("/engagements/{slug}/audit", response_model=list[AuditOut])
def list_audit(session: Annotated[Session, Depends(get_session)]) -> list[AuditOut]:
    rows = session.scalars(select(AuditLog).order_by(AuditLog.id))
    return [
        AuditOut(
            id=r.id,
            action=r.action,
            entity_type=r.entity_type.value if r.entity_type else None,
            entity_id=r.entity_id,
            detail=r.detail,
            created_at=r.created_at,
        )
        for r in rows
    ]


class EvidenceRefOut(BaseModel):
    sha256: str
    locator: str | None
    fact_key: str


class WaiverInfo(BaseModel):
    status: str
    reason: str


class FindingOut(BaseModel):
    rule_id: str
    title: str
    scope: str
    kind: str
    severity: str
    entity_type: str
    entity_id: int | None
    entity_label: str
    advice: str
    command: str | None
    command_note: str | None
    evidence: list[EvidenceRefOut]
    tags: list[str]
    references: list[str]
    key: str
    waived: bool
    waiver: WaiverInfo | None


def _waiver_map(session: Session) -> dict[tuple[str, str, str], Waiver]:
    return {(w.rule_id, w.entity_type, w.entity_ref): w for w in session.scalars(select(Waiver))}


def _finding_out(finding, waivers: dict) -> FindingOut:  # noqa: ANN001
    ref = str(finding.entity_id) if finding.entity_id is not None else finding.entity_label
    waiver = waivers.get((finding.rule_id, finding.entity_type, ref))
    return FindingOut(
        rule_id=finding.rule_id,
        title=finding.title,
        scope=finding.scope,
        kind=finding.kind,
        severity=finding.severity,
        entity_type=finding.entity_type,
        entity_id=finding.entity_id,
        entity_label=finding.entity_label,
        advice=finding.advice,
        command=finding.command,
        command_note=finding.command_note,
        evidence=[
            EvidenceRefOut(sha256=e.sha256, locator=e.locator, fact_key=e.fact_key)
            for e in finding.evidence
        ],
        tags=finding.tags,
        references=finding.references,
        key=finding.key,
        waived=waiver is not None,
        waiver=WaiverInfo(status=waiver.status.value, reason=waiver.reason) if waiver else None,
    )


@router.get("/engagements/{slug}/findings", response_model=list[FindingOut])
def list_findings(
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    session: Annotated[Session, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
) -> list[FindingOut]:
    findings = run_rules(session, settings.rules_dir)
    waivers = _waiver_map(session)
    return [_finding_out(f, waivers) for f in findings]


class WaiverCreate(BaseModel):
    model_config = {"extra": "forbid"}

    rule_id: str = Field(min_length=1, max_length=64)
    entity_type: str = Field(min_length=1, max_length=32)
    entity_ref: str = Field(min_length=1, max_length=255)
    status: WaiverStatus
    reason: str = Field(min_length=1)


class WaiverOut(BaseModel):
    id: int
    rule_id: str
    entity_type: str
    entity_ref: str
    status: str
    reason: str
    created_at: datetime

    @field_serializer("created_at")
    def _utc(self, value: datetime) -> datetime:
        return as_utc(value)


@router.get("/engagements/{slug}/waivers", response_model=list[WaiverOut])
def list_waivers(session: Annotated[Session, Depends(get_session)]) -> list[WaiverOut]:
    rows = session.scalars(select(Waiver).order_by(Waiver.id))
    return [
        WaiverOut(
            id=w.id,
            rule_id=w.rule_id,
            entity_type=w.entity_type,
            entity_ref=w.entity_ref,
            status=w.status.value,
            reason=w.reason,
            created_at=w.created_at,
        )
        for w in rows
    ]


@router.post("/engagements/{slug}/waivers", status_code=201, response_model=WaiverOut)
def create_waiver(
    body: WaiverCreate, session: Annotated[Session, Depends(get_session)]
) -> WaiverOut:
    existing = session.scalar(
        select(Waiver).where(
            Waiver.rule_id == body.rule_id,
            Waiver.entity_type == body.entity_type,
            Waiver.entity_ref == body.entity_ref,
        )
    )
    if existing is not None:
        existing.status = body.status
        existing.reason = body.reason
        waiver = existing
    else:
        waiver = Waiver(
            rule_id=body.rule_id,
            entity_type=body.entity_type,
            entity_ref=body.entity_ref,
            status=body.status,
            reason=body.reason,
        )
        session.add(waiver)
    session.add(
        AuditLog(
            action="finding.waive",
            entity_type=None,
            entity_id=None,
            detail={
                "rule_id": body.rule_id,
                "entity_type": body.entity_type,
                "entity_ref": body.entity_ref,
                "status": body.status.value,
            },
        )
    )
    session.commit()
    session.refresh(waiver)
    return WaiverOut(
        id=waiver.id,
        rule_id=waiver.rule_id,
        entity_type=waiver.entity_type,
        entity_ref=waiver.entity_ref,
        status=waiver.status.value,
        reason=waiver.reason,
        created_at=waiver.created_at,
    )


@router.delete("/engagements/{slug}/waivers/{waiver_id}")
def delete_waiver(
    waiver_id: int, session: Annotated[Session, Depends(get_session)]
) -> dict[str, str]:
    waiver = session.get(Waiver, waiver_id)
    if waiver is None:
        raise HTTPException(status_code=404, detail="waiver not found")
    session.add(
        AuditLog(
            action="finding.unwaive",
            entity_type=None,
            entity_id=None,
            detail={"rule_id": waiver.rule_id, "entity_ref": waiver.entity_ref},
        )
    )
    session.delete(waiver)
    session.commit()
    return {"status": "removed"}


@router.get("/engagements/{slug}/evidence/{sha256}")
def download_evidence(
    sha256: str,
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    session: Annotated[Session, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
) -> Response:
    store = EvidenceStore(engagement_dir(settings.data_dir, engagement.slug))
    try:
        path = store.path_for(sha256)
    except InvalidDigestError as exc:
        raise HTTPException(status_code=422, detail="not a valid sha256") from exc
    row = session.scalar(select(Evidence).where(Evidence.sha256 == sha256))
    if row is None or not path.is_file():
        raise HTTPException(status_code=404, detail="evidence not found")
    session.add(
        AuditLog(
            action="evidence.download",
            entity_type=None,
            entity_id=None,
            detail={"sha256": sha256, "filename": row.original_filename},
        )
    )
    session.commit()
    return Response(
        content=path.read_bytes(),
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{sha256}"'},
    )


def _gather_report(session: Session, settings: Settings):  # noqa: ANN202
    """Findings (confirmed/waived), recovered credentials and confirmed CVEs for a report."""
    findings = run_rules(session, settings.rules_dir)
    waivers = _waiver_map(session)

    def ref_of(f) -> str:  # noqa: ANN001
        return str(f.entity_id) if f.entity_id is not None else f.entity_label

    confirmed = []
    waived = []
    for f in findings:
        if f.kind != "weakness":
            continue
        waiver = waivers.get((f.rule_id, f.entity_type, ref_of(f)))
        if waiver is None:
            confirmed.append(f)
        else:
            waived.append((f, waiver.status.value, waiver.reason))
    credentials = list(session.scalars(select(Credential).order_by(Credential.id)))
    cve_confirmed = _confirmed_report_cves(session)
    return confirmed, waived, credentials, cve_confirmed


def _report_summary(session: Session, confirmed, credentials) -> ReportSummary:  # noqa: ANN001
    def tier_count(tier: CveConfidence) -> int:
        return session.scalar(
            select(func.count()).select_from(CveCandidate).where(CveCandidate.confidence == tier)
        )

    sev = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for f in confirmed:
        if f.severity in sev:
            sev[f.severity] += 1
    return ReportSummary(
        hosts=session.scalar(select(func.count()).select_from(Host)),
        services=session.scalar(select(func.count()).select_from(Service)),
        credentials=len(credentials),
        attempts=session.scalar(select(func.count()).select_from(Attempt)),
        cve_confirmed=tier_count(CveConfidence.CONFIRMED),
        cve_medium=tier_count(CveConfidence.MEDIUM),
        cve_low=tier_count(CveConfidence.LOW),
        findings_high=sev["high"],
        findings_medium=sev["medium"],
        findings_low=sev["low"],
        findings_info=sev["info"],
    )


@router.get("/engagements/{slug}/report.md")
def report_markdown(
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    session: Annotated[Session, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
) -> Response:
    confirmed, waived, credentials, cve_confirmed = _gather_report(session, settings)
    markdown = build_markdown(
        engagement.slug, engagement, confirmed, waived, credentials, cve_confirmed
    )
    return Response(content=markdown, media_type="text/markdown; charset=utf-8")


@router.get("/engagements/{slug}/report.pdf")
def report_pdf(
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    session: Annotated[Session, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
) -> Response:
    confirmed, waived, credentials, cve_confirmed = _gather_report(session, settings)
    summary = _report_summary(session, confirmed, credentials)
    graph_svg = build_graph_svg(build_graph(session))
    report_html = build_report_html(
        engagement.slug,
        engagement,
        confirmed,
        waived,
        credentials,
        cve_confirmed,
        summary,
        graph_svg,
    )
    try:
        pdf = render_pdf(report_html)
    except PdfUnavailable as exc:
        return Response(content=str(exc), status_code=501, media_type="text/plain; charset=utf-8")
    filename = f"{engagement.slug}-report.pdf"
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"content-disposition": f'attachment; filename="{filename}"'},
    )


class AttemptOut(BaseModel):
    id: int
    tool: str
    target: str
    technique: str
    result: str
    source: str
    username: str | None
    domain: str | None
    secret_type: str | None
    host_ip: str | None
    note: str | None
    timestamp: datetime

    @field_serializer("timestamp")
    def _utc(self, value: datetime) -> datetime:
        return as_utc(value)

    @classmethod
    def from_row(cls, row: Attempt) -> "AttemptOut":
        return cls(
            id=row.id,
            tool=row.tool,
            target=row.target,
            technique=row.technique,
            result=row.result.value,
            source=row.source.value,
            username=row.username,
            domain=row.domain_name,
            secret_type=row.secret_type.value if row.secret_type else None,
            host_ip=row.host.ip if row.host_id and row.host else None,
            note=row.note,
            timestamp=row.timestamp,
        )


class AttemptCreate(BaseModel):
    model_config = {"extra": "forbid"}

    tool: str = Field(min_length=1, max_length=64)
    target: str = Field(min_length=1, max_length=255)
    technique: str = Field(min_length=1, max_length=128)
    result: AttemptResult
    username: str | None = Field(default=None, max_length=255)
    domain: str | None = Field(default=None, max_length=255)
    host_ip: str | None = Field(default=None, max_length=45)
    note: str | None = None


@router.get("/engagements/{slug}/attempts", response_model=list[AttemptOut])
def list_attempts(session: Annotated[Session, Depends(get_session)]) -> list[AttemptOut]:
    rows = session.scalars(select(Attempt).order_by(Attempt.timestamp.desc(), Attempt.id.desc()))
    return [AttemptOut.from_row(row) for row in rows]


@router.post("/engagements/{slug}/attempts", status_code=201, response_model=AttemptOut)
def create_attempt(
    body: AttemptCreate, session: Annotated[Session, Depends(get_session)]
) -> AttemptOut:
    attempt = record_manual_attempt(
        session,
        tool=body.tool,
        target=body.target,
        technique=body.technique,
        result=body.result,
        username=body.username,
        domain=body.domain,
        host_ip=body.host_ip,
        note=body.note,
    )
    session.commit()
    session.refresh(attempt)
    return AttemptOut.from_row(attempt)


class QuarantineOut(BaseModel):
    id: int
    entity_type: str
    reason: str
    locator: str | None
    evidence_sha256: str
    payload: dict[str, Any]
    created_at: datetime

    @field_serializer("created_at")
    def _utc(self, value: datetime) -> datetime:
        return as_utc(value)


class AdmitBody(BaseModel):
    value: str = Field(min_length=1)
    reason: str = Field(min_length=1)


class AdmitOut(BaseModel):
    admitted: int
    still_quarantined: int
    scope_value: str


@router.get("/engagements/{slug}/quarantine", response_model=list[QuarantineOut])
def list_quarantine(session: Annotated[Session, Depends(get_session)]) -> list[QuarantineOut]:
    rows = session.scalars(
        select(Quarantine)
        .where(Quarantine.status == QuarantineStatus.PENDING)
        .order_by(Quarantine.id)
    )
    return [
        QuarantineOut(
            id=r.id,
            entity_type=r.entity_type.value,
            reason=r.reason,
            locator=r.locator,
            evidence_sha256=r.evidence.sha256,
            payload=r.payload,
            created_at=r.created_at,
        )
        for r in rows
    ]


@router.post("/engagements/{slug}/quarantine/{row_id}/discard")
def discard_quarantine(
    row_id: int, session: Annotated[Session, Depends(get_session)]
) -> dict[str, str]:
    row = discard(session, row_id)
    if row is None:
        raise HTTPException(status_code=404, detail="no pending quarantine row with that id")
    session.commit()
    return {"status": "discarded"}


@router.post("/engagements/{slug}/quarantine/admit", response_model=AdmitOut)
def admit_quarantine(
    body: AdmitBody, session: Annotated[Session, Depends(get_session)]
) -> AdmitOut:
    try:
        result = admit_entry(session, body.value, body.reason)
    except ScopeValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    session.commit()
    return AdmitOut(
        admitted=result.admitted,
        still_quarantined=result.still_quarantined,
        scope_value=result.scope_value,
    )


# --- CVE candidate engine --------------------------------------------------------

NVD_CVE_URL = "https://nvd.nist.gov/vuln/detail/{cve}"
_CONFIDENCE_ORDER = {"confirmed": 0, "medium": 1, "low": 2}


class CveCandidateOut(BaseModel):
    id: int
    cve_id: str
    nvd_url: str
    confidence: str
    cvss_score: float | None
    severity: str | None
    epss_score: float | None
    kev: bool
    exploit: bool
    description: str | None
    matched_cpe: str | None
    host_ip: str | None
    service: str | None
    evidence_sha256: str | None


def _candidate_out(
    row: CveCandidate, hosts: dict[int, str | None], services: dict[int, Service]
) -> CveCandidateOut:
    svc = services.get(row.service_id) if row.service_id else None
    service_label = None
    if svc is not None:
        service_label = f"{svc.port}/{svc.proto}" + (f" {svc.name}" if svc.name else "")
    return CveCandidateOut(
        id=row.id,
        cve_id=row.cve_id,
        nvd_url=NVD_CVE_URL.format(cve=row.cve_id),
        confidence=row.confidence.value,
        cvss_score=row.cvss_score,
        severity=row.severity,
        epss_score=row.epss_score,
        kev=row.kev,
        exploit=row.exploit,
        description=row.description,
        matched_cpe=row.matched_cpe,
        host_ip=hosts.get(row.host_id) if row.host_id else None,
        service=service_label,
        evidence_sha256=row.evidence.sha256 if row.evidence else None,
    )


def _confirmed_report_cves(session: Session) -> list[ReportCve]:
    """Confirmed candidates, flattened for the Markdown report."""
    hosts = {h.id: h.ip for h in session.scalars(select(Host))}
    services = {s.id: s for s in session.scalars(select(Service))}
    out: list[ReportCve] = []
    for row in ordered_candidates(session):
        if row.confidence != CveConfidence.CONFIRMED:
            continue
        svc = services.get(row.service_id) if row.service_id else None
        service_label = None
        if svc is not None:
            service_label = f"{svc.port}/{svc.proto}" + (f" {svc.name}" if svc.name else "")
        out.append(
            ReportCve(
                cve_id=row.cve_id,
                nvd_url=NVD_CVE_URL.format(cve=row.cve_id),
                severity=row.severity,
                cvss_score=row.cvss_score,
                epss_score=row.epss_score,
                kev=row.kev,
                exploit=row.exploit,
                description=row.description,
                host_ip=hosts.get(row.host_id) if row.host_id else None,
                service=service_label,
                matched_cpe=row.matched_cpe,
                evidence_sha256=row.evidence.sha256 if row.evidence else None,
            )
        )
    return out


def ordered_candidates(session: Session) -> list[CveCandidate]:
    """Confirmed first, then KEV, then EPSS and CVSS descending."""
    rows = list(session.scalars(select(CveCandidate)))
    return sorted(
        rows,
        key=lambda c: (
            _CONFIDENCE_ORDER.get(c.confidence.value, 3),
            not c.kev,
            -(c.epss_score or 0.0),
            -(c.cvss_score or 0.0),
            c.cve_id,
        ),
    )


@router.get("/engagements/{slug}/cve/candidates", response_model=list[CveCandidateOut])
def list_cve_candidates(
    session: Annotated[Session, Depends(get_session)], tier: str | None = None
) -> list[CveCandidateOut]:
    hosts = {h.id: h.ip for h in session.scalars(select(Host))}
    services = {s.id: s for s in session.scalars(select(Service))}
    rows = ordered_candidates(session)
    if tier:
        rows = [r for r in rows if r.confidence.value == tier]
    return [_candidate_out(r, hosts, services) for r in rows]


@router.post("/engagements/{slug}/cve/refresh")
def refresh_cve_candidates(
    session: Annotated[Session, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
) -> dict[str, int]:
    count = refresh_candidates(session, settings.data_dir)
    session.commit()
    return {"candidates": count}


@router.post("/engagements/{slug}/cve/{candidate_id}/confirm", response_model=CveCandidateOut)
async def confirm_cve_candidate(
    candidate_id: int,
    engagement: Annotated[EngagementInfo, Depends(get_engagement)],
    session: Annotated[Session, Depends(get_session)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
    file: Annotated[UploadFile, File()],
) -> CveCandidateOut:
    """Confirm a candidate by uploading verification output. Evidence is required."""
    if session.get(CveCandidate, candidate_id) is None:
        raise HTTPException(status_code=404, detail="candidate not found")
    raw = await file.read()
    if len(raw) > settings.max_upload_bytes:
        raise HTTPException(status_code=413, detail="verification file is too large")
    store = EvidenceStore(engagement_dir(settings.data_dir, engagement.slug))
    evidence = store.save(session, raw, file.filename or "verification", file.content_type)
    row = confirm_candidate(session, candidate_id, evidence)
    session.commit()
    hosts = {h.id: h.ip for h in session.scalars(select(Host))}
    services = {s.id: s for s in session.scalars(select(Service))}
    return _candidate_out(row, hosts, services)


class CveDataSourceOut(BaseModel):
    source: str
    url: str
    snapshot_date: str | None
    fetched_at: datetime
    age_days: int
    stale: bool

    @field_serializer("fetched_at")
    def _utc(self, value: datetime) -> datetime:
        return as_utc(value)


class CveDataStatusOut(BaseModel):
    exists: bool
    any_stale: bool
    sources: list[CveDataSourceOut]


@router.get("/cve-data", response_model=CveDataStatusOut)
def cve_data_status(settings: Annotated[Settings, Depends(get_settings_dep)]) -> CveDataStatusOut:
    status = cve_build.status(settings.data_dir)
    return CveDataStatusOut(
        exists=status.exists,
        any_stale=status.any_stale,
        sources=[
            CveDataSourceOut(
                source=s.source,
                url=s.url,
                snapshot_date=s.snapshot_date,
                fetched_at=s.fetched_at,
                age_days=s.age_days,
                stale=s.stale,
            )
            for s in status.sources
        ],
    )


@router.post("/cve-data/update")
def cve_data_update(settings: Annotated[Settings, Depends(get_settings_dep)]) -> dict[str, Any]:
    """Download fresh feeds and rebuild the snapshot. The only outbound network call."""
    result = cve_build.update(settings.data_dir)
    return {
        "counts": result.counts,
        "new_cves": result.new_cves,
        "new_kev": result.new_kev,
        "epss_shifts": result.epss_shifts,
    }


# --- Graph -----------------------------------------------------------------------


@router.get("/engagements/{slug}/graph")
def engagement_graph(session: Annotated[Session, Depends(get_session)]) -> dict[str, list[dict]]:
    return build_graph(session)


@router.get("/engagements/{slug}/entity/{kind}/{entity_id}")
def engagement_entity(
    kind: str, entity_id: int, session: Annotated[Session, Depends(get_session)]
) -> dict[str, Any]:
    detail = entity_detail(session, kind, entity_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="entity not found")
    return detail


# --- Credential chains -----------------------------------------------------------


class ChainOut(BaseModel):
    id: int
    length: int
    reaches_dc: bool
    reaches_admin: bool
    path: list[dict[str, Any]]


@router.get("/engagements/{slug}/chains", response_model=list[ChainOut])
def engagement_chains(session: Annotated[Session, Depends(get_session)]) -> list[ChainOut]:
    rows = session.scalars(
        select(Chain).order_by(
            Chain.length.desc(), Chain.reaches_dc.desc(), Chain.reaches_admin.desc(), Chain.id
        )
    )
    return [
        ChainOut(
            id=r.id,
            length=r.length,
            reaches_dc=r.reaches_dc,
            reaches_admin=r.reaches_admin,
            path=r.path,
        )
        for r in rows
    ]


# --- Attack paths ----------------------------------------------------------------


class AttackPathOut(BaseModel):
    id: int
    target_label: str
    target_kind: str
    length: int
    weight: float
    reaches_dc: bool
    reaches_admin: bool
    kind: str
    steps: list[dict[str, Any]]


@router.get("/engagements/{slug}/paths", response_model=list[AttackPathOut])
def engagement_paths(session: Annotated[Session, Depends(get_session)]) -> list[AttackPathOut]:
    return [
        AttackPathOut(
            id=r.id,
            target_label=r.target_label,
            target_kind=r.target_kind,
            length=r.length,
            weight=r.weight,
            reaches_dc=r.reaches_dc,
            reaches_admin=r.reaches_admin,
            kind=r.kind,
            steps=r.steps,
        )
        for r in ordered_paths(session)
    ]
