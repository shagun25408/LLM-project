"""CyberGuard AI defensive API.

The service records detections and gives human-review recommendations. It never
blocks systems, changes firewalls, or runs offensive actions.
"""

import csv
import io
import logging
from datetime import datetime, timezone
from typing import Any, Literal

import pandas as pd
from fastapi import Depends, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.ai_analyst import analyze_incident
from app.auth import bootstrap_admin_user, create_access_token, hash_password, verify_password
from app.database import Base, SessionLocal, engine, test_database_connection
from app.dependencies import get_current_user, get_database_session, require_roles, verify_ingest_key
from app.detection import analyze_login_event
from app.ingestion import normalize_suricata_event, normalize_zeek_event, parse_event_time
from app.middleware import OperationalMiddleware
from app.ml_service import MODEL_PATH, predict_flow, predict_flows
from app.models import AnalysisRunModel, AuditLogModel, IncidentModel, SecurityEventModel, UserModel
from app.seed import seed_incidents
from app.settings import settings


logging.basicConfig(level=logging.INFO, format="%(message)s")

# New tables are created at startup for this capstone project. A migration tool
# can replace this line later once the schema is evolving across environments.
Base.metadata.create_all(bind=engine)
with SessionLocal() as startup_session:
    bootstrap_admin_user(startup_session)
    if settings.seed_demo_data:
        seed_incidents(startup_session)


app = FastAPI(
    title="CyberGuard AI API",
    description="Defensive event ingestion, ML-assisted classification, and SOC incident management.",
    version="1.0.0",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Ingest-Key"],
)
app.add_middleware(OperationalMiddleware, requests_per_minute=settings.rate_limit_per_minute)


class Incident(BaseModel):
    id: int
    threat_type: str
    severity: str
    confidence: float
    source_ip: str
    target_service: str
    status: str
    detected_at: datetime
    evidence: list[str]

    model_config = ConfigDict(from_attributes=True)


class IncidentCreate(BaseModel):
    threat_type: str = Field(min_length=3, max_length=150)
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    confidence: float = Field(ge=0, le=1)
    source_ip: str = Field(min_length=3, max_length=45)
    target_service: str = Field(min_length=1, max_length=100)
    status: Literal["OPEN", "INVESTIGATING", "RESOLVED"] = "OPEN"
    detected_at: datetime | None = None
    evidence: list[str] = Field(default_factory=list, max_length=20)


class IncidentStatusUpdate(BaseModel):
    status: Literal["OPEN", "INVESTIGATING", "RESOLVED"]


class LoginRequest(BaseModel):
    username: str = Field(min_length=3, max_length=80)
    password: str = Field(min_length=8, max_length=200)


class CreateUserRequest(LoginRequest):
    role: Literal["ADMIN", "ANALYST"] = "ANALYST"


class UserProfile(BaseModel):
    id: int
    username: str
    role: str

    model_config = ConfigDict(from_attributes=True)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserProfile


class LoginEvent(BaseModel):
    source_ip: str = Field(min_length=3, max_length=45)
    target_service: str = Field(default="SSH", min_length=1, max_length=100)
    failed_login_attempts: int = Field(ge=0, le=100_000)
    time_window_minutes: int = Field(gt=0, le=1440)


class DetectionResponse(BaseModel):
    detected: bool
    message: str
    incident_id: int | None = None
    threat_type: str | None = None
    severity: str | None = None
    confidence: float | None = None


class FlowPredictionRequest(BaseModel):
    features: dict[str, Any]
    source_ip: str = Field(default="unknown", max_length=45)
    target_service: str = Field(default="Unknown Service", max_length=100)


class NetworkFlowEvent(FlowPredictionRequest):
    destination_ip: str = Field(default="unknown", max_length=45)
    metadata: dict[str, Any] = Field(default_factory=dict)


class FlowPredictionResponse(BaseModel):
    prediction: int
    classification: str
    attack_probability: float
    model: str
    incident_id: int | None = None


class DefensiveLogRequest(BaseModel):
    source: Literal["suricata", "zeek"]
    event: dict[str, Any]
    create_incident: bool = True


class SecurityEvent(BaseModel):
    id: int
    source: str
    event_type: str
    source_ip: str
    destination_ip: str
    target_service: str
    severity: str
    confidence: float
    raw_metadata: dict[str, Any]
    detected_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AnalysisRun(BaseModel):
    id: int
    filename: str
    rows_analyzed: int
    attacks_detected: int
    normal_flows: int
    incidents_created: int
    requested_by: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AuditLog(BaseModel):
    id: int
    actor: str
    action: str
    resource_type: str
    resource_id: str
    details: dict[str, Any]
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def write_audit_log(
    database_session: Session,
    *,
    actor: str,
    action: str,
    resource_type: str,
    resource_id: str | int = "",
    details: dict[str, Any] | None = None,
) -> None:
    database_session.add(
        AuditLogModel(
            actor=actor,
            action=action,
            resource_type=resource_type,
            resource_id=str(resource_id),
            details=details or {},
            created_at=now_utc(),
        )
    )


def severity_from_probability(probability: float) -> str:
    if probability >= 0.90:
        return "CRITICAL"
    if probability >= 0.75:
        return "HIGH"
    return "MEDIUM"


def create_incident_record(
    database_session: Session,
    *,
    threat_type: str,
    severity: str,
    confidence: float,
    source_ip: str,
    target_service: str,
    evidence: list[str],
    detected_at: datetime | None = None,
) -> IncidentModel:
    incident = IncidentModel(
        threat_type=threat_type,
        severity=severity,
        confidence=confidence,
        source_ip=source_ip,
        target_service=target_service,
        status="OPEN",
        detected_at=detected_at or now_utc(),
        evidence=evidence,
    )
    database_session.add(incident)
    database_session.flush()
    return incident


def create_event_record(database_session: Session, event_data: dict[str, Any]) -> SecurityEventModel:
    event = SecurityEventModel(
        source=event_data["source"],
        event_type=event_data["event_type"],
        source_ip=event_data["source_ip"],
        destination_ip=event_data.get("destination_ip", "unknown"),
        target_service=event_data["target_service"],
        severity=event_data["severity"],
        confidence=event_data["confidence"],
        raw_metadata=event_data.get("metadata", {}),
        detected_at=parse_event_time(event_data.get("occurred_at")),
    )
    database_session.add(event)
    database_session.flush()
    return event


@app.get("/")
def root():
    return {"message": "CyberGuard AI backend is running", "status": "online"}


@app.get("/health")
def health_check():
    """Liveness check for containers and deployment platforms."""
    return {"status": "healthy", "service": "cyberguard-api", "environment": settings.app_env}


@app.get("/health/database")
def database_health_check():
    try:
        test_database_connection()
        return {"status": "healthy", "database": "connected"}
    except SQLAlchemyError as error:
        raise HTTPException(status_code=503, detail=f"Database connection failed: {error}")


@app.get("/health/ready")
def readiness_check():
    """Readiness check for Render/Docker; validates database and ML artifact."""
    try:
        test_database_connection()
    except SQLAlchemyError as error:
        raise HTTPException(status_code=503, detail=f"Database unavailable: {error}")
    if not MODEL_PATH.exists():
        raise HTTPException(status_code=503, detail="Random Forest model artifact is unavailable.")
    return {"status": "ready", "database": "connected", "model": "ready"}


@app.post("/api/v1/auth/login", response_model=TokenResponse)
def login(payload: LoginRequest, database_session: Session = Depends(get_database_session)):
    user = database_session.scalar(select(UserModel).where(UserModel.username == payload.username))
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    write_audit_log(database_session, actor=user.username, action="LOGIN", resource_type="session")
    database_session.commit()
    return {"access_token": create_access_token(user), "user": user}


@app.get("/api/v1/auth/me", response_model=UserProfile)
def current_profile(current_user: UserModel = Depends(get_current_user)):
    return current_user


@app.post("/api/v1/auth/users", response_model=UserProfile, status_code=201)
def create_user(
    payload: CreateUserRequest,
    current_user: UserModel = Depends(require_roles("ADMIN")),
    database_session: Session = Depends(get_database_session),
):
    if database_session.scalar(select(UserModel).where(UserModel.username == payload.username)):
        raise HTTPException(status_code=409, detail="That username is already in use.")
    user = UserModel(username=payload.username, password_hash=hash_password(payload.password), role=payload.role)
    database_session.add(user)
    write_audit_log(
        database_session,
        actor=current_user.username,
        action="CREATE_USER",
        resource_type="user",
        resource_id=payload.username,
        details={"role": payload.role},
    )
    database_session.commit()
    database_session.refresh(user)
    return user


@app.get("/api/v1/incidents", response_model=list[Incident])
def list_incidents(
    severity: str | None = None,
    status: str | None = None,
    from_date: datetime | None = None,
    to_date: datetime | None = None,
    limit: int = 100,
    database_session: Session = Depends(get_database_session),
):
    statement = select(IncidentModel).order_by(IncidentModel.detected_at.desc()).limit(min(max(limit, 1), 200))
    if severity:
        statement = statement.where(IncidentModel.severity == severity.upper())
    if status:
        statement = statement.where(IncidentModel.status == status.upper())
    if from_date:
        statement = statement.where(IncidentModel.detected_at >= from_date)
    if to_date:
        statement = statement.where(IncidentModel.detected_at <= to_date)
    return database_session.scalars(statement).all()


@app.get("/api/v1/incidents/{incident_id}", response_model=Incident)
def get_incident(incident_id: int, database_session: Session = Depends(get_database_session)):
    incident = database_session.get(IncidentModel, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@app.get("/api/v1/incidents/{incident_id}/analysis")
def get_incident_analysis(incident_id: int, database_session: Session = Depends(get_database_session)):
    incident = database_session.get(IncidentModel, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return analyze_incident(incident)


@app.patch("/api/v1/incidents/{incident_id}/status", response_model=Incident)
def update_incident_status(
    incident_id: int,
    payload: IncidentStatusUpdate,
    current_user: UserModel = Depends(require_roles("ADMIN", "ANALYST")),
    database_session: Session = Depends(get_database_session),
):
    incident = database_session.get(IncidentModel, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    previous_status = incident.status
    incident.status = payload.status
    write_audit_log(
        database_session,
        actor=current_user.username,
        action="UPDATE_INCIDENT_STATUS",
        resource_type="incident",
        resource_id=incident.id,
        details={"from": previous_status, "to": payload.status},
    )
    database_session.commit()
    database_session.refresh(incident)
    return incident


@app.post("/api/v1/incidents", response_model=Incident, status_code=201)
def create_incident(
    payload: IncidentCreate,
    current_user: UserModel = Depends(require_roles("ADMIN", "ANALYST")),
    database_session: Session = Depends(get_database_session),
):
    incident = IncidentModel(**payload.model_dump(exclude={"detected_at"}), detected_at=payload.detected_at or now_utc())
    database_session.add(incident)
    database_session.flush()
    write_audit_log(
        database_session,
        actor=current_user.username,
        action="CREATE_INCIDENT",
        resource_type="incident",
        resource_id=incident.id,
    )
    database_session.commit()
    database_session.refresh(incident)
    return incident


@app.get("/api/v1/dashboard/summary")
def dashboard_summary(database_session: Session = Depends(get_database_session)):
    total_threats = database_session.scalar(select(func.count()).select_from(IncidentModel)) or 0
    critical_threats = database_session.scalar(select(func.count()).select_from(IncidentModel).where(IncidentModel.severity == "CRITICAL")) or 0
    high_threats = database_session.scalar(select(func.count()).select_from(IncidentModel).where(IncidentModel.severity == "HIGH")) or 0
    active_incidents = database_session.scalar(select(func.count()).select_from(IncidentModel).where(IncidentModel.status != "RESOLVED")) or 0
    distribution = database_session.execute(select(IncidentModel.severity, func.count()).group_by(IncidentModel.severity)).all()
    return {
        "total_threats": total_threats,
        "critical_threats": critical_threats,
        "high_threats": high_threats,
        "active_incidents": active_incidents,
        "system_status": "MONITORING",
        "severity_distribution": {severity: count for severity, count in distribution},
    }


@app.get("/api/v1/events", response_model=list[SecurityEvent])
def list_security_events(limit: int = 20, database_session: Session = Depends(get_database_session)):
    return database_session.scalars(
        select(SecurityEventModel).order_by(SecurityEventModel.detected_at.desc()).limit(min(max(limit, 1), 100))
    ).all()


@app.get("/api/v1/analysis/history", response_model=list[AnalysisRun])
def analysis_history(
    limit: int = 20,
    _: UserModel = Depends(require_roles("ADMIN", "ANALYST")),
    database_session: Session = Depends(get_database_session),
):
    return database_session.scalars(
        select(AnalysisRunModel).order_by(AnalysisRunModel.created_at.desc()).limit(min(max(limit, 1), 100))
    ).all()


@app.get("/api/v1/audit-logs", response_model=list[AuditLog])
def audit_logs(
    limit: int = 100,
    _: UserModel = Depends(require_roles("ADMIN")),
    database_session: Session = Depends(get_database_session),
):
    return database_session.scalars(
        select(AuditLogModel).order_by(AuditLogModel.created_at.desc()).limit(min(max(limit, 1), 200))
    ).all()


@app.get("/api/v1/reports/incidents.csv")
def export_incidents_csv(
    current_user: UserModel = Depends(require_roles("ADMIN", "ANALYST")),
    database_session: Session = Depends(get_database_session),
):
    incidents = database_session.scalars(select(IncidentModel).order_by(IncidentModel.detected_at.desc())).all()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["id", "threat_type", "severity", "confidence", "source_ip", "target_service", "status", "detected_at"])
    for incident in incidents:
        writer.writerow([incident.id, incident.threat_type, incident.severity, incident.confidence, incident.source_ip, incident.target_service, incident.status, incident.detected_at.isoformat()])
    write_audit_log(database_session, actor=current_user.username, action="EXPORT_INCIDENT_REPORT", resource_type="report")
    database_session.commit()
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=cyberguard-incidents.csv"},
    )


@app.post("/api/v1/detect/login", response_model=DetectionResponse)
def detect_login_threat(
    payload: LoginEvent,
    current_user: UserModel = Depends(require_roles("ADMIN", "ANALYST")),
    database_session: Session = Depends(get_database_session),
):
    detection = analyze_login_event(payload.failed_login_attempts, payload.time_window_minutes, payload.source_ip, payload.target_service)
    if detection is None:
        return {"detected": False, "message": "No suspicious login activity detected."}
    incident = create_incident_record(
        database_session,
        threat_type=detection["threat_type"], severity=detection["severity"], confidence=detection["confidence"],
        source_ip=payload.source_ip, target_service=payload.target_service, evidence=detection["evidence"],
    )
    write_audit_log(database_session, actor=current_user.username, action="RULE_DETECTED_LOGIN_THREAT", resource_type="incident", resource_id=incident.id)
    database_session.commit()
    return {"detected": True, "message": "Threat detected and saved as an incident.", "incident_id": incident.id, "threat_type": incident.threat_type, "severity": incident.severity, "confidence": incident.confidence}


@app.get("/api/v1/ml/status")
def ml_model_status():
    return {"status": "ready" if MODEL_PATH.exists() else "model_not_found", "model": "Random Forest"}


def _predict_and_maybe_create_incident(
    database_session: Session, payload: FlowPredictionRequest, actor: str | None = None
) -> dict[str, Any]:
    try:
        result = predict_flow(payload.features)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error))
    except FileNotFoundError as error:
        raise HTTPException(status_code=503, detail=str(error))
    if result["prediction"] == 1:
        incident = create_incident_record(
            database_session,
            threat_type="ML-Detected Network Attack",
            severity=severity_from_probability(result["attack_probability"]),
            confidence=result["attack_probability"], source_ip=payload.source_ip, target_service=payload.target_service,
            evidence=["Detected by the Random Forest network-traffic model.", f"Attack probability: {result['attack_probability']:.2%}", f"Source IP: {payload.source_ip}", f"Target service: {payload.target_service}"],
        )
        result["incident_id"] = incident.id
        if actor:
            write_audit_log(database_session, actor=actor, action="ML_PREDICTION_CREATED_INCIDENT", resource_type="incident", resource_id=incident.id)
    return result


@app.post("/api/v1/ml/predict", response_model=FlowPredictionResponse)
def predict_network_flow(
    payload: FlowPredictionRequest,
    current_user: UserModel = Depends(require_roles("ADMIN", "ANALYST")),
    database_session: Session = Depends(get_database_session),
):
    result = _predict_and_maybe_create_incident(database_session, payload, current_user.username)
    database_session.commit()
    return result


@app.post("/api/v1/events/network-flow", response_model=FlowPredictionResponse)
def ingest_network_flow(
    payload: NetworkFlowEvent,
    _: None = Depends(verify_ingest_key),
    database_session: Session = Depends(get_database_session),
):
    """Protected endpoint used by the local replay simulator or a safe collector."""
    result = _predict_and_maybe_create_incident(database_session, payload)
    severity = severity_from_probability(result["attack_probability"]) if result["prediction"] else "LOW"
    create_event_record(
        database_session,
        {"source": "traffic-replay", "event_type": "Network flow classified by Random Forest", "source_ip": payload.source_ip, "destination_ip": payload.destination_ip, "target_service": payload.target_service, "severity": severity, "confidence": result["attack_probability"], "metadata": payload.metadata, "occurred_at": now_utc()},
    )
    write_audit_log(database_session, actor="ingest-key", action="INGEST_NETWORK_FLOW", resource_type="security_event", details={"classification": result["classification"]})
    database_session.commit()
    return result


@app.post("/api/v1/events/logs", response_model=SecurityEvent, status_code=201)
def ingest_defensive_log(
    payload: DefensiveLogRequest,
    _: None = Depends(verify_ingest_key),
    database_session: Session = Depends(get_database_session),
):
    """Ingest a defensive Suricata EVE JSON or Zeek JSON event."""
    event_data = normalize_suricata_event(payload.event) if payload.source == "suricata" else normalize_zeek_event(payload.event)
    event_data["severity"] = str(event_data["severity"]).upper()
    if event_data["severity"] not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        event_data["severity"] = "MEDIUM"
    event_data["confidence"] = min(max(float(event_data["confidence"]), 0), 1)
    event = create_event_record(database_session, event_data)
    incident_id = None
    if payload.create_incident and event.severity in {"MEDIUM", "HIGH", "CRITICAL"}:
        incident = create_incident_record(
            database_session,
            threat_type=event.event_type, severity=event.severity, confidence=event.confidence,
            source_ip=event.source_ip, target_service=event.target_service,
            evidence=[f"Normalized {payload.source.title()} defensive log.", f"Destination IP: {event.destination_ip}", f"Event ID: {event.id}"],
            detected_at=event.detected_at,
        )
        incident_id = incident.id
    write_audit_log(database_session, actor="ingest-key", action="INGEST_DEFENSIVE_LOG", resource_type="security_event", resource_id=event.id, details={"source": payload.source, "incident_id": incident_id})
    database_session.commit()
    database_session.refresh(event)
    return event


@app.post("/api/v1/ml/predict/csv")
async def predict_csv_file(
    file: UploadFile = File(...),
    source_ip: str = Form("unknown"),
    target_service: str = Form("Network Gateway"),
    current_user: UserModel = Depends(require_roles("ADMIN", "ANALYST")),
    database_session: Session = Depends(get_database_session),
):
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Please upload a CSV file.")
    file_content = await file.read()
    if not file_content:
        raise HTTPException(status_code=400, detail="The uploaded CSV file is empty.")
    if len(file_content) > settings.max_upload_bytes:
        raise HTTPException(status_code=413, detail=f"CSV files must be smaller than {settings.max_upload_bytes // 1024 // 1024} MB.")
    try:
        traffic_data = pd.read_csv(io.BytesIO(file_content), nrows=settings.max_rows_per_upload)
    except Exception as error:
        raise HTTPException(status_code=400, detail=f"Unable to read CSV file: {error}")
    try:
        predictions = predict_flows(traffic_data)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error))

    attacks = [item for item in predictions if item["prediction"] == 1]
    incidents_to_create = attacks[: settings.max_incidents_per_upload]
    for prediction in incidents_to_create:
        create_incident_record(
            database_session,
            threat_type="ML-Detected Network Attack", severity=severity_from_probability(prediction["attack_probability"]),
            confidence=prediction["attack_probability"], source_ip=source_ip, target_service=target_service,
            evidence=["Detected during batch CSV analysis.", f"CSV row: {prediction['row_number']}", f"Attack probability: {prediction['attack_probability']:.2%}", "Model: Random Forest"],
        )
    database_session.add(AnalysisRunModel(filename=file.filename, rows_analyzed=len(predictions), attacks_detected=len(attacks), normal_flows=len(predictions) - len(attacks), incidents_created=len(incidents_to_create), requested_by=current_user.username, created_at=now_utc()))
    write_audit_log(database_session, actor=current_user.username, action="ANALYZE_CSV", resource_type="analysis_run", details={"filename": file.filename, "rows": len(predictions)})
    database_session.commit()
    return {"filename": file.filename, "rows_analyzed": len(predictions), "attacks_detected": len(attacks), "normal_flows": len(predictions) - len(attacks), "incidents_created": len(incidents_to_create)}
