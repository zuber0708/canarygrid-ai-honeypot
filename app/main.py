from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .features import COMMON_PASSWORDS, build_features, get_classifier, shannon_entropy
from .report import render_html_report
from .simulator import SCENARIOS, run_scenario
from .storage import (
    CANARY_TOKENS,
    clear_events,
    fingerprint,
    init_db,
    insert_event,
    list_events,
    list_sessions,
    session_context,
    stats,
)

BASE_DIR = Path(__file__).resolve().parent.parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    get_classifier()
    yield


app = FastAPI(
    title="CanaryGrid",
    description="AI deception honeypot that traps, classifies and explains attacker behaviour.",
    version="1.0.0",
    lifespan=lifespan,
)
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")


def require_admin(x_admin_token: str | None = Header(default=None)) -> None:
    configured = os.getenv("CANARYGRID_ADMIN_TOKEN")
    if configured and not hmac.compare_digest(x_admin_token or "", configured):
        raise HTTPException(status_code=401, detail="Admin token required")


def record_event(
    *,
    method: str,
    path: str,
    source_ip: str,
    user_agent: str,
    payload: str = "",
    username: str | None = None,
    password: str | None = None,
    canary_id: str | None = None,
    status_code: int = 200,
) -> dict[str, Any]:
    fp = fingerprint(source_ip, user_agent)
    context = session_context(fp)
    common_password = bool(password and password.lower() in COMMON_PASSWORDS)
    features, flags = build_features(
        method=method,
        path=path,
        user_agent=user_agent,
        payload=payload,
        login_attempt=username is not None,
        canary_trigger=canary_id is not None,
        common_password=common_password,
        session_events=context["events"],
        unique_paths=context["unique_paths"],
        session_login_attempts=context["login_attempts"],
        session_sensitive_hits=context["sensitive_hits"],
        rapid_requests=context["rapid"],
    )
    prediction = get_classifier().predict(
        features,
        path=path,
        flags=flags,
        canary_trigger=canary_id is not None,
    )
    password_fingerprint = None
    if password is not None:
        # Only a one-way fingerprint and length are retained. Plaintext passwords
        # are never written to the database or logs.
        password_fingerprint = hashlib.sha256(
            f"{username or ''}:{password}".encode()
        ).hexdigest()[:20]

    event = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source_ip": source_ip,
        "fingerprint": fp,
        "method": method.upper(),
        "path": path,
        "user_agent": user_agent[:500],
        "status_code": status_code,
        "payload_length": len(payload),
        "payload_entropy": round(shannon_entropy(payload), 4),
        "flags_json": json.dumps(flags),
        "username": username,
        "password_fingerprint": password_fingerprint,
        "password_length": len(password) if password is not None else None,
        "common_password": int(common_password),
        "canary_id": canary_id,
        "intent": prediction.intent,
        "confidence": prediction.confidence,
        "risk_score": prediction.risk_score,
        "mitre_id": prediction.mitre_id,
        "mitre_name": prediction.mitre_name,
        "explanation_json": json.dumps(prediction.explanation),
        "probabilities_json": json.dumps(prediction.probabilities),
    }
    event_id = insert_event(event)
    return {
        "id": event_id,
        "created_at": event["created_at"],
        "source_ip": source_ip,
        "fingerprint": fp,
        "method": method.upper(),
        "path": path,
        "intent": prediction.intent,
        "confidence": prediction.confidence,
        "risk_score": prediction.risk_score,
        "mitre": {"id": prediction.mitre_id, "name": prediction.mitre_name},
        "explanation": prediction.explanation,
        "probabilities": prediction.probabilities,
        "canary_id": canary_id,
    }


def request_identity(request: Request) -> tuple[str, str]:
    # Forwarded headers are trusted only when the operator explicitly enables it,
    # preventing trivial source-IP spoofing in a direct deployment.
    if os.getenv("CANARYGRID_TRUST_PROXY") == "1":
        forwarded = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
        source_ip = forwarded or (request.client.host if request.client else "unknown")
    else:
        source_ip = request.client.host if request.client else "unknown"
    return source_ip, request.headers.get("user-agent", "unknown")


async def capture_request(request: Request, path: str, status_code: int = 200, canary_id: str | None = None) -> dict[str, Any]:
    body = (await request.body())[:8192].decode("utf-8", errors="ignore")
    query = str(request.url.query)
    payload = f"{query}&{body}" if query and body else query or body
    source_ip, user_agent = request_identity(request)
    return record_event(
        method=request.method,
        path=path,
        source_ip=source_ip,
        user_agent=user_agent,
        payload=payload,
        canary_id=canary_id,
        status_code=status_code,
    )


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "canarygrid"}


@app.get("/", response_class=HTMLResponse)
async def decoy_home(request: Request) -> HTMLResponse:
    await capture_request(request, "/")
    return HTMLResponse(
        """
        <!doctype html><html><head><title>Northstar Internal Portal</title></head>
        <body style="font-family:Arial;background:#f4f6f8;color:#17202a;padding:48px">
        <h1>Northstar Internal Portal</h1><p>Employee systems and operational resources.</p>
        <p><a href="/admin/login">Administrator sign in</a> · <a href="/api/v1/users">Directory API</a></p>
        </body></html>
        """
    )


@app.get("/dashboard", response_class=HTMLResponse, dependencies=[Depends(require_admin)])
def dashboard(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request, "index.html", {"scenarios": list(SCENARIOS)})


@app.get("/api/stats", dependencies=[Depends(require_admin)])
def api_stats() -> dict[str, Any]:
    return stats()


@app.get("/api/events", dependencies=[Depends(require_admin)])
def api_events(limit: int = 100) -> list[dict[str, Any]]:
    return list_events(limit)


@app.get("/api/sessions", dependencies=[Depends(require_admin)])
def api_sessions(limit: int = 50) -> list[dict[str, Any]]:
    return list_sessions(limit)


@app.get("/api/model", dependencies=[Depends(require_admin)])
def api_model() -> dict[str, Any]:
    return get_classifier().metrics


@app.post("/api/simulate/{scenario}", dependencies=[Depends(require_admin)])
def api_simulate(scenario: str) -> dict[str, Any]:
    try:
        events = run_scenario(scenario, record_event)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"scenario": scenario, "events_created": len(events), "events": events, "stats": stats()}


@app.delete("/api/events", dependencies=[Depends(require_admin)])
def api_clear() -> dict[str, int]:
    return {"deleted": clear_events()}


@app.get("/api/report.json", dependencies=[Depends(require_admin)])
def api_report_json() -> dict[str, Any]:
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "stats": stats(),
        "sessions": list_sessions(),
        "events": list_events(200),
        "model": get_classifier().metrics,
    }


@app.get("/api/report.html", response_class=HTMLResponse, dependencies=[Depends(require_admin)])
def api_report_html() -> HTMLResponse:
    return HTMLResponse(
        render_html_report(stats(), list_sessions(), list_events(200)),
        headers={"Content-Disposition": "attachment; filename=canarygrid-report.html"},
    )


@app.get("/robots.txt", response_class=PlainTextResponse)
async def robots(request: Request) -> PlainTextResponse:
    await capture_request(request, "/robots.txt")
    return PlainTextResponse(
        "User-agent: *\nDisallow: /admin/\nDisallow: /api/internal/\nDisallow: /backup.sql\n"
    )


@app.get("/admin/login", response_class=HTMLResponse)
async def admin_login_page(request: Request) -> HTMLResponse:
    await capture_request(request, "/admin/login")
    return HTMLResponse(
        """
        <!doctype html><html><head><title>Administrator Login</title></head>
        <body style="font-family:Arial;background:#eef2f6;display:grid;place-items:center;height:100vh;margin:0">
        <form method="post" action="/admin/login" style="background:white;padding:36px;border-radius:14px;width:320px;box-shadow:0 10px 35px #0002">
        <h2>Administrator Login</h2><label>Username</label><input name="username" style="width:100%;padding:10px;margin:8px 0 18px">
        <label>Password</label><input type="password" name="password" style="width:100%;padding:10px;margin:8px 0 22px">
        <button style="width:100%;padding:11px;background:#123c69;color:white;border:0;border-radius:8px">Sign in</button>
        </form></body></html>
        """
    )


@app.post("/admin/login", response_class=HTMLResponse)
async def admin_login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
) -> HTMLResponse:
    source_ip, user_agent = request_identity(request)
    record_event(
        method="POST",
        path="/admin/login",
        source_ip=source_ip,
        user_agent=user_agent,
        payload=f"username={username}&password=[redacted]",
        username=username[:120],
        password=password,
        status_code=401,
    )
    return HTMLResponse(
        "<h2>Invalid username or password.</h2><p>Please try again.</p>",
        status_code=401,
    )


@app.get("/.env", response_class=PlainTextResponse)
async def decoy_env(request: Request) -> PlainTextResponse:
    await capture_request(request, "/.env")
    return PlainTextResponse(
        "APP_ENV=production\n"
        "DATABASE_URL=postgres://canary:canary-password@db.internal:5432/northstar\n"
        "AWS_ACCESS_KEY_ID=CANARYGRIDFAKEKEY001\n"
        "CANARY_CALLBACK=/canary/aws-access-key\n"
        "JWT_SECRET=canarygrid-demo-secret-not-real\n"
    )


@app.get("/backup.sql", response_class=PlainTextResponse)
async def decoy_backup(request: Request) -> PlainTextResponse:
    await capture_request(request, "/backup.sql")
    return PlainTextResponse(
        "-- Northstar database backup (synthetic decoy)\n"
        "-- canary: /canary/db-backup-token\n"
        "CREATE TABLE users (id INT, email VARCHAR(255), role VARCHAR(50));\n"
        "INSERT INTO users VALUES (1,'admin@example.invalid','administrator');\n"
    )


@app.get("/api/internal/config")
async def decoy_internal_config(request: Request) -> JSONResponse:
    await capture_request(request, "/api/internal/config")
    return JSONResponse(
        {
            "environment": "production",
            "internal_api_key": "cg_live_canarygrid_fake_001",
            "canary_callback": "/canary/internal-api-key",
            "database_host": "db.internal",
            "debug": True,
        }
    )


@app.get("/api/v1/users")
async def decoy_users(request: Request) -> JSONResponse:
    await capture_request(request, "/api/v1/users")
    return JSONResponse(
        {
            "users": [
                {"id": 1, "name": "A. Administrator", "email": "admin@example.invalid", "role": "admin"},
                {"id": 2, "name": "F. Finance", "email": "finance@example.invalid", "role": "finance"},
            ]
        }
    )


@app.api_route("/api/search", methods=["GET", "POST"])
async def decoy_search(request: Request) -> JSONResponse:
    await capture_request(request, "/api/search")
    return JSONResponse({"results": [], "message": "No matching records"})


@app.api_route("/api/tools/ping", methods=["GET", "POST"])
async def decoy_ping(request: Request) -> JSONResponse:
    await capture_request(request, "/api/tools/ping")
    return JSONResponse({"host": "127.0.0.1", "reachable": True, "latency_ms": 1})


@app.get("/files/download")
async def decoy_download(request: Request) -> PlainTextResponse:
    await capture_request(request, "/files/download")
    return PlainTextResponse("Requested file is unavailable.", status_code=404)


@app.get("/canary/{token_id}")
async def canary_trigger(request: Request, token_id: str) -> JSONResponse:
    known = {token["id"] for token in CANARY_TOKENS}
    if token_id not in known:
        raise HTTPException(status_code=404, detail="Unknown canary token")
    event = await capture_request(request, f"/canary/{token_id}", canary_id=token_id)
    return JSONResponse({"status": "recorded", "event_id": event["id"], "risk_score": event["risk_score"]})


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def decoy_catch_all(request: Request, path: str) -> Response:
    normalized = "/" + path.strip("/")
    await capture_request(request, normalized, status_code=404)
    return PlainTextResponse("Not Found", status_code=404)
