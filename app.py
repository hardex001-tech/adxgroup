"""FastAPI site for ADX Group's defensive engineering collective."""

import os
import smtplib
import time
from email.message import EmailMessage
from pathlib import Path
from typing import Dict, List, Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, EmailStr

BASE_DIR = Path(__file__).resolve().parent

_enable_docs = os.getenv("ADX_ENABLE_DOCS", "").strip().lower() in {"1", "true", "yes"}
asgi_app = FastAPI(
    title="ADX Group | Independent B2B Security & Cloud Engineering",
    description="Independent cybersecurity and cloud-hardening contractor for B2B SaaS, IaaS, and PaaS engineering teams.",
    version="1.1.0",
    docs_url="/docs" if _enable_docs else None,
    redoc_url="/redoc" if _enable_docs else None,
    openapi_url="/openapi.json" if _enable_docs else None,
)
# Vercel's Python runtime looks for the conventional `app` entrypoint.
app = asgi_app

asgi_app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
asgi_app.mount("/assets", StaticFiles(directory=str(BASE_DIR / "assets")), name="assets")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


@asgi_app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith(("/static/", "/assets/")):
        response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
    else:
        response.headers["Cache-Control"] = "no-store"
    response.headers.update(
        {
            "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            "Content-Security-Policy": (
                "default-src 'self'; script-src 'self'; style-src 'self'; "
                "font-src 'self'; img-src 'self' data:; connect-src 'self'; "
                "frame-ancestors 'none'; object-src 'none'; base-uri 'self';"
            ),
        }
    )
    return response


class ContactRequest(BaseModel):
    name: str
    email: EmailStr
    scope: Literal[
        "SaaS / Perimeter Audit",
        "IaaS / Cloud Hardening",
        "PaaS / Pipeline Hardening",
        "Custom Security / Engineering Review",
    ]
    message: str
    website: str = ""


_contact_timestamps: Dict[str, List[float]] = {}
_RATE_LIMIT_WINDOW_SECONDS = 600
_RATE_LIMIT_MAX_REQUESTS = 3
_RATE_LIMIT_MAX_TRACKED_KEYS = 1000


def _client_ip(request: Request) -> str:
    # Prefer Vercel's edge-populated client IP header when deployed on Vercel.
    for header in ("x-vercel-forwarded-for", "x-forwarded-for"):
        forwarded = request.headers.get(header, "")
        if forwarded:
            first_hop = forwarded.split(",", 1)[0].strip()
            if first_hop:
                return first_hop
    return request.client.host if request.client else "unknown"


def _prune_rate_limit_state(now: float) -> None:
    stale_keys = [
        key
        for key, stamps in _contact_timestamps.items()
        if not stamps or (now - max(stamps)) >= _RATE_LIMIT_WINDOW_SECONDS
    ]
    for key in stale_keys:
        _contact_timestamps.pop(key, None)
    if len(_contact_timestamps) > _RATE_LIMIT_MAX_TRACKED_KEYS:
        ordered = sorted(
            _contact_timestamps.items(),
            key=lambda item: max(item[1]) if item[1] else 0.0,
        )
        excess = len(_contact_timestamps) - _RATE_LIMIT_MAX_TRACKED_KEYS
        for key, _ in ordered[:excess]:
            _contact_timestamps.pop(key, None)


def _limited(client_key: str) -> bool:
    now = time.time()
    recent = [
        stamp
        for stamp in _contact_timestamps.get(client_key, [])
        if now - stamp < _RATE_LIMIT_WINDOW_SECONDS
    ]
    if len(recent) >= _RATE_LIMIT_MAX_REQUESTS:
        _contact_timestamps[client_key] = recent
        return False
    recent.append(now)
    _contact_timestamps[client_key] = recent
    if len(_contact_timestamps) > _RATE_LIMIT_MAX_TRACKED_KEYS:
        _prune_rate_limit_state(now)
    return True


@asgi_app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={"request": request},
    )


@asgi_app.get("/explorer", response_class=HTMLResponse)
async def explorer():
    explorer_index = BASE_DIR / "static" / "explorer" / "index.html"
    if not explorer_index.is_file():
        raise HTTPException(status_code=404, detail="Infrastructure Explorer bundle not built.")
    return FileResponse(explorer_index, media_type="text/html; charset=utf-8")


@asgi_app.get("/privacy", response_class=HTMLResponse)
async def privacy(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="privacy.html",
        context={"request": request},
    )


@asgi_app.get("/terms", response_class=HTMLResponse)
async def terms(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="terms.html",
        context={"request": request},
    )


@asgi_app.get("/trust", response_class=HTMLResponse)
async def trust(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="trust.html",
        context={"request": request},
    )


@asgi_app.get("/.well-known/security.txt", response_class=PlainTextResponse)
async def security_txt():
    return PlainTextResponse(
        "Contact: mailto:contact@adxgroup.tech\n"
        "Expires: 2027-12-27T00:00:00Z\n"
        "Preferred-Languages: en\n"
        "Canonical: https://adxgroup.tech/.well-known/security.txt\n"
        "Policy: https://adxgroup.tech/trust#vulnerability-disclosure\n",
        media_type="text/plain; charset=utf-8",
    )


@asgi_app.get("/api/health")
async def health():
    return {"status": "ok", "service": "adxgroup-portfolio"}


@asgi_app.post("/api/contact")
async def contact(request: Request, payload: ContactRequest):
    if payload.website:
        return {"ok": True, "message": "Thank you. Your scoped enquiry has been received."}
    if not _limited(_client_ip(request)):
        raise HTTPException(status_code=429, detail="Too many messages. Please try again later.")
    clean_name = " ".join(payload.name.splitlines()).strip()
    clean_message = payload.message.strip()
    if not clean_name or not clean_message:
        raise HTTPException(status_code=400, detail="Name and message are required.")
    if len(clean_name) > 120:
        raise HTTPException(status_code=400, detail="Name must be under 120 characters.")
    if len(clean_message) > 2000:
        raise HTTPException(status_code=400, detail="Message must be under 2,000 characters.")
    gmail_user = os.getenv("GMAIL_USER", "").strip()
    gmail_password = os.getenv("GMAIL_APP_PASSWORD", "").strip()
    if gmail_user and gmail_password:
        smtp_host = "smtp.gmail.com"
        smtp_port = 587
        smtp_username = gmail_user
        smtp_password = gmail_password
        smtp_security = "tls"
    else:
        smtp_host = "smtp.zoho.com"
        smtp_port = 465
        smtp_username = "contact@adxgroup.tech"
        smtp_password = (os.getenv("SMTP_PASSWORD") or os.getenv("ZOHO_PASSWORD") or "").strip()
        smtp_security = "ssl"

    if not smtp_password:
        raise HTTPException(
            status_code=503,
            detail="Contact email is not configured. Please email contact@adxgroup.tech directly.",
        )

    email = EmailMessage()
    email["From"] = smtp_username
    email["To"] = "contact@adxgroup.tech"
    email["Reply-To"] = str(payload.email)
    email["Subject"] = f"{payload.scope} inquiry from {clean_name}"
    email.set_content(
        f"Name: {clean_name}\n"
        f"Email: {payload.email}\n\n"
        f"Scope: {payload.scope}\n\n"
        f"Message:\n{clean_message}\n"
    )
    try:
        if smtp_security == "tls":
            smtp_connection = smtplib.SMTP(smtp_host, smtp_port, timeout=15)
            smtp_connection.starttls()
        else:
            smtp_connection = smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=15)
        with smtp_connection as smtp:
            smtp.login(smtp_username, smtp_password)
            smtp.send_message(email)
    except (OSError, smtplib.SMTPException) as exc:
        raise HTTPException(
            status_code=502,
            detail="The message could not be delivered. Please email contact@adxgroup.tech directly.",
        ) from exc
    return {"ok": True, "message": "Thank you. Your scoped enquiry has been received."}


@asgi_app.get("/robots.txt", response_class=PlainTextResponse)
async def robots():
    return "User-agent: *\nAllow: /\nSitemap: https://adxgroup.tech/sitemap.xml\n"


@asgi_app.get("/sitemap.xml", response_class=Response)
async def sitemap():
    return Response(
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        "<url><loc>https://adxgroup.tech/</loc></url>"
        "<url><loc>https://adxgroup.tech/explorer</loc></url>"
        "<url><loc>https://adxgroup.tech/trust</loc></url>"
        "<url><loc>https://adxgroup.tech/privacy</loc></url>"
        "<url><loc>https://adxgroup.tech/terms</loc></url>"
        "</urlset>",
        media_type="application/xml",
    )


@asgi_app.exception_handler(404)
async def not_found(request: Request, exc):
    if request.url.path.startswith("/api/"):
        return JSONResponse(status_code=404, content={"ok": False, "detail": "Not found."})
    return templates.TemplateResponse(
        request=request,
        name="404.html",
        context={"request": request},
        status_code=404,
    )
