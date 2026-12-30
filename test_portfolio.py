import json
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from app import _RATE_LIMIT_MAX_TRACKED_KEYS, _contact_timestamps, asgi_app


client = TestClient(asgi_app)


@pytest.fixture(autouse=True)
def clear_rate_limit_state():
    _contact_timestamps.clear()
    yield
    _contact_timestamps.clear()


def test_adxgroup_b2b_contractor_home_is_complete():
    response = client.get("/")
    assert response.status_code == 200
    text = response.text

    # Core B2B institutional positioning & all 8 ADX service disciplines
    assert "Understand the infrastructure behind your business." in text
    assert "not building another AWS, Microsoft, or Oracle" in text
    assert "SaaS, IaaS, and PaaS" in text
    assert "Cloud Security &amp; Architecture Reviews" in text
    assert "IAM, Least Privilege &amp; Zero Trust" in text
    assert "Cloud Storage &amp; Data Protection" in text
    assert "Network &amp; Infrastructure Security" in text
    assert "Web Application &amp; API Security" in text
    assert "DNS &amp; Email Authentication Security" in text
    assert "GitHub, CI/CD &amp; Supply-Chain Security" in text
    assert "Infrastructure Engineering &amp; Automation" in text
    assert "no invented client rosters" in text
    assert "Client-Owned Deliverables" in text
    assert "Messages are emailed directly to contact@adxgroup.tech and are not stored in a website database." in text
    assert 'href="/explorer"' in text
    assert 'id="services"' in text
    assert 'id="model"' in text
    assert 'id="standards"' in text
    assert 'id="contact"' in text

    # Zero em-dashes or en-dashes across corporate HTML templates
    assert "\u2014" not in text
    assert "\u2013" not in text

    # Strictly zero personal portfolio / student resume / project showcase clutter on corporate home
    for removed_portfolio_item in (
        "/assets/profile.jpg",
        "signature-photo",
        "Student Community Leader",
        "AWS Student Cloud Community",
        "SC-900",
        "TryHackMe",
        "Hack The Box",
        "ADX Guild",
        "Sentinel-X",
        "ADX Industrial Data Bridge",
        "funaab.edu.ng",
        "wa.me/2349136168678",
        "CV coming soon",
        'id="cv"',
        'id="credentials"',
        'id="guild"',
        "No vendor lock-in",
        "Zero proprietary lock-in",
        "lock-in free",
    ):
        assert removed_portfolio_item not in text, f"Unexpected portfolio string still present: {removed_portfolio_item}"

    # No decorative emoji clutter
    for emoji in ("🛡️", "⚡", "🎯", "🔐"):
        assert emoji not in text

    # Corporate structured metadata & cache-busted assets
    assert "application/ld+json" in text
    assert '"@type": "Organization"' in text
    assert '"@type": "Person"' not in text
    assert '"@type": "WebSite"' in text
    assert 'rel="canonical"' in text
    assert 'property="og:image"' in text
    assert 'property="og:url"' in text
    assert 'name="twitter:card"' in text
    assert 'src="/assets/brand/adx-logo-dark.svg?v=7"' in text
    assert 'href="/static/css/style.css?v=9"' in text
    assert 'src="/static/js/main.js?v=5"' in text


def test_explorer_route_is_mounted_and_served():
    res = client.get("/explorer")
    assert res.status_code == 200
    assert "ADX Group | Interactive 3D Infrastructure Explorer" in res.text
    assert "/static/explorer/assets/" in res.text


def test_required_assets_are_served():
    assert client.get("/assets/profile.jpg").status_code == 200
    for asset in ["adx-symbol.svg", "adx-logo-dark.svg", "adx-logo-light.svg", "adx-monochrome.svg", "adx-brand-preview.svg", "favicon.svg"]:
        assert client.get(f"/assets/brand/{asset}").status_code == 200


def test_contact_form_accepts_valid_message(monkeypatch):
    class FakeSMTP:
        def __init__(self, *args, **kwargs):
            self.sent = False

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def login(self, username, password):
            assert username == "contact@adxgroup.tech"
            assert password == "test-password"

        def send_message(self, message):
            self.sent = True
            assert message["To"] == "contact@adxgroup.tech"
            assert message["Reply-To"] == "ada@example.com"

    monkeypatch.setenv("SMTP_PASSWORD", "test-password")
    monkeypatch.setattr("app.smtplib.SMTP_SSL", FakeSMTP)
    response = client.post(
        "/api/contact",
        json={"name": "Ada", "email": "ada@example.com", "scope": "SaaS / Perimeter Audit", "message": "Hello"},
    )
    assert response.status_code == 200
    assert response.json()["ok"] is True


def test_contact_form_rejects_invalid_email():
    response = client.post(
        "/api/contact",
        json={"name": "Ada", "email": "not-an-email", "scope": "SaaS / Perimeter Audit", "message": "Hello"},
    )
    assert response.status_code == 422


def test_contact_form_rejects_invalid_scope():
    for bad_scope in ("Other", "Guild / Technical Collaboration"):
        response = client.post(
            "/api/contact",
            json={"name": "Ada", "email": "ada@example.com", "scope": bad_scope, "message": "Hello"},
        )
        assert response.status_code == 422


def test_security_headers_and_vercel_alignment():
    response = client.get("/")
    assert response.status_code == 200
    app_csp = response.headers["content-security-policy"]
    app_pp = response.headers["permissions-policy"]
    assert "'unsafe-inline'" not in app_csp.split("script-src")[1].split(";")[0]
    assert "'unsafe-inline'" not in app_csp.split("style-src")[1].split(";")[0]
    assert "1.1.1.1" not in app_csp
    assert "8.8.8.8" not in app_csp
    assert "interest-cohort" not in app_pp

    vercel_cfg = json.loads((Path(__file__).resolve().parent / "vercel.json").read_text(encoding="utf-8"))
    global_headers = next(rule["headers"] for rule in vercel_cfg["headers"] if rule["source"] == "/(.*)")
    header_map = {item["key"]: item["value"] for item in global_headers}
    assert header_map["Content-Security-Policy"] == app_csp
    assert header_map["Permissions-Policy"] == app_pp


def test_contact_form_sanitizes_newlines_in_name(monkeypatch):
    captured = {}

    class FakeSMTP:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def login(self, username, password):
            pass

        def send_message(self, message):
            captured["subject"] = message["Subject"]

    monkeypatch.setenv("SMTP_PASSWORD", "test-password")
    monkeypatch.setattr("app.smtplib.SMTP_SSL", FakeSMTP)
    response = client.post(
        "/api/contact",
        json={
            "name": "Ada\r\nBcc: evil@example.com",
            "email": "ada@example.com",
            "scope": "SaaS / Perimeter Audit",
            "message": "Hello",
        },
    )
    assert response.status_code == 200
    assert "\r" not in captured["subject"]
    assert "\n" not in captured["subject"]


def test_contact_form_rejects_overlong_name(monkeypatch):
    monkeypatch.setenv("SMTP_PASSWORD", "test-password")
    response = client.post(
        "/api/contact",
        json={"name": "A" * 121, "email": "ada@example.com", "scope": "SaaS / Perimeter Audit", "message": "Hello"},
    )
    assert response.status_code == 400


def test_contact_form_rate_limits_by_x_forwarded_for(monkeypatch):
    class FakeSMTP:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def login(self, username, password):
            pass

        def send_message(self, message):
            pass

    monkeypatch.setenv("SMTP_PASSWORD", "test-password")
    monkeypatch.setattr("app.smtplib.SMTP_SSL", FakeSMTP)

    payload = {"name": "Ada", "email": "ada@example.com", "scope": "SaaS / Perimeter Audit", "message": "Hello"}
    for _ in range(3):
        res = client.post("/api/contact", json=payload, headers={"X-Forwarded-For": "203.0.113.10, 10.0.0.1"})
        assert res.status_code == 200

    blocked = client.post("/api/contact", json=payload, headers={"X-Forwarded-For": "203.0.113.10, 10.0.0.1"})
    assert blocked.status_code == 429

    other_ip = client.post("/api/contact", json=payload, headers={"X-Forwarded-For": "198.51.100.20"})
    assert other_ip.status_code == 200


def test_openapi_docs_disabled_by_default():
    for path in ("/docs", "/redoc", "/openapi.json"):
        res = client.get(path)
        assert res.status_code == 404


def test_legal_trust_and_security_txt_routes():
    for route in ("/privacy", "/terms", "/trust"):
        res = client.get(route)
        assert res.status_code == 200
        assert "content-security-policy" in res.headers
        assert "'unsafe-inline'" not in res.headers["content-security-policy"]
        assert "style=" not in res.text
        assert "ISO 27001 certified" not in res.text

    privacy_html = client.get("/privacy").text
    assert "not stored in a website database" in privacy_html
    assert "Vercel" in privacy_html

    terms_html = client.get("/terms").text
    assert "written authorization" in terms_html

    trust_html = client.get("/trust").text
    assert "No certifications claimed" in trust_html
    assert 'id="vulnerability-disclosure"' in trust_html

    sec_txt = client.get("/.well-known/security.txt")
    assert sec_txt.status_code == 200
    assert "Contact: mailto:contact@adxgroup.tech" in sec_txt.text
    assert "Expires: 2027-12-27T00:00:00Z" in sec_txt.text
    assert "Canonical: https://adxgroup.tech/.well-known/security.txt" in sec_txt.text
    assert "Policy: https://adxgroup.tech/trust#vulnerability-disclosure" in sec_txt.text


def test_templates_and_js_have_no_inline_styles():
    base = Path(__file__).resolve().parent
    for html_file in (base / "templates").glob("*.html"):
        text = html_file.read_text(encoding="utf-8")
        assert "style=" not in text, f"Found inline style attribute in {html_file.name}"

    main_js = (base / "static" / "js" / "main.js").read_text(encoding="utf-8")
    assert ".style." not in main_js


def test_sitemap_includes_legal_and_trust_routes():
    res = client.get("/sitemap.xml")
    assert res.status_code == 200
    for url in (
        "https://adxgroup.tech/",
        "https://adxgroup.tech/trust",
        "https://adxgroup.tech/privacy",
        "https://adxgroup.tech/terms",
    ):
        assert url in res.text


def test_rate_limit_state_stays_bounded(monkeypatch):
    class FakeSMTP:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def login(self, username, password):
            pass

        def send_message(self, message):
            pass

    monkeypatch.setenv("SMTP_PASSWORD", "test-password")
    monkeypatch.setattr("app.smtplib.SMTP_SSL", FakeSMTP)

    payload = {"name": "Ada", "email": "ada@example.com", "scope": "SaaS / Perimeter Audit", "message": "Hello"}
    for i in range(_RATE_LIMIT_MAX_TRACKED_KEYS + 25):
        res = client.post("/api/contact", json=payload, headers={"X-Vercel-Forwarded-For": f"192.0.2.{i % 250}:{i}"})
        assert res.status_code == 200

    assert len(_contact_timestamps) <= _RATE_LIMIT_MAX_TRACKED_KEYS


def test_rate_limit_prefers_x_vercel_forwarded_for(monkeypatch):
    class FakeSMTP:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def login(self, username, password):
            pass

        def send_message(self, message):
            pass

    monkeypatch.setenv("SMTP_PASSWORD", "test-password")
    monkeypatch.setattr("app.smtplib.SMTP_SSL", FakeSMTP)

    payload = {"name": "Ada", "email": "ada@example.com", "scope": "SaaS / Perimeter Audit", "message": "Hello"}
    for idx in range(3):
        res = client.post(
            "/api/contact",
            json=payload,
            headers={
                "X-Vercel-Forwarded-For": "203.0.113.55",
                "X-Forwarded-For": f"198.51.100.{idx}",
            },
        )
        assert res.status_code == 200

    blocked = client.post(
        "/api/contact",
        json=payload,
        headers={
            "X-Vercel-Forwarded-For": "203.0.113.55",
            "X-Forwarded-For": "198.51.100.99",
        },
    )
    assert blocked.status_code == 429
