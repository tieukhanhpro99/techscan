from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


@pytest.fixture
def client(tmp_path: Path):
    cfg = Settings(
        app_access_token="secret-key",
        database_url=f"sqlite:///{tmp_path}/test.db",
        screenshot_dir=tmp_path / "screenshots",
        serve_frontend=False,
    )
    with TestClient(create_app(settings=cfg)) as c:
        c.headers["X-API-Key"] = "secret-key"
        yield c


def _mock_tier1_ok(url, timeout=10.0, resolved_ips=None):
    return (
        {
            "host": "shop.example",
            "apex_domain": "shop.example",
            "records": {"A": ["104.16.132.229"], "NS": ["ada.ns.cloudflare.com"]},
            "spf_services": [],
            "dmarc": [],
            "verification_tokens": [],
            "inferred_providers": [],
            "asn_matches": [{"ip": "104.16.132.229", "provider": "Cloudflare", "cidr": "104.16.0.0/13", "category": "CDN / WAF"}],
            "error": None,
        },
        {"host": "shop.example", "port": 443, "tls_version": "TLSv1.3", "issuer": "CN=Cloudflare", "san": ["shop.example"], "verified": True},
        {},
    )


def _mock_tier2_factory(version: str = "6.7", extra_script: str = ""):
    async def _mock(*_args, **_kwargs):
        return (
            {
                "final_url": "https://shop.example/",
                "status_code": 200,
                "http_version": "HTTP/2",
                "redirect_chain": [],
                "headers": {"server": "nginx/1.26.2", "strict-transport-security": "max-age=31536000"},
                "cookies": [{"name": "PHPSESSID", "secure": True, "http_only": True}],
                "security_headers": {
                    "headers": {"strict-transport-security": {"present": True, "value": "max-age=31536000", "weight": 20}},
                    "present_count": 1,
                    "total_checked": 6,
                    "score": 20,
                    "grade": "F",
                },
                "html": f"<meta name='generator' content='WordPress {version}'>",
                "html_signals": {
                    "title": "Demo Shop",
                    "meta": {"generator": f"WordPress {version}"},
                    "script_srcs": [extra_script] if extra_script else [],
                    "stylesheets": [],
                    "iframes": [],
                    "internal_links": [],
                },
                "robots_txt": {"found": True, "preview": "Disallow: /wp-admin/"},
                "sitemap_xml": {"found": False, "url_count": 0, "urls": []},
                "security_txt": {"found": False},
                "favicon": {"found": True, "mmh3_hash": 12345},
                "probes": [{"path": "/wp-json/", "url": "https://shop.example/wp-json/", "status_code": 200, "found": True}],
            },
            {},
        )
    return _mock


def test_health_auth_and_openapi(client: TestClient):
    res = client.get("/api/v1/health")
    assert res.status_code == 200
    body = res.json()
    assert body["sqlite"] == "wal"
    assert body["auth_enabled"] is True
    assert "playwright" in body and "camoufox" in body
    assert body["rules"]["total_count"] > 50

    assert client.get("/docs").status_code == 200
    paths = client.get("/openapi.json").json()["paths"]
    assert "/api/v1/scans/compare" in paths
    assert "/api/v1/scans/{job_id}/events" in paths

    client.headers.clear()
    assert client.get("/api/v1/scans").status_code == 401
    # Minimal liveness /health is public; detailed /api/v1/health requires API key.
    assert client.get("/health").status_code == 200
    assert client.get("/health").json() == {"status": "ok"}
    assert client.get("/api/v1/health").status_code == 401
    # Query-param api_key is NOT accepted on general API endpoints.
    assert client.get("/api/v1/scans?api_key=secret-key").status_code == 401


def test_rules_endpoint_and_local_sync(client: TestClient, tmp_path: Path):
    res = client.get("/api/v1/rules?search=vnpay")
    assert res.status_code == 200
    names = {r["name"] for r in res.json()["rules"]}
    assert "VNPay" in names

    # Path traversal outside data/rules must return 400 (not 502).
    bad_sync = client.post("/api/v1/rules/sync", params={"local_json": "/etc/passwd"})
    assert bad_sync.status_code == 400


def test_add_custom_rule_endpoint(tmp_path: Path):
    import shutil
    rules_copy = tmp_path / "rules"
    shutil.copytree(Path("data/rules"), rules_copy)
    cfg = Settings(
        app_access_token="secret-key",
        database_url=f"sqlite:///{tmp_path}/test.db",
        rules_dir=rules_copy,
        screenshot_dir=tmp_path / "screenshots",
        serve_frontend=False,
    )
    with TestClient(create_app(settings=cfg)) as c:
        c.headers["X-API-Key"] = "secret-key"
        resp = c.post(
            "/api/v1/rules/custom",
            json={
                "name": "MysteryPayVN",
                "category": "Payment Providers",
                "domain_pattern": "pay.mysterypay.vn",
            },
        )
        assert resp.status_code == 201
        assert resp.json()["saved"] is True
        rules = c.get("/api/v1/rules?search=MysteryPayVN").json()["rules"]
        assert any(r["name"] == "MysteryPayVN" for r in rules)


def test_full_scan_lifecycle_compare_export_delete(client: TestClient, tmp_path: Path):
    async def fake_validate(url, resolver=None, cache=None):
        return url, ["104.16.132.229"]

    with (
        patch("app.scanner.pipeline.validate_url", side_effect=fake_validate),
        patch("app.scanner.pipeline.run_tier1", new=AsyncMock(side_effect=_mock_tier1_ok)),
        patch("app.scanner.pipeline.run_tier2", side_effect=_mock_tier2_factory(version="6.7")),
    ):
        r1 = client.post("/api/v1/scans?wait=true", json={"url": "https://shop.example", "depth": "fast"})
    assert r1.status_code == 201
    rep1 = r1.json()
    assert rep1["scan_status"] == "completed"
    names1 = {t["name"] for t in rep1["technologies"]}
    assert {"WordPress", "Nginx", "Cloudflare"}.issubset(names1)

    with (
        patch("app.scanner.pipeline.validate_url", side_effect=fake_validate),
        patch("app.scanner.pipeline.run_tier1", new=AsyncMock(side_effect=_mock_tier1_ok)),
        patch(
            "app.scanner.pipeline.run_tier2",
            side_effect=_mock_tier2_factory(version="6.8", extra_script="https://js.stripe.com/v3/"),
        ),
    ):
        r2 = client.post("/api/v1/scans?wait=true", json={"url": "https://shop.example", "depth": "fast", "use_stealth": "auto"})
    assert r2.status_code == 201
    rep2 = r2.json()
    assert rep2["bypass_attempted"] is False
    assert rep2["bypass_note"]

    # SSE replay stream
    sse = client.get(f"/api/v1/scans/{rep1['id']}/events")
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers["content-type"]
    assert "event: done" in sse.text

    # Compare endpoint
    cmp_res = client.get(f"/api/v1/scans/compare?a={rep1['id']}&b={rep2['id']}")
    assert cmp_res.status_code == 200
    diff = cmp_res.json()
    assert any(a["name"] == "Stripe" for a in diff["added"])
    assert any(vc["name"] == "WordPress" and vc["from_version"] == "6.7" and vc["to_version"] == "6.8" for vc in diff["version_changed"])

    # Export JSON
    exp = client.get(f"/api/v1/scans/{rep1['id']}/export?format=json")
    assert exp.status_code == 200
    assert exp.json()["id"] == rep1["id"]

    # Listing & filtering
    hist = client.get("/api/v1/scans?domain=shop.example&size=1")
    assert hist.status_code == 200
    assert hist.json()["total"] == 2
    assert hist.json()["has_more"] is True

    # Screenshot cleanup on delete (+ verify ?api_key= works on /events and /screenshots/*)
    shot_dir = client.app.state.settings.screenshot_dir / rep1["id"]
    shot_dir.mkdir(parents=True, exist_ok=True)
    (shot_dir / "root.jpg").write_bytes(b"FAKEJPEG")
    assert client.get(f"/api/v1/scans/{rep1['id']}/screenshots/root.jpg").status_code == 200
    no_hdr = dict(client.headers)
    client.headers.clear()
    assert client.get(f"/api/v1/scans/{rep1['id']}/events?api_key=secret-key").status_code == 200
    assert client.get(f"/api/v1/scans/{rep1['id']}/screenshots/root.jpg?api_key=secret-key").status_code == 200
    client.headers.update(no_hdr)

    assert client.delete(f"/api/v1/scans/{rep1['id']}").status_code == 204
    assert not shot_dir.exists()
    assert client.get(f"/api/v1/scans/{rep1['id']}").status_code == 404


def test_ssrf_blocked_at_api_validation(client: TestClient):
    assert client.post("/api/v1/scans", json={"url": "http://localhost:8000"}).status_code == 400
    assert client.post("/api/v1/scans", json={"url": "file:///etc/passwd"}).status_code == 400
    rep = client.post("/api/v1/scans?wait=true", json={"url": "http://169.254.169.254/", "depth": "fast"})
    assert rep.status_code == 201
    assert rep.json()["scan_status"] == "failed"
    assert "SSRF" in rep.json()["tier_errors"]["fatal"]
