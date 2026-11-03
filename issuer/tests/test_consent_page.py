"""
Intention:
    Tests for serving the built consent page: `index.html` at `/consent` and
    `/consent/` (query string kept, not cached, not framable), its assets
    under `/consent/`, the consent API not shadowed by static files, a 503
    without a page directory, and a startup failure for a directory without
    `index.html`.

Implementation details:
    - a fake build (`index.html`, `assets/app.js`) is written to the pytest
      `tmp_path`; the real one comes from `ad_studio/frontend` (`pnpm
      build`).

Usage tips:
    uv run pytest tests/test_consent_page.py -v
"""

import pytest
from conftest import ISSUER_URL
from starlette.testclient import TestClient

from agentdiet_issuer.app import create_app
from agentdiet_issuer.config_loader import load_config

INDEX_HTML = "<!doctype html><title>consent</title><script src='/consent/assets/app.js'>"


@pytest.fixture
def config(config_dict, write_config):
    return load_config(write_config(config_dict))


@pytest.fixture
def studio_dir(tmp_path):
    path = tmp_path / "dist"
    (path / "assets").mkdir(parents=True)
    (path / "index.html").write_text(INDEX_HTML)
    (path / "assets" / "app.js").write_text("console.log('consent')")
    return path


@pytest.mark.parametrize("path", ["/consent?request=abc", "/consent/?request=abc"])
def test_page_is_served(config, studio_dir, path):
    with TestClient(create_app(config, studio_dir=studio_dir), base_url=ISSUER_URL) as client:
        response = client.get(path, follow_redirects=False)
    assert response.status_code == 200
    assert response.text == INDEX_HTML
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["content-security-policy"] == "frame-ancestors 'none'"


def test_assets_are_served(config, studio_dir):
    with TestClient(create_app(config, studio_dir=studio_dir), base_url=ISSUER_URL) as client:
        response = client.get("/consent/assets/app.js")
        assert response.status_code == 200
        assert "consent" in response.text
        assert client.get("/consent/assets/missing.js").status_code == 404


def test_api_is_not_shadowed(config, studio_dir):
    with TestClient(create_app(config, studio_dir=studio_dir), base_url=ISSUER_URL) as client:
        response = client.get("/consent/api/requests/abc")
    # the consent API answers (no session), not the static files
    assert response.status_code == 401
    assert response.json() == {"detail": "not signed in"}


def test_without_page_directory_is_503(config):
    with TestClient(create_app(config), base_url=ISSUER_URL) as client:
        response = client.get("/consent?request=abc")
    assert response.status_code == 503
    assert "AD_ISSUER_STUDIO_DIR" in response.text


def test_directory_without_index_fails_at_startup(config, tmp_path):
    with pytest.raises(RuntimeError, match="index.html not found"):
        create_app(config, studio_dir=tmp_path)
