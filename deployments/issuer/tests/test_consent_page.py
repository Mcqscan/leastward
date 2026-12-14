"""Tests for serving the built consent page.

Implementation details:
    - a fake build (`index.html`, `assets/app.js`) is written to the pytest
      `tmp_path`; the real one comes from `studio/frontend` (`pnpm
      build`).

Usage tips:
    uv run pytest tests/test_consent_page.py -v
"""

import leastward_issuer
import pytest
from conftest import ISSUER_URL
from leastward_issuer.app import create_app
from leastward_issuer.config_loader import load_config
from starlette.testclient import TestClient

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
    """`index.html`, with the query string, not cached and not framable."""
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
    assert "LW_ISSUER_STUDIO_DIR" in response.text


def test_directory_without_index_fails_at_startup(config, tmp_path):
    with pytest.raises(RuntimeError, match="index.html not found"):
        create_app(config, studio_dir=tmp_path)


def test_studio_directory_from_the_environment_first(monkeypatch, tmp_path):
    (tmp_path / "index.html").write_text(INDEX_HTML)
    monkeypatch.setattr(leastward_issuer, "PACKAGED_STUDIO_DIR", tmp_path)
    monkeypatch.setenv("LW_ISSUER_STUDIO_DIR", "/srv/studio")
    assert leastward_issuer.get_studio_dir() == "/srv/studio"


def test_studio_directory_built_into_the_package(monkeypatch, tmp_path):
    monkeypatch.delenv("LW_ISSUER_STUDIO_DIR", raising=False)
    monkeypatch.setattr(leastward_issuer, "PACKAGED_STUDIO_DIR", tmp_path)
    assert leastward_issuer.get_studio_dir() is None

    (tmp_path / "index.html").write_text(INDEX_HTML)
    assert leastward_issuer.get_studio_dir() == str(tmp_path)
