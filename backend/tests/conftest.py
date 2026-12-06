"""Pytest fixtures creating isolated per-test databases and private storage."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app import storage as storage_module
from app.services import audit_service as audit_service_module
from app.config import settings
from app.database import _build_engine, get_db, init_db
from app.main import app
from app.models import User
from app.security import hash_password


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_trustvault.db"
    storage_dir = tmp_path / "private_storage"
    storage_dir.mkdir(parents=True, exist_ok=True)
    mirror_file = tmp_path / "audit_mirror.jsonl"

    patched_settings = replace(
        settings,
        storage_root=storage_dir,
        audit_mirror_path=mirror_file,
    )
    monkeypatch.setattr(storage_module, "settings", patched_settings)
    monkeypatch.setattr(audit_service_module, "settings", patched_settings)

    test_engine = _build_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(test_engine)
    TestingSessionLocal = sessionmaker(
        bind=test_engine, autoflush=False, autocommit=False, expire_on_commit=False
    )

    def _override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db

    # Create a seeded admin directly in DB (never via public signup)
    with TestingSessionLocal() as db:
        admin = User(
            email="admin@trustvault.com",
            full_name="Security Admin",
            password_hash=hash_password("AdminStrongPass!99"),
            role="ADMIN",
            is_active=True,
        )
        db.add(admin)
        db.commit()

    yield test_engine, TestingSessionLocal, storage_dir

    app.dependency_overrides.clear()
    test_engine.dispose()


@pytest.fixture()
def client_factory(isolated_env):
    def _make_client() -> TestClient:
        return TestClient(app)
    return _make_client
