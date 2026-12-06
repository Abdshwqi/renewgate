"""Path resolution, policy loading and deterministic dataset generation."""

from __future__ import annotations

import json

import pytest

from engine.models import PolicyConfig
from engine.paths import DEFAULT_DB_PATH, DEFAULT_POLICY_PATH, PROJECT_ROOT, db_path_from_env, policy_path_from_env
from engine.policy import PolicyLoadError, load_policy
from scripts import generate_sample_dataset as gen
from tests.conftest import SAMPLE_CSV


def test_default_policy_file_matches_policy_config_defaults():
    assert load_policy(DEFAULT_POLICY_PATH) == PolicyConfig()
    assert json.loads(DEFAULT_POLICY_PATH.read_text()) == PolicyConfig().model_dump()


def test_default_paths_are_project_root_relative(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("RENEWGATE_POLICY_PATH", raising=False)
    monkeypatch.delenv("RENEWGATE_DB_PATH", raising=False)
    assert policy_path_from_env() == DEFAULT_POLICY_PATH == PROJECT_ROOT / "policy" / "v1.0.0.json"
    assert db_path_from_env() == DEFAULT_DB_PATH == PROJECT_ROOT / "renewgate.db"


def test_env_overrides(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RENEWGATE_DB_PATH", str(tmp_path / "x.db"))
    monkeypatch.setenv("RENEWGATE_POLICY_PATH", "policy/v1.0.0.json")
    assert db_path_from_env() == tmp_path / "x.db"
    assert policy_path_from_env() == DEFAULT_POLICY_PATH  # relative -> project root, not CWD


@pytest.mark.parametrize(
    "content",
    ["{not json", json.dumps({"renewal_window_hours": -5}), json.dumps({"unknown_knob": 1})],
)
def test_bad_policy_file_fails_closed(tmp_path, content):
    p = tmp_path / "policy.json"
    p.write_text(content)
    with pytest.raises(PolicyLoadError):
        load_policy(p)


def test_missing_policy_file_fails_startup(tmp_path):
    from app.config import Settings
    from app.main import create_app

    with pytest.raises(PolicyLoadError):
        create_app(Settings(False, None, tmp_path / "nope.json", tmp_path / "db.sqlite"))


def test_generator_is_deterministic_and_matches_committed_sample():
    first = gen.generate(42)
    assert first == gen.generate(42)
    assert SAMPLE_CSV.read_text(encoding="utf-8") == first
    gen.verify(first)  # exact 45/30/25 + 5/5 against policy v1.0.0


def test_generator_cli_writes_file(tmp_path):
    out = tmp_path / "sample.csv"
    assert gen.main(["--output", str(out)]) == 0
    assert out.read_text(encoding="utf-8") == SAMPLE_CSV.read_text(encoding="utf-8")
    assert len(out.read_text().strip().splitlines()) == 101
