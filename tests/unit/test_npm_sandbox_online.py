"""Unit tests for opt-in scoped online npm lockfile resolution and install."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from vulnflow.mcp_servers.build_server import BuildServer
from vulnflow.sandbox.runner import SandboxRunner


def _init_npm_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package.json").write_text(
        json.dumps(
            {
                "name": "sample",
                "version": "1.0.0",
                "scripts": {"test": "node --test"},
                "dependencies": {"axios": "1.7.9"},
            }
        ),
        encoding="utf-8",
    )
    (repo / "package-lock.json").write_text(
        json.dumps({"name": "sample", "lockfileVersion": 3, "packages": {}}),
        encoding="utf-8",
    )
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    return repo


def test_npm_update_lock_offline_default_surfaces_npm_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("VULNFLOW_SANDBOX_ALLOW_ONLINE_NPM_INSTALL", raising=False)
    monkeypatch.setenv("VULNFLOW_BUILD_SANDBOX_IMAGE", "trusted-build-image")
    repo = _init_npm_repo(tmp_path)
    server = BuildServer(SandboxRunner())

    def fake_run(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        assert "--network=none" in command
        assert "--offline" in command
        return subprocess.CompletedProcess(
            command, 1, "", "npm error code ENOTCACHED\nnpm error request to https://registry.npmjs.org/axios failed"
        )

    with (
        patch("vulnflow.sandbox.runner.shutil.which", return_value="/usr/bin/docker"),
        patch("vulnflow.sandbox.runner.subprocess.run", side_effect=fake_run),
    ):
        result = server.npm_update_lock(str(repo))

    assert result["status"] == "failed"
    assert result["error"].startswith("Offline npm lockfile resolution failed:")
    assert "ENOTCACHED" in result["error"]


def test_npm_update_lock_online_when_enabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VULNFLOW_SANDBOX_ALLOW_ONLINE_NPM_INSTALL", "true")
    monkeypatch.setenv("VULNFLOW_BUILD_SANDBOX_IMAGE", "trusted-build-image")
    repo = _init_npm_repo(tmp_path)
    server = BuildServer(SandboxRunner())

    def fake_run(command: list[str], cwd: str, **_: object) -> subprocess.CompletedProcess[str]:
        assert "--network=bridge" in command
        assert "--offline" not in command
        assert "--ignore-scripts" in command
        assert "--package-lock-only" in command
        (Path(cwd) / "package-lock.json").write_text(
            json.dumps({"name": "sample", "lockfileVersion": 3, "packages": {"node_modules/axios": {"version": "1.7.9"}}}),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(command, 0, "", "")

    with (
        patch("vulnflow.sandbox.runner.shutil.which", return_value="/usr/bin/docker"),
        patch("vulnflow.sandbox.runner.subprocess.run", side_effect=fake_run),
    ):
        result = server.npm_update_lock(str(repo))

    assert result == {"status": "updated", "file": "package-lock.json"}
    assert "1.7.9" in (repo / "package-lock.json").read_text(encoding="utf-8")


def test_execute_npm_runs_ci_online_and_tests_offline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VULNFLOW_SANDBOX_ALLOW_ONLINE_NPM_INSTALL", "true")
    monkeypatch.setenv("VULNFLOW_BUILD_SANDBOX_IMAGE", "trusted-build-image")
    repo = _init_npm_repo(tmp_path)
    recorded_commands: list[list[str]] = []
    real_run = subprocess.run

    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        if command and command[0] == "/usr/bin/docker":
            recorded_commands.append(command)
            return subprocess.CompletedProcess(command, 0, "ok", "")
        return real_run(command, **kwargs)  # type: ignore[arg-type]

    with (
        patch("vulnflow.sandbox.runner.shutil.which", return_value="/usr/bin/docker"),
        patch("vulnflow.sandbox.runner.subprocess.run", side_effect=fake_run),
    ):
        res = SandboxRunner().execute_build_and_test(repo, ecosystem="npm")

    assert res["status"] == "success"
    assert len(recorded_commands) == 2
    ci_cmd, test_cmd = recorded_commands
    assert "--network=bridge" in ci_cmd
    assert "--ignore-scripts" in ci_cmd
    assert "ci" in ci_cmd
    assert "--offline" not in ci_cmd
    assert "--network=none" in test_cmd
    assert test_cmd[-4:] == ["--entrypoint", "npm", "trusted-build-image", "test"]


def test_execute_npm_keeps_ci_offline_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("VULNFLOW_SANDBOX_ALLOW_ONLINE_NPM_INSTALL", raising=False)
    monkeypatch.setenv("VULNFLOW_BUILD_SANDBOX_IMAGE", "trusted-build-image")
    repo = _init_npm_repo(tmp_path)
    recorded_commands: list[list[str]] = []
    real_run = subprocess.run

    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        if command and command[0] == "/usr/bin/docker":
            recorded_commands.append(command)
            return subprocess.CompletedProcess(command, 0, "ok", "")
        return real_run(command, **kwargs)  # type: ignore[arg-type]

    with (
        patch("vulnflow.sandbox.runner.shutil.which", return_value="/usr/bin/docker"),
        patch("vulnflow.sandbox.runner.subprocess.run", side_effect=fake_run),
    ):
        res = SandboxRunner().execute_build_and_test(repo, ecosystem="npm")

    assert res["status"] == "success"
    assert len(recorded_commands) == 2
    assert all("--network=none" in cmd for cmd in recorded_commands)
    assert "--offline" in recorded_commands[0]
