"""
src/vulnflow/mcp_servers/external.py
Client bridge integrating external production MCP servers for GitHub and Jira.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

from vulnflow.core.redaction import redact_secrets

logger = logging.getLogger("vulnflow.mcp_servers.external")


class GitHubBridgeError(RuntimeError):
    """Typed error raised when GitHub API operations fail with an unrecoverable error."""

    def __init__(
        self,
        message: str,
        *,
        status_code: Optional[int] = None,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable


class ExternalMCPClient:
    """
    Subprocess JSON-RPC client capable of communicating with standard external MCP servers
    (e.g., @modelcontextprotocol/server-github, @modelcontextprotocol/server-git, Jira MCP).
    """

    def __init__(self, command: List[str], env: Optional[Dict[str, str]] = None, timeout: float = 15.0) -> None:
        self.command = command
        self.env = env or {}
        self.timeout = timeout
        self._proc: Optional[subprocess.Popen[str]] = None
        self._req_id = 1

    def _ensure_process(self) -> bool:
        if self._proc is not None and self._proc.poll() is None:
            return True

        if not self.command or not shutil.which(self.command[0]):
            return False

        merged_env = os.environ.copy()
        merged_env.update(self.env)

        try:
            self._proc = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=merged_env,
                bufsize=1,
            )

            # Send MCP initialize
            init_payload = {
                "jsonrpc": "2.0",
                "id": self._req_id,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "vulnflow-bridge", "version": "1.0.0"},
                },
            }
            self._req_id += 1
            resp = self._send_raw(init_payload)
            if resp and "result" in resp:
                # Send initialized notification
                notif = {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}
                if self._proc and self._proc.stdin:
                    self._proc.stdin.write(json.dumps(notif) + "\n")
                    self._proc.stdin.flush()
                return True
        except Exception as exc:
            logger.warning("Could not launch external MCP server %s: %s", self.command, exc)
            self._proc = None
        return False

    def _send_raw(self, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not self._proc or not self._proc.stdin or not self._proc.stdout:
            return None
        try:
            line = json.dumps(payload) + "\n"
            self._proc.stdin.write(line)
            self._proc.stdin.flush()

            resp_line = self._proc.stdout.readline()
            if resp_line:
                return json.loads(resp_line.strip())
        except Exception as exc:
            logger.warning("Error exchanging JSON-RPC with external MCP server: %s", exc)
        return None

    def call_tool(self, name: str, arguments: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Call a tool on the external MCP server via tools/call."""
        if not self._ensure_process():
            return None

        req = {
            "jsonrpc": "2.0",
            "id": self._req_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
        self._req_id += 1
        resp = self._send_raw(req)
        if resp and "result" in resp:
            content = resp["result"].get("content", [])
            for c in content:
                if c.get("type") == "text":
                    try:
                        return json.loads(c.get("text", "{}"))
                    except Exception:
                        return {"text": c.get("text")}
            return resp["result"]
        return None

    def close(self) -> None:
        if self._proc:
            try:
                self._proc.terminate()
            except Exception:
                pass
            self._proc = None


class GitHubMCPBridge:
    """
    Integrates with official GitHub MCP server (@modelcontextprotocol/server-github)
    or directly via GitHub REST API if GITHUB_TOKEN is available.
    """

    def __init__(self) -> None:
        self.token = os.getenv("GITHUB_PERSONAL_ACCESS_TOKEN") or os.getenv("GITHUB_TOKEN") or os.getenv("GH_TOKEN")
        self._mcp_client: Optional[ExternalMCPClient] = None
        if self.token and shutil.which("npx"):
            self._mcp_client = ExternalMCPClient(
                command=["npx", "-y", "@modelcontextprotocol/server-github"],
                env={"GITHUB_PERSONAL_ACCESS_TOKEN": self.token},
            )

    def is_configured(self) -> bool:
        """Return whether GitHub credentials are configured for API calls."""
        return bool(self.token)

    def _github_request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
        *,
        retries: int = 2,
    ) -> tuple[int, Any]:
        """Execute one GitHub REST API request with bounded retries on transient failures."""
        if not self.token:
            raise GitHubBridgeError("GitHub credentials are not configured", status_code=401)
        api_url = f"https://api.github.com{path}"
        headers = {
            "Authorization": f"token {self.token}",
            "Accept": "application/vnd.github.v3+json",
            "Content-Type": "application/json",
            "User-Agent": "VulnFlow-MCP-Bridge",
        }
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        last_exc: Optional[Exception] = None
        for attempt in range(retries + 1):
            req = urllib.request.Request(api_url, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=10.0) as resp:
                    raw = resp.read().decode("utf-8")
                    parsed = json.loads(raw) if raw else {}
                    return int(resp.getcode() or 200), parsed
            except urllib.error.HTTPError as exc:
                err_body = exc.read().decode("utf-8", errors="ignore") if exc.fp else ""
                try:
                    parsed_err: Any = json.loads(err_body) if err_body else {}
                except json.JSONDecodeError:
                    parsed_err = {"message": err_body}
                if exc.code in (404, 422):
                    return exc.code, parsed_err
                retryable = exc.code in (429, 502, 503, 504)
                last_exc = GitHubBridgeError(
                    f"GitHub API {method} {path} failed (HTTP {exc.code})",
                    status_code=exc.code,
                    retryable=retryable,
                )
                if retryable and attempt < retries:
                    time.sleep(0.1 * (2**attempt))
                    continue
                raise last_exc from exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_exc = GitHubBridgeError(
                    f"GitHub API {method} {path} network error: {exc.__class__.__name__}",
                    retryable=True,
                )
                if attempt < retries:
                    time.sleep(0.1 * (2**attempt))
                    continue
                raise last_exc from exc
        assert last_exc is not None
        raise last_exc

    @staticmethod
    def _normalize_pr(pr: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize GitHub PR REST payload into VulnFlow's PR summary shape."""
        raw_head = pr.get("head")
        head: Dict[str, Any] = raw_head if isinstance(raw_head, dict) else {}
        raw_base = pr.get("base")
        base: Dict[str, Any] = raw_base if isinstance(raw_base, dict) else {}
        merged = bool(pr.get("merged") or pr.get("merged_at"))
        return {
            "pr_number": pr.get("number"),
            "pr_url": pr.get("html_url"),
            "state": pr.get("state"),
            "merged": merged,
            "merged_at": pr.get("merged_at"),
            "merge_commit_sha": pr.get("merge_commit_sha"),
            "closed_at": pr.get("closed_at"),
            "updated_at": pr.get("updated_at"),
            "created_at": pr.get("created_at"),
            "title": pr.get("title"),
            "body": pr.get("body") or "",
            "head_ref": head.get("ref"),
            "head_sha": head.get("sha"),
            "base_ref": base.get("ref"),
            "base_sha": base.get("sha"),
        }

    def get_default_branch(self, owner: str, repo: str) -> Dict[str, Any]:
        """Fetch repository default branch name and current HEAD SHA."""
        status, data = self._github_request("GET", f"/repos/{owner}/{repo}")
        if status != 200 or not isinstance(data, dict):
            return {"name": "main", "sha": None}
        default_name = str(data.get("default_branch") or "main")
        branch_info = self.get_branch(owner, repo, default_name)
        return {
            "name": default_name,
            "sha": branch_info.get("sha") if branch_info else None,
        }

    def get_branch(self, owner: str, repo: str, branch: str) -> Optional[Dict[str, Any]]:
        """Read branch metadata from GitHub; returns None when the branch does not exist."""
        quoted = urllib.parse.quote(branch, safe="")
        status, data = self._github_request("GET", f"/repos/{owner}/{repo}/branches/{quoted}")
        if status == 404 or not isinstance(data, dict):
            return None
        raw_commit = data.get("commit")
        commit: Dict[str, Any] = raw_commit if isinstance(raw_commit, dict) else {}
        return {
            "name": data.get("name") or branch,
            "sha": commit.get("sha"),
            "protected": bool(data.get("protected", False)),
        }

    def list_branch_commits(
        self,
        owner: str,
        repo: str,
        branch: str,
        base_branch: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List commits unique to branch (via compare when base_branch is provided)."""
        raw_commits: List[Any] = []
        if base_branch:
            base_q = urllib.parse.quote(base_branch, safe="")
            head_q = urllib.parse.quote(branch, safe="")
            status, data = self._github_request(
                "GET", f"/repos/{owner}/{repo}/compare/{base_q}...{head_q}"
            )
            if status == 404:
                return []
            if isinstance(data, dict) and isinstance(data.get("commits"), list):
                raw_commits = data["commits"]
        else:
            sha_q = urllib.parse.quote(branch, safe="")
            status, data = self._github_request(
                "GET", f"/repos/{owner}/{repo}/commits?sha={sha_q}&per_page=50"
            )
            if status == 404:
                return []
            if isinstance(data, list):
                raw_commits = data

        normalized: List[Dict[str, Any]] = []
        for item in raw_commits:
            if not isinstance(item, dict):
                continue
            raw_commit_obj = item.get("commit")
            commit_obj: Dict[str, Any] = raw_commit_obj if isinstance(raw_commit_obj, dict) else {}
            raw_author = commit_obj.get("author")
            author: Dict[str, Any] = raw_author if isinstance(raw_author, dict) else {}
            raw_committer = commit_obj.get("committer")
            committer: Dict[str, Any] = raw_committer if isinstance(raw_committer, dict) else {}
            raw_gh_author = item.get("author")
            gh_author: Dict[str, Any] = raw_gh_author if isinstance(raw_gh_author, dict) else {}
            normalized.append(
                {
                    "sha": item.get("sha"),
                    "author_name": author.get("name") or item.get("author_name") or "",
                    "author_email": author.get("email") or item.get("author_email") or "",
                    "committer_name": committer.get("name") or item.get("committer_name") or "",
                    "committer_email": committer.get("email") or item.get("committer_email") or "",
                    "author_login": gh_author.get("login") or item.get("author_login") or "",
                }
            )
        return normalized

    def list_pull_requests(
        self,
        owner: str,
        repo: str,
        *,
        head: Optional[str] = None,
        state: str = "all",
    ) -> List[Dict[str, Any]]:
        """List pull requests filtered by head branch and state."""
        params: Dict[str, str] = {"state": state, "per_page": "50"}
        if head:
            params["head"] = head if ":" in head else f"{owner}:{head}"
        query = urllib.parse.urlencode(params)
        status, data = self._github_request("GET", f"/repos/{owner}/{repo}/pulls?{query}")
        if status == 404 or not isinstance(data, list):
            return []
        return [self._normalize_pr(item) for item in data if isinstance(item, dict)]

    def get_pull_request(
        self, owner: str, repo: str, pr_number: int
    ) -> Optional[Dict[str, Any]]:
        """Fetch full details for a single pull request including merge state."""
        status, data = self._github_request("GET", f"/repos/{owner}/{repo}/pulls/{pr_number}")
        if status == 404 or not isinstance(data, dict):
            return None
        return self._normalize_pr(data)

    def update_pull_request(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        *,
        title: Optional[str] = None,
        body: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Update an existing pull request's title and/or body."""
        payload: Dict[str, Any] = {}
        if title is not None:
            payload["title"] = title
        if body is not None:
            payload["body"] = body
        if not payload:
            return self.get_pull_request(owner, repo, pr_number)
        status, data = self._github_request(
            "PATCH", f"/repos/{owner}/{repo}/pulls/{pr_number}", payload=payload
        )
        if status in (200, 201) and isinstance(data, dict):
            return {
                "status": "opened",
                "updated": True,
                "pr_url": data.get("html_url"),
                "pr_number": data.get("number", pr_number),
                "title": data.get("title"),
                "provider": "github-api",
            }
        return None

    def create_pull_request(
        self,
        owner: str,
        repo: str,
        title: str,
        head: str,
        base: str = "main",
        body: str = "",
    ) -> Optional[Dict[str, Any]]:
        """Open or reuse an existing pull request via GitHub MCP server or GitHub REST API."""
        if not self.token:
            return None

        # 0. Check for an existing open PR for this head branch first.
        try:
            existing = self.list_pull_requests(
                owner, repo, head=f"{owner}:{head}", state="open"
            )
            if existing:
                return {
                    "status": "opened",
                    "existing": True,
                    "pr_url": existing[0].get("pr_url"),
                    "pr_number": existing[0].get("pr_number"),
                    "title": existing[0].get("title"),
                    "provider": "github-api",
                }
        except GitHubBridgeError as exc:
            logger.warning("Pre-create PR lookup failed for %s/%s (%s): %s", owner, repo, head, exc)
            raise

        # 1. Try via external GitHub MCP Server
        if self._mcp_client:
            try:
                res = self._mcp_client.call_tool(
                    "create_pull_request",
                    {
                        "owner": owner,
                        "repo": repo,
                        "title": title,
                        "head": head,
                        "base": base,
                        "body": body,
                    },
                )
                if res and (res.get("html_url") or res.get("url") or res.get("number")):
                    return {
                        "status": "opened",
                        "pr_url": res.get("html_url") or res.get("url"),
                        "pr_number": res.get("number", 1),
                        "provider": "mcp-github",
                    }
            except Exception as exc:
                logger.debug("External GitHub MCP server create_pull_request failed: %s; trying REST API", exc)

        # 2. Direct REST API Fallback
        try:
            status, data = self._github_request(
                "POST",
                f"/repos/{owner}/{repo}/pulls",
                payload={"title": title, "head": head, "base": base, "body": body},
            )
            if status in (200, 201) and isinstance(data, dict):
                return {
                    "status": "opened",
                    "pr_url": data.get("html_url"),
                    "pr_number": data.get("number"),
                    "provider": "github-api",
                }
            if status == 422:
                # Treat HTTP 422 ("pull request already exists") as a lookup and return existing PR.
                existing = self.list_pull_requests(
                    owner, repo, head=f"{owner}:{head}", state="open"
                )
                if existing:
                    return {
                        "status": "opened",
                        "existing": True,
                        "pr_url": existing[0].get("pr_url"),
                        "pr_number": existing[0].get("pr_number"),
                        "title": existing[0].get("title"),
                        "provider": "github-api",
                    }
                msg = data.get("message", "Validation failed") if isinstance(data, dict) else "HTTP 422"
                logger.warning("GitHub API PR creation returned HTTP 422 without open PR: %s", msg)
                return {
                    "status": "failed",
                    "status_code": 422,
                    "error": f"GitHub API HTTP 422: {msg}",
                }
        except GitHubBridgeError as exc:
            logger.warning("GitHub API PR creation failed: %s", exc)
            return {
                "status": "failed",
                "status_code": exc.status_code,
                "error": str(exc),
                "retryable": exc.retryable,
            }
        except Exception as exc:
            logger.warning("GitHub PR creation error: %s", exc)
            return {"status": "failed", "error": exc.__class__.__name__}

        return None

    def trigger_workflow_dispatch(
        self,
        owner: str,
        repo: str,
        workflow_id: str,
        ref: str = "main",
        inputs: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Trigger a GitHub Actions workflow_dispatch event to resume a CI remediation run."""
        token = (
            self.token
            or os.getenv("GITHUB_PERSONAL_ACCESS_TOKEN")
            or os.getenv("GITHUB_TOKEN")
            or os.getenv("GH_TOKEN")
        )
        if not token:
            logger.warning(
                "GitHub workflow_dispatch skipped for %s/%s (%s): missing GITHUB_TOKEN",
                owner,
                repo,
                workflow_id,
            )
            return {"status": "unconfigured", "reason": "missing_github_token"}
        if not workflow_id:
            logger.warning(
                "GitHub workflow_dispatch skipped for %s/%s: missing workflow_id",
                owner,
                repo,
            )
            return {"status": "unconfigured", "reason": "missing_workflow_id"}

        api_url = (
            f"https://api.github.com/repos/{owner}/{repo}"
            f"/actions/workflows/{workflow_id}/dispatches"
        )
        headers = {
            "Authorization": f"token {token}",
            "Accept": "application/vnd.github.v3+json",
            "Content-Type": "application/json",
            "User-Agent": "VulnFlow-MCP-Bridge",
        }
        body: Dict[str, Any] = {"ref": ref or "main"}
        if inputs:
            body["inputs"] = {str(k): str(v) for k, v in inputs.items()}

        req = urllib.request.Request(
            api_url,
            data=json.dumps(body).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10.0) as resp:
                status_code = resp.getcode()
                logger.info(
                    "GitHub workflow_dispatch triggered for %s/%s workflow=%s ref=%s (HTTP %s)",
                    owner,
                    repo,
                    workflow_id,
                    ref or "main",
                    status_code,
                )
                return {
                    "status": "dispatched",
                    "status_code": status_code,
                    "repository": f"{owner}/{repo}",
                    "workflow_id": workflow_id,
                    "ref": ref or "main",
                }
        except urllib.error.HTTPError as exc:
            err_msg = redact_secrets(
                exc.read().decode("utf-8", errors="ignore") if exc.fp else ""
            ).strip()
            logger.warning(
                "GitHub workflow_dispatch failed for %s/%s workflow=%s ref=%s (HTTP %d): %s",
                owner,
                repo,
                workflow_id,
                ref or "main",
                exc.code,
                err_msg[:300],
            )
            return {
                "status": "failed",
                "status_code": exc.code,
                "error": f"HTTP {exc.code}",
                "details": err_msg[:300] if err_msg else None,
                "repository": f"{owner}/{repo}",
                "workflow_id": workflow_id,
                "ref": ref or "main",
            }
        except Exception as exc:
            err_msg = redact_secrets(str(exc)).strip()
            logger.warning(
                "GitHub workflow_dispatch error for %s/%s workflow=%s ref=%s: %s",
                owner,
                repo,
                workflow_id,
                ref or "main",
                err_msg[:300] or exc.__class__.__name__,
            )
            return {
                "status": "failed",
                "error": exc.__class__.__name__,
                "details": err_msg[:300] if err_msg else None,
                "repository": f"{owner}/{repo}",
                "workflow_id": workflow_id,
                "ref": ref or "main",
            }


class JiraMCPBridge:
    """
    Integrates with Jira MCP server or Jira REST API when JIRA_URL and JIRA_API_TOKEN are configured.
    """

    def __init__(self) -> None:
        self.jira_url = os.getenv("JIRA_URL") or os.getenv("JIRA_BASE_URL")
        self.api_token = os.getenv("JIRA_API_TOKEN") or os.getenv("JIRA_TOKEN")
        self.user_email = os.getenv("JIRA_USER_EMAIL") or os.getenv("JIRA_EMAIL")
        self.project_key = os.getenv("JIRA_PROJECT_KEY", "SEC")

    def create_issue(
        self,
        summary: str,
        description: str,
        issue_type: str = "Security Task",
        project_key: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Create Jira issue via Jira REST API / MCP."""
        if not (self.jira_url and self.api_token and self.user_email):
            return None

        proj = project_key or self.project_key
        base_url = self.jira_url.rstrip("/")
        api_endpoint = f"{base_url}/rest/api/2/issue"

        import base64

        auth_str = base64.b64encode(f"{self.user_email}:{self.api_token}".encode("utf-8")).decode("utf-8")
        headers = {
            "Authorization": f"Basic {auth_str}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "VulnFlow-Jira-Bridge",
        }
        payload = {
            "fields": {
                "project": {"key": proj},
                "summary": summary,
                "description": description,
                "issuetype": {"name": issue_type},
            }
        }
        try:
            req = urllib.request.Request(api_endpoint, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=10.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                key = data.get("key")
                return {
                    "status": "created",
                    "ticket_id": key,
                    "ticket_url": f"{base_url}/browse/{key}",
                    "ticket_type": "jira",
                    "provider": "jira-api",
                }
        except Exception as exc:
            logger.warning("Jira issue creation failed: %s", exc)

        return None


class ResendEmailBridge:
    """Sends HTML/plain-text transactional emails through the Resend REST API."""

    def __init__(self, timeout: float = 10.0) -> None:
        self.timeout = timeout

    @staticmethod
    def is_configured() -> bool:
        return bool(os.getenv("RESEND_API_KEY", "").strip())

    def send_email(
        self,
        *,
        to: List[str],
        subject: str,
        html: str,
        text: Optional[str] = None,
        from_email: Optional[str] = None,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Dispatch an email via Resend's /emails endpoint without leaking credentials."""
        resolved_key = (api_key or os.environ.get("RESEND_API_KEY", "")).strip()
        if not resolved_key:
            return {"status": "unconfigured", "provider": "resend"}

        recipients = [addr.strip() for addr in to if addr and addr.strip()]
        if not recipients:
            return {"status": "skipped", "provider": "resend", "reason": "no_recipients"}

        sender = (
            from_email
            or os.getenv("RESEND_FROM_EMAIL", "").strip()
            or "VulnFlow Security <onboarding@resend.dev>"
        )
        endpoint = (
            base_url or os.environ.get("RESEND_API_BASE_URL", "https://api.resend.com")
        ).rstrip("/") + "/emails"

        payload: Dict[str, Any] = {
            "from": sender,
            "to": recipients,
            "subject": subject,
            "html": html,
        }
        if text:
            payload["text"] = text

        headers = {
            "Authorization": f"Bearer {resolved_key}",
            "Content-Type": "application/json",
            "User-Agent": "VulnFlow-Resend-Bridge/1.0",
        }
        req = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8") or "{}")
                return {
                    "status": "sent",
                    "provider": "resend",
                    "id": data.get("id"),
                    "recipients": recipients,
                }
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="ignore") if exc.fp else ""
            logger.warning("Resend email failed (HTTP %d): %s", exc.code, err_body)
            return {
                "status": "failed",
                "provider": "resend",
                "status_code": exc.code,
                "error": f"HTTP {exc.code}",
                "recipients": recipients,
            }
        except Exception as exc:
            logger.warning("Resend email delivery error: %s", exc)
            return {
                "status": "failed",
                "provider": "resend",
                "error": exc.__class__.__name__,
                "recipients": recipients,
            }


# Global bridge instances
github_mcp_bridge = GitHubMCPBridge()
jira_mcp_bridge = JiraMCPBridge()
resend_email_bridge = ResendEmailBridge()
