"""
src/vulnflow/agents/secrets.py
Agent handling exposed secret revocation, rotation checklists, and safe code remediation.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import List, Optional, Tuple

from vulnflow.contracts.finding import Finding
from vulnflow.contracts.remediation_plan import RemediationAction, RemediationPlan, RiskTier
from vulnflow.core.redaction import redact_secrets

logger = logging.getLogger("vulnflow.agents.secrets")


class SecretsAgent:
    """Remediates leaked credentials, secrets, and PII without exposing values to models."""

    @staticmethod
    def get_env_expression(var_name: str, file_ext: str) -> str:
        """
        Produce a language-idiomatic environment variable lookup expression.
        Supports Python, JavaScript/TypeScript, Go, Java/Kotlin, C#, Ruby, PHP, Rust, Shell, and Config formats.
        """
        clean_var = re.sub(r"[^A-Za-z0-9_]", "_", var_name.lstrip("$")).upper()
        ext = file_ext.lower()
        if ext in (".py", ".pyw"):
            return f'os.getenv("{clean_var}", "")'
        elif ext in (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"):
            return f'process.env.{clean_var} || ""'
        elif ext in (".go",):
            return f'os.Getenv("{clean_var}")'
        elif ext in (".java", ".kt", ".kts", ".scala", ".groovy"):
            return f'System.getenv("{clean_var}")'
        elif ext in (".cs",):
            return f'Environment.GetEnvironmentVariable("{clean_var}")'
        elif ext in (".rb",):
            return f'ENV["{clean_var}"]'
        elif ext in (".php",):
            return f'getenv("{clean_var}")'
        elif ext in (".rs",):
            return f'std::env::var("{clean_var}").unwrap_or_default()'
        elif ext in (".sh", ".bash", ".zsh"):
            return f'"${{{clean_var}:-}}"'
        elif ext in (".yaml", ".yml", ".json", ".properties", ".env", ".ini", ".conf", ".toml"):
            return f"${{{clean_var}}}"
        return f'os.getenv("{clean_var}", "")'

    def remediate_code(
        self,
        content: str,
        file_suffix: str,
        rule_id: str,
        line_no: Optional[int] = None,
    ) -> Tuple[str, str]:
        """
        Language-agnostic secret remediation.
        Replaces hardcoded plaintext secret assignment with an environment variable lookup
        appropriate for the target programming language or configuration format.

        Returns:
            Tuple[new_content, diff_content]
        """
        lines = content.splitlines(keepends=True)
        clean_rule = rule_id.lower().replace("secret:", "").replace("rule-", "").replace("-", "_")

        # Regex matching assignment syntax across Python, JS, Go, Java, PHP, C#, Ruby, Shell, Config
        assign_re = re.compile(
            r"^(?P<prefix>\s*(?:(?:export\s+)?(?:const|let|var|final|val|static|private|public|protected|string|String|\$|[A-Za-z0-9_<>\[\]]+)\s+)*)"
            r"(?P<var_name>[A-Za-z0-9_\$]+)"
            r"(?P<infix>\s*(?::=|=|:)\s*)"
            r"(?P<quote>[\x27\x22`])(?P<val>[^\x27\x22`]+)(?P=quote)"
            r"(?P<suffix>\s*;?\s*)$"
        )

        target_idx: Optional[int] = None
        target_match: Optional[re.Match[str]] = None

        # Priority 1: Check by line number if provided from scanner finding
        if line_no and 1 <= line_no <= len(lines):
            for c_idx in (line_no - 1, line_no - 2, line_no):
                if 0 <= c_idx < len(lines):
                    m = assign_re.match(lines[c_idx])
                    if m:
                        target_idx = c_idx
                        target_match = m
                        break

        # Priority 2: Match by rule keywords against variable name or line content
        if target_idx is None:
            rule_tokens = [tok for tok in clean_rule.split("_") if len(tok) >= 3]
            for idx, line in enumerate(lines):
                m = assign_re.match(line)
                if not m:
                    continue
                var_name = m.group("var_name").lower()
                line_lower = line.lower()

                if "slack" in clean_rule and ("slack" in var_name or "slack.com" in line_lower):
                    target_idx, target_match = idx, m
                    break
                if "aws" in clean_rule and (
                    "aws" in var_name
                    or "access_key" in var_name
                    or "secret_key" in var_name
                    or "akia" in line_lower
                ):
                    target_idx, target_match = idx, m
                    break
                if ("ssn" in clean_rule or "pii" in clean_rule) and ("ssn" in var_name or "pii" in var_name):
                    target_idx, target_match = idx, m
                    break
                if any(tok in var_name for tok in rule_tokens):
                    target_idx, target_match = idx, m
                    break
                if ("api" in clean_rule or "key" in clean_rule or "secret" in clean_rule) and any(
                    k in var_name for k in ("api", "secret", "token", "password", "key")
                ):
                    target_idx, target_match = idx, m
                    break

        if target_idx is not None and target_match is not None:
            prefix = target_match.group("prefix")
            var_name = target_match.group("var_name")
            infix = target_match.group("infix")
            suffix = target_match.group("suffix")
            clean_var = var_name.lstrip("$")
            env_expr = self.get_env_expression(clean_var, file_suffix)

            new_line = f"{prefix}{var_name}{infix}{env_expr}{suffix}"
            return self._finalize_line_replacement(
                lines=lines,
                target_idx=target_idx,
                new_line=new_line,
                file_suffix=file_suffix,
            )

        # Priority 3: Inline keyword arguments, assert comparisons, f-strings, and bare string literals
        inline_result = self._remediate_inline_secret(
            lines=lines,
            file_suffix=file_suffix,
            clean_rule=clean_rule,
            line_no=line_no,
        )
        if inline_result is not None:
            return inline_result

        return content, ""

    @staticmethod
    def _is_already_env_lookup(line: str, match_start: int, val: str) -> bool:
        """Return True when a matched literal is already an environment variable reference."""
        if val.startswith("${") and val.endswith("}"):
            return True
        prefix = line[:match_start].rstrip()
        env_prefixes = (
            "os.getenv(",
            "os.Getenv(",
            "System.getenv(",
            "Environment.GetEnvironmentVariable(",
            "std::env::var(",
            "getenv(",
            "ENV[",
        )
        return any(prefix.endswith(ep) for ep in env_prefixes)

    @staticmethod
    def _matches_rule_key(var_name: str, line_text: str, clean_rule: str) -> bool:
        """Check whether a variable/key name or line context aligns with the secret rule."""
        var_lower = var_name.lower()
        line_lower = line_text.lower()
        rule_tokens = [tok for tok in clean_rule.split("_") if len(tok) >= 3]
        if "slack" in clean_rule and ("slack" in var_lower or "slack.com" in line_lower):
            return True
        if "aws" in clean_rule and (
            "aws" in var_lower
            or "access_key" in var_lower
            or "secret_key" in var_lower
            or "akia" in line_lower
        ):
            return True
        if ("ssn" in clean_rule or "pii" in clean_rule) and ("ssn" in var_lower or "pii" in var_lower):
            return True
        if any(tok in var_lower for tok in rule_tokens):
            return True
        return any(
            k in var_lower
            for k in ("api", "secret", "token", "password", "passwd", "pwd", "key", "auth", "credential", "private")
        )

    def _finalize_line_replacement(
        self,
        lines: List[str],
        target_idx: int,
        new_line: str,
        file_suffix: str,
    ) -> Tuple[str, str]:
        """Apply a single-line replacement, ensure Python `import os`, and build a diff."""
        old_line = lines[target_idx]
        if not new_line.endswith("\n") and old_line.endswith("\n"):
            new_line += "\n"
        lines[target_idx] = new_line
        new_content = "".join(lines)

        if file_suffix.lower() in (".py", ".pyw") and "import os" not in new_content:
            new_content = "import os\n" + new_content

        diff = f"--- target\n+++ target\n- {old_line.strip()}\n+ {new_line.strip()}"
        return new_content, diff

    def _remediate_inline_secret(
        self,
        lines: List[str],
        file_suffix: str,
        clean_rule: str,
        line_no: Optional[int],
    ) -> Optional[Tuple[str, str]]:
        """Match inline kwarg/assert/f-string/bare-string secrets when full-line assign_re does not match."""
        kwarg_re = re.compile(
            r"""(?:(?P<key_quote>['"])(?P<quoted_key>[A-Za-z_][A-Za-z0-9_-]*)(?P=key_quote)|(?P<bare_key>[A-Za-z_][A-Za-z0-9_]*))"""
            r"""\s*(?P<op>==|:=|=|:)\s*"""
            r"""(?P<lit>(?:[fFbBrRuU]{0,2})(?P<quote>['"`])(?P<val>[^'"`\n]+)(?P=quote))"""
        )
        inline_str_re = re.compile(
            r"""(?P<lit>(?:[fFbBrRuU]{0,2})(?P<quote>['"`])(?P<val>[^'"`\n]{6,})(?P=quote))"""
        )
        lhs_assign_re = re.compile(
            r"^\s*(?:(?:export\s+)?(?:const|let|var|final|val|static|private|public|protected|[A-Za-z0-9_<>\[\]]+)\s+)*"
            r"(?P<var_name>[A-Za-z_][A-Za-z0-9_]*)\s*(?::=|=)"
        )

        candidate_indices: List[int]
        if line_no and 1 <= line_no <= len(lines):
            candidate_indices = [idx for idx in (line_no - 1, line_no - 2, line_no) if 0 <= idx < len(lines)]
        else:
            candidate_indices = list(range(len(lines)))

        # 3a. Inline keyword-arg / dict-entry / assert-equality / commented-assignment match
        for idx in candidate_indices:
            line = lines[idx]
            valid_matches = [
                m for m in kwarg_re.finditer(line)
                if not (m.group("quoted_key") and m.group("op") != ":")
                and not self._is_already_env_lookup(line, m.start("lit"), m.group("val"))
            ]
            if not valid_matches:
                continue
            chosen: Optional[re.Match[str]] = None
            for m in valid_matches:
                key_name = m.group("quoted_key") or m.group("bare_key") or ""
                if self._matches_rule_key(key_name, m.group("val"), clean_rule):
                    chosen = m
                    break
            if chosen is None and line_no and idx == line_no - 1:
                chosen = valid_matches[0]
            if chosen is not None:
                key_name = chosen.group("quoted_key") or chosen.group("bare_key") or clean_rule or "SECRET_VALUE"
                env_expr = self.get_env_expression(key_name, file_suffix)
                new_line = line[:chosen.start("lit")] + env_expr + line[chosen.end("lit"):]
                return self._finalize_line_replacement(lines, idx, new_line, file_suffix)

        # 3b. Bare inline string / f-string fallback
        for idx in candidate_indices:
            line = lines[idx]
            valid_str_matches = [
                m for m in inline_str_re.finditer(line)
                if not self._is_already_env_lookup(line, m.start("lit"), m.group("val"))
            ]
            if not valid_str_matches:
                continue
            chosen_str: Optional[re.Match[str]] = None
            for m in valid_str_matches:
                val_lower = m.group("val").lower()
                if (
                    ("aws" in clean_rule and "akia" in val_lower)
                    or ("slack" in clean_rule and ("slack.com" in val_lower or "xox" in val_lower))
                    or any(prefix in val_lower for prefix in ("akia", "ghp_", "sk-", "xox", "bearer "))
                ):
                    chosen_str = m
                    break
            if chosen_str is None and line_no and idx == line_no - 1:
                chosen_str = valid_str_matches[0]
            if chosen_str is not None:
                lhs = lhs_assign_re.match(line)
                var_name = lhs.group("var_name") if lhs else (clean_rule or "SECRET_VALUE")
                env_expr = self.get_env_expression(var_name, file_suffix)
                new_line = line[:chosen_str.start("lit")] + env_expr + line[chosen_str.end("lit"):]
                return self._finalize_line_replacement(lines, idx, new_line, file_suffix)

        return None

    def plan_secret_remediation(
        self,
        finding: Finding,
        repo_path: str = ".",
    ) -> RemediationPlan:
        """
        Produce a safe remediation plan for a secret finding.

        Strict invariants (F23):
        - Risk tier is ALWAYS RiskTier.REVIEW.
        - Requires approval is ALWAYS True.
        - The secret value is NEVER included in prompts, plans, or rationales.
        """
        rule_id = finding.metadata.get("rule_id", "generic-secret")
        file_path = finding.location.file_path if finding.location else "unknown"
        line_no = finding.location.line if finding.location else None
        raw_fp = str(finding.metadata.get("fingerprint", "N/A"))
        # Never leak raw credential in fingerprint; redact and hash
        masked_fp = redact_secrets(raw_fp)
        if masked_fp == raw_fp and len(raw_fp) > 8 and raw_fp != "N/A":
            import hashlib
            masked_fp = f"SHA256:{hashlib.sha256(raw_fp.encode('utf-8')).hexdigest()[:12]}"

        # Step-by-step security rotation checklist
        checklist = [
            f"1. Revoke the exposed {rule_id} credential immediately in the upstream provider.",
            "2. Issue a replacement credential and store securely in a vault (e.g., AWS Secrets Manager, Vault, GitHub Secrets).",
            f"3. Refactor {file_path} to read the secret from an environment variable instead of hardcoding.",
            "4. If this commit is pushed, rotate all other keys associated with this service account.",
            "5. Scrub repository history using git-filter-repo or BFG Repo-Cleaner if public.",
        ]

        file_ext = Path(file_path).suffix if file_path else ""
        sample_env_expr = self.get_env_expression(rule_id, file_ext)
        diff_snippet = (
            f"--- {file_path}\n"
            f"+++ {file_path}\n"
            f"- [REDACTED_CREDENTIAL_VALUE]\n"
            f"+ {sample_env_expr}\n"
        )

        rationale = (
            f"Exposed Credential Incident ({rule_id}) detected in {file_path}.\n"
            f"• Fingerprint: {masked_fp}\n"
            f"• Action: ROTATE and remove plaintext credential from codebase.\n"
            f"• Safeguard: Secret values are permanently redacted at ingestion.\n"
            f"• Governance: Secret remediations are strictly classified as REVIEW tier and require human verification.\n\n"
            f"Rotation Checklist:\n" + "\n".join(checklist)
        )
        rationale = redact_secrets(rationale)

        plan = RemediationPlan(
            id=f"PLAN-SEC-{finding.id[:8]}",
            finding_ids=[finding.id],
            root_cause_id=f"secret:{rule_id}",
            action=RemediationAction.ROTATE,
            target_package=f"secret:{rule_id}",
            target_version="env-var",
            risk_tier=RiskTier.REVIEW,
            requires_approval=True,
            rationale=rationale,
            evidence=[{
                "rule_id": rule_id,
                "file_path": file_path,
                "line": line_no,
                "fingerprint": masked_fp,
                "checklist": checklist,
                "diff": diff_snippet,
            }],
        )
        return plan

    def plan_consolidated_secret_remediation(
        self,
        findings: List[Finding],
        repo_path: str = ".",
    ) -> RemediationPlan:
        """
        Group multiple secret/PII findings into a single consolidated remediation plan.
        Enables security reviewers to approve credential rotation across the repository in a single atomic gate.
        """
        if not findings:
            raise ValueError("Cannot formulate secret remediation plan with empty findings")

        if len(findings) == 1:
            return self.plan_secret_remediation(findings[0], repo_path=repo_path)

        finding_ids = [f.id for f in findings]
        files = sorted({f.location.file_path for f in findings if f.location and f.location.file_path})

        evidence_items = []
        for sf in findings:
            rule_id = sf.metadata.get("rule_id", "secret")
            file_path = sf.location.file_path if sf.location else "unknown"
            line_no = sf.location.line if sf.location else None
            raw_fp = str(sf.metadata.get("fingerprint", "N/A"))
            masked_fp = redact_secrets(raw_fp)
            if masked_fp == raw_fp and len(raw_fp) > 8 and raw_fp != "N/A":
                import hashlib
                masked_fp = f"SHA256:{hashlib.sha256(raw_fp.encode('utf-8')).hexdigest()[:12]}"
            evidence_items.append({
                "rule_id": rule_id,
                "file_path": file_path,
                "line": line_no,
                "fingerprint": masked_fp,
            })

        checklist = [
            "1. Revoke the exposed credentials immediately in the respective upstream provider dashboards.",
            "2. Issue replacement credentials and store securely in a vault (e.g. AWS Secrets Manager, Vault, GitHub Secrets).",
            "3. Refactor application code to read credentials from environment variables instead of hardcoding.",
            "4. If committed to public history, purge git history using git-filter-repo or BFG Repo-Cleaner.",
        ]

        summary_lines = [
            f"Consolidated Credential & Secret Remediation Plan ({len(findings)} finding(s) detected across {len(files)} file(s)).",
            "• Detected Credentials:",
        ]
        for ev in evidence_items:
            summary_lines.append(f"  - {ev['rule_id']} in {ev['file_path']}:{ev['line']}")
        summary_lines.append("• Action: ROTATE and migrate all hardcoded credentials to environment variables.")
        summary_lines.append("• Governance: Classified as REVIEW tier; requires single authorization gate.")
        summary_lines.append("\nRotation Checklist:\n" + "\n".join(checklist))

        rationale = redact_secrets("\n".join(summary_lines))

        import hashlib
        id_hash = hashlib.sha256("".join(sorted(finding_ids)).encode("utf-8")).hexdigest()[:8]

        plan = RemediationPlan(
            id=f"PLAN-SEC-{id_hash}",
            finding_ids=finding_ids,
            root_cause_id="secret:credentials",
            action=RemediationAction.ROTATE,
            target_package="secret:credentials",
            target_version="env-var",
            risk_tier=RiskTier.REVIEW,
            requires_approval=True,
            rationale=rationale,
            evidence=evidence_items,
        )
        return plan

    formulate_rotation_plan = plan_secret_remediation


default_secrets_agent = SecretsAgent()
