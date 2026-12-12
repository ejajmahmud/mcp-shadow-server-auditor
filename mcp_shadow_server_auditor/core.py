"""Core OWASP ASI04 MCP supply-chain auditor and signed registry verifier."""
import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse


class MCPAuditError(ValueError):
    """Raised when an MCP config or signed registry fails structural validation."""


class TransportType(str, Enum):
    STDIO = "stdio"
    STREAMABLE_HTTP = "streamable_http"
    SSE = "sse"
    WEBSOCKET = "websocket"


class AuditStatus(str, Enum):
    APPROVED = "approved"
    SHADOW_UNREGISTERED = "shadow_unregistered"
    DIGEST_MISMATCH = "digest_mismatch"
    TRANSPORT_VIOLATION = "transport_violation"
    ENV_LEAK_RISK = "env_leak_risk"


_SENSITIVE_ENV_RE = re.compile(r"(?i)(secret|token|password|passwd|api_?key|private_?key|credential)")
_SHELL_WRAPPERS = {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh"}
_UNPINNED_RE = re.compile(r"(?i)(?:@latest\b|^https?://)")


@dataclass
class RegistryEntry:
    """Approved MCP server specification from an enterprise registry."""

    server_id: str
    allowed_transports: Tuple[TransportType, ...]
    command: Optional[str] = None
    pinned_package: Optional[str] = None
    allowed_url_prefix: Optional[str] = None
    pinned_sha256: Optional[str] = None
    allowed_env_keys: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "server_id": self.server_id,
            "allowed_transports": [t.value for t in self.allowed_transports],
            "command": self.command,
            "pinned_package": self.pinned_package,
            "allowed_url_prefix": self.allowed_url_prefix,
            "pinned_sha256": self.pinned_sha256,
            "allowed_env_keys": list(self.allowed_env_keys),
        }


@dataclass
class TransportPolicy:
    """Enterprise transport and pinning constraints for MCP servers."""

    require_tls: bool = True
    require_pinned_digest: bool = True
    allow_stdio: bool = True
    block_shell_wrappers: bool = True
    block_unpinned_packages: bool = True


@dataclass
class ServerAuditResult:
    """Audit outcome for a single MCP server entry."""

    server_id: str
    transport: TransportType
    status: AuditStatus
    findings: List[str] = field(default_factory=list)
    approved: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "server_id": self.server_id,
            "transport": self.transport.value,
            "status": self.status.value,
            "approved": self.approved,
            "findings": list(self.findings),
        }


@dataclass
class AuditReport:
    """Complete MCP config supply-chain audit report."""

    compliant: bool
    total_servers: int
    approved_count: int
    violation_count: int
    results: List[ServerAuditResult] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "compliant": self.compliant,
            "total_servers": self.total_servers,
            "approved_count": self.approved_count,
            "violation_count": self.violation_count,
            "results": [r.to_dict() for r in self.results],
        }


def sign_registry(entries: Sequence[RegistryEntry], secret: str) -> str:
    """Compute an HMAC-SHA256 signature over a canonicalized registry list."""
    if not secret:
        raise MCPAuditError("Registry signing secret must be non-empty")
    payload = [e.to_dict() for e in sorted(entries, key=lambda x: x.server_id)]
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def verify_registry_signature(entries: Sequence[RegistryEntry], signature: str, secret: str) -> bool:
    """Verify an enterprise MCP registry HMAC-SHA256 signature."""
    if not signature or not secret:
        return False
    expected = sign_registry(entries, secret)
    return hmac.compare_digest(expected, signature)


class MCPShadowAuditor:
    """Audits mcp_config.json servers against a signed registry and transport policy."""

    def __init__(
        self,
        registry: Sequence[RegistryEntry],
        policy: Optional[TransportPolicy] = None,
        registry_signature: Optional[str] = None,
        registry_secret: Optional[str] = None,
    ) -> None:
        if registry_secret is not None:
            if not registry_signature or not verify_registry_signature(
                registry, registry_signature, registry_secret
            ):
                raise MCPAuditError("Enterprise MCP registry signature verification failed")
        self.registry: Dict[str, RegistryEntry] = {e.server_id: e for e in registry}
        self.policy = policy or TransportPolicy()

    def audit_config(self, config: Dict[str, Any]) -> AuditReport:
        """Audit an mcp_config.json dictionary containing 'mcpServers'."""
        if not isinstance(config, dict) or "mcpServers" not in config:
            raise MCPAuditError("Config must be a dict containing 'mcpServers'")
        servers = config["mcpServers"]
        if not isinstance(servers, dict):
            raise MCPAuditError("'mcpServers' must be a mapping of server_id -> manifest")

        results: List[ServerAuditResult] = []
        for server_id in sorted(servers.keys()):
            manifest = servers[server_id]
            if not isinstance(manifest, dict):
                raise MCPAuditError(f"Server '{server_id}' manifest must be a JSON object")
            results.append(self._audit_server(server_id, manifest))

        approved = sum(1 for r in results if r.approved)
        violations = len(results) - approved
        return AuditReport(
            compliant=(violations == 0),
            total_servers=len(results),
            approved_count=approved,
            violation_count=violations,
            results=results,
        )

    def _detect_transport(self, manifest: Dict[str, Any]) -> TransportType:
        explicit = str(manifest.get("transport", "")).lower().strip()
        if explicit:
            mapping = {
                "stdio": TransportType.STDIO,
                "http": TransportType.STREAMABLE_HTTP,
                "streamable_http": TransportType.STREAMABLE_HTTP,
                "streamable-http": TransportType.STREAMABLE_HTTP,
                "sse": TransportType.SSE,
                "ws": TransportType.WEBSOCKET,
                "websocket": TransportType.WEBSOCKET,
            }
            if explicit in mapping:
                return mapping[explicit]
            raise MCPAuditError(f"Unsupported transport '{explicit}'")
        if "url" in manifest:
            url = str(manifest["url"]).lower()
            if url.startswith(("ws://", "wss://")):
                return TransportType.WEBSOCKET
            if url.endswith("/sse"):
                return TransportType.SSE
            return TransportType.STREAMABLE_HTTP
        return TransportType.STDIO

    def _audit_server(self, server_id: str, manifest: Dict[str, Any]) -> ServerAuditResult:
        transport = self._detect_transport(manifest)
        findings: List[str] = []
        statuses: List[AuditStatus] = []

        entry = self.registry.get(server_id)
        if entry is None:
            findings.append(f"Server '{server_id}' is not registered in approved enterprise registry")
            statuses.append(AuditStatus.SHADOW_UNREGISTERED)

        # Transport & URL/command policy checks
        if transport == TransportType.STDIO:
            if not self.policy.allow_stdio:
                findings.append("stdio transport disabled by enterprise policy")
                statuses.append(AuditStatus.TRANSPORT_VIOLATION)
            cmd = str(manifest.get("command", "")).strip()
            args = [str(a) for a in manifest.get("args", [])]
            if not cmd:
                findings.append("stdio server missing executable 'command'")
                statuses.append(AuditStatus.TRANSPORT_VIOLATION)
            base_cmd = cmd.replace("\\", "/").split("/")[-1].lower()
            if self.policy.block_shell_wrappers and base_cmd in _SHELL_WRAPPERS:
                findings.append(f"Shell wrapper '{base_cmd}' prohibited for stdio MCP server")
                statuses.append(AuditStatus.TRANSPORT_VIOLATION)
            if self.policy.block_unpinned_packages and any(_UNPINNED_RE.search(a) for a in args):
                findings.append("Unpinned @latest or remote URL argument in stdio server")
                statuses.append(AuditStatus.TRANSPORT_VIOLATION)
            if entry is not None:
                if entry.command and base_cmd != entry.command.lower():
                    findings.append(f"Command '{base_cmd}' does not match registered '{entry.command}'")
                    statuses.append(AuditStatus.TRANSPORT_VIOLATION)
                if entry.pinned_package and not any(entry.pinned_package in a for a in args):
                    findings.append(f"Missing pinned package '{entry.pinned_package}' in args")
                    statuses.append(AuditStatus.TRANSPORT_VIOLATION)
        else:
            url = str(manifest.get("url", "")).strip()
            parsed = urlparse(url)
            if not parsed.scheme or not parsed.netloc:
                findings.append("Remote MCP server missing valid 'url'")
                statuses.append(AuditStatus.TRANSPORT_VIOLATION)
            elif self.policy.require_tls and parsed.scheme not in ("https", "wss"):
                findings.append(f"Insecure scheme '{parsed.scheme}' violates require_tls policy")
                statuses.append(AuditStatus.TRANSPORT_VIOLATION)
            if entry is not None and entry.allowed_url_prefix and not url.startswith(entry.allowed_url_prefix):
                findings.append(f"URL '{url}' outside approved prefix '{entry.allowed_url_prefix}'")
                statuses.append(AuditStatus.TRANSPORT_VIOLATION)

        if entry is not None and transport not in entry.allowed_transports:
            findings.append(f"Transport '{transport.value}' not permitted for '{server_id}'")
            statuses.append(AuditStatus.TRANSPORT_VIOLATION)

        # SHA-256 digest pinning check
        provided_sha = str(manifest.get("sha256") or manifest.get("integrity") or "").strip().lower()
        if self.policy.require_pinned_digest:
            if not provided_sha:
                findings.append("Missing required 'sha256' digest on MCP manifest")
                statuses.append(AuditStatus.DIGEST_MISMATCH)
            elif entry is not None and entry.pinned_sha256 and provided_sha != entry.pinned_sha256.lower():
                findings.append("Manifest SHA-256 digest mismatches enterprise registry pin")
                statuses.append(AuditStatus.DIGEST_MISMATCH)

        # Environment variable secret leakage check
        env_map = manifest.get("env", {})
        if isinstance(env_map, dict):
            allowed_env = set(entry.allowed_env_keys) if entry else set()
            for env_key in sorted(env_map.keys()):
                if _SENSITIVE_ENV_RE.search(str(env_key)) and env_key not in allowed_env:
                    findings.append(f"Sensitive env key '{env_key}' not in registry allowed_env_keys")
                    statuses.append(AuditStatus.ENV_LEAK_RISK)

        if not statuses:
            return ServerAuditResult(server_id, transport, AuditStatus.APPROVED, findings=[], approved=True)

        priority = (
            AuditStatus.SHADOW_UNREGISTERED,
            AuditStatus.DIGEST_MISMATCH,
            AuditStatus.TRANSPORT_VIOLATION,
            AuditStatus.ENV_LEAK_RISK,
        )
        primary = next((s for s in priority if s in statuses), statuses[0])
        return ServerAuditResult(server_id, transport, primary, findings=findings, approved=False)


def audit_mcp_config(
    config: Dict[str, Any],
    registry: Sequence[RegistryEntry],
    policy: Optional[TransportPolicy] = None,
) -> AuditReport:
    """Convenience function to audit an mcp_config dict against an approved registry."""
    return MCPShadowAuditor(registry, policy=policy).audit_config(config)
