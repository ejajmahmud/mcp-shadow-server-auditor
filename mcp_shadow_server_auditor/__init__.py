"""MCP Shadow Server Auditor: OWASP ASI04 MCP supply-chain & transport auditor."""
from .core import (
    AuditReport,
    AuditStatus,
    MCPAuditError,
    MCPShadowAuditor,
    RegistryEntry,
    ServerAuditResult,
    TransportPolicy,
    TransportType,
    audit_mcp_config,
    sign_registry,
    verify_registry_signature,
)

__version__ = "0.1.0"
__all__ = [
    "AuditReport",
    "AuditStatus",
    "MCPAuditError",
    "MCPShadowAuditor",
    "RegistryEntry",
    "ServerAuditResult",
    "TransportPolicy",
    "TransportType",
    "audit_mcp_config",
    "sign_registry",
    "verify_registry_signature",
]
