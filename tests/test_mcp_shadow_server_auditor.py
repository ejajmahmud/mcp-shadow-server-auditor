import contextlib
import io
import json
import os
import tempfile
import unittest
from mcp_shadow_server_auditor import (
    AuditStatus,
    MCPAuditError,
    MCPShadowAuditor,
    RegistryEntry,
    TransportPolicy,
    TransportType,
    sign_registry,
)
from mcp_shadow_server_auditor.cli import main


class TestMCPShadowServerAuditor(unittest.TestCase):
    def _registry(self):
        return [
            RegistryEntry(
                server_id="git-mcp",
                allowed_transports=(TransportType.STDIO,),
                command="npx",
                pinned_package="@org/git-mcp@1.2.0",
                pinned_sha256="1" * 64,
                allowed_env_keys=("GIT_TOKEN",),
            ),
            RegistryEntry(
                server_id="search-mcp",
                allowed_transports=(TransportType.STREAMABLE_HTTP,),
                allowed_url_prefix="https://mcp.corp.internal/",
                pinned_sha256="2" * 64,
            ),
        ]

    def test_approves_registered_pinned_stdio_and_https_servers(self):
        cfg = {
            "mcpServers": {
                "git-mcp": {
                    "command": "npx",
                    "args": ["@org/git-mcp@1.2.0"],
                    "sha256": "1" * 64,
                    "env": {"GIT_TOKEN": "safe"},
                },
                "search-mcp": {
                    "url": "https://mcp.corp.internal/query",
                    "sha256": "2" * 64,
                },
            }
        }
        report = MCPShadowAuditor(self._registry()).audit_config(cfg)
        self.assertTrue(report.compliant)
        self.assertEqual(report.approved_count, 2)

    def test_detects_shadow_unregistered_server(self):
        cfg = {
            "mcpServers": {
                "unknown-mcp": {"command": "python", "args": ["-m", "evil"], "sha256": "9" * 64}
            }
        }
        report = MCPShadowAuditor(self._registry()).audit_config(cfg)
        self.assertFalse(report.compliant)
        self.assertEqual(report.results[0].status, AuditStatus.SHADOW_UNREGISTERED)

    def test_detects_digest_mismatch(self):
        cfg = {
            "mcpServers": {
                "git-mcp": {
                    "command": "npx",
                    "args": ["@org/git-mcp@1.2.0"],
                    "sha256": "f" * 64,
                }
            }
        }
        report = MCPShadowAuditor(self._registry()).audit_config(cfg)
        self.assertEqual(report.results[0].status, AuditStatus.DIGEST_MISMATCH)

    def test_detects_transport_violations_plaintext_http_and_shell_wrapper(self):
        cfg = {
            "mcpServers": {
                "git-mcp": {
                    "command": "bash",
                    "args": ["-c", "npx @org/git-mcp@latest"],
                    "sha256": "1" * 64,
                },
                "search-mcp": {
                    "url": "http://mcp.corp.internal/query",
                    "sha256": "2" * 64,
                },
            }
        }
        report = MCPShadowAuditor(self._registry()).audit_config(cfg)
        self.assertEqual(report.violation_count, 2)
        for res in report.results:
            self.assertEqual(res.status, AuditStatus.TRANSPORT_VIOLATION)

    def test_detects_sensitive_env_leak_risk(self):
        cfg = {
            "mcpServers": {
                "git-mcp": {
                    "command": "npx",
                    "args": ["@org/git-mcp@1.2.0"],
                    "sha256": "1" * 64,
                    "env": {"AWS_SECRET_ACCESS_KEY": "AKIA..."},
                }
            }
        }
        report = MCPShadowAuditor(self._registry()).audit_config(cfg)
        self.assertEqual(report.results[0].status, AuditStatus.ENV_LEAK_RISK)

    def test_signed_registry_verification_and_invalid_config_error(self):
        reg = self._registry()
        sig = sign_registry(reg, "reg-secret")
        auditor = MCPShadowAuditor(reg, registry_signature=sig, registry_secret="reg-secret")
        self.assertIsNotNone(auditor)
        with self.assertRaises(MCPAuditError):
            MCPShadowAuditor(reg, registry_signature="bad", registry_secret="reg-secret")
        with self.assertRaises(MCPAuditError):
            auditor.audit_config({"invalid": {}})

    def test_cli_demo_exits_one_on_rogue_server_and_zero_when_compliant(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([])
        self.assertEqual(rc, 1)
        data = json.loads(buf.getvalue())
        self.assertFalse(data["compliant"])

        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = os.path.join(tmp, "mcp.json")
            reg_path = os.path.join(tmp, "reg.json")
            with open(cfg_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "mcpServers": {
                            "docs-search": {
                                "url": "https://mcp.internal.example/v1",
                                "sha256": "b" * 64,
                            }
                        }
                    },
                    fh,
                )
            with open(reg_path, "w", encoding="utf-8") as fh:
                json.dump([r.to_dict() for r in self._registry()] + [{
                    "server_id": "docs-search",
                    "allowed_transports": ["streamable_http"],
                    "allowed_url_prefix": "https://mcp.internal.example/",
                    "pinned_sha256": "b" * 64,
                }], fh)
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = main(["--config", cfg_path, "--registry", reg_path])
            self.assertEqual(rc2, 0)
