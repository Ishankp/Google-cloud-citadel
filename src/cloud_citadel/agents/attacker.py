from __future__ import annotations

from cloud_citadel.contracts import AgentReport, Finding, TargetApplication


class AttackerAgent:
    role = "attacker"

    def run(self, target: TargetApplication) -> AgentReport:
        manifest = target.manifest()
        findings: list[Finding] = []

        auth = manifest.get("auth", {})
        network = manifest.get("network", {})
        data = manifest.get("data", {})

        if auth.get("public_access", False):
            findings.append(
                Finding(
                    title="Public access enabled",
                    severity="high",
                    evidence="Authentication layer is configured for public access.",
                    recommendation="Require authentication and remove public access.",
                )
            )

        if network.get("admin_path_exposed", False):
            findings.append(
                Finding(
                    title="Admin path exposed",
                    severity="medium",
                    evidence="Administrative route is reachable in the emulated target.",
                    recommendation="Restrict admin routes to internal or authenticated use.",
                )
            )

        if data.get("secrets_in_metadata", False):
            findings.append(
                Finding(
                    title="Secrets appear in metadata",
                    severity="critical",
                    evidence="Target metadata advertises secret-like values.",
                    recommendation="Move secrets to a managed secret store and redact metadata.",
                )
            )

        summary = (
            f"Identified {len(findings)} simulated weakness(es) in {target.name}."
            if findings
            else f"No obvious weaknesses found in {target.name}."
        )

        return AgentReport(role=self.role, summary=summary, findings=findings, patches=[])
