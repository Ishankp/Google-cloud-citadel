from __future__ import annotations

from cloud_citadel.contracts import AgentReport, PatchAction, TargetApplication


class DefenderAgent:
    role = "defender"

    def run(self, target: TargetApplication, attack_report: AgentReport) -> AgentReport:
        patches: list[PatchAction] = []

        for finding in attack_report.findings:
            if finding.title == "Public access enabled":
                patches.append(
                    PatchAction(
                        name="lockdown-auth",
                        description="Disable public access and require authenticated requests.",
                        payload={"public_access": False},
                    )
                )
            elif finding.title == "Admin path exposed":
                patches.append(
                    PatchAction(
                        name="restrict-admin-route",
                        description="Move administrative operations behind internal access.",
                        payload={"admin_path_exposed": False},
                    )
                )
            elif finding.title == "Secrets appear in metadata":
                patches.append(
                    PatchAction(
                        name="redact-secrets",
                        description="Remove secret values from exposed metadata.",
                        payload={"secrets_in_metadata": False},
                    )
                )

        for patch in patches:
            target.apply_patch(patch)

        summary = f"Prepared {len(patches)} simulated remediation action(s) for {target.name}."
        return AgentReport(role=self.role, summary=summary, findings=[], patches=patches)
