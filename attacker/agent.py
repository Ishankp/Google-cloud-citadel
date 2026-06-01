from google.adk.agents.llm_agent import Agent

from pathlib import Path
from typing import Dict, Any
import json
import re


root_agent = Agent(
    model="gemini-2.5-flash",
    name="root_agent",
    description="Attacker agent that reviews source code for security vulnerabilities.",
    instruction="""
You are an attacker code-review agent.

Your job is to analyze source code and report possible security vulnerabilities.

Use only these severity values:
low, medium, high, critical, undefined

Use only these category values:
injection, auth_bypass, access_control, secrets, insecure_config,
xss, path_traversal, ssrf, dependency, logic_bug, dos, data_leak,
other, undefined

Return findings with:
file, line, severity, category, confidence, comment, suggested_fix.
""",
)


VALID_CATEGORIES = {
    "injection",
    "auth_bypass",
    "access_control",
    "secrets",
    "insecure_config",
    "xss",
    "path_traversal",
    "ssrf",
    "dependency",
    "logic_bug",
    "dos",
    "data_leak",
    "other",
    "undefined",
}

VALID_SEVERITIES = {
    "low",
    "medium",
    "high",
    "critical",
    "undefined",
}

UNKNOWN_VALUES = []


async def get_repo_files_for_review(
    client,
    project_url: str,
    selected_folder: str = "",
    download_path: str = "temp_code/downloads",
):
    download_resp = await client.download_folder(
        project_url=project_url,
        path=selected_folder,
        download_path=download_path,
    )

    extracted_path = download_resp["result"]["extracted_path"]

    review_data = load_repo_for_review(extracted_path)
    review_data["download"] = download_resp

    return review_data


def load_repo_for_review(repo_path: str) -> Dict[str, Any]:
    repo_root = Path(repo_path)

    files = []

    if repo_root.is_file():
        paths = [repo_root]
        base = repo_root.parent
    else:
        paths = [p for p in repo_root.rglob("*") if p.is_file()]
        base = repo_root

    for file_path in paths:
        try:
            content = file_path.read_text(
                encoding="utf-8",
                errors="ignore",
            )
        except Exception:
            content = ""

        files.append(
            {
                "path": str(file_path),
                "relative_path": str(file_path.relative_to(base)),
                "content": content,
                "comments": [],
            }
        )

    return {
        "repo_path": str(repo_root),
        "files": files,
    }


def add_code_comment(
    review_data: dict,
    relative_path: str,
    line: int,
    comment: str,
    severity: str = "medium",
    category: str = "other",
    confidence: float = 0.5,
    suggested_fix: str = "",
):
    severity = str(severity).lower().strip()
    category = str(category).lower().strip()

    if severity not in VALID_SEVERITIES:
        UNKNOWN_VALUES.append(
            {
                "type": "severity",
                "invalid_value": severity,
                "replacement": "undefined",
                "file": relative_path,
                "line": line,
            }
        )
        severity = "undefined"

    if category not in VALID_CATEGORIES:
        UNKNOWN_VALUES.append(
            {
                "type": "category",
                "invalid_value": category,
                "replacement": "undefined",
                "file": relative_path,
                "line": line,
            }
        )
        category = "undefined"

    try:
        confidence = max(0.0, min(1.0, float(confidence)))
    except Exception:
        confidence = 0.5

    for file in review_data["files"]:
        if file["relative_path"] == relative_path:
            file["comments"].append(
                {
                    "line": line,
                    "severity": severity,
                    "category": category,
                    "confidence": confidence,
                    "comment": comment,
                    "suggested_fix": suggested_fix,
                }
            )
            return review_data

    raise ValueError(f"File not found: {relative_path}")


def line_number(content: str, index: int) -> int:
    return content[:index].count("\n") + 1


def scan_file_for_vulnerabilities(review_data: dict, file: dict):
    content = file["content"]
    relative_path = file["relative_path"]

    checks = [
        {
            "pattern": r"DEBUG\s*=\s*True|debug\s*=\s*True|app\.run\s*\([^)]*debug\s*=\s*True",
            "severity": "medium",
            "category": "insecure_config",
            "comment": "Debug mode appears to be enabled.",
            "suggested_fix": "Disable debug mode in production.",
        },
        {
            "pattern": r"SECRET_KEY\s*=\s*[\"'][^\"']+[\"']|password\s*=\s*[\"'][^\"']+[\"']|api_key\s*=\s*[\"'][^\"']+[\"']|secret\s*=\s*[\"'][^\"']+[\"']",
            "severity": "high",
            "category": "secrets",
            "comment": "Possible hardcoded secret or credential.",
            "suggested_fix": "Move secrets into environment variables or a secret manager.",
        },
        {
            "pattern": r"execute\s*\(\s*f[\"']|execute\s*\([^)]*\+|createStatement\s*\(|Statement\s+\w+",
            "severity": "critical",
            "category": "injection",
            "comment": "Possible SQL injection from raw query construction.",
            "suggested_fix": "Use parameterized queries or prepared statements.",
        },
        {
            "pattern": r"subprocess\.[a-zA-Z_]+\([^)]*shell\s*=\s*True|Runtime\.getRuntime\(\)\.exec\s*\(|exec\.Command\s*\(",
            "severity": "critical",
            "category": "injection",
            "comment": "Possible command execution risk.",
            "suggested_fix": "Avoid executing commands with user-controlled input.",
        },
        {
            "pattern": r"open\s*\([^)]*\+|new\s+File\s*\([^)]*\+|Paths\.get\s*\([^)]*\+|os\.Open\s*\([^)]*\+",
            "severity": "high",
            "category": "path_traversal",
            "comment": "Possible path traversal from string-built file path.",
            "suggested_fix": "Normalize paths and restrict access to an allowed directory.",
        },
        {
            "pattern": r"return\s+f[\"'].*\{.*\}.*[\"']|innerHTML|dangerouslySetInnerHTML",
            "severity": "medium",
            "category": "xss",
            "comment": "Possible XSS from unsanitized HTML output.",
            "suggested_fix": "Escape user input before rendering HTML.",
        },
        {
            "pattern": r"pickle\.loads\s*\(|new\s+ObjectInputStream\s*\(",
            "severity": "critical",
            "category": "injection",
            "comment": "Possible unsafe deserialization.",
            "suggested_fix": "Do not deserialize untrusted data.",
        },
        {
            "pattern": r"requests\.get\s*\(\s*url|requests\.post\s*\(\s*url|http\.Get\s*\(|http\.Post\s*\(|fetch\s*\(",
            "severity": "high",
            "category": "ssrf",
            "comment": "Possible SSRF or unsafe outbound request.",
            "suggested_fix": "Validate outbound URLs and block internal network targets.",
        },
        {
            "pattern": r"redirect\s*\(\s*next_url|redirect\s*\(\s*request\.|res\.redirect\s*\(",
            "severity": "medium",
            "category": "access_control",
            "comment": "Possible open redirect.",
            "suggested_fix": "Only redirect to trusted relative paths or allowlisted domains.",
        },
        {
            "pattern": r"dict\s*\(\s*os\.environ\s*\)|os\.environ|os\.Getenv\s*\(|System\.getenv\s*\(|process\.env",
            "severity": "medium",
            "category": "data_leak",
            "comment": "Environment variable access detected. Review for secret exposure.",
            "suggested_fix": "Avoid exposing environment variables in responses or logs.",
        },
        {
            "pattern": r"set_cookie\s*\([^)]*\)|Set-Cookie|http\.SetCookie\s*\(",
            "severity": "medium",
            "category": "insecure_config",
            "comment": "Cookie may be missing Secure, HttpOnly, or SameSite flags.",
            "suggested_fix": "Set Secure, HttpOnly, and SameSite cookie flags.",
        },
        {
            "pattern": r"token\s*=\s*.*\+\s*[\"'][^\"']*[0-9]{3,}[^\"']*[\"']",
            "severity": "medium",
            "category": "logic_bug",
            "comment": "Possible predictable token generation.",
            "suggested_fix": "Use cryptographically secure random tokens.",
        },
        {
            "pattern": r"log\.Printf\s*\(|fmt\.Printf\s*\(|console\.log\s*\(|logger\.info\s*\(",
            "severity": "low",
            "category": "data_leak",
            "comment": "Logging detected. Review for sensitive data exposure.",
            "suggested_fix": "Avoid logging secrets, tokens, passwords, or PII.",
        },
    ]

    for check in checks:
        for match in re.finditer(check["pattern"], content, re.IGNORECASE):
            add_code_comment(
                review_data=review_data,
                relative_path=relative_path,
                line=line_number(content, match.start()),
                severity=check["severity"],
                category=check["category"],
                confidence=0.9,
                comment=check["comment"],
                suggested_fix=check["suggested_fix"],
            )


def run_attacker_scan(review_data: dict):
    global UNKNOWN_VALUES
    UNKNOWN_VALUES = []

    for file in review_data["files"]:
        scan_file_for_vulnerabilities(review_data, file)

    return review_data


def get_all_findings(review_data: dict):
    findings = []

    for file in review_data["files"]:
        for comment in file["comments"]:
            findings.append(
                {
                    "file": file["relative_path"],
                    **comment,
                }
            )

    return findings


def export_review_report(review_data: dict):
    findings = get_all_findings(review_data)

    severity_order = {
        "critical": 4,
        "high": 3,
        "medium": 2,
        "low": 1,
        "undefined": 0,
    }

    findings.sort(
        key=lambda f: (
            severity_order.get(f["severity"], 0),
            f["confidence"],
        ),
        reverse=True,
    )

    return {
        "schema_version": "1.0",
        "repo_path": review_data["repo_path"],
        "total_files": len(review_data["files"]),
        "total_findings": len(findings),
        "findings": findings,
        "unknown_values": UNKNOWN_VALUES,
    }


def generate_report(repo_path: str) -> dict:
    review_data = load_repo_for_review(repo_path)
    run_attacker_scan(review_data)
    return export_review_report(review_data)


# if __name__ == "__main__":
#     repo_path = r"C:\Users\Aidan\OneDrive\Desktop\hackathon 2\vulnerable_dummy_app.py"

#     report = generate_report(repo_path)

#     print(json.dumps(report, indent=2))

#     with open("review_report.json", "w", encoding="utf-8") as f:
#         json.dump(report, f, indent=2)

#     print("Saved report to review_report.json")