"""Static analysis helpers used by the attacker pipeline.

This module provides small utilities to load a repository from disk,
scan files for simple vulnerable patterns, collect findings, and
export a review report suitable for UI consumption.
"""

from pathlib import Path
from typing import Dict, Any
import json
import re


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



def load_repo_for_review(repo_path: str) -> Dict[str, Any]:
    """Load files from `repo_path` into the review data structure.

    The function returns a dict with the repository root and a list of
    files, each containing content and a placeholder for comments.
    """
    repo_root = Path(repo_path)

    files = []

    if repo_root.is_file():
        paths = [repo_root]
        base = repo_root.parent
    else:
        # Walk the tree and collect all regular files
        paths = [p for p in repo_root.rglob("*") if p.is_file()]
        base = repo_root

    for file_path in paths:
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            # If a file cannot be read, treat it as empty to keep scanning
            content = ""

        files.append({
            "path": str(file_path),
            "relative_path": str(file_path.relative_to(base)),
            "content": content,
            "comments": [],
        })

    return {"repo_path": str(repo_root), "files": files}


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
    # Normalize inputs and ensure values fall within expected enums
    severity = str(severity).lower().strip()
    category = str(category).lower().strip()

    if severity not in VALID_SEVERITIES:
        UNKNOWN_VALUES.append({
            "type": "severity",
            "invalid_value": severity,
            "replacement": "undefined",
            "file": relative_path,
            "line": line,
        })
        severity = "undefined"

    if category not in VALID_CATEGORIES:
        UNKNOWN_VALUES.append({
            "type": "category",
            "invalid_value": category,
            "replacement": "undefined",
            "file": relative_path,
            "line": line,
        })
        category = "undefined"

    confidence = max(0.0, min(1.0, float(confidence)))

    for file in review_data["files"]:
        if file["relative_path"] == relative_path:
            file["comments"].append({
                "line": line,
                "severity": severity,
                "category": category,
                "confidence": confidence,
                "comment": comment,
                "suggested_fix": suggested_fix,
            })
            return review_data

    raise ValueError(f"File not found: {relative_path}")


def line_number(content: str, index: int) -> int:
    return content[:index].count("\n") + 1


def scan_file_for_vulnerabilities(review_data: dict, file: dict):
    content = file["content"]
    relative_path = file["relative_path"]

    checks = [
        {
            "pattern": r"DEBUG\s*=\s*True|debug\s*=\s*True",
            "severity": "medium",
            "category": "insecure_config",
            "comment": "Debug mode appears to be enabled.",
            "suggested_fix": "Disable debug mode in production.",
        },
        {
            "pattern": r"SECRET_KEY\s*=\s*[\"'][^\"']+[\"']|password\s*=\s*[\"'][^\"']+[\"']|api_key\s*=\s*[\"'][^\"']+[\"']",
            "severity": "high",
            "category": "secrets",
            "comment": "Possible hardcoded secret or credential.",
            "suggested_fix": "Move secrets into environment variables or a secret manager.",
        },
        {
            "pattern": r"execute\s*\(\s*f[\"']|execute\s*\([^)]*\+",
            "severity": "critical",
            "category": "injection",
            "comment": "Possible SQL injection from string-built query.",
            "suggested_fix": "Use parameterized SQL queries.",
        },
        {
            "pattern": r"subprocess\.[a-zA-Z_]+\([^)]*shell\s*=\s*True",
            "severity": "critical",
            "category": "injection",
            "comment": "Possible command injection using shell=True.",
            "suggested_fix": "Avoid shell=True and pass arguments as a list.",
        },
        {
            "pattern": r"open\s*\([^)]*\+",
            "severity": "high",
            "category": "path_traversal",
            "comment": "Possible path traversal from user-controlled file path.",
            "suggested_fix": "Normalize paths and restrict reads to an allowed directory.",
        },
        {
            "pattern": r"return\s+f[\"'].*\{.*\}.*[\"']",
            "severity": "medium",
            "category": "xss",
            "comment": "Possible reflected XSS from unsanitized user input in HTML response.",
            "suggested_fix": "Escape user input before rendering HTML.",
        },
        {
            "pattern": r"pickle\.loads\s*\(",
            "severity": "critical",
            "category": "injection",
            "comment": "Unsafe deserialization using pickle.loads.",
            "suggested_fix": "Do not deserialize untrusted data with pickle.",
        },
        {
            "pattern": r"requests\.get\s*\(\s*url|requests\.post\s*\(\s*url",
            "severity": "high",
            "category": "ssrf",
            "comment": "Possible SSRF from fetching a user-controlled URL.",
            "suggested_fix": "Validate URLs and block internal/private network targets.",
        },
        {
            "pattern": r"redirect\s*\(\s*next_url|redirect\s*\(\s*request\.",
            "severity": "medium",
            "category": "access_control",
            "comment": "Possible open redirect.",
            "suggested_fix": "Only allow redirects to trusted relative paths or allowlisted domains.",
        },
        {
            "pattern": r"dict\s*\(\s*os\.environ\s*\)|os\.environ",
            "severity": "high",
            "category": "data_leak",
            "comment": "Environment variables may be exposed.",
            "suggested_fix": "Never return environment variables in HTTP responses.",
        },
        {
            "pattern": r"set_cookie\s*\([^)]*\)",
            "severity": "medium",
            "category": "insecure_config",
            "comment": "Cookie may be missing Secure, HttpOnly, or SameSite flags.",
            "suggested_fix": "Set secure=True, httponly=True, and samesite='Lax' or 'Strict'.",
        },
    ]

    for check in checks:
        for match in re.finditer(check["pattern"], content, re.IGNORECASE):
            add_code_comment(
                review_data,
                relative_path=relative_path,
                line=line_number(content, match.start()),
                severity=check["severity"],
                category=check["category"],
                confidence=0.9,
                comment=check["comment"],
                suggested_fix=check["suggested_fix"],
            )


def run_attacker_scan(review_data: dict):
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


if __name__ == "__main__":
    repo_path = r"C:\Users\Aidan\OneDrive\Desktop\hackathon 2\vulnerable_dummy_app.py"

    review_data = load_repo_for_review(repo_path)

    print(f"Loaded {len(review_data['files'])} files")

    run_attacker_scan(review_data)

    report = export_review_report(review_data)

    print("\n=== REPORT ===\n")
    print(json.dumps(report, indent=2))

    with open("review_report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print("\nSaved report to review_report.json")