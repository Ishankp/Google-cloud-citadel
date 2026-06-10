from google.adk.agents.llm_agent import Agent

from pathlib import Path
from typing import Dict, Any, Iterable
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

Use only these status values:
confirmed, likely, needs_context, informational, likely_false_positive

Return findings with:
file, line, severity, category, confidence, status, comment, suggested_fix.

Important triage rule:
Do not treat a risky source as a vulnerability by itself. Prefer source + sink + context.
For example, System.getenv("PORT") used to configure a server port is informational,
not a data leak. Environment variables become data leaks when they are returned to
clients, logged, rendered into templates, exposed by debug pages, or included in errors.
""",
)


defender_agent = Agent(
    model="gemini-2.5-flash",
    name="defender_agent",
    description="Defender agent that triages attacker findings using nearby code context.",
    instruction="""
You are the defender code-review agent.

Your job is to review attacker findings using nearby source code context.

If the context supports the finding, keep it.
If the context is suspicious but incomplete, use needs_context.
If the context shows normal safe usage, use informational or likely_false_positive.

Return findings with:
file, line, severity, category, confidence, status, comment, suggested_fix.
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

VALID_STATUSES = {
    "confirmed",
    "likely",
    "needs_context",
    "informational",
    "likely_false_positive",
}

UNKNOWN_VALUES = []

SKIP_PATH_PARTS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "target",
    "__pycache__",
    ".venv",
    "venv",
    "coverage",
}

SKIP_SUFFIXES = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".jar",
    ".war",
    ".class",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".mp4",
    ".mov",
    ".mp3",
    ".woff",
    ".woff2",
    ".ttf",
}

SCAN_SUFFIXES = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".go",
    ".java",
    ".kt",
    ".kts",
    ".cs",
    ".php",
    ".rb",
    ".rs",
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".hpp",
    ".swift",
    ".scala",
    ".sh",
    ".bash",
    ".zsh",
    ".ps1",
    ".html",
    ".htm",
    ".vue",
    ".svelte",
}

MAX_FILE_BYTES = 1_000_000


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


def should_scan_file(file_path: Path) -> bool:
    if any(part in SKIP_PATH_PARTS for part in file_path.parts):
        return False

    suffix = file_path.suffix.lower()

    if suffix in SKIP_SUFFIXES:
        return False

    if suffix not in SCAN_SUFFIXES:
        return False

    try:
        if file_path.stat().st_size > MAX_FILE_BYTES:
            return False
    except OSError:
        return False

    return True


def load_repo_for_review(repo_path: str) -> Dict[str, Any]:
    repo_root = Path(repo_path)

    files = []

    if repo_root.is_file():
        paths = [repo_root] if should_scan_file(repo_root) else []
        base = repo_root.parent
    else:
        paths = [
            p
            for p in repo_root.rglob("*")
            if p.is_file() and should_scan_file(p)
        ]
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


def normalize_enum(
    value: str,
    valid_values: set[str],
    fallback: str,
    value_type: str,
    relative_path: str,
    line: int,
) -> str:
    normalized = str(value).lower().strip()

    if normalized not in valid_values:
        UNKNOWN_VALUES.append(
            {
                "type": value_type,
                "invalid_value": normalized,
                "replacement": fallback,
                "file": relative_path,
                "line": line,
            }
        )
        return fallback

    return normalized


def confidence_from_status(status: str) -> float:
    values = {
        "confirmed": 0.95,
        "likely": 0.8,
        "needs_context": 0.5,
        "informational": 0.3,
        "likely_false_positive": 0.15,
    }

    return values.get(status, 0.5)


def add_code_comment(
    review_data: dict,
    relative_path: str,
    line: int,
    comment: str,
    severity: str = "medium",
    category: str = "other",
    confidence: float | None = None,
    suggested_fix: str = "",
    status: str = "likely",
):
    severity = normalize_enum(
        severity,
        VALID_SEVERITIES,
        "undefined",
        "severity",
        relative_path,
        line,
    )

    category = normalize_enum(
        category,
        VALID_CATEGORIES,
        "undefined",
        "category",
        relative_path,
        line,
    )

    status = normalize_enum(
        status,
        VALID_STATUSES,
        "needs_context",
        "status",
        relative_path,
        line,
    )

    if confidence is None:
        confidence = confidence_from_status(status)

    try:
        confidence = max(0.0, min(1.0, float(confidence)))
    except Exception:
        confidence = confidence_from_status(status)

    for file in review_data["files"]:
        if file["relative_path"] == relative_path:
            file["comments"].append(
                {
                    "line": line,
                    "severity": severity,
                    "category": category,
                    "confidence": confidence,
                    "status": status,
                    "comment": comment,
                    "suggested_fix": suggested_fix,
                }
            )
            return review_data

    raise ValueError(f"File not found: {relative_path}")


def line_number(content: str, index: int) -> int:
    return content[:index].count("\n") + 1


def iter_regex_matches(pattern: str, content: str) -> Iterable[re.Match]:
    return re.finditer(
        pattern,
        content,
        re.IGNORECASE | re.MULTILINE | re.DOTALL,
    )


def add_matches(review_data: dict, file: dict, check: dict):
    content = file["content"]
    relative_path = file["relative_path"]

    for match in iter_regex_matches(check["pattern"], content):
        add_code_comment(
            review_data=review_data,
            relative_path=relative_path,
            line=line_number(content, match.start()),
            severity=check.get("severity", "medium"),
            category=check.get("category", "other"),
            confidence=check.get("confidence"),
            status=check.get("status", "likely"),
            comment=check.get("comment", "Possible security issue detected."),
            suggested_fix=check.get("suggested_fix", "Review and fix if exploitable."),
        )


def scan_file_for_vulnerabilities(review_data: dict, file: dict):
    checks = [
        {
            "pattern": r"\b(DEBUG|debug)\s*=\s*True\b|app\.run\s*\([^)]*debug\s*=\s*True",
            "severity": "medium",
            "category": "insecure_config",
            "status": "likely",
            "comment": "Debug mode appears to be enabled.",
            "suggested_fix": "Disable debug mode in production and enable it only in local development.",
        },
        {
            "pattern": r"(execute|query|raw)\s*\(\s*f['\"]|(?:execute|query|raw)\s*\([^\n;)]*\+\s*[^\n;)]*\)|createStatement\s*\(\s*\)",
            "severity": "critical",
            "category": "injection",
            "status": "needs_context",
            "comment": "Possible SQL injection from raw query construction.",
            "suggested_fix": "Use parameterized queries, prepared statements, or a safe ORM API.",
        },
        {
            "pattern": r"subprocess\.[a-zA-Z_]+\([^)]*shell\s*=\s*True|Runtime\.getRuntime\(\)\.exec\s*\(|exec\.Command\s*\(",
            "severity": "critical",
            "category": "injection",
            "status": "needs_context",
            "comment": "Possible command execution risk.",
            "suggested_fix": "Avoid shell=True and avoid passing user input to command execution. Use argument arrays and allowlisted commands.",
        },
        {
            "pattern": r"open\s*\([^\n)]*\+|new\s+File\s*\([^\n)]*\+|Paths\.get\s*\([^\n)]*\+|os\.Open\s*\([^\n)]*\+",
            "severity": "high",
            "category": "path_traversal",
            "status": "needs_context",
            "comment": "Possible path traversal from a string-built file path.",
            "suggested_fix": "Normalize paths, reject '..' traversal, and restrict file access to an allowed base directory.",
        },
        {
            "pattern": r"return\s+f['\"].*\{.*\}.*['\"]|innerHTML\s*=|dangerouslySetInnerHTML",
            "severity": "medium",
            "category": "xss",
            "status": "needs_context",
            "comment": "Possible XSS from unsanitized HTML output.",
            "suggested_fix": "Escape user input before rendering HTML and prefer framework-safe templating APIs.",
        },
        {
            "pattern": r"pickle\.loads\s*\(|pickle\.load\s*\(|new\s+ObjectInputStream\s*\(",
            "severity": "critical",
            "category": "injection",
            "status": "likely",
            "comment": "Possible unsafe deserialization.",
            "suggested_fix": "Do not deserialize untrusted data. Use a safe format such as JSON with schema validation.",
        },
        {
            "pattern": r"requests\.(get|post|put|delete)\s*\(\s*(url|request\.|req\.|params|input)|http\.(Get|Post)\s*\(\s*(url|r\.|req\.)|fetch\s*\(\s*(url|req\.|request\.)",
            "severity": "high",
            "category": "ssrf",
            "status": "needs_context",
            "comment": "Possible SSRF from an outbound request using a variable that may be user-controlled.",
            "suggested_fix": "Validate outbound URLs, allowlist expected hosts, and block private/internal network targets.",
        },
        {
            "pattern": r"redirect\s*\(\s*(next_url|request\.|req\.)|res\.redirect\s*\(\s*(req\.|request\.|next)",
            "severity": "medium",
            "category": "access_control",
            "status": "needs_context",
            "comment": "Possible open redirect.",
            "suggested_fix": "Only redirect to trusted relative paths or explicitly allowlisted domains.",
        },
        {
            "pattern": r"(print|console\.log|logger\.\w+|logging\.\w+|log\.\w+|fmt\.Printf)\s*\([^\n)]*(dict\s*\(\s*os\.environ\s*\)|os\.environ|os\.getenv\s*\(|os\.Getenv\s*\(|System\.getenv\s*\(|process\.env)",
            "severity": "high",
            "category": "data_leak",
            "status": "likely",
            "comment": "Environment variable value appears to be written to logs or stdout.",
            "suggested_fix": "Do not log environment variables. Log only safe names or redacted values.",
        },
        {
            "pattern": r"(return|jsonify|Response|send|res\.send|render_template|responseObserver\.onNext)\s*\([^\n)]*(dict\s*\(\s*os\.environ\s*\)|os\.environ|os\.getenv\s*\(|os\.Getenv\s*\(|System\.getenv\s*\(|process\.env)",
            "severity": "high",
            "category": "data_leak",
            "status": "likely",
            "comment": "Environment variable value appears to be returned to a client.",
            "suggested_fix": "Never return environment variables to users. Return redacted diagnostic information instead.",
        },
        {
            "pattern": r"(raise|throw)\s+[^\n;]*(dict\s*\(\s*os\.environ\s*\)|os\.environ|os\.getenv\s*\(|os\.Getenv\s*\(|System\.getenv\s*\(|process\.env)",
            "severity": "medium",
            "category": "data_leak",
            "status": "likely",
            "comment": "Environment variable value may be included in an exception message.",
            "suggested_fix": "Avoid putting secrets or environment values in exception messages.",
        },
        {
            "pattern": r"set_cookie\s*\([^\n)]*\)|Set-Cookie|http\.SetCookie\s*\(",
            "severity": "medium",
            "category": "insecure_config",
            "status": "needs_context",
            "comment": "Cookie-setting code detected. Review whether Secure, HttpOnly, and SameSite flags are set.",
            "suggested_fix": "Set Secure, HttpOnly, and SameSite=Lax or SameSite=Strict for session cookies.",
        },
        {
            "pattern": r"(logger\.\w+|logging\.\w+|console\.log|log\.Printf|fmt\.Printf)\s*\([^\n)]*(password|passwd|secret|token|api[_-]?key|authorization|cookie|session|credential|ssn)",
            "severity": "high",
            "category": "data_leak",
            "status": "likely",
            "comment": "Logging may expose sensitive data.",
            "suggested_fix": "Remove sensitive values from logs or redact them before logging.",
        },
    ]

    for check in checks:
        add_matches(review_data, file, check)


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


def get_code_context(
    review_data: dict,
    relative_path: str,
    line: int,
    radius: int = 6,
) -> str:
    for file in review_data["files"]:
        if file["relative_path"] == relative_path:
            lines = file["content"].splitlines()

            if not lines:
                return ""

            start = max(1, line - radius)
            end = min(len(lines), line + radius)

            context_lines = []

            for line_no in range(start, end + 1):
                prefix = ">>" if line_no == line else "  "
                context_lines.append(f"{prefix} {line_no}: {lines[line_no - 1]}")

            return "\n".join(context_lines)

    return ""


def context_has_any(code_context: str, words: list[str]) -> bool:
    lowered = code_context.lower()
    return any(word.lower() in lowered for word in words)


def context_has_all(code_context: str, words: list[str]) -> bool:
    lowered = code_context.lower()
    return all(word.lower() in lowered for word in words)


def defend_finding(review_data: dict, finding: dict) -> dict:
    code_context = get_code_context(
        review_data=review_data,
        relative_path=finding["file"],
        line=finding["line"],
    )

    severity = finding.get("severity", "medium")
    category = finding.get("category", "other")
    status = finding.get("status", "needs_context")
    comment = finding.get("comment", "")
    suggested_fix = finding.get("suggested_fix", "")

    if category == "insecure_config" and "cookie" in comment.lower():
        if context_has_all(code_context, ["secure", "httponly", "samesite"]):
            severity = "low"
            status = "likely_false_positive"
            comment = "Cookie security flags appear to be present in the nearby code."
            suggested_fix = "No cookie flag fix is required based on the provided context."

    elif category == "path_traversal":
        if context_has_any(
            code_context,
            [
                "safe_join",
                "secure_filename",
                "resolve()",
                "realpath",
                "normalize",
                "startswith",
                "allowed",
            ],
        ):
            severity = "low"
            status = "likely_false_positive"
            comment = "Path handling appears to include normalization, allowlisting, or safe path checks."
            suggested_fix = "No path traversal fix is required based on the provided context."

    elif category == "ssrf":
        if context_has_any(
            code_context,
            [
                "allowlist",
                "allowed_hosts",
                "urlparse",
                "private",
                "localhost",
                "127.0.0.1",
                "169.254",
                "block",
            ],
        ):
            severity = "low"
            status = "likely_false_positive"
            comment = "Outbound URL handling appears to include allowlist or private-network checks."
            suggested_fix = "No SSRF fix is required based on the provided context."

    elif category == "xss":
        if context_has_any(
            code_context,
            [
                "escape",
                "html.escape",
                "sanitize",
                "bleach.clean",
                "textcontent",
            ],
        ):
            severity = "low"
            status = "likely_false_positive"
            comment = "Output appears to be escaped or sanitized in the nearby code."
            suggested_fix = "No XSS fix is required based on the provided context."

    elif category == "data_leak":
        has_sink = context_has_any(
            code_context,
            [
                "logger.",
                "logging.",
                "console.log",
                "print(",
                "return ",
                "jsonify(",
                "response(",
                "res.send",
                "render_template",
                "throw ",
                "raise ",
                "responseobserver.onnext",
            ],
        )

        has_sensitive_value = context_has_any(
            code_context,
            [
                "password",
                "passwd",
                "secret",
                "token",
                "api_key",
                "apikey",
                "authorization",
                "cookie",
                "session",
                "credential",
                "ssn",
                "os.environ",
                "os.getenv",
                "system.getenv",
                "process.env",
            ],
        )

        if has_sink and has_sensitive_value:
            severity = "high"
            status = "likely"
            comment = "The nearby code shows sensitive data near a logging, response, template, or exception sink."
            suggested_fix = "Remove the sensitive value from the sink or redact it before use."
        else:
            severity = "low"
            status = "likely_false_positive"
            comment = "The nearby code does not clearly show sensitive data flowing into an exposure sink."
            suggested_fix = "No data leak fix is required based on the provided context."

    elif category == "injection":
        if context_has_any(
            code_context,
            [
                "preparedstatement",
                "parameterized",
                "params",
                "bindparam",
                "?",
                "%s",
                "$1",
            ],
        ) and not context_has_any(
            code_context,
            [
                "shell=true",
                "shell = true",
                "runtime.getruntime().exec",
            ],
        ):
            severity = "low"
            status = "likely_false_positive"
            comment = "The nearby code appears to use parameter binding or prepared statements."
            suggested_fix = "No injection fix is required based on the provided context."
        elif status not in {"confirmed", "likely"}:
            status = "needs_context"

    elif status not in {"confirmed", "likely"}:
        status = "needs_context"

    return {
        "file": finding.get("file"),
        "line": finding.get("line"),
        "severity": severity,
        "category": category,
        "confidence": confidence_from_status(status),
        "status": status,
        "comment": comment,
        "suggested_fix": suggested_fix,
    }


def run_defender_triage(review_data: dict, findings: list[dict]) -> list[dict]:
    defended_findings = []

    for finding in findings:
        defended_findings.append(defend_finding(review_data, finding))

    return defended_findings


def dedupe_findings(findings: list[dict]) -> list[dict]:
    seen = set()
    unique_findings = []

    for finding in findings:
        key = (
            finding.get("file"),
            finding.get("category"),
            finding.get("comment"),
        )

        if key in seen:
            continue

        seen.add(key)
        unique_findings.append(finding)

    return unique_findings


def sort_findings(findings: list[dict]) -> list[dict]:
    severity_order = {
        "critical": 4,
        "high": 3,
        "medium": 2,
        "low": 1,
        "undefined": 0,
    }

    status_order = {
        "confirmed": 4,
        "likely": 3,
        "needs_context": 2,
        "informational": 1,
        "likely_false_positive": 0,
    }

    findings.sort(
        key=lambda f: (
            severity_order.get(f["severity"], 0),
            status_order.get(f.get("status", "needs_context"), 0),
            f.get("confidence", 0.5),
        ),
        reverse=True,
    )

    return findings


def export_review_report(review_data: dict):
    attack_findings = get_all_findings(review_data)
    attack_findings = dedupe_findings(attack_findings)

    defended_findings = run_defender_triage(review_data, attack_findings)
    defended_findings = dedupe_findings(defended_findings)
    defended_findings = sort_findings(defended_findings)

    return {
        "repo_path": review_data["repo_path"],
        "total_files": len(review_data["files"]),
        "total_findings": len(defended_findings),
        "findings": defended_findings,
        "unknown_values": UNKNOWN_VALUES,
    }


def generate_report(repo_path: str) -> dict:
    review_data = load_repo_for_review(repo_path)
    run_attacker_scan(review_data)
    return export_review_report(review_data)


