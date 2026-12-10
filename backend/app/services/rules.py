"""Lightweight pattern rules for JavaScript/TypeScript, Java and secrets in any language.

Python is mainly covered by Bandit (see bandit_runner.py); these rules fill the
gaps for the other languages. They work line by line, so they are fast and need
no extra software, at the cost of some false positives that the AI review can flag.
"""
import re
from dataclasses import dataclass

from .severity import Finding

LANGUAGE_BY_EXT = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
    ".java": "java",
}

ALL = ("python", "javascript", "java")
JS = ("javascript",)
JAVA = ("java",)

SQL_FIX = (
    "Never build SQL by joining strings with user input. Use parameterized queries / "
    "prepared statements and pass values separately, e.g. "
    "`db.query('SELECT * FROM users WHERE id = ?', [id])` or "
    "`PreparedStatement ps = conn.prepareStatement(\"... WHERE id = ?\"); ps.setInt(1, id);`."
)


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    languages: tuple[str, ...]
    pattern: re.Pattern
    severity: str
    category: str
    cwe: str | None
    description: str
    fix: str


def _r(pattern: str, flags: int = 0) -> re.Pattern:
    return re.compile(pattern, flags)


RULES: list[Rule] = [
    # ---------- SQL injection (JS + Java) ----------
    Rule(
        "SQLI-CONCAT", "SQL Injection", JS + JAVA,
        _r(r"""["'`]\s*(SELECT|INSERT|UPDATE|DELETE|REPLACE)\b[^"'`]*["'`]\s*\+""", re.I),
        "Critical", "security", "CWE-89",
        "A SQL statement is built by concatenating strings. If any part comes from user "
        "input, an attacker can change the query (SQL injection).",
        SQL_FIX,
    ),
    Rule(
        "SQLI-TEMPLATE", "SQL Injection", JS,
        _r(r"`\s*(SELECT|INSERT|UPDATE|DELETE|REPLACE)\b[^`]*\$\{", re.I),
        "Critical", "security", "CWE-89",
        "A SQL statement is built with a template string containing ${...}. Values placed "
        "directly into SQL allow SQL injection.",
        SQL_FIX,
    ),
    Rule(
        "SQLI-EXEC-CONCAT", "SQL Injection", JAVA,
        _r(r"\b(executeQuery|executeUpdate|execute|addBatch|prepareStatement)\s*\([^;]*\+"),
        "Critical", "security", "CWE-89",
        "A query is executed with a string built by concatenation, which allows SQL injection.",
        SQL_FIX,
    ),
    # ---------- Cross-site scripting ----------
    Rule(
        "XSS-INNERHTML", "Cross-Site Scripting (XSS)", JS,
        _r(r"\.(innerHTML|outerHTML)\s*\+?=(?!=)"),
        "High", "security", "CWE-79",
        "Assigning to innerHTML/outerHTML renders the value as HTML. If it contains user "
        "input, an attacker can inject scripts (XSS).",
        "Use `element.textContent = value` for text, or sanitize HTML with a library such "
        "as DOMPurify before inserting it.",
    ),
    Rule(
        "XSS-DOCWRITE", "Cross-Site Scripting (XSS)", JS,
        _r(r"\bdocument\.write(ln)?\s*\("),
        "Medium", "security", "CWE-79",
        "document.write() inserts raw HTML into the page and can lead to XSS.",
        "Create elements with document.createElement() and set textContent instead.",
    ),
    Rule(
        "XSS-REACT-DANGEROUS", "Cross-Site Scripting (XSS)", JS,
        _r(r"\bdangerouslySetInnerHTML\b"),
        "Medium", "security", "CWE-79",
        "dangerouslySetInnerHTML bypasses React's automatic escaping.",
        "Render the value as normal JSX text, or sanitize it with DOMPurify first.",
    ),
    Rule(
        "XSS-SERVLET", "Cross-Site Scripting (XSS)", JAVA,
        _r(r"getWriter\(\)\s*\.\s*(print|println|write)\s*\(.*getParameter\s*\("),
        "High", "security", "CWE-79",
        "A request parameter is written straight into the HTTP response without escaping (reflected XSS).",
        "HTML-encode output, e.g. with OWASP Java Encoder: `Encode.forHtml(value)`.",
    ),
    # ---------- Code / command injection ----------
    Rule(
        "JS-EVAL", "Code Injection (eval)", JS,
        _r(r"(?<![\w.])eval\s*\(|\bnew\s+Function\s*\("),
        "High", "security", "CWE-95",
        "eval()/new Function() run a string as code. With user input this lets an attacker run any code.",
        "Avoid eval. Use JSON.parse() for data, or a lookup table / explicit logic instead.",
    ),
    Rule(
        "JS-CMD-INJECTION", "Command Injection", JS,
        _r(r"\b(exec|execSync|spawn|spawnSync)\s*\([^)]*(\+|\$\{)"),
        "Critical", "security", "CWE-78",
        "A shell command is built from a dynamic string. User input could add extra commands.",
        "Use execFile()/spawn() with an argument array and no shell, and validate input against an allow-list.",
    ),
    Rule(
        "JAVA-CMD-EXEC", "Command Injection", JAVA,
        _r(r"Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\("),
        "High", "security", "CWE-78",
        "Runtime.exec() runs operating-system commands. If the command includes user input it can be abused.",
        "Use ProcessBuilder with a fixed command and separate arguments, and validate all input.",
    ),
    # ---------- Weak cryptography ----------
    Rule(
        "JS-WEAK-HASH", "Weak Hash Algorithm", JS,
        _r(r"createHash\s*\(\s*['\"](md5|sha1)['\"]", re.I),
        "Medium", "security", "CWE-328",
        "MD5 and SHA-1 are broken and must not be used for passwords or security checks.",
        "Use SHA-256 for integrity, and bcrypt/argon2 for passwords.",
    ),
    Rule(
        "JAVA-WEAK-HASH", "Weak Hash Algorithm", JAVA,
        _r(r"MessageDigest\s*\.\s*getInstance\s*\(\s*\"(MD5|SHA-?1)\"", re.I),
        "Medium", "security", "CWE-328",
        "MD5 and SHA-1 are broken and must not be used for passwords or security checks.",
        "Use SHA-256 for integrity, and BCrypt/Argon2 for passwords.",
    ),
    Rule(
        "JAVA-WEAK-CIPHER", "Weak Encryption", JAVA,
        _r(r"Cipher\s*\.\s*getInstance\s*\(\s*\"(DES|DESede|RC4|[^\"]*/ECB/)", re.I),
        "High", "security", "CWE-327",
        "DES/RC4 and ECB mode are insecure ways to encrypt data.",
        "Use AES in GCM mode: `Cipher.getInstance(\"AES/GCM/NoPadding\")`.",
    ),
    Rule(
        "JS-TLS-DISABLED", "TLS Verification Disabled", JS,
        _r(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0"),
        "High", "security", "CWE-295",
        "Certificate checking is turned off, which allows man-in-the-middle attacks.",
        "Remove this setting and fix the certificate problem instead.",
    ),
    # ---------- Deserialization ----------
    Rule(
        "JAVA-DESERIALIZATION", "Insecure Deserialization", JAVA,
        _r(r"new\s+ObjectInputStream\s*\("),
        "Medium", "security", "CWE-502",
        "Deserializing untrusted data with ObjectInputStream can let an attacker run code.",
        "Use a data format like JSON, or restrict allowed classes with an ObjectInputFilter.",
    ),
    # ---------- Secrets (all languages) ----------
    Rule(
        "SECRET-PRIVATE-KEY", "Hard-coded Private Key", ALL,
        _r(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        "Critical", "security", "CWE-798",
        "A private key is stored in the source code. Anyone who can read the code can use it.",
        "Remove the key, rotate it, and load it from an environment variable or secret manager.",
    ),
    Rule(
        "SECRET-AWS-KEY", "Hard-coded Cloud Key", ALL,
        _r(r"\bAKIA[0-9A-Z]{16}\b"),
        "Critical", "security", "CWE-798",
        "An AWS access key is stored in the source code.",
        "Remove it, rotate the key in AWS, and read it from environment variables.",
    ),
    Rule(
        "SECRET-HARDCODED", "Hard-coded Secret", JS + JAVA,
        _r(r"""\b\w*(password|passwd|pwd|secret|api_?key|apikey|access_?token|auth_?token)\w*\b["']?\s*[:=]\s*["'][^"'\s]{4,}["']""", re.I),
        "High", "security", "CWE-798",
        "A password, key or token appears to be written directly in the code.",
        "Read secrets from environment variables (e.g. `process.env.DB_PASSWORD`, "
        "`System.getenv(\"DB_PASSWORD\")`) and keep them out of source control.",
    ),
    # ---------- Code quality ----------
    Rule(
        "EMPTY-CATCH", "Empty catch block", JS + JAVA,
        _r(r"catch\s*(\([^)]*\))?\s*\{\s*\}"),
        "Low", "quality", "CWE-390",
        "Errors are caught and silently ignored, which hides bugs.",
        "Log the error or handle it; if ignoring is intended, add a comment explaining why.",
    ),
    Rule(
        "JAVA-PRINT-STACKTRACE", "Stack trace printed", JAVA,
        _r(r"\.printStackTrace\s*\(\s*\)"),
        "Low", "quality", "CWE-209",
        "printStackTrace() can leak internal details and is not proper logging.",
        "Use a logger (e.g. SLF4J) and show users a generic error message.",
    ),
]


def _is_comment(line: str, language: str) -> bool:
    s = line.lstrip()
    if language == "python":
        return s.startswith("#")
    return s.startswith(("//", "*", "/*"))


def scan_text(rel_path: str, text: str, language: str) -> list[Finding]:
    findings: list[Finding] = []
    rules = [r for r in RULES if language in r.languages]
    for lineno, line in enumerate(text.splitlines(), start=1):
        if len(line) > 2000 or _is_comment(line, language):
            continue
        for rule in rules:
            if rule.pattern.search(line):
                findings.append(
                    Finding(
                        file=rel_path, line=lineno, category=rule.category, type=rule.title,
                        severity=rule.severity, description=rule.description, detected_by="rules",
                        rule_id=rule.id, cwe=rule.cwe, fix_hint=rule.fix,
                    )
                )
    return findings
