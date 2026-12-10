"""Runs Bandit (a Python security scanner) and converts its results into Findings."""
import json
import logging
import subprocess
import sys
from pathlib import Path

from .severity import Finding, normalize

log = logging.getLogger(__name__)

# Bandit checks that are too noisy for this tool.
SKIPPED_TESTS = "B101,B404"  # use of assert; merely importing subprocess

# Friendly names, severity overrides and fix advice for the most common checks.
# test_id -> (type, category, severity override or None, fix advice)
KNOWN = {
    "B608": ("SQL Injection", "security", "Critical",
             "Use parameterized queries: `cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))` "
             "(or `?` placeholders for sqlite3). Never format user input into SQL with f-strings, % or +."),
    "B602": ("Command Injection", "security", "Critical",
             "Call subprocess with a list of arguments and shell=False: `subprocess.run(['ls', path])`."),
    "B605": ("Command Injection", "security", "Critical",
             "Replace os.system()/os.popen() with `subprocess.run([...], shell=False)` and validate input."),
    "B604": ("Command Injection", "security", None,
             "Avoid shell=True; pass arguments as a list."),
    "B307": ("Code Injection (eval)", "security", "High",
             "Avoid eval(). Use `ast.literal_eval()` for literals or `json.loads()` for data."),
    "B102": ("Code Injection (exec)", "security", "High",
             "Avoid exec() on dynamic strings; use explicit logic instead."),
    "B105": ("Hard-coded Secret", "security", "High",
             "Read secrets from environment variables, e.g. `os.environ['DB_PASSWORD']`."),
    "B106": ("Hard-coded Secret", "security", "High",
             "Read secrets from environment variables, e.g. `os.environ['DB_PASSWORD']`."),
    "B107": ("Hard-coded Secret", "security", "High",
             "Read secrets from environment variables instead of default arguments."),
    "B303": ("Weak Hash Algorithm", "security", None,
             "Use hashlib.sha256() for integrity, and bcrypt/argon2 for passwords."),
    "B324": ("Weak Hash Algorithm", "security", None,
             "Use hashlib.sha256() for integrity, and bcrypt/argon2 for passwords."),
    "B301": ("Insecure Deserialization", "security", "High",
             "Don't unpickle untrusted data; use json instead."),
    "B403": ("Insecure Deserialization", "security", "Low",
             "Avoid pickle for data from users or the network; use json."),
    "B506": ("Insecure Deserialization", "security", "High",
             "Use `yaml.safe_load()` instead of `yaml.load()`."),
    "B201": ("Debug Mode Enabled", "security", "High",
             "Never run Flask with debug=True in production; read it from configuration."),
    "B501": ("TLS Verification Disabled", "security", "High",
             "Remove verify=False so HTTPS certificates are checked."),
    "B311": ("Insecure Randomness", "security", "Low",
             "Use the `secrets` module for tokens and passwords, not `random`."),
    "B110": ("Exception silently ignored", "quality", "Low",
             "Don't use `except: pass`; log the exception or handle it."),
    "B112": ("Exception silently ignored", "quality", "Low",
             "Don't use `except: continue`; log the exception or handle it."),
}


def run_bandit(folder: Path) -> list[Finding]:
    cmd = [sys.executable, "-m", "bandit", "-r", str(folder), "-f", "json", "-q", "--skip", SKIPPED_TESTS]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as exc:
        log.warning("Bandit could not run: %s", exc)
        return []
    # Bandit exits with 1 when it finds issues; that's not an error.
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        log.warning("Bandit output was not JSON: %s", (proc.stderr or proc.stdout)[:500])
        return []

    findings = []
    root = folder.resolve()
    for item in data.get("results", []):
        try:
            rel = Path(item["filename"]).resolve().relative_to(root).as_posix()
        except ValueError:
            continue
        test_id = item.get("test_id", "")
        test_name = item.get("test_name") or "security issue"
        default_type = "Risky function or module" if test_name == "blacklist" else test_name.replace("_", " ").capitalize()
        type_, category, sev_override, fix = KNOWN.get(test_id, (default_type, "security", None, None))
        cwe = item.get("issue_cwe") or {}
        link = item.get("more_info")
        findings.append(
            Finding(
                file=rel,
                line=int(item.get("line_number") or 1),
                category=category,
                type=type_,
                severity=sev_override or normalize(item.get("issue_severity")),
                description=item.get("issue_text", ""),
                detected_by="bandit",
                rule_id=test_id,
                cwe=f"CWE-{cwe['id']}" if cwe.get("id") else None,
                fix_hint=fix or (f"See the Bandit documentation: {link}" if link else None),
            )
        )
    return findings
