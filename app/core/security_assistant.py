"""Developer Security Assistant — Beginner-Friendly Explanations, Smart Remediation,
Security Learning Mode, Context Separation, and Secret Redaction.

All guidance is generated deterministically and offline from curated security
engineering knowledge without ever modifying analyzed source files or executing
analyzed code.
"""

from __future__ import annotations

import copy
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Secret Redaction (Phase 9)
# ---------------------------------------------------------------------------

_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_PRIVATE_KEY_HEADER_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*")
_AWS_KEY_RE = re.compile(r"(?<![A-Z0-9])(AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}(?![A-Z0-9])")
_DB_URI_CRED_RE = re.compile(
    r"(?i)\b((?:mongodb|mysql|postgresql|postgres|redis|amqp|jdbc(?:\+[a-z0-9]+)?))://"
    r"([^:/@\s]+):([^@\s]+)@"
)
_SECRET_KV_RE = re.compile(
    r"(?i)(password|passwd|pwd|secret(?:[_-]?key)?|api[_-]?(?:key|secret)|"
    r"(?:access|auth|bearer|refresh|id|session|jwt)[_-]?token|token|"
    r"(?:private|master|encryption|cipher|aes)[_-]?key|"
    r"client[_-]?secret|db[_-]?(?:password|pass)|database[_-]?password|"
    r"mysql[_-]?password|postgres[_-]?password|redis[_-]?password|"
    r"aws[_-]?secret(?:[_-]?access)?[_-]?key|aws[_-]?access[_-]?key[_-]?id)"
    r"\s*([=:])\s*(\"[^\"]{1,240}\"|'[^']{1,240}'|[^\s\"',;}{]+)"
)


def redact_secrets(text: Any) -> str:
    """Redact API keys, passwords, tokens, DB URI credentials, AWS keys, and private keys."""
    if text is None:
        return ""
    s = str(text)
    if not s:
        return ""
    s = _PRIVATE_KEY_BLOCK_RE.sub("[REDACTED PRIVATE KEY]", s)
    s = _PRIVATE_KEY_HEADER_RE.sub("[REDACTED PRIVATE KEY]", s)
    s = _BEARER_RE.sub("Bearer [REDACTED]", s)
    s = _DB_URI_CRED_RE.sub(lambda m: f"{m.group(1)}://{m.group(2)}:[REDACTED]@", s)
    s = _AWS_KEY_RE.sub(lambda m: f"{m.group(1)}[REDACTED]", s)
    s = _SECRET_KV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", s)
    return s


# ---------------------------------------------------------------------------
# Analysis Context Separation (Phase 6)
# ---------------------------------------------------------------------------

CONTEXT_APK = "apk"
CONTEXT_SOURCE = "source_code"
CONTEXT_BACKEND = "backend_api"

ANALYSIS_CONTEXTS: Dict[str, Dict[str, Any]] = {
    CONTEXT_APK: {
        "id": CONTEXT_APK,
        "label": "APK Static Analysis",
        "short_label": "APK",
        "scope": (
            "Inspects the compiled Android package (.apk): AndroidManifest.xml, declared permissions, "
            "exported components, DEX bytecode string/API indicators, and bundled asset files."
        ),
        "does_not_prove": (
            "Static APK analysis does NOT prove backend or API server security, nor does it prove "
            "runtime exploitability without dynamic/contextual verification."
        ),
        "limitations": [
            "Does not execute, install, or dynamically instrument the APK.",
            "Does not inspect remote backend servers, APIs, or live database permissions.",
            "Obfuscated, encrypted, or native C/C++ (.so) code paths may not be fully visible to DEX pattern checks.",
            "Quick Scan inspects only AndroidManifest.xml and permissions (DEX bytecode is only inspected in Standard/Deep Scan).",
        ],
        "unsupported_checks": [
            "Live backend/API authentication and server-side authorization enforcement",
            "Runtime dynamic behavior (frida/hooking, live network traffic interception)",
            "Decompiled native .so binary vulnerability analysis",
        ],
    },
    CONTEXT_SOURCE: {
        "id": CONTEXT_SOURCE,
        "label": "Source-Code Static Analysis",
        "short_label": "Source Code",
        "scope": (
            "Inspects application source files statically for common insecure coding patterns "
            "(hardcoded secrets, unsafe SQL/command construction, weak cryptography, debug flags, HTTP URLs)."
        ),
        "does_not_prove": (
            "Source-code static analysis does NOT prove runtime security, production deployment hardening, "
            "or backend infrastructure security."
        ),
        "limitations": [
            "Does not execute the analyzed source code or run taint-tracking across external frameworks.",
            "Pattern-based static checks cannot see runtime environment variables, WAFs, or reverse proxies.",
            "Detections marked 'Potential' require manual code-context verification.",
        ],
        "unsupported_checks": [
            "Runtime execution flow and live exploitability validation",
            "Compiled binary / APK manifest packaging checks (unless scanning an APK)",
            "Cloud/network firewall, TLS termination, and IAM runtime policies",
        ],
    },
    CONTEXT_BACKEND: {
        "id": CONTEXT_BACKEND,
        "label": "Backend / API Static Analysis",
        "short_label": "Backend / API",
        "scope": (
            "Inspects backend application code, API route handlers, authentication/JWT/CORS logic, "
            "environment files, and server/container configuration files statically."
        ),
        "does_not_prove": (
            "Static backend/API analysis does NOT prove runtime security, live server hardening, "
            "or actual network reachability of endpoints."
        ),
        "limitations": [
            "Does not send HTTP requests to discovered endpoints or test live APIs.",
            "Cannot inspect external runtime secrets managers, cloud IAM, or upstream load-balancer rules.",
            "Framework middleware configured outside analyzed files may alter effective runtime risk.",
        ],
        "unsupported_checks": [
            "Live API fuzzing, authentication bypass probing, or DAST",
            "Runtime database/cloud permissions and host firewall rules",
            "Client-side Android manifest and APK packaging checks",
        ],
    },
}


def classify_finding_context(finding: Dict[str, Any]) -> str:
    """Determine strict analysis context ('apk', 'source_code', or 'backend_api') for a finding."""
    explicit = str(finding.get("analysis_context") or "").strip().lower()
    if explicit in ANALYSIS_CONTEXTS:
        return explicit

    analyzer = str(finding.get("analyzer") or "").strip().lower()
    rule_id = str(finding.get("rule_id") or "").strip().upper()
    fid = str(finding.get("id") or finding.get("finding_id") or "").strip().upper()
    affected = str(finding.get("affected_file") or finding.get("file_path") or finding.get("file") or "").strip().lower()

    if "backend" in analyzer or rule_id.startswith("B") or fid.startswith("BAK-"):
        return CONTEXT_BACKEND
    if (
        "manifest" in analyzer
        or "quick" in analyzer
        or "standard" in analyzer
        or "deep" in analyzer
        or fid.startswith(("QS-", "SS-", "DS-", "MAN-"))
        or rule_id.startswith(("MAN", "APK"))
        or affected in ("androidmanifest.xml", "classes.dex")
    ):
        return CONTEXT_APK
    return CONTEXT_SOURCE


def get_context_info(context_id: str) -> Dict[str, Any]:
    """Return copy of metadata, limitations, and unsupported checks for an analysis context."""
    key = str(context_id or "").strip().lower()
    info = ANALYSIS_CONTEXTS.get(key) or ANALYSIS_CONTEXTS[CONTEXT_SOURCE]
    return copy.deepcopy(info)


def summarize_scan_contexts(result: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Summarize active contexts, limitations, and unsupported checks for a scan result."""
    if not isinstance(result, dict):
        return {
            "primary_context": CONTEXT_SOURCE,
            "contexts": [],
            "disclaimers": [],
            "limitations": [],
            "unsupported_checks": [],
        }

    findings = result.get("findings") or []
    contexts_present: List[str] = []
    for f in findings:
        if isinstance(f, dict):
            ctx = classify_finding_context(f)
            if ctx not in contexts_present:
                contexts_present.append(ctx)

    is_project = bool(
        result.get("project_path")
        or result.get("input_type") in ("project_archive", "source_files")
    )
    if not contexts_present:
        contexts_present = [CONTEXT_SOURCE] if is_project else [CONTEXT_APK]

    primary = contexts_present[0]
    disclaimers: List[str] = []
    limitations: List[str] = []
    unsupported: List[str] = []
    seen_lim: set[str] = set()
    seen_unsup: set[str] = set()

    for cid in contexts_present:
        info = get_context_info(cid)
        disclaimers.append(f"{info['label']}: {info['does_not_prove']}")
        for item in info["limitations"]:
            if item not in seen_lim:
                seen_lim.add(item)
                limitations.append(item)
        for item in info["unsupported_checks"]:
            if item not in seen_unsup:
                seen_unsup.add(item)
                unsupported.append(item)

    return {
        "primary_context": primary,
        "contexts": contexts_present,
        "context_labels": [ANALYSIS_CONTEXTS[c]["label"] for c in contexts_present],
        "disclaimers": disclaimers,
        "limitations": limitations,
        "unsupported_checks": unsupported,
    }


# ---------------------------------------------------------------------------
# Curated Security Knowledge Base (Phases 2, 3, 4)
# Note: Never include http:// or https:// URLs in standard references so
# offline HTML reports remain strictly self-contained.
# ---------------------------------------------------------------------------

def _entry(
    *,
    simple: str,
    why: str,
    impact: str,
    technical: str,
    remediation: str,
    standards: List[str],
    root_cause: str,
    why_unsafe: str,
    steps: List[str],
    examples: Dict[str, str],
    where_hint: str,
    validate: List[str],
    learn_why_happens_simple: str,
    learn_why_happens_tech: str,
    learn_prevent_simple: str,
    learn_prevent_tech: str,
    takeaway: str,
) -> Dict[str, Any]:
    return {
        "simple_explanation": simple,
        "why_it_matters": why,
        "potential_impact": impact,
        "technical_explanation": technical,
        "recommended_remediation": remediation,
        "security_standards": standards,
        "root_cause": root_cause,
        "why_unsafe": why_unsafe,
        "steps": steps,
        "examples": examples,
        "where_hint": where_hint,
        "validate": validate,
        "learning": {
            "what_is_it_simple": simple,
            "what_is_it_technical": technical,
            "why_it_happens_simple": learn_why_happens_simple,
            "why_it_happens_technical": learn_why_happens_tech,
            "project_impact_simple": why,
            "project_impact_technical": impact,
            "how_to_prevent_simple": learn_prevent_simple,
            "how_to_prevent_technical": learn_prevent_tech,
            "key_takeaway": takeaway,
        },
    }


_KB: Dict[str, Dict[str, Any]] = {
    "HARDCODED_SECRET": _entry(
        simple=(
            "A password, API key, or secret token appears to be written directly inside the code or "
            "configuration file instead of being loaded safely from environment variables or a secret store."
        ),
        why=(
            "Anyone who can read your source repository, download your app, or inspect build artifacts "
            "can copy that secret and pretend to be your app or access your private services."
        ),
        impact=(
            "Exposed credentials can lead to unauthorized API usage, cloud account takeover, data breaches, "
            "or unexpected billing charges."
        ),
        technical=(
            "Static literal assignment matching credential identifiers or high-entropy key formats "
            "(such as AWS access key IDs, JWT signing secrets, or embedded private keys). Because static "
            "strings remain readable in repositories, APKs (classes.dex/assets), and build artifacts, "
            "secret extraction is trivial via grep or decompilation."
        ),
        remediation=(
            "Remove the hardcoded secret from source/config, load it at runtime from environment variables "
            "or a secrets manager, and rotate/revoke the exposed credential immediately."
        ),
        standards=["CWE-798", "OWASP Top 10 A07:2021", "OWASP Mobile Top 10 M1", "OWASP API2:2023"],
        root_cause="Sensitive credential or private key literal committed directly in source code, config, or client binary.",
        why_unsafe="Source repositories, APKs, and compiled bundles can be inspected or decompiled by attackers or unauthorized users.",
        steps=[
            "Confirm whether the flagged value is a real secret or a harmless test placeholder.",
            "If real, revoke and regenerate the secret/key immediately in the provider console.",
            "Remove the literal secret from code and move it to a server-side environment variable or secret vault (e.g., AWS Secrets Manager, HashiCorp Vault, Android Keystore for device keys).",
            "Add `.env` and key files to `.gitignore` and provide a `.env.example` with placeholder values only.",
            "Re-scan the project in APK Hunter to confirm the hardcoded secret indicator is gone.",
        ],
        examples={
            "python": 'import os\napi_key = os.environ.get("API_KEY")  # Load from environment or secrets manager',
            "javascript": 'const apiKey = process.env.API_KEY; // Never hardcode secrets in source',
            "php": '$apiKey = getenv("API_KEY"); // Load from protected server environment',
            "java": '// Never ship API secrets inside Android client code; proxy calls through your backend.\nString token = sessionManager.fetchShortLivedToken();',
            "config": '# .env.example (placeholders only; never commit real .env)\nAPI_KEY=replace-with-runtime-secret',
        },
        where_hint="Replace the literal assignment at the reported file and line, and audit git history / provider keys.",
        validate=[
            "Verify the secret literal no longer appears in the file or compiled APK strings.",
            "Confirm the application reads the configuration from runtime environment/vault without crashing.",
            "Re-run the same scan mode in APK Hunter to verify the finding resolves.",
        ],
        learn_why_happens_simple=(
            "Developers often paste an API key or password directly into code during quick testing and "
            "forget to move it out before committing or building the app."
        ),
        learn_why_happens_tech=(
            "Absence of secret injection pipelines (env vars, KMS, Keystore) or pre-commit secret scanning "
            "causes static credentials to persist in source trees and client distributions."
        ),
        learn_prevent_simple="Always keep secrets out of code; use environment variables on servers and never embed private keys in mobile apps.",
        learn_prevent_tech="Enforce secret management (KMS/Vault), short-lived tokens, `.gitignore` hygiene, and CI secret-scanning hooks.",
        takeaway="Code and mobile apps are readable by outsiders — treat any literal secret placed in code as public.",
    ),
    "SQL_INJECTION": _entry(
        simple=(
            "A database query appears to be built by gluing text or user input directly into a SQL or "
            "NoSQL command instead of using safe placeholders."
        ),
        why=(
            "If an attacker enters special characters (like quotes or query operators), they can trick "
            "your database into returning private data, bypassing login, or modifying records."
        ),
        impact=(
            "Attackers may read sensitive tables, tamper with or delete database records, or bypass "
            "authentication controls."
        ),
        technical=(
            "Dynamic string concatenation, f-strings, `.format()`, or raw superglobal interpolation inside "
            "database execution APIs allows untrusted input to alter the query AST rather than remaining "
            "bound as data."
        ),
        remediation="Use parameterized queries / prepared statements with bound parameters, and validate filter schemas for NoSQL.",
        standards=["CWE-89", "CWE-943", "OWASP Top 10 A03:2021", "OWASP API8:2023"],
        root_cause="User-controlled or dynamic values are concatenated directly into a query string instead of parameter binding.",
        why_unsafe="The database engine cannot tell where SQL syntax ends and user data begins.",
        steps=[
            "Identify every dynamic variable interpolated into the SQL/NoSQL query at the flagged line.",
            "Replace string concatenation / f-strings / `.format()` with parameterized placeholders (`?`, `%s` tuple args, or ORM `.filter()`).",
            "For NoSQL filters, extract and validate explicit primitive fields (e.g., `str(req.body.email)`) instead of passing raw request objects.",
            "Add a unit test sending `' OR '1'='1` or `{\"$ne\": null}` to confirm it is treated strictly as literal data.",
        ],
        examples={
            "python": 'cursor.execute("SELECT id, name FROM users WHERE email = %s", (user_email,))',
            "javascript": 'const rows = await db.query("SELECT id, name FROM users WHERE email = $1", [userEmail]);',
            "php": '$stmt = $pdo->prepare("SELECT id, name FROM users WHERE email = :email");\n$stmt->execute(["email" => $userEmail]);',
            "java": 'PreparedStatement ps = conn.prepareStatement("SELECT id FROM users WHERE email = ?");\nps.setString(1, userEmail);',
        },
        where_hint="Update the database query call at the reported file and line number.",
        validate=[
            "Inspect the query call to ensure all external values are passed as bound parameters, never string-formatted.",
            "Run automated tests with quote/operator payloads and re-scan the project in APK Hunter.",
        ],
        learn_why_happens_simple="Building SQL queries with `+` or f-strings feels intuitive, just like formatting a normal message.",
        learn_why_happens_tech="Mixing control plane (SQL syntax) and data plane (user parameters) in a single string enables parser injection.",
        learn_prevent_simple="Always use `?` or `%s` query placeholders (prepared statements) — never join user input into SQL strings.",
        learn_prevent_tech="Standardize on parameterized DB drivers, typed ORM query builders, and strict input schema validation.",
        takeaway="Never build database queries with string concatenation; let the database driver bind values safely.",
    ),
    "COMMAND_INJECTION": _entry(
        simple=(
            "The code runs a system command or evaluates dynamic code using a shell or `eval()`, which can "
            "be dangerous if any user input reaches it."
        ),
        why=(
            "If an attacker can influence what gets passed to the command or `eval()`, they could run "
            "arbitrary commands on your server or inside your app."
        ),
        impact="Remote code execution (RCE), full server/container compromise, or unauthorized file/data access.",
        technical=(
            "Invocations of `os.system`, `subprocess(..., shell=True)`, `child_process.exec`, PHP `exec/system`, "
            "`Runtime.exec`, or `eval()` with dynamic input pass strings to an interpreter or OS shell."
        ),
        remediation="Avoid shell execution and `eval()`. Use native library APIs, or pass fixed argument lists with `shell=False` and strict allowlist validation.",
        standards=["CWE-78", "CWE-94", "OWASP Top 10 A03:2021"],
        root_cause="Invocation of OS shell interpreter or dynamic code evaluation (`eval`) with potentially untrusted input.",
        why_unsafe="Shell metacharacters (`;`, `&&`, `|`, `$()`) or code fragments can execute arbitrary commands.",
        steps=[
            "Check if a built-in language/standard-library function can perform the task without spawning a shell.",
            "If an external binary is required, switch from `shell=True` / `exec()` to an argument array (`subprocess.run([...], shell=False)` or `execFile([...])`).",
            "Validate any variable arguments against a strict allowlist (e.g., allowed filenames or alphanumeric IDs).",
            "Replace `eval()` with safe data parsers like `json.loads()` / `JSON.parse()` / `ast.literal_eval()`.",
        ],
        examples={
            "python": 'import subprocess\nsubprocess.run(["convert", safe_filename, "out.png"], shell=False, check=True)',
            "javascript": 'const { execFile } = require("child_process");\nexecFile("convert", [safeFilename, "out.png"], (err) => { /* ... */ });',
            "php": '$allowed = ["status", "version"];\nif (in_array($action, $allowed, true)) { /* run safe mapped handler */ }',
            "java": 'new ProcessBuilder("tool", safeArg).start(); // Fixed argument list, no shell',
        },
        where_hint="Replace the command execution or `eval()` call at the reported file and line.",
        validate=[
            "Verify `shell=False` (or `execFile`) is used with a list of arguments and no shell string concatenation.",
            "Test with input containing `; id` or `$(whoami)` to confirm it is rejected or treated literally.",
        ],
        learn_why_happens_simple="Developers use shell commands or `eval()` as shortcuts instead of safe native APIs.",
        learn_why_happens_tech="Spawning `/bin/sh` or `cmd.exe` interprets untrusted input as shell grammar rather than literal arguments.",
        learn_prevent_simple="Never run commands through a shell string or `eval()`; pass argument arrays or use built-in libraries.",
        learn_prevent_tech="Disable `shell=True`, ban `eval()` via lint rules, and enforce strict allowlists for external process args.",
        takeaway="Never pass user-influenced strings to a shell or `eval()` — use argument arrays or native APIs.",
    ),
    "INSECURE_HTTP": _entry(
        simple=(
            "The app or backend uses an unencrypted `http://` link or disables SSL/TLS certificate verification."
        ),
        why=(
            "Data sent over plain HTTP (or HTTPS with certificate checks turned off) can be read or altered "
            "by anyone on the same Wi-Fi network or internet path."
        ),
        impact="Man-in-the-middle (MitM) interception of passwords, tokens, API responses, or tampered downloads.",
        technical=(
            "Cleartext HTTP transport, `android:usesCleartextTraffic=\"true\"`, or TLS verification bypass "
            "(`verify=False`, `rejectUnauthorized: false`) disables confidentiality, integrity, and server authentication."
        ),
        remediation="Use `https://`, set `android:usesCleartextTraffic=\"false\"`, and keep TLS certificate verification enabled.",
        standards=["CWE-319", "CWE-295", "OWASP Mobile Top 10 M5", "OWASP Top 10 A02:2021"],
        root_cause="Cleartext HTTP endpoint, manifest cleartext opt-in, or disabled TLS certificate validation.",
        why_unsafe="Unencrypted or unverified connections allow passive eavesdropping and active MitM tampering.",
        steps=[
            "Confirm whether the URL is an XML schema namespace or local dev URL (`localhost`) vs a real network endpoint.",
            "Upgrade network URLs from `http://` to `https://`.",
            "In `AndroidManifest.xml`, set `android:usesCleartextTraffic=\"false\"` (or remove `true`).",
            "Remove `verify=False`, `rejectUnauthorized: false`, or permissive `TrustManager` overrides.",
        ],
        examples={
            "python": 'import requests\nresp = requests.get("https://api.example.com/v1/data", timeout=10, verify=True)',
            "javascript": 'const res = await fetch("https://api.example.com/v1/data"); // Default TLS verification enabled',
            "xml": '<application android:usesCleartextTraffic="false" ...>',
        },
        where_hint="Update the URL, HTTP client option, or `<application>` manifest attribute at the reported location.",
        validate=[
            "Confirm all production endpoints use `https://` and TLS verification is enabled.",
            "Re-scan the APK or source project to confirm cleartext/TLS findings clear.",
        ],
        learn_why_happens_simple="Developers sometimes disable TLS verification or use `http://` during local testing and leave it in production.",
        learn_why_happens_tech="Self-signed test certs or legacy endpoints tempt teams to bypass X.509 validation globally.",
        learn_prevent_simple="Always use HTTPS and never turn off certificate verification in production code.",
        learn_prevent_tech="Use trusted test CAs locally instead of `verify=False`, and enforce HTTPS via Network Security Config and HSTS.",
        takeaway="HTTPS without certificate verification is no better than HTTP — keep both encryption and verification on.",
    ),
    "WEAK_CRYPTO": _entry(
        simple=(
            "The code uses an outdated encryption method, weak hash (like MD5/SHA-1/DES/RC4/ECB), or a "
            "predictable random number generator."
        ),
        why=(
            "Old algorithms can be broken quickly by modern computers, and predictable random values let "
            "attackers guess session tokens or password reset codes."
        ),
        impact="Cracked password hashes, forged integrity checks, leaked plaintext patterns (ECB), or predictable tokens.",
        technical=(
            "Deprecated primitives (MD5, SHA-1, DES, RC4), non-semantic cipher modes (AES-ECB), hardcoded keys/IVs, "
            "or non-CSPRNG generators (`random.random`, `Math.random`, `java.util.Random`) weaken cryptographic guarantees."
        ),
        remediation="Use AES-256-GCM with random IVs, SHA-256+ for digests, Argon2/bcrypt for passwords, and CSPRNGs (`secrets`, `SecureRandom`, `crypto.randomBytes`).",
        standards=["CWE-327", "CWE-328", "CWE-330", "OWASP Mobile Top 10 M10", "OWASP Top 10 A02:2021"],
        root_cause="Use of broken cryptographic primitives, ECB mode, static IV/keys, or non-cryptographic PRNG.",
        why_unsafe="Modern attackers can compute MD5/SHA-1 collisions, crack DES, see ECB patterns, or predict PRNG outputs.",
        steps=[
            "Determine what the crypto or random call is protecting (passwords, data encryption, integrity, or non-security cache key).",
            "For passwords, migrate to `bcrypt`, `scrypt`, or `Argon2`. For general hashing, use `SHA-256`.",
            "For encryption, replace DES/RC4/ECB with `AES-GCM` using a fresh random nonce/IV per message.",
            "For security tokens/OTPs, replace `random`/`Math.random` with `secrets`, `crypto.randomBytes`, or `SecureRandom`.",
        ],
        examples={
            "python": 'import hashlib, secrets\ndigest = hashlib.sha256(data).hexdigest()\ntoken = secrets.token_urlsafe(32)',
            "javascript": 'const crypto = require("crypto");\nconst token = crypto.randomBytes(32).toString("hex");',
            "java": 'SecureRandom rng = new SecureRandom();\nCipher cipher = Cipher.getInstance("AES/GCM/NoPadding");',
        },
        where_hint="Replace the weak algorithm or PRNG call at the reported file/line (or DEX class).",
        validate=[
            "Verify the new primitive matches the use case (Argon2/bcrypt for passwords, AES-GCM for encryption, CSPRNG for tokens).",
            "Re-scan to confirm the weak-crypto indicator is resolved.",
        ],
        learn_why_happens_simple="Older tutorials and default library examples still show MD5, ECB, or `Math.random()`.",
        learn_why_happens_tech="Copy-pasted legacy snippets and default cipher modes (Java `Cipher.getInstance(\"AES\")` defaults to ECB on some providers) introduce weak crypto.",
        learn_prevent_simple="Use modern recommended defaults: SHA-256, AES-GCM, bcrypt/Argon2, and `secrets`/`SecureRandom`.",
        learn_prevent_tech="Standardize vetted crypto wrappers and ban broken primitives via static analysis.",
        takeaway="Never invent crypto or reuse outdated algorithms — pick modern authenticated encryption and CSPRNGs.",
    ),
    "DEBUG_MODE": _entry(
        simple="Debug mode is turned on, which can reveal detailed error messages or let outsiders attach debugging tools.",
        why=(
            "Debug mode helps during development, but in production it can expose stack traces, internal "
            "file paths, environment variables, or allow memory inspection."
        ),
        impact="Information disclosure of internal architecture/secrets, or debugger attachment on mobile devices.",
        technical=(
            "`android:debuggable=\"true\"` in AndroidManifest.xml or `DEBUG = True` in backend settings "
            "enables verbose error traces, interactive debuggers, or JDWP inspection."
        ),
        remediation="Set `DEBUG = False` in production configs and remove `android:debuggable=\"true\"` from release manifests.",
        standards=["CWE-489", "CWE-215", "OWASP Top 10 A05:2021", "OWASP Mobile Top 10 M8"],
        root_cause="Development debug flag left enabled in application or manifest configuration.",
        why_unsafe="Exposes internal stack traces, secrets, or JDWP debugging interfaces in release builds.",
        steps=[
            "For backend configs, load `DEBUG` from environment with a safe `False` default (`os.environ.get('APP_DEBUG', 'false').lower() == 'true'`).",
            "For Android apps, remove `android:debuggable=\"true\"` from `AndroidManifest.xml` so Gradle manages it per build type (`release` = false).",
            "Rebuild or re-package and re-scan in APK Hunter.",
        ],
        examples={
            "python": 'import os\nDEBUG = os.environ.get("APP_DEBUG", "false").lower() == "true"',
            "xml": '<application android:debuggable="false" ...>',
        },
        where_hint="Update `AndroidManifest.xml` `<application>` or the backend settings file at the reported line.",
        validate=[
            "Verify release build config/manifest has debug mode disabled.",
            "Trigger a handled error in staging to ensure stack traces are not returned to clients.",
        ],
        learn_why_happens_simple="Developers turn debug mode on to troubleshoot bugs and forget to turn it off before shipping.",
        learn_why_happens_tech="Shared config files without environment-specific defaults leak dev settings into production.",
        learn_prevent_simple="Always default `DEBUG` to `False` and let release build tools keep debuggable off.",
        learn_prevent_tech="Use separate environment config and CI release-gate checks for debug flags.",
        takeaway="Debugging belongs in local development only — production builds must default to non-debug mode.",
    ),
    "JWT_AUTH": _entry(
        simple="Login tokens (JWTs) or user authentication/passwords are handled unsafely (e.g., skipping signature checks or storing plain passwords).",
        why=(
            "If the server doesn't verify a token's signature, anyone can edit their token to say they "
            "are an admin. If passwords aren't hashed, a database leak exposes everyone's password."
        ),
        impact="Complete authentication bypass, account takeover, or mass user credential compromise.",
        technical=(
            "Disabling JWT signature verification (`verify_signature=False`, `alg=none`), hardcoded JWT secrets, "
            "unprotected cookies (`Secure=False`/`HttpOnly=False`), default admin passwords, or plaintext password storage."
        ),
        remediation="Enforce strict JWT signature and algorithm verification, hash passwords with Argon2/bcrypt, and set Secure/HttpOnly/SameSite on cookies.",
        standards=["CWE-347", "CWE-287", "CWE-256", "OWASP API2:2023", "OWASP Top 10 A07:2021"],
        root_cause="Disabled token signature checks, weak/default credentials, missing cookie flags, or unhashed passwords.",
        why_unsafe="Allows attackers to forge identity claims, hijack sessions, or recover user passwords in plaintext.",
        steps=[
            "Remove `verify=False`, `verify_signature=False`, and `'none'` from JWT decode calls.",
            "Explicitly pin allowed asymmetric/strong algorithms (e.g., `algorithms=[\"RS256\"]` or `[\"HS256\"]` with strong vault secret).",
            "Ensure passwords are hashed using `bcrypt` / `Argon2` before DB storage and cookies set `Secure=True, HttpOnly=True, SameSite='Lax'`.",
        ],
        examples={
            "python": 'payload = jwt.decode(token, public_key, algorithms=["RS256"], options={"require": ["exp", "sub"]})',
            "javascript": 'const payload = jwt.verify(token, publicKey, { algorithms: ["RS256"] });',
        },
        where_hint="Fix the JWT/auth/cookie/password handling at the reported file and line.",
        validate=[
            "Test that a tampered JWT or `alg: none` token is rejected with 401 Unauthorized.",
            "Re-scan backend files to confirm the finding clears.",
        ],
        learn_why_happens_simple="Developers sometimes disable signature checks while debugging token payloads and leave it in.",
        learn_why_happens_tech="Permissive JWT library options and missing secure defaults allow signature/algorithm confusion attacks.",
        learn_prevent_simple="Always verify token signatures, hash every password, and protect session cookies.",
        learn_prevent_tech="Enforce explicit JWT algorithm allowlists, Argon2id/bcrypt password hashing, and secure cookie middleware.",
        takeaway="Never trust an unverified token or store a readable password.",
    ),
    "CORS_CSRF_HEADERS": _entry(
        simple="Web security settings (like CORS, CSRF protection, or security headers) are too open or turned off.",
        why=(
            "Overly permissive CORS (`*`) or disabled CSRF allows malicious websites to send requests or "
            "read data using a logged-in user's browser session."
        ),
        impact="Cross-site request forgery, unauthorized API data access from third-party origins, clickjacking, or XSS exposure.",
        technical=(
            "Wildcard `Access-Control-Allow-Origin: *`, disabled CSRF middleware (`@csrf_exempt`), or disabled "
            "headers (`X-Frame-Options`, `nosniff`, unsafe CSP) weaken browser same-origin defenses."
        ),
        remediation="Allowlist specific trusted origins for CORS, keep CSRF protection enabled for cookie-auth routes, and enforce strict security headers.",
        standards=["CWE-942", "CWE-352", "OWASP Top 10 A05:2021", "OWASP API8:2023"],
        root_cause="Wildcard origin policy or explicitly disabled CSRF/header protections.",
        why_unsafe="Browsers rely on CORS, CSRF tokens, and security headers to isolate your app from untrusted sites.",
        steps=[
            "Replace wildcard `*` CORS origin with an explicit list of trusted frontend domains.",
            "Re-enable CSRF protection for state-changing endpoints that rely on browser cookies.",
            "Configure `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and a restrictive CSP.",
        ],
        examples={
            "python": 'CORS_ALLOWED_ORIGINS = ["https://app.example.com"]\nCSRF_COOKIE_SECURE = True',
            "javascript": 'app.use(cors({ origin: ["https://app.example.com"], credentials: true }));',
        },
        where_hint="Update the CORS/CSRF/header configuration at the reported file and line.",
        validate=[
            "Send a preflight request from an untrusted `Origin: https://evil.example` and verify it is not echoed/allowed.",
            "Re-scan backend files to confirm the policy finding resolves.",
        ],
        learn_why_happens_simple="Developers use `*` or turn off CSRF to quickly fix a browser error during local development.",
        learn_why_happens_tech="Broad CORS/CSRF bypasses persist when local dev workarounds are committed to shared server config.",
        learn_prevent_simple="Only allow your exact trusted website domains in CORS and keep CSRF protection enabled.",
        learn_prevent_tech="Configure environment-aware origin allowlists and automated header verification in integration tests.",
        takeaway="Never fix a CORS or CSRF error in production by turning off security for everyone.",
    ),
    "PATH_TRAVERSAL_XXE_DESER": _entry(
        simple="The code opens files, parses XML, or reconstructs serialized objects using untrusted input without safety checks.",
        why=(
            "Attackers can use `../` in filenames to read secret server files, abuse XML features to read "
            "internal data, or craft serialized payloads that execute code."
        ),
        impact="Arbitrary file read (such as `.env` or `/etc/passwd`), SSRF, or remote code execution.",
        technical=(
            "Unvalidated user paths passed to file I/O (`open`, `readFile`, PHP `include`), unsafe deserializers "
            "(`pickle.loads`, `yaml.load`, PHP `unserialize`, `ObjectInputStream`), or XML parsers without DTD/entity restrictions."
        ),
        remediation="Canonicalize paths and enforce base-directory containment, use JSON/`yaml.safe_load`, and disable XML external entities (`defusedxml`).",
        standards=["CWE-22", "CWE-502", "CWE-611", "OWASP Top 10 A01:2021", "OWASP Top 10 A08:2021"],
        root_cause="Untrusted input reaches file path resolution, unsafe object deserialization, or permissive XML parser.",
        why_unsafe="Allows escaping intended directories (`../`), executing gadget chains during deserialization, or expanding external XML entities.",
        steps=[
            "For file paths: resolve with `Path.resolve()` and verify `target.is_relative_to(base_dir)` (or allowlist filenames).",
            "For deserialization: replace `pickle.loads`/`yaml.load`/`unserialize` with `json.loads` or `yaml.safe_load`.",
            "For XML: use `defusedxml` in Python or disable DOCTYPE/external entities in Java/PHP/JS parsers.",
        ],
        examples={
            "python": 'from pathlib import Path\nbase = Path("/srv/uploads").resolve()\ntarget = (base / filename).resolve()\nif not target.is_relative_to(base): raise ValueError("Invalid path")',
            "javascript": 'const safePath = path.resolve(BASE_DIR, path.basename(userFile));',
        },
        where_hint="Add canonicalization/safe parsing at the reported file and line.",
        validate=[
            "Test with `../../etc/passwd` or untrusted XML/YAML payloads to verify rejection.",
            "Re-scan in APK Hunter to verify the finding resolves.",
        ],
        learn_why_happens_simple="Trusting filenames or serialized blobs from users lets them reach parts of the system you didn't intend.",
        learn_why_happens_tech="Lack of canonical path containment and use of code-capable serialization/XML parsers exposes server internals.",
        learn_prevent_simple="Use IDs or allowlists instead of user file paths, use JSON instead of pickle/unserialize, and disable XML external entities.",
        learn_prevent_tech="Enforce `Path.resolve()` containment checks, safe-only parsers (`yaml.safe_load`, `defusedxml`), and strict input schemas.",
        takeaway="Never pass raw user filenames, raw XML, or untrusted serialized objects directly to system parsers.",
    ),
    "ANDROID_MANIFEST_COMPONENT": _entry(
        simple=(
            "An Android app screen, service, receiver, or data provider is marked `exported` without a "
            "permission check, or app backup is enabled."
        ),
        why=(
            "Other apps installed on the user's phone could launch that screen, trigger background actions, "
            "read shared data, or extract app data via backups."
        ),
        impact="Unauthorized component invocation, data leakage between apps, or ADB/cloud backup extraction.",
        technical=(
            "Components with `android:exported=\"true\"` (or implicit intent-filters) and no `android:permission` "
            "expose IPC entry points to any third-party app. `android:allowBackup=\"true\"` permits backup extraction."
        ),
        remediation="Set `android:exported=\"false\"` for internal components, add signature/custom `android:permission` if external access is needed, and disable/restrict backups.",
        standards=["CWE-926", "CWE-921", "OWASP Mobile Top 10 M8", "OWASP Mobile Top 10 M9"],
        root_cause="Overly permissive AndroidManifest.xml component export or backup attributes.",
        why_unsafe="Android's Binder/Intent IPC allows any local app to invoke exported components unless restricted.",
        steps=[
            "Review each flagged component in `AndroidManifest.xml`.",
            "If only your own app uses it, set `android:exported=\"false\"`.",
            "If external apps must invoke it (like a launcher activity or deep link), keep it exported but validate all incoming `Intent` extras and enforce permissions where appropriate.",
            "Set `android:allowBackup=\"false\"` (or define `android:dataExtractionRules` / `fullBackupContent` exclusions).",
        ],
        examples={
            "xml": '<activity android:name=".InternalSettingsActivity" android:exported="false" />\n<application android:allowBackup="false" ...>',
        },
        where_hint="Edit `AndroidManifest.xml` for the named component or `<application>` element.",
        validate=[
            "Inspect the merged manifest after building the release APK.",
            "Re-scan the rebuilt APK in APK Hunter to confirm only intentional launcher/public components remain exported.",
        ],
        learn_why_happens_simple="Developers forget that Android components with intent filters or `exported=true` are reachable by other apps.",
        learn_why_happens_tech="Missing `android:exported=\"false\"` or Binder caller permission checks exposes IPC attack surface.",
        learn_prevent_simple="Mark internal Android activities, services, receivers, and providers `exported=\"false\"` by default.",
        learn_prevent_tech="Enforce `android:exported` explicitly (required on Android 12+) and validate/sanitize all Intent inputs.",
        takeaway="Every exported Android component is a public doorway on the device — lock doors that other apps shouldn't open.",
    ),
    "ANDROID_PERMISSION": _entry(
        simple="The Android app requests a sensitive device permission (such as SMS, Location, Camera, Contacts, or Storage).",
        why=(
            "Requesting extra permissions increases privacy risk and user distrust, and expands what an "
            "attacker could access if the app is ever compromised."
        ),
        impact="Excessive access to private user data or device capabilities if abused or leaked.",
        technical=(
            "Dangerous or special `<uses-permission>` declaration in AndroidManifest.xml. While legitimate "
            "features may need it, unnecessary permissions violate least privilege."
        ),
        remediation="Remove unused permissions from AndroidManifest.xml and request required runtime permissions only in context with clear user rationale.",
        standards=["CWE-250", "OWASP Mobile Top 10 M6"],
        root_cause="Sensitive `<uses-permission>` declared in manifest (possibly unused or inherited from a library).",
        why_unsafe="Violates principle of least privilege and expands privacy exposure.",
        steps=[
            "Verify whether your app features actually require this permission.",
            "Check merged manifest if a third-party SDK added it unexpectedly (use `tools:node=\"remove\"` if unused).",
            "For required dangerous permissions, request them at runtime only when the user triggers the feature.",
        ],
        examples={
            "xml": '<!-- Remove unused SDK-injected permissions in AndroidManifest.xml -->\n<uses-permission android:name="android.permission.READ_SMS" tools:node="remove" />',
        },
        where_hint="Review `<uses-permission>` entries in `AndroidManifest.xml`.",
        validate=[
            "Confirm only permissions strictly needed by app features appear in the built APK manifest.",
            "Re-scan the APK to verify unneeded permissions are removed.",
        ],
        learn_why_happens_simple="Permissions are often copied from tutorials or silently added by third-party libraries.",
        learn_why_happens_tech="Manifest merging and broad initial permission lists introduce unnecessary dangerous capabilities.",
        learn_prevent_simple="Only ask for permissions your app genuinely needs to work.",
        learn_prevent_tech="Audit merged manifests in CI and apply least-privilege runtime permission checks.",
        takeaway="Least privilege protects user privacy and shrinks the blast radius of any bug.",
    ),
    "ANDROID_WEBVIEW_STORAGE_DYNAMIC": _entry(
        simple=(
            "The APK uses WebView settings, local storage APIs, reflection, dynamic code loading, or "
            "native/runtime execution patterns that can be risky if misused."
        ),
        why=(
            "Misconfigured WebViews can allow untrusted web pages to run code in your app, and storing "
            "sensitive data in unencrypted files/SharedPreferences makes it readable on rooted devices or backups."
        ),
        impact="WebView XSS/bridge abuse, local data exposure, or loading untrusted code dynamically.",
        technical=(
            "DEX bytecode references to WebView (`setJavaScriptEnabled`, `addJavascriptInterface`, file access), "
            "`SharedPreferences`/`SQLite`/external storage, `DexClassLoader`, or reflection APIs. Static DEX "
            "presence indicates an area to review rather than confirmed exploitability."
        ),
        remediation="Disable WebView JS/file access unless required, use EncryptedSharedPreferences/Keystore for secrets, and avoid dynamic DEX loading from untrusted paths.",
        standards=["CWE-749", "CWE-922", "CWE-470", "OWASP Mobile Top 10 M4", "OWASP Mobile Top 10 M9"],
        root_cause="Potentially risky Android WebView, local storage, or dynamic loading API detected in DEX bytecode.",
        why_unsafe="If combined with untrusted URLs or unencrypted sensitive data, attackers can compromise app data or execution.",
        steps=[
            "Locate the corresponding Java/Kotlin class in your Android source code.",
            "For WebView: keep `setAllowFileAccess(false)` and `setAllowUniversalAccessFromFileURLs(false)`, allowlist HTTPS origins, and avoid `addJavascriptInterface` on untrusted pages.",
            "For storage: store tokens/secrets in `EncryptedSharedPreferences` backed by Android Keystore, never on external storage.",
            "Re-build the APK and run Standard/Deep Scan to verify.",
        ],
        examples={
            "java": 'WebSettings ws = webView.getSettings();\nws.setJavaScriptEnabled(false);\nws.setAllowFileAccess(false);\nws.setAllowFileAccessFromFileURLs(false);',
        },
        where_hint="Inspect the Android source file implementing the flagged WebView, storage, or loader class.",
        validate=[
            "Verify untrusted URLs cannot access local files or JS bridges.",
            "Verify no unencrypted secrets are written to SharedPreferences or external storage.",
        ],
        learn_why_happens_simple="Default Android storage and WebView tutorials prioritize convenience over encryption and isolation.",
        learn_why_happens_tech="Permissive WebView settings and plaintext local storage APIs lack secure-by-default boundaries.",
        learn_prevent_simple="Restrict WebViews to trusted HTTPS pages and encrypt any sensitive data stored on the phone.",
        learn_prevent_tech="Use `WebViewAssetLoader`, `EncryptedSharedPreferences`, Android Keystore, and avoid dynamic DEX loading.",
        takeaway="Mobile devices can be lost or inspected — protect local storage and isolate WebViews from untrusted content.",
    ),
    "RATE_INFRA_LOGIC": _entry(
        simple=(
            "A server, container, web route, or error handler has a security gap (such as missing login "
            "rate limiting, running Docker as root, directory listing, or swallowing errors silently)."
        ),
        why=(
            "Attackers use automated bots to guess passwords if login isn't rate-limited, and running "
            "containers as root or hiding errors makes breaches easier and harder to detect."
        ),
        impact="Brute-force account compromise, server/container privilege escalation, directory exposure, or blind spots in security monitoring.",
        technical=(
            "Infrastructure or operational pattern: unprotected auth route without rate limiter, Dockerfile "
            "running as root / secret in `ARG`, Nginx/Apache `autoindex on`, or empty `except`/`catch` blocks."
        ),
        remediation="Add rate limiting to auth routes, run containers as non-root `USER`, disable directory indexing, and log specific exceptions.",
        standards=["CWE-307", "CWE-250", "CWE-390", "OWASP API4:2023", "OWASP Top 10 A05:2021"],
        root_cause="Missing operational defense-in-depth (rate limit, non-root user, error logging, or web server hardening).",
        why_unsafe="Increases brute-force success rate, container breakout impact, or silent failure of security checks.",
        steps=[
            "For auth routes: wrap login/token endpoints with rate-limiting middleware.",
            "For Dockerfiles: create and switch to a non-root `USER` and never pass secrets via `ARG`.",
            "For Nginx/Apache: turn directory listing off (`autoindex off`) and block `.env` access.",
            "For exception handlers: catch specific exceptions and log failures cleanly.",
        ],
        examples={
            "python": '@app.post("/login")\n@limiter.limit("5 per minute")\ndef login(): ...',
            "config": "# Dockerfile\nRUN adduser --disabled-password appuser\nUSER appuser",
        },
        where_hint="Update the route handler, web server config, Dockerfile, or error handler at the reported location.",
        validate=[
            "Verify repeated login attempts trigger HTTP 429 Too Many Requests.",
            "Verify container runs as non-root (`id` inside container) and re-scan the project.",
        ],
        learn_why_happens_simple="Operational safeguards like rate limits and non-root users are easy to skip when building features quickly.",
        learn_why_happens_tech="Lack of production hardening templates leaves auth routes, containers, and error handling permissive.",
        learn_prevent_simple="Add rate limiting to logins, run servers with minimal privileges, and never hide errors silently.",
        learn_prevent_tech="Adopt hardened base Dockerfiles, API gateway/middleware rate limiters, and structured exception logging.",
        takeaway="Defense-in-depth protects your app even when an attacker probes at scale or triggers edge cases.",
    ),
    "ACCESS_CONTROL_SSRF": _entry(
        simple="An API endpoint, authorization guard, or server-side HTTP call may expose restricted data or actions.",
        why="Missing authentication/role checks or unvalidated outbound URLs let attackers access other users' data or probe internal services.",
        impact="Unauthorized data access (IDOR/BOLA), privilege escalation, or Server-Side Request Forgery (SSRF).",
        technical="Static indicator for missing auth/role decorators, mass assignment, unvalidated outbound HTTP target URLs, or open redirects.",
        remediation="Enforce server-side authentication and object-level authorization checks, validate DTO fields, and allowlist outbound URLs.",
        standards=["CWE-284", "CWE-639", "CWE-918", "OWASP API1:2023", "OWASP API5:2023", "OWASP Top 10 A01:2021"],
        root_cause="Missing server-side access control enforcement or unvalidated URL/payload binding.",
        why_unsafe="Client-supplied IDs, roles, or URLs cannot be trusted without explicit server-side authorization and validation.",
        steps=[
            "Require authentication and explicit role/ownership checks on every non-public endpoint.",
            "Replace raw request body unpacking with explicit allowlisted DTO schemas.",
            "Validate outbound request URLs against a strict host/IP allowlist (block private/metadata IPs).",
            "Re-run APK Hunter to confirm the indicator is resolved.",
        ],
        examples={
            "python": '@app.get("/orders/{order_id}")\n@login_required\ndef get_order(order_id: int):\n    return db.query(Order).filter_by(id=order_id, user_id=current_user.id).first_or_404()',
            "javascript": 'router.post("/users", validateSchema(UserCreateDTO), async (req, res) => { /* allowlisted fields only */ });',
        },
        where_hint="Update the endpoint handler, middleware, or HTTP client call at the reported line.",
        validate=[
            "Add an automated test verifying unauthenticated or cross-user requests return HTTP 401/403.",
            "Re-scan the project with APK Hunter.",
        ],
        learn_why_happens_simple="Developers often assume users will only click valid UI links or forget checks on new API endpoints.",
        learn_why_happens_tech="Lack of centralized authorization middleware and schema validation leads to BOLA/IDOR, mass assignment, and SSRF.",
        learn_prevent_simple="Always check who is making a request and whether they own the resource, and never let users pick arbitrary server URLs.",
        learn_prevent_tech="Use deny-by-default auth middleware, explicit DTOs, and hardened egress HTTP clients.",
        takeaway="Every API endpoint must independently verify authentication, authorization, and input boundaries.",
    ),
    "DEPENDENCY_SUPPLY_CHAIN": _entry(
        simple="A project dependency, lockfile, or CI/CD pipeline configuration references a vulnerable or unpinned component.",
        why="Applications inherit security flaws from third-party libraries and build pipelines.",
        impact="Known CVEs, dependency confusion, or malicious code execution via compromised packages or CI actions.",
        technical="Offline advisory match (`SBOM-CVE`) or unpinned/mutable package/action/container reference in manifest or CI workflow.",
        remediation="Upgrade vulnerable dependencies to patched versions, pin exact versions/SHA digests, and verify lockfiles.",
        standards=["CWE-1104", "CWE-829", "OWASP Top 10 A06:2021", "OWASP Top 10 A08:2021"],
        root_cause="Outdated third-party package or mutable dependency/CI action reference.",
        why_unsafe="Unpatched CVEs and unpinned tags (`latest`, `main`, `*`) expose builds to known exploits and supply-chain tampering.",
        steps=[
            "Check the affected manifest or workflow file and package version.",
            "Upgrade the library to a patched release and regenerate lockfiles.",
            "Pin GitHub Actions and Docker images by immutable commit SHA or digest.",
            "Re-run APK Hunter (and SBOM & Dependencies) to verify.",
        ],
        examples={
            "config": "# Pin dependencies & CI actions\nrequests==2.32.3\n# uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683",
        },
        where_hint="Update the dependency version in your manifest/lockfile or pin the CI/CD workflow reference.",
        validate=[
            "Confirm the upgraded version is recorded in the lockfile and passes your test suite.",
            "Re-run APK Hunter to verify the advisory is cleared.",
        ],
        learn_why_happens_simple="Third-party libraries and CI templates age over time and new vulnerabilities are discovered in them.",
        learn_why_happens_tech="Transitive and direct dependencies require continuous SBOM tracking and immutable pinning.",
        learn_prevent_simple="Keep dependencies updated, use lockfiles, and pin CI actions to exact commits.",
        learn_prevent_tech="Maintain CycloneDX/SPDX SBOMs, run offline advisory checks, and enforce SHA pinning in CI.",
        takeaway="Your application's security depends on every library and pipeline step you ship with.",
    ),
    "GENERAL": _entry(
        simple="APK Hunter detected a code or configuration pattern that may introduce a security weakness.",
        why="Left unreviewed, insecure patterns can expose data, weaken defenses, or open unintended attack paths.",
        impact="Actual impact depends on how this code or configuration is reachable in your application.",
        technical="Static pattern or structural check matched an indicator requiring developer review in surrounding context.",
        remediation="Review the flagged file and evidence, apply secure coding practices, and re-scan to verify.",
        standards=["OWASP Top 10", "CWE"],
        root_cause="Potentially unsafe static code or configuration pattern detected.",
        why_unsafe="Pattern matches a known class of application security weaknesses.",
        steps=[
            "Inspect the affected file and line number in your editor.",
            "Check whether untrusted user input or sensitive data interacts with this code.",
            "Apply the recommended fix manually and add a test if applicable.",
            "Re-run the same scan mode in APK Hunter to verify.",
        ],
        examples={
            "python": "# Review context, validate untrusted inputs, enforce least privilege, and avoid hardcoded secrets.",
        },
        where_hint="Inspect the reported file path and line number.",
        validate=[
            "Verify the unsafe pattern is removed or safely mitigated.",
            "Re-run APK Hunter with the same or deeper scan mode.",
        ],
        learn_why_happens_simple="Security issues often come from trusting external input or leaving unsafe defaults enabled.",
        learn_why_happens_tech="Static rule indicators highlight common antipatterns across input handling, auth, crypto, and config.",
        learn_prevent_simple="Follow least privilege, validate inputs, keep secrets out of code, and test changes.",
        learn_prevent_tech="Use static analysis in CI, secure framework defaults, and peer security review.",
        takeaway="Understand why a pattern is flagged before fixing it so the root cause does not return.",
    ),
}


def _resolve_kb_key(finding: Dict[str, Any]) -> str:
    rid = str(finding.get("rule_id") or "").strip().upper()
    title = str(finding.get("title") or "").strip().lower()
    desc = str(finding.get("description") or "").strip().lower()
    blob = f"{rid.lower()} {title} {desc}"

    # Direct rule_id prefix / id mapping
    if rid.startswith(("SECRET", "BENV", "BJWT003", "APK-SECRET")):
        return "HARDCODED_SECRET"
    if rid.startswith(("SQL", "BSQL")):
        return "SQL_INJECTION"
    if rid.startswith(("CMD", "BCMD", "APK-NATIVE")):
        return "COMMAND_INJECTION"
    if rid.startswith(("HTTP", "BHTTP", "BSEC002", "MAN-CLEARTEXT", "MAN-NETSEC", "APK-NET")):
        return "INSECURE_HTTP"
    if rid.startswith(("CRYPTO", "BCRY", "APK-CRYPTO", "APK-RANDOM")):
        return "WEAK_CRYPTO"
    if rid.startswith(("DEBUG", "BSEC001", "MAN-DEBUG")):
        return "DEBUG_MODE"
    if rid.startswith(("BJWT", "BAUTH")):
        return "JWT_AUTH"
    if rid.startswith(("BSEC003", "BSEC004", "BWEB002")):
        return "CORS_CSRF_HEADERS"
    if rid.startswith(("BPATH", "BXXE", "BSEC006", "BSEC007", "BSEC008", "BINJECTION")):
        return "PATH_TRAVERSAL_XXE_DESER"
    if rid.startswith(("BAPI", "BACCESS", "BLOGIC002", "BLOGIC003", "BLOGIC004")):
        return "ACCESS_CONTROL_SSRF"
    if rid.startswith(("BSUPPLY", "SBOM-CVE")):
        return "DEPENDENCY_SUPPLY_CHAIN"
    if rid.startswith(("BCLIENT001", "BCLIENT002", "BCLIENT006")):
        return "PATH_TRAVERSAL_XXE_DESER"
    if rid.startswith(("BCLIENT003", "BCLIENT004")):
        return "CORS_CSRF_HEADERS"
    if rid.startswith("BCLIENT005"):
        return "JWT_AUTH"
    if rid.startswith(("MAN-EXPORTED", "MAN-BACKUP")):
        return "ANDROID_MANIFEST_COMPONENT"
    if rid.startswith("MAN-PERM"):
        return "ANDROID_PERMISSION"
    if rid.startswith(("APK-WEBVIEW", "APK-STORAGE", "APK-REFLECTION", "APK-DYNLOAD", "APK-ASSET")):
        return "ANDROID_WEBVIEW_STORAGE_DYNAMIC"
    if rid.startswith(("BRATE", "BWEB", "BINFRA", "BCICD", "BLOGIC", "BLOGGING", "BDOS", "BSEC005")):
        return "RATE_INFRA_LOGIC"

    # Title/keyword fallback (covers legacy QS-/SS-/DS-/MAN- findings without rule_id)
    if any(k in blob for k in ("secret", "api key", "credential", "private key", "database connection string", "jwt secret", "auth token", "certificate or key file")):
        return "HARDCODED_SECRET"
    if any(k in blob for k in ("sql injection", "nosql injection", "sql query")):
        return "SQL_INJECTION"
    if any(k in blob for k in ("command", "exec()", "shell=true", "eval()", "runtime.exec")):
        return "COMMAND_INJECTION"
    if any(k in blob for k in ("cleartext", "http url", "http api", "tls certificate", "https", "network security config", "socket")):
        return "INSECURE_HTTP"
    if any(k in blob for k in ("md5", "sha-1", "sha1", "des", "rc4", "ecb", "random", "cryptographic")):
        return "WEAK_CRYPTO"
    if "debug" in blob:
        return "DEBUG_MODE"
    if any(k in blob for k in ("jwt", "cookie", "password stored", "default admin")):
        return "JWT_AUTH"
    if any(k in blob for k in ("cors", "csrf", "security headers")):
        return "CORS_CSRF_HEADERS"
    if any(k in blob for k in ("path traversal", "xxe", "deserialization", "file inclusion", "template injection")):
        return "PATH_TRAVERSAL_XXE_DESER"
    if any(k in blob for k in ("exported", "backup")):
        return "ANDROID_MANIFEST_COMPONENT"
    if "permission" in blob:
        return "ANDROID_PERMISSION"
    if any(k in blob for k in ("webview", "storage", "reflection", "dynamic code", "database file bundled")):
        return "ANDROID_WEBVIEW_STORAGE_DYNAMIC"
    if any(k in blob for k in ("rate limit", "docker", "directory listing", "exception handling", "0.0.0.0", ".env")):
        return "RATE_INFRA_LOGIC"

    return "GENERAL"


def _detect_example_language(finding: Dict[str, Any]) -> str:
    affected = str(
        finding.get("affected_file") or finding.get("file_path") or finding.get("file") or ""
    ).lower()
    ext = Path(affected).suffix.lower()
    if ext in (".py", ".pyw"):
        return "python"
    if ext in (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"):
        return "javascript"
    if ext in (".php", ".phtml"):
        return "php"
    if ext in (".java", ".kt", ".kts"):
        return "java"
    if ext in (".xml", ".axml"):
        return "xml"
    if ext in (".env", ".ini", ".cfg", ".conf", ".yaml", ".yml", ".properties", ".json"):
        return "config"
    return "python"


def _build_confidence_note(finding: Dict[str, Any]) -> str:
    conf = str(finding.get("confidence") or "Medium").strip()
    status = str(finding.get("status") or "Potential").strip()
    reason = str(finding.get("confidence_reason") or "").strip()

    if status.lower() == "confirmed":
        base = f"{conf} confidence (Confirmed finding)."
    elif conf.lower() == "low":
        base = (
            "Low confidence (Potential indicator): static pattern matched without strong confirming context. "
            "Treat as unverified until reviewed manually."
        )
    elif conf.lower() == "medium":
        base = (
            "Medium confidence (Potential indicator): pattern matched statically, but exploitability "
            "depends on surrounding runtime context."
        )
    else:
        base = (
            "High confidence static match (Potential): strong pattern evidence found, though manual "
            "context review is still recommended."
        )
    return f"{base} {reason}".strip() if reason else base


# ---------------------------------------------------------------------------
# Public API — Phases 2, 3, 4
# ---------------------------------------------------------------------------

def enrich_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Return a non-mutated copy of `finding` enriched with beginner-friendly
    explanations, redacted evidence, security standards, and context metadata.
    """
    if not isinstance(finding, dict):
        return {}

    out = copy.deepcopy(finding)
    kb_key = _resolve_kb_key(out)
    kb = _KB[kb_key]

    context_id = classify_finding_context(out)
    context_info = ANALYSIS_CONTEXTS[context_id]

    affected_file = str(
        out.get("affected_file") or out.get("file_path") or out.get("file") or ""
    ).strip()
    line_num = out.get("line_number") or out.get("line")

    raw_evidence = str(out.get("evidence") or "")
    raw_snippet = str(out.get("code_snippet") or "")
    redacted_ev = redact_secrets(raw_evidence)
    redacted_snip = redact_secrets(raw_snippet)

    if affected_file:
        out["affected_file"] = affected_file
    elif "affected_file" in out:
        out["affected_file"] = ""
    if line_num not in (None, "", 0):
        out["line_number"] = line_num

    out["redacted_evidence"] = redacted_ev
    out["redacted_code_snippet"] = redacted_snip
    out.setdefault("simple_explanation", kb["simple_explanation"])
    out.setdefault("why_it_matters", kb["why_it_matters"])
    out["potential_impact"] = str(out.get("impact") or kb["potential_impact"])
    out.setdefault("technical_explanation", str(out.get("description") or kb["technical_explanation"]))
    # Ensure technical explanation includes curated technical context if description is just the title
    if out["technical_explanation"].strip().lower() == str(out.get("title") or "").strip().lower():
        out["technical_explanation"] = kb["technical_explanation"]
    out["recommended_remediation"] = str(out.get("remediation") or kb["recommended_remediation"])
    out.setdefault("security_standards", list(kb["security_standards"]))
    out["analysis_context"] = context_id
    out["analysis_context_label"] = context_info["label"]
    out["context_limitation"] = context_info["does_not_prove"]
    out.setdefault("confidence_note", _build_confidence_note(out))
    out["kb_category"] = kb_key

    # Guarantee status is never falsely promoted
    if not out.get("status"):
        out["status"] = "Potential"

    return out


def build_smart_remediation(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Build structured, non-destructive remediation guidance for a finding (Phase 3)."""
    enriched = enrich_finding(finding)
    kb = _KB[enriched.get("kb_category", "GENERAL")]
    lang = _detect_example_language(enriched)
    examples: Dict[str, str] = kb["examples"]
    safe_example = examples.get(lang) or next(iter(examples.values()), "")
    safe_example = redact_secrets(safe_example)

    affected_file = str(enriched.get("affected_file") or "")
    line_num = enriched.get("line_number")
    location = (
        f"{affected_file}:{line_num}"
        if affected_file and line_num not in (None, "", 0)
        else (affected_file or "Not specified")
    )

    where_to_apply = (
        f"Target location: {location}. {kb['where_hint']}"
        if affected_file and affected_file != "Unknown"
        else kb["where_hint"]
    )

    return {
        "finding_id": str(enriched.get("id") or enriched.get("finding_id") or ""),
        "rule_id": str(enriched.get("rule_id") or ""),
        "title": str(enriched.get("title") or "Security Finding"),
        "severity": str(enriched.get("severity") or "Informational"),
        "confidence": str(enriched.get("confidence") or "Low"),
        "analysis_context": enriched.get("analysis_context", CONTEXT_SOURCE),
        "analysis_context_label": enriched.get("analysis_context_label", ""),
        "root_cause": kb["root_cause"],
        "why_unsafe": kb["why_unsafe"],
        "problem_explanation": enriched["simple_explanation"],
        "technical_explanation": enriched["technical_explanation"],
        "why_it_matters": enriched["why_it_matters"],
        "recommended_remediation": enriched["recommended_remediation"],
        "steps": list(kb["steps"]),
        "safe_code_example": safe_example,
        "example_language": lang,
        "file_path": affected_file,
        "line": line_num,
        "where_to_apply": where_to_apply,
        "how_to_validate": list(kb["validate"]),
        "security_standards": list(enriched.get("security_standards") or []),
        "secure_coding_notes": (
            "APK Hunter never modifies your files automatically. Apply fixes manually, review "
            "changes in version control, and run a compatible re-scan to independently verify."
        ),
    }


def build_learning_module(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Return beginner + technical Security Learning Mode content for a finding (Phase 4)."""
    enriched = enrich_finding(finding)
    kb = _KB[enriched.get("kb_category", "GENERAL")]
    learn = kb["learning"]
    return {
        "finding_id": str(enriched.get("id") or enriched.get("finding_id") or ""),
        "title": str(enriched.get("title") or "Security Concept"),
        "kb_category": enriched.get("kb_category", "GENERAL"),
        "security_standards": list(enriched.get("security_standards") or []),
        "what_is_it": {
            "simple": learn["what_is_it_simple"],
            "technical": learn["what_is_it_technical"],
        },
        "why_does_it_happen": {
            "simple": learn["why_it_happens_simple"],
            "technical": learn["why_it_happens_technical"],
        },
        "project_impact": {
            "simple": learn["project_impact_simple"],
            "technical": learn["project_impact_technical"],
        },
        "how_to_prevent": {
            "simple": learn["how_to_prevent_simple"],
            "technical": learn["how_to_prevent_technical"],
        },
        "key_takeaway": learn["key_takeaway"],
    }
