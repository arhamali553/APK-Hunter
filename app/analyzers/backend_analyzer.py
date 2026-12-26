"""
Backend / API Security Analyzer
================================

Static analysis of backend source code and API-related configuration files.

Supported technologies
----------------------
- PHP                     (.php)
- Python backend          (.py)
- Node.js / JavaScript    (.js, .cjs, .mjs)
- TypeScript              (.ts, .tsx)
- Java (backend)          (.java)
- JSON API configs        (.json)
- YAML configs            (.yaml, .yml)
- Environment files       (.env, .env.*, *.properties)
- Web-server configs      (.conf, .cfg, .ini, .htaccess, Nginx/Apache snippets)
- Shell / batch scripts   (.sh, .bat, .ps1)

Rule categories
---------------
  BAPI  — Backend / API specific
  BCRY  — Cryptography
  BSQL  — SQL / NoSQL injection
  BCMD  — Command / OS injection
  BSEC  — Security misconfigurations
  BSEC  — Auth / session issues
  BENV  — Environment / secrets exposure
  BJWT  — JWT misconfiguration
  Bcors — CORS misconfigurations
  BRCE  — Remote Code Execution vectors
  BXXE  — XXE / XML injection
  BPATH — Path traversal
  BRATE — Missing rate-limiting indicators
  BHTTP — Insecure HTTP references in backend code

Finding schema (matches source_analyzer.py)
-------------------------------------------
{
    "id"           : str   – deterministic finding id (BAK-SHA256[:12])
    "rule_id"      : str   – rule identifier (e.g. "BAPI001")
    "severity"     : str   – Critical / High / Medium / Low / Informational
    "title"        : str
    "description"  : str
    "affected_file": str   – relative or absolute path
    "line_number"  : int
    "code_snippet" : str   – at most 500 chars from the matched line
    "evidence"     : str
    "confidence"   : str   – High / Medium / Low
    "impact"       : str
    "remediation"  : str
    "status"       : str   – "Potential"
    "proof_level"  : str   – "Static Pattern Match"
    "analyzer"     : str   – "Backend Analyzer"
}
"""

from __future__ import annotations

from collections import deque
import re
from typing import Callable, Optional
from pathlib import Path

from app.core.intelligence import assess_finding_context, is_safe_xml_namespace_url
from app.core.security_assistant import enrich_finding, redact_secrets
from app.engine.finding_manager import generate_finding_id

# ---------------------------------------------------------------------------
# Extension → technology map
# ---------------------------------------------------------------------------

_BACKEND_EXTENSIONS: set[str] = {
    ".php", ".py", ".js", ".cjs", ".mjs", ".ts", ".tsx",
    ".java", ".go", ".rs", ".cs", ".rb",
    ".json", ".yaml", ".yml", ".toml", ".xml",
    ".tf", ".tfvars", ".hcl", ".sql", ".dockerfile",
    ".env", ".properties", ".conf", ".cfg", ".ini",
    ".sh", ".bat", ".ps1", ".htaccess",
}

_SPECIAL_BACKEND_NAMES: set[str] = {
    ".env", ".env.example", ".env.sample", ".env.local",
    ".env.development", ".env.production", ".env.staging",
    ".env.test", ".gitignore", ".npmrc", "pip.conf",
    "web.config", ".htaccess", "nginx.conf", "apache.conf",
    "docker-compose.yml", "docker-compose.yaml",
    "package.json", "requirements.txt", "pyproject.toml",
    "pom.xml", "build.gradle", "settings.gradle",
    "go.mod", "cargo.toml", "composer.json", "gemfile", "pubspec.yaml",
    "chart.yaml", "values.yaml", "kustomization.yaml", "kustomization.yml",
    ".gitlab-ci.yml", "azure-pipelines.yml",
    "makefile", "dockerfile", "containerfile",
}

_DEPENDENCY_MANIFEST_FILENAMES: set[str] = {
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "requirements.txt", "pyproject.toml", "pom.xml", "build.gradle",
    "go.mod", "cargo.toml", "composer.json", "gemfile", "poetry.lock",
}

# ---------------------------------------------------------------------------
# Rule definitions
# Each rule applies to a set of extensions (None = all supported files)
# ---------------------------------------------------------------------------

RULES: list[dict] = [

    # -----------------------------------------------------------------------
    # BENV — Secrets and credentials in environment / config files
    # -----------------------------------------------------------------------
    {
        "id": "BENV001",
        "title": "Hardcoded Credential in Environment File",
        "severity": "Critical",
        "confidence": "High",
        "extensions": None,   # all files
        "pattern": r"""(?i)\b(?:api[_-]?key|api[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|db[_-]?password|database[_-]?password|db[_-]?pass|mysql[_-]?password|postgres[_-]?password|redis[_-]?password|private[_-]?key|master[_-]?key)\s*[=:]\s*[\"']?[A-Za-z0-9/+._\-]{8,}[\"']?""",
        "description": "A sensitive credential key assignment was detected with a non-empty value.",
        "impact": "Exposed credentials can allow unauthorized access to APIs, databases, cloud services and payment systems.",
        "remediation": "Remove hardcoded credentials. Use a secrets manager (AWS Secrets Manager, HashiCorp Vault, etc.) or inject values via CI/CD environment variables. Rotate any exposed secrets immediately.",
    },
    {
        "id": "BENV002",
        "title": "AWS Access Key Exposed",
        "severity": "Critical",
        "confidence": "High",
        "extensions": None,
        "pattern": r"""(?<![A-Z0-9])(AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}(?![A-Z0-9])""",
        "description": "An AWS access key ID pattern was found in the source.",
        "impact": "Leaked AWS keys can lead to full cloud account compromise, data exfiltration and significant financial liability.",
        "remediation": "Revoke the key immediately via AWS IAM. Use IAM roles, instance profiles or environment injection instead of hardcoded keys.",
    },
    {
        "id": "BENV003",
        "title": "Generic High-Entropy Token or Secret",
        "severity": "High",
        "confidence": "Medium",
        "extensions": None,
        "pattern": r"""(?i)(?:token|secret|password|passwd|pwd|credential)\s*[=:]\s*[\"'][A-Za-z0-9!@#\$%\^&\*\(\)\-_=\+]{12,}[\"']""",
        "description": "A variable named after a secret contains a long string value that may be a real credential.",
        "impact": "Hardcoded secrets in source code are frequently extracted by attackers and automated scanners.",
        "remediation": "Replace with environment variable references and store actual values in a secrets manager.",
    },
    {
        "id": "BENV004",
        "title": "Private Key or Certificate Embedded",
        "severity": "Critical",
        "confidence": "High",
        "extensions": None,
        "pattern": r"""-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----|-----BEGIN\s+CERTIFICATE-----|-----BEGIN\s+EC\s+PRIVATE\s+KEY-----""",
        "description": "A PEM-encoded private key or certificate block was found in a source or config file.",
        "impact": "An exposed private key allows impersonation, decryption of TLS traffic and signing of arbitrary tokens.",
        "remediation": "Remove the key from source control immediately. Store keys in a secure secrets vault and reference them by path at runtime.",
    },

    # -----------------------------------------------------------------------
    # BSQL — Injection: SQL, NoSQL, ORM
    # -----------------------------------------------------------------------
    {
        "id": "BSQL001",
        "title": "SQL Injection — String Concatenation in Query",
        "severity": "High",
        "confidence": "Medium",
        "extensions": {".php", ".py", ".js", ".ts", ".java", ".go", ".cs", ".rb", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:(?:execute|executemany|raw|query|cursor\.execute|db\.query|SqlCommand)\s*\([^)]*(?:f["']|\.format\s*\(|\+\s*\w|%s\b|%d\b|fmt\.Sprintf))|(?:(?:select|insert|update|delete|where)\b.*?(?:\+\s*\w|\.format\s*\(|f["']|%s\b|%d\b|sprintf\b|fmt\.Sprintf))""",
        "description": "A SQL statement appears to be constructed using string concatenation or interpolation, which can allow injection.",
        "impact": "Attackers can manipulate query logic, extract or modify arbitrary data, or execute stored procedures.",
        "remediation": "Use parameterized queries / prepared statements. Never interpolate user input directly into SQL strings.",
    },
    {
        "id": "BSQL002",
        "title": "Raw SQL Query with User Input (PHP)",
        "severity": "High",
        "confidence": "Medium",
        "extensions": {".php"},
        "pattern": r"""(?i)(?:mysqli?[_-]?query|pg_query|sqlsrv_query|oci_execute)\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE|SERVER)""",
        "description": "A raw PHP database query function receives data directly from a superglobal variable.",
        "impact": "Unvalidated request data reaching a raw query function is a classic SQL injection vector.",
        "remediation": "Use PDO or MySQLi prepared statements with bound parameters.",
    },
    {
        "id": "BSQL003",
        "title": "NoSQL Injection — Unvalidated Operator in Query",
        "severity": "High",
        "confidence": "Low",
        "extensions": {".js", ".ts", ".cjs", ".mjs", ".py", ".java"},
        "pattern": r"""(?i)find(?:One|Many|OneAndUpdate|OneAndDelete)?\s*\(\s*\{[^}]*(?:req\.|request\.|params\.|body\.|query\.)[A-Za-z_$]""",
        "description": "A MongoDB-style query may directly embed unsanitized request data in the filter object.",
        "impact": "Attackers can inject MongoDB operators (e.g. $where, $gt) to bypass filters or access arbitrary documents.",
        "remediation": "Validate and sanitize all query parameters. Use schema validation (Joi, Zod, class-validator). Avoid passing raw request bodies to query filters.",
    },

    # -----------------------------------------------------------------------
    # BCMD — Command / OS injection
    # -----------------------------------------------------------------------
    {
        "id": "BCMD001",
        "title": "OS Command Injection — Shell=True",
        "severity": "Critical",
        "confidence": "Medium",
        "extensions": {".py"},
        "pattern": r"""subprocess\.(Popen|run|call|check_output|check_call)\s*\([^)]*shell\s*=\s*True""",
        "description": "A subprocess call uses shell=True, which passes the command string through the system shell interpreter.",
        "impact": "If any part of the command string is user-controlled, attackers can inject arbitrary shell commands.",
        "remediation": "Use shell=False and pass commands as a list of arguments. Validate and sanitize all external input that influences commands.",
    },
    {
        "id": "BCMD002",
        "title": "OS Command Injection — PHP exec() / system()",
        "severity": "Critical",
        "confidence": "Medium",
        "extensions": {".php"},
        "pattern": r"""(?i)\b(?:exec|system|passthru|shell_exec|popen|proc_open)\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE|SERVER)""",
        "description": "A PHP command-execution function receives data from a request superglobal.",
        "impact": "Direct command injection — an attacker can execute arbitrary OS commands on the server.",
        "remediation": "Never pass user input to command-execution functions. If unavoidable, use escapeshellarg() / escapeshellcmd() and prefer non-shell alternatives.",
    },
    {
        "id": "BCMD003",
        "title": "OS Command Injection — Node.js exec()",
        "severity": "Critical",
        "confidence": "Medium",
        "extensions": {".js", ".ts", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:child_process\.)?(?:exec|execSync)\s*\([^)]*(?:req\.|request\.|params\.|body\.|query\.)[A-Za-z_$]""",
        "description": "A Node.js child_process.exec call may incorporate unsanitized request data.",
        "impact": "Arbitrary OS command execution by a remote attacker.",
        "remediation": "Use execFile() with an array of arguments, never exec() with string interpolation. Validate all inputs strictly.",
    },
    {
        "id": "BCMD004",
        "title": "Unsafe eval() Usage",
        "severity": "High",
        "confidence": "Medium",
        "extensions": {".js", ".ts", ".cjs", ".mjs", ".py", ".php"},
        "pattern": r"""(?<!\w)eval\s*\([^)]{0,200}(?:req\.|request\.|params\.|body\.|query\.|_GET|_POST|_REQUEST|input\b)""",
        "description": "eval() is called with data that may originate from a request or user-controlled variable.",
        "impact": "Remote code execution — attackers can run arbitrary code in the application runtime.",
        "remediation": "Remove all uses of eval() with dynamic input. Use safer alternatives (JSON.parse, ast.literal_eval).",
    },

    # -----------------------------------------------------------------------
    # BCRY — Cryptography weaknesses
    # -----------------------------------------------------------------------
    {
        "id": "BCRY001",
        "title": "Weak Hash Algorithm — MD5 / SHA-1",
        "severity": "Medium",
        "confidence": "Medium",
        "extensions": None,
        "pattern": r"""(?i)\b(?:md5|sha1|sha-1)\s*\(|hashlib\.(?:md5|sha1)\(|MessageDigest\.getInstance\(\s*["'](?:MD5|SHA-1|SHA1)["']\)|openssl_digest\([^,]+,\s*["'](?:md5|sha1)["']""",
        "description": "A cryptographically weak hashing algorithm (MD5 or SHA-1) was used.",
        "impact": "These algorithms are vulnerable to collision and pre-image attacks. Password hashes can be cracked rapidly with modern hardware.",
        "remediation": "Use SHA-256 or SHA-3 for integrity checks. For passwords, use bcrypt, scrypt, or Argon2 with appropriate work factors.",
    },
    {
        "id": "BCRY002",
        "title": "ECB Cipher Mode Detected",
        "severity": "High",
        "confidence": "Medium",
        "extensions": None,
        "pattern": r"""(?i)\bECB\b|MODE_ECB|AES\.MODE_ECB|Cipher\.getInstance\(\s*["'][^"']*\/ECB\/""",
        "description": "The Electronic Codebook (ECB) cipher mode was used, which does not provide semantic security.",
        "impact": "Identical plaintext blocks produce identical ciphertext, leaking data patterns and enabling known-plaintext attacks.",
        "remediation": "Use AES-GCM or AES-CBC with a random IV. Prefer authenticated encryption modes to also protect integrity.",
    },
    {
        "id": "BCRY003",
        "title": "Hardcoded Cryptographic Key or IV",
        "severity": "High",
        "confidence": "Medium",
        "extensions": None,
        "pattern": r"""(?i)(?:aes[_-]?key|cipher[_-]?key|encryption[_-]?key|iv|initialization[_-]?vector|salt)\s*[=:]\s*(?:b?[\"'][A-Za-z0-9+/=]{8,}[\"']|0x[0-9a-fA-F]{16,})""",
        "description": "A cryptographic key, IV, or salt appears to be hardcoded in source code.",
        "impact": "Static keys eliminate the security benefit of encryption. Any attacker with the source code can decrypt all protected data.",
        "remediation": "Generate keys and IVs using a cryptographically secure random number generator. Store keys in a key management service.",
    },
    {
        "id": "BCRY004",
        "title": "Insecure Random Number Generator",
        "severity": "Medium",
        "confidence": "Medium",
        "extensions": {".py", ".php", ".js", ".ts", ".java", ".cjs", ".mjs"},
        "pattern": r"""(?i)\b(?:random\.random\(\)|random\.randint\(|Math\.random\(\)|rand\(\)|mt_rand\(\)|java\.util\.Random\(\))\b""",
        "description": "A non-cryptographic PRNG is used in a context that may require unpredictability.",
        "impact": "Predictable random values in token generation, session IDs or key derivation reduce security significantly.",
        "remediation": "Use secrets.token_hex / secrets.token_bytes (Python), crypto.randomBytes (Node.js), SecureRandom (Java), or openssl_random_pseudo_bytes (PHP) for all security-sensitive random values.",
    },

    # -----------------------------------------------------------------------
    # BJWT — JWT misconfigurations
    # -----------------------------------------------------------------------
    {
        "id": "BJWT001",
        "title": "JWT Algorithm 'none' or Weak Algorithm Accepted",
        "severity": "Critical",
        "confidence": "High",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:algorithm|algorithms)\s*[=:]\s*["\[']?\s*(?:none|HS256|HS384|HS512)\s*["\]']?.*(?:verify\s*=\s*False|options\s*=\s*\{[^}]*"verify_signature"\s*:\s*false)""",
        "description": "JWT verification may use a weak algorithm or have signature verification disabled.",
        "impact": "Attackers can forge arbitrary JWT tokens, impersonate any user, and bypass authentication entirely.",
        "remediation": "Always verify JWT signatures. Use RS256/RS512/ES256 asymmetric algorithms. Never accept 'none' algorithm. Reject tokens where alg is changed from expected.",
    },
    {
        "id": "BJWT002",
        "title": "JWT Signature Verification Disabled",
        "severity": "Critical",
        "confidence": "High",
        "extensions": None,
        "pattern": r"""(?i)(?:jwt\.decode\s*\([^)]*(?:verify\s*=\s*False|verify_signature\s*[:=]\s*False|algorithms\s*=\s*\[\s*["']none["']\s*\]|options\s*=\s*\{[^}]*["']verify(?:_signature)?["']\s*:\s*False)|["']verify_signature["']\s*:\s*False|verify_signature\s*=\s*False)""",
        "description": "JWT signature verification appears to be explicitly disabled in JWT decoding or verification options.",
        "impact": "Any user can craft a token with arbitrary claims and bypass authentication.",
        "remediation": "Enable JWT signature verification unconditionally. Do not pass verify=False or options={'verify_signature': False} to jwt.decode(), and never allow the 'none' algorithm.",
    },
    {
        "id": "BJWT003",
        "title": "Hardcoded JWT Secret",
        "severity": "Critical",
        "confidence": "High",
        "extensions": None,
        "pattern": r"""(?i)jwt[_-]?secret\s*[=:]\s*[\"'][A-Za-z0-9!@#\$%\^&\*\(\)\-_=\+]{6,}[\"']""",
        "description": "A JWT signing secret is hardcoded in the source or configuration file.",
        "impact": "Any attacker with the secret can sign arbitrary JWT tokens and impersonate any user.",
        "remediation": "Generate a long random JWT secret and store it in a secrets manager. Rotate immediately if exposed.",
    },

    # -----------------------------------------------------------------------
    # BAUTH — Authentication and session issues
    # -----------------------------------------------------------------------
    {
        "id": "BAUTH001",
        "title": "Insecure Session Cookie Configuration (Missing Secure Flag)",
        "severity": "High",
        "confidence": "Medium",
        "extensions": {".php", ".py", ".js", ".ts", ".java", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:setcookie|session\.cookie_secure\s*=\s*0|SESSION_COOKIE_SECURE\s*=\s*False|cookie\s*\(\s*[^,]+,[^,]+,[^)]*\bhttponly\s*:\s*false|\bsecure\s*:\s*false)""",
        "description": "A session cookie may be configured without the Secure or HttpOnly flag.",
        "impact": "Session tokens can be transmitted over unencrypted connections or accessed by JavaScript, enabling session hijacking.",
        "remediation": "Set Secure=True, HttpOnly=True, and SameSite=Strict/Lax on all session and authentication cookies.",
    },
    {
        "id": "BAUTH002",
        "title": "Password Stored Without Hashing",
        "severity": "Critical",
        "confidence": "Low",
        "extensions": {".php", ".py", ".js", ".ts", ".java", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:INSERT\s+INTO\s+\w+[^;]*password[^;]*VALUES[^;]*\$(?:_POST|_REQUEST)|db\.save\([^)]*password\s*:\s*req\.|password\s*=\s*request\.(?:form|data|json))""",
        "description": "A password value from a request appears to be stored directly without passing through a hashing function.",
        "impact": "Plain-text passwords in a database compromise all users if the database is breached.",
        "remediation": "Always hash passwords with bcrypt, scrypt, or Argon2 before storage. Never store or log plain-text passwords.",
    },
    {
        "id": "BAUTH003",
        "title": "Weak or Default Admin Credentials",
        "severity": "High",
        "confidence": "Medium",
        "extensions": None,
        "pattern": r"""(?i)(?:admin[_-]?pass(?:word)?\s*[=:]\s*[\"'](?:admin|password|admin123|root|1234|test|changeme|default)[\"']|root[_-]?password\s*[=:]\s*[\"'](?:root|toor|password|1234)[\"'])""",
        "description": "A default or trivially guessable admin/root password was detected.",
        "impact": "Attackers frequently try default credentials. A match here likely indicates a real authentication bypass risk.",
        "remediation": "Change all default credentials immediately. Enforce strong password policies and avoid hardcoding any credentials.",
    },

    # -----------------------------------------------------------------------
    # BSEC — Security misconfigurations
    # -----------------------------------------------------------------------
    {
        "id": "BSEC001",
        "title": "Debug Mode Enabled in Production Configuration",
        "severity": "High",
        "confidence": "High",
        "extensions": None,
        "pattern": r"""(?i)\bDEBUG\s*[=:]\s*(?:True|true|1|on|yes|[\"']true[\"']|[\"']1[\"'])""",
        "description": "Debug mode is enabled in a configuration or settings file.",
        "impact": "Debug output exposes stack traces, environment variables, internal paths, and sometimes secrets to anyone who triggers an error.",
        "remediation": "Disable DEBUG in all production configurations. Use separate config files for development and production.",
    },
    {
        "id": "BSEC002",
        "title": "Missing HTTPS / TLS Enforcement",
        "severity": "Medium",
        "confidence": "Low",
        "extensions": {".py", ".php", ".js", ".ts", ".yaml", ".yml", ".conf", ".cfg", ".ini", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:SECURE_SSL_REDIRECT\s*=\s*False|force_ssl\s*[=:]\s*false|ssl_redirect\s*[=:]\s*false|ENFORCE_HTTPS\s*=\s*False|listen\s+80\s*;(?!\s*#.*ssl))""",
        "description": "A setting that would enforce HTTPS appears to be disabled.",
        "impact": "Traffic transmitted over plain HTTP is vulnerable to interception and modification.",
        "remediation": "Enable HTTPS enforcement. Set SECURE_SSL_REDIRECT=True (Django), use force-ssl in Rails, configure 301 redirects in Nginx/Apache.",
    },
    {
        "id": "BSEC003",
        "title": "Open CORS Policy — Allow All Origins",
        "severity": "High",
        "confidence": "High",
        "extensions": {".py", ".php", ".js", ".ts", ".yaml", ".yml", ".conf", ".java", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:Access-Control-Allow-Origin\s*:\s*\*|cors\s*\(\s*\{[^}]*origin\s*:\s*[\"']\*[\"']|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|allow_origins\s*=\s*\[\s*[\"']\*[\"']\s*\])""",
        "description": "The CORS policy allows requests from any origin (*).",
        "impact": "Cross-origin requests from any website can reach your API endpoints, enabling CSRF-like attacks and data theft.",
        "remediation": "Restrict CORS to known, trusted origins. Never set Access-Control-Allow-Origin: * on authenticated endpoints.",
    },
    {
        "id": "BSEC004",
        "title": "Missing CSRF Protection",
        "severity": "High",
        "confidence": "Medium",
        "extensions": {".py", ".php", ".js", ".ts", ".java", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:CSRF_COOKIE_SECURE\s*=\s*False|csrf\s*:\s*false|CsrfViewMiddleware.*#\s*|csrf_exempt|@csrf_exempt|app\.disable\s*\(\s*["']csrf["']\)|csrf\.disable\(\)|csrf_protection\s*=\s*false)""",
        "description": "CSRF protection appears to be disabled or exempted.",
        "impact": "Attackers can craft malicious pages that submit authenticated requests on behalf of logged-in users.",
        "remediation": "Enable CSRF middleware unconditionally. Use SameSite cookie attributes as a defence-in-depth measure.",
    },
    {
        "id": "BSEC005",
        "title": "SQL Server or Database Listening on All Interfaces",
        "severity": "Medium",
        "confidence": "Medium",
        "extensions": {".conf", ".cfg", ".ini", ".yaml", ".yml", ".properties"},
        "pattern": r"""(?i)(?:bind[-_]?address\s*[=:]\s*0\.0\.0\.0|listen[-_]?addresses\s*[=:]\s*[\"']\*[\"']|host\s*=\s*0\.0\.0\.0)""",
        "description": "A database or service is configured to accept connections on all network interfaces.",
        "impact": "Services bound to 0.0.0.0 are accessible from any network interface, including public ones, increasing attack surface.",
        "remediation": "Bind databases and internal services to 127.0.0.1 or a private network address. Use firewalls to restrict access.",
    },
    {
        "id": "BSEC006",
        "title": "File Inclusion with User Input (PHP)",
        "severity": "Critical",
        "confidence": "Medium",
        "extensions": {".php"},
        "pattern": r"""(?i)(?:include|require|include_once|require_once)\s*[\(]?\s*\$_(GET|POST|REQUEST|COOKIE|SERVER)""",
        "description": "A PHP file inclusion function uses a value from a request superglobal.",
        "impact": "Local File Inclusion (LFI) can expose arbitrary server files. If combined with upload functionality, it can lead to Remote File Inclusion (RFI) and code execution.",
        "remediation": "Never use user input in include/require paths. Use a whitelist of allowed file names and validate strictly.",
    },
    {
        "id": "BSEC007",
        "title": "Object Deserialization of Untrusted Data",
        "severity": "Critical",
        "confidence": "Medium",
        "extensions": {".php", ".py", ".java", ".js", ".ts", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:unserialize\s*\(\s*\$_(GET|POST|REQUEST)|pickle\.loads\s*\(|yaml\.load\s*\([^,)]+\)|ObjectInputStream\s*\(|readObject\s*\(\s*\)|JSON\.parse\s*\([^)]*eval)""",
        "description": "Deserialization of data that may originate from user input was detected.",
        "impact": "Insecure deserialization is a primary vector for remote code execution, privilege escalation and denial-of-service.",
        "remediation": "Avoid deserializing untrusted data. Use yaml.safe_load() instead of yaml.load(). Implement serialization integrity checks (HMAC). Use safe alternatives to Java's ObjectInputStream.",
    },
    {
        "id": "BSEC008",
        "title": "Server-Side Template Injection Risk",
        "severity": "High",
        "confidence": "Low",
        "extensions": {".py", ".php", ".js", ".ts", ".java", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:render_template_string\s*\([^)]*(?:request\.|req\.|_GET|_POST)|env\.from_string\s*\([^)]*(?:request\.|req\.)|Velocity\.evaluate\s*\(|template\.render\s*\([^)]*\+)""",
        "description": "A template engine is rendering user-controlled input as a template string.",
        "impact": "SSTI can allow an attacker to execute arbitrary code, read environment variables, or pivot to the underlying OS.",
        "remediation": "Never pass user input to template rendering functions as the template itself. Pass user data as context variables only.",
    },

    # -----------------------------------------------------------------------
    # BPATH — Path traversal
    # -----------------------------------------------------------------------
    {
        "id": "BPATH001",
        "title": "Path Traversal — Unvalidated File Path from Request",
        "severity": "High",
        "confidence": "Medium",
        "extensions": {".php", ".py", ".js", ".ts", ".java", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:open\s*\([^)]*(?:request\.|req\.|_GET|_POST|params\.)|fopen\s*\(\s*\$_(GET|POST|REQUEST)|readFile(?:Sync)?\s*\([^)]*(?:req\.|params\.)|Files\.read\s*\([^)]*(?:request\.|params\.))""",
        "description": "A file open or read operation uses a path that may originate from user-supplied request data.",
        "impact": "Attackers can traverse the filesystem to read sensitive files (e.g. /etc/passwd, .env, private keys).",
        "remediation": "Validate and canonicalize all file paths. Use os.path.realpath() / Path.resolve() and verify the result stays within the intended root directory.",
    },

    # -----------------------------------------------------------------------
    # BXXE — XML External Entity (XXE)
    # -----------------------------------------------------------------------
    {
        "id": "BXXE001",
        "title": "XML Parsing Without XXE Protection",
        "severity": "High",
        "confidence": "Medium",
        "extensions": {".py", ".php", ".java", ".js", ".ts", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:lxml\.etree\.parse|xml\.etree\.ElementTree\.parse|etree\.parse|DOMParser\(\)\.parseFromString|DocumentBuilderFactory\.newInstance\(\)(?!\.[^;]*setFeature)|simplexml_load|xmlreader\b)""",
        "description": "An XML parser is used without disabling external entity processing.",
        "impact": "XXE can expose internal files, perform server-side request forgery, or cause denial-of-service via entity expansion.",
        "remediation": "Disable external entities: set resolve_entities=False (lxml), defusedxml library (Python), or configure DocumentBuilderFactory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true) in Java.",
    },

    # -----------------------------------------------------------------------
    # BHTTP — Insecure HTTP references in backend code
    # -----------------------------------------------------------------------
    {
        "id": "BHTTP001",
        "title": "Insecure HTTP API Endpoint Reference",
        "severity": "Medium",
        "confidence": "Medium",
        "extensions": {".py", ".php", ".js", ".ts", ".java", ".yaml", ".yml", ".json", ".env", ".properties", ".cjs", ".mjs"},
        "pattern": r"""http://[^\s"'<>{}\]]{6,}""",
        "description": "An unencrypted HTTP URL is referenced in the backend source or configuration.",
        "impact": "API calls, webhook deliveries or backend-to-backend requests over HTTP can be intercepted and modified.",
        "remediation": "Change all backend API URLs to HTTPS. Validate TLS certificates and do not disable certificate verification.",
    },
    {
        "id": "BHTTP002",
        "title": "TLS Certificate Verification Disabled",
        "severity": "High",
        "confidence": "High",
        "extensions": {".py", ".php", ".js", ".ts", ".java", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:verify\s*=\s*False|ssl_verify\s*[=:]\s*false|rejectUnauthorized\s*:\s*false|CURLOPT_SSL_VERIFYPEER\s*,\s*false|CURLOPT_SSL_VERIFYHOST\s*,\s*0|trustManager.*checkServer.*\{\s*\})""",
        "description": "TLS/SSL certificate verification is explicitly disabled.",
        "impact": "Disabling certificate verification makes all HTTPS connections vulnerable to man-in-the-middle attacks.",
        "remediation": "Enable certificate verification unconditionally. Use proper CA bundles. Never set verify=False in production code.",
    },

    # -----------------------------------------------------------------------
    # BRATE — Rate limiting / brute-force protection
    # -----------------------------------------------------------------------
    {
        "id": "BRATE001",
        "title": "No Rate Limiting on Authentication Route",
        "severity": "Medium",
        "confidence": "Low",
        "extensions": {".py", ".php", ".js", ".ts", ".java", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:@app\.(?:post|route)\s*\(\s*["'][^"']*(login|authenticate|signin|token|password)[^"']*["']|router\.post\s*\(\s*["'][^"']*(login|authenticate|signin|token)[^"']*["']|Route::\s*post\s*\(\s*["'][^"']*(login|token)[^"']*["'])(?![\s\S]{0,200}(?:throttle|rate.?limit|RateLimit|slow.?down|limiter))""",
        "description": "An authentication-related route handler does not appear to have rate-limiting applied within the nearby code.",
        "impact": "Without rate limiting, login and token endpoints are vulnerable to brute-force and credential-stuffing attacks.",
        "remediation": "Apply rate limiting middleware (e.g. express-rate-limit, Flask-Limiter, django-ratelimit) on all authentication endpoints.",
    },

    # -----------------------------------------------------------------------
    # BWEB — Web server and infrastructure misconfigurations
    # -----------------------------------------------------------------------
    {
        "id": "BWEB001",
        "title": "Directory Listing Enabled (Nginx/Apache)",
        "severity": "Medium",
        "confidence": "High",
        "extensions": {".conf", ".cfg", ".ini", ".htaccess"},
        "pattern": r"""(?i)(?:autoindex\s+on|Options\s+[+]?Indexes)""",
        "description": "Directory listing is enabled in the web server configuration.",
        "impact": "Directory listing exposes file trees, source code, backup files and configuration details to anonymous users.",
        "remediation": "Disable directory listing: set autoindex off (Nginx) or remove Indexes from Options directive (Apache). Serve only specific resources.",
    },
    {
        "id": "BWEB002",
        "title": "Missing Security Headers Configuration",
        "severity": "Medium",
        "confidence": "Low",
        "extensions": {".conf", ".cfg", ".py", ".js", ".ts", ".php", ".htaccess", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:SECURE_CONTENT_TYPE_NOSNIFF\s*=\s*False|X-Frame-Options.*ALLOW|SECURE_BROWSER_XSS_FILTER\s*=\s*False|Content-Security-Policy.*unsafe-inline|frame-ancestors\s+\*|X-XSS-Protection\s*:\s*0)""",
        "description": "A security header is configured insecurely or disabled.",
        "impact": "Missing or misconfigured security headers increase exposure to XSS, clickjacking and MIME-type sniffing attacks.",
        "remediation": "Enable X-Frame-Options: DENY, Content-Security-Policy, X-Content-Type-Options: nosniff, X-XSS-Protection and Referrer-Policy on all responses.",
    },
    {
        "id": "BWEB003",
        "title": "Exposed .env or Sensitive Configuration File in Web Root",
        "severity": "Critical",
        "confidence": "High",
        "extensions": {".conf", ".cfg", ".htaccess"},
        "pattern": r"""(?i)(?:(?:Alias|Root|DocumentRoot)[^\n]*(?:www|public|html|web)[^\n]*(?:\n|$)(?![^\n]*deny\s+from\s+all))|(?:Files\s+["']?\.env["']?[^\n]*\n(?![^\n]*deny))""",
        "description": "The web root or an Alias directive may expose sensitive files such as .env to web requests.",
        "impact": "An accessible .env file exposes all application secrets to anyone who can reach the server.",
        "remediation": "Block access to sensitive files via web server rules. Place .env files outside the web root. Add explicit deny rules for *.env, *.pem, *.key, etc.",
    },

    # -----------------------------------------------------------------------
    # BAPI — Backend / API vulnerabilities (SSRF, Mass Assignment, Info Leak)
    # -----------------------------------------------------------------------
    {
        "id": "BAPI001",
        "title": "Server-Side Request Forgery (SSRF) Risk",
        "severity": "High",
        "confidence": "Medium",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".go", ".cs", ".rb", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:requests\.(?:get|post|put|request)|urllib\.request\.urlopen|httpx\.(?:get|post|request)|axios\.(?:get|post|request)|fetch|http\.(?:Get|Post)|curl_exec|HttpClient)\s*\([^)]*(?:req\.|request\.|params\.|query\.|body\.|_GET|_POST|_REQUEST|\burl\b)""",
        "description": "An outbound server-side HTTP client uses a URL derived from request or external input without apparent host allowlisting.",
        "impact": "Attackers can coerce the server into probing internal services, cloud metadata endpoints (169.254.169.254), or private networks.",
        "remediation": "Validate outbound URLs against a strict domain/IP allowlist, reject private/loopback/link-local IP ranges, and disable arbitrary HTTP redirects.",
    },
    {
        "id": "BAPI002",
        "title": "Mass Assignment / Over-Posting Risk",
        "severity": "High",
        "confidence": "Low",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".rb", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:\.create\s*\(\s*(?:req\.body|request\.(?:json|data|form)|\$_POST)|\.(?:update|findOneAndUpdate|updateOne)\s*\([^)]*\.\.\.req\.body|\*\*(?:request\.(?:json|get_json\(\)|data)|payload\b))""",
        "description": "Unfiltered request payload dictionaries/objects are unpacked directly into ORM/database model creation or update calls.",
        "impact": "Attackers can overwrite privileged attributes such as `is_admin`, `role`, `account_balance`, or `owner_id`.",
        "remediation": "Explicitly pick allowlisted fields (DTO/schema validation with Pydantic, Zod, Joi, or Django/DRF serializer fields) before model assignment.",
    },
    {
        "id": "BAPI003",
        "title": "Verbose Stack Trace or Internal Error Returned in API Response",
        "severity": "Medium",
        "confidence": "Medium",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".go", ".cs", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:traceback\.format_exc\(\)|err\.stack|exc\.stack|e\.getStackTrace|return\s+.*str\s*\(\s*(?:exc|err|e)\s*\)|res\.(?:send|json)\s*\([^)]*\b(?:err|error)\.stack\b)""",
        "description": "Detailed internal exception messages or stack traces may be serialized into an API response.",
        "impact": "Exposes internal file paths, framework versions, SQL schema details, and library names that aid attackers.",
        "remediation": "Log detailed errors internally with a correlation ID and return generic sanitized error messages to API callers.",
    },
    {
        "id": "BAPI004",
        "title": "GraphQL Introspection Enabled in Server Configuration",
        "severity": "Low",
        "confidence": "Medium",
        "extensions": {".py", ".js", ".ts", ".java", ".go", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:introspection\s*[:=]\s*true|graphiql\s*[:=]\s*true|EnableGraphiQL\s*=\s*True)""",
        "description": "GraphQL schema introspection or interactive GraphiQL explorer appears explicitly enabled.",
        "impact": "Exposes the full API type system, queries, and mutations to unauthenticated reconnaissance.",
        "remediation": "Disable GraphQL introspection and GraphiQL UI in production builds based on environment configuration.",
    },

    # -----------------------------------------------------------------------
    # BINFRA / BCICD — Infrastructure, Docker, Terraform & CI/CD Security
    # -----------------------------------------------------------------------
    {
        "id": "BINFRA001",
        "title": "Docker Container Running as Root",
        "severity": "Medium",
        "confidence": "High",
        "extensions": {".dockerfile", ".yml", ".yaml"},
        "pattern": r"""(?i)(?:^\s*USER\s+root\b|^\s*FROM\s+\S+(?![\s\S]{0,600}\bUSER\s+(?!root\b)\S+))""",
        "description": "A container configuration explicitly specifies `USER root` or defines a stage without switching to a non-root `USER`.",
        "impact": "A container breakout while running as root can compromise the host system.",
        "remediation": "Add a USER instruction with a non-root user before the final CMD or ENTRYPOINT. Create the user with addgroup/adduser in the build stage.",
    },
    {
        "id": "BINFRA002",
        "title": "Secret Passed as Docker Build ARG",
        "severity": "High",
        "confidence": "Medium",
        "extensions": {".dockerfile", ".yml", ".yaml"},
        "pattern": r"""(?i)\bARG\s+(?:api[_-]?key|secret|password|token|private[_-]?key|access[_-]?key)\b""",
        "description": "A sensitive value is passed as a Docker build argument.",
        "impact": "Docker build ARGs are stored in image layer metadata and visible in `docker history`. They should never be used for secrets.",
        "remediation": "Use Docker Buildkit secrets (--secret), runtime ENV vars, or a secrets manager. Never bake credentials into image layers.",
    },
    {
        "id": "BINFRA003",
        "title": "Infrastructure Config Exposes Wildcard Network Access (0.0.0.0/0)",
        "severity": "High",
        "confidence": "Medium",
        "extensions": {".tf", ".tfvars", ".hcl", ".yml", ".yaml", ".json"},
        "pattern": r"""(?i)(?:cidr_blocks\s*=\s*\[\s*["']0\.0\.0\.0/0["']|acl\s*=\s*["']public-read(?:-write)?["']|publicly_accessible\s*=\s*true)""",
        "description": "An IaC resource allows unrestricted public internet ingress (`0.0.0.0/0`), public storage ACL, or public database access.",
        "impact": "Exposes cloud databases, admin ports, or storage buckets to unauthorized external scanning and exploitation.",
        "remediation": "Restrict `cidr_blocks` to trusted VPC/VPN subnets, disable `publicly_accessible`, and enforce private S3/storage ACLs.",
    },
    {
        "id": "BINFRA004",
        "title": "Privileged Container or Docker Socket Mount Configured",
        "severity": "Critical",
        "confidence": "High",
        "extensions": {".yml", ".yaml", ".dockerfile", ".tf"},
        "pattern": r"""(?i)(?:privileged\s*:\s*true|/var/run/docker\.sock|SYS_ADMIN|CAP_SYS_ADMIN)""",
        "description": "A container configuration enables `privileged: true`, `CAP_SYS_ADMIN`, or mounts `/var/run/docker.sock`.",
        "impact": "Grants near-root host access to any process or attacker inside the container.",
        "remediation": "Remove `privileged: true`, drop unnecessary Linux capabilities, and avoid mounting the host Docker socket inside application containers.",
    },
    {
        "id": "BCICD001",
        "title": "CI/CD Workflow Command Injection via Untrusted Event Expression",
        "severity": "Critical",
        "confidence": "High",
        "extensions": {".yml", ".yaml"},
        "pattern": r"""\$\{\{\s*github\.event\.(?:issue|pull_request|comment|discussion|head_commit|commits)\.(?:title|body|head\.ref|message)\s*\}\}""",
        "description": "A CI/CD workflow interpolates untrusted GitHub event metadata (`issue.title`, PR title/body, commit message, branch ref) directly into shell commands.",
        "impact": "Fork contributors can inject arbitrary shell commands into CI runners and steal CI secrets/tokens.",
        "remediation": "Pass untrusted expressions through an intermediate `env:` variable and quote `\"$VAR\"` inside shell scripts.",
    },
    {
        "id": "BCICD002",
        "title": "CI/CD Workflow Uses pull_request_target Trigger",
        "severity": "High",
        "confidence": "Medium",
        "extensions": {".yml", ".yaml"},
        "pattern": r"""(?i)\bpull_request_target\s*:""",
        "description": "A GitHub Actions workflow triggers on `pull_request_target`, which runs with write permissions and repository secrets.",
        "impact": "Checking out and building untrusted PR code under `pull_request_target` allows privilege escalation and secret exfiltration.",
        "remediation": "Prefer `pull_request` for untrusted builds/tests, or never check out/execute the PR head ref under `pull_request_target`.",
    },

    # -----------------------------------------------------------------------
    # BLOGIC — Application-level logic issues
    # -----------------------------------------------------------------------
    {
        "id": "BLOGIC001",
        "title": "Broad Exception Handling Suppresses Errors",
        "severity": "Low",
        "confidence": "Low",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:except\s+Exception\s*:\s*\n?\s*pass|catch\s*\([^)]*\)\s*\{\s*\}|catch\s*\(\s*Exception\s+\w+\s*\)\s*\{\s*\}|\}\s*catch\s*\([^)]*\)\s*\{[^}]{0,30}\})""",
        "description": "A broad exception handler suppresses errors silently.",
        "impact": "Silent exception handling hides security-relevant errors, makes debugging difficult, and may mask failed security checks.",
        "remediation": "Log caught exceptions at an appropriate level. Handle specific exception types. Never silently swallow exceptions in security-critical code paths.",
    },
    {
        "id": "BLOGIC002",
        "title": "Insecure Direct Object Reference (IDOR) Risk",
        "severity": "High",
        "confidence": "Low",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:get|find|fetch|load|delete|update)\s*\([^)]*(?:req\.|request\.|params\.|query\.)(?:id|uuid|user_id|account_id|order_id|document_id)\b[^)]*\)""",
        "description": "A data access operation uses a user-supplied identifier without apparent authorization checks.",
        "impact": "Attackers may manipulate object IDs to access or modify other users' data (IDOR vulnerability).",
        "remediation": "Implement authorization checks verifying the current user owns or has permission to access the requested resource. Use indirect references (e.g., user-specific lists) instead of direct IDs.",
    },
    {
        "id": "BLOGIC003",
        "title": "Missing Authorization Check on Sensitive Endpoint",
        "severity": "High",
        "confidence": "Low",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:@(?:app|router|controller)\.(?:post|put|patch|delete)\s*\([^)]*["'][^"']*(?:admin|delete|remove|transfer|approve|reject|reset|password|credit|billing)[^"']*["'])""",
        "description": "A sensitive state-changing endpoint may lack explicit authorization/role checks.",
        "impact": "Unauthenticated or unauthorized users may perform privileged actions.",
        "remediation": "Add explicit authorization middleware or decorators (e.g., @login_required, @require_role('admin')) on all sensitive endpoints.",
    },
    {
        "id": "BLOGIC004",
        "title": "Business Logic Bypass — Price/Quantity Manipulation",
        "severity": "High",
        "confidence": "Low",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:price|amount|total|quantity|qty|discount|coupon)\s*[=:]?\s*(?:req\.|request\.|params\.|query\.|body\.)""",
        "description": "User-supplied input directly influences financial values (price, quantity, discount) without server-side validation.",
        "impact": "Attackers can manipulate order totals, apply unauthorized discounts, or bypass payment logic.",
        "remediation": "Calculate all financial values server-side from trusted catalog data. Validate quantities against inventory. Never trust client-provided prices or discounts.",
    },
    {
        "id": "BLOGIC005",
        "title": "Insecure Password Reset / Account Recovery Flow",
        "severity": "High",
        "confidence": "Low",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:reset|forgot).*(?:password|token).*(?:email|user).*(?:send|generate).*(?:token|code|link)(?![\s\S]{0,300}(?:expire|expir|rate.?limit|one.?time|single.?use|store|hash))""",
        "description": "Password reset token generation may lack expiration, single-use enforcement, or secure delivery.",
        "impact": "Predictable or reusable reset tokens enable account takeover.",
        "remediation": "Generate cryptographically random tokens, store hashed with expiration, enforce single-use, and deliver via verified email/SMS only.",
    },
    {
        "id": "BLOGIC006",
        "title": "Race Condition in Critical Operation",
        "severity": "Medium",
        "confidence": "Low",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:balance|inventory|stock|credit|quota|limit)\s*[-+]=|(?:balance|inventory|stock|credit)\s*=\s*(?:balance|inventory|stock|credit)\s*[-+]""",
        "description": "A non-atomic read-modify-write pattern on a critical value (balance, inventory, quota) may allow race conditions.",
        "impact": "Concurrent requests can bypass limits, overdraw balances, or oversell inventory.",
        "remediation": "Use database transactions with row-level locking (SELECT FOR UPDATE), atomic operations (UPDATE ... SET col = col - X), or distributed locks for critical sections.",
    },

    # -----------------------------------------------------------------------
    # BACCESS — Broken Access Control
    # -----------------------------------------------------------------------
    {
        "id": "BACCESS001",
        "title": "Missing Authentication on API Endpoint",
        "severity": "Critical",
        "confidence": "Low",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:@(?:app|router|blueprint|controller)\.(?:get|post|put|patch|delete)\s*\([^)]*["'][^"']*["'])(?![\s\S]{0,300}(?:@(?:login_required|auth_required|jwt_required|authorize|require_auth|permission|role|policy)|security\s*=|dependencies\s*=\s*\[))""",
        "description": "An API route handler appears to lack any authentication/authorization decorator or dependency.",
        "impact": "Unauthenticated access to potentially sensitive functionality or data.",
        "remediation": "Add authentication requirement to all non-public endpoints. Use framework auth middleware, decorators, or dependency injection for access control.",
    },
    {
        "id": "BACCESS002",
        "title": "Overly Permissive Role/Authorization Check",
        "severity": "High",
        "confidence": "Low",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:role|permission|policy|authorize)\s*[=:]\s*["']?(?:user|member|guest|any|all|authenticated)["']?""",
        "description": "An authorization check permits broad roles (user, member, guest, any) on a potentially sensitive operation.",
        "impact": "Low-privilege users may perform actions intended for administrators or specific roles.",
        "remediation": "Use least-privilege role checks. Require specific roles/permissions (e.g., 'admin', 'finance_manager') rather than generic 'authenticated' or 'user'.",
    },
    {
        "id": "BACCESS003",
        "title": "Broken Function Level Authorization — Admin Endpoint Exposure",
        "severity": "Critical",
        "confidence": "Medium",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:@(?:app|router|controller)\.(?:get|post|put|patch|delete)\s*\([^)]*["'][^"']*(?:admin|manage|dashboard|config|setting|user|role|permission|audit)[^"']*["'])(?![\s\S]{0,300}(?:@(?:admin_required|require_admin|require_role|has_role|policy).*admin))""",
        "description": "An administrative or management endpoint may lack admin-specific authorization checks.",
        "impact": "Regular users may access administrative functionality, leading to privilege escalation.",
        "remediation": "Enforce explicit admin/role checks on all management endpoints. Use dedicated admin middleware or policy enforcement.",
    },
    {
        "id": "BACCESS004",
        "title": "URL-Based Access Control Bypass Risk",
        "severity": "Medium",
        "confidence": "Low",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:redirect|location\.href|window\.location|Response\.redirect)\s*\([^)]*(?:req\.|request\.|params\.|query\.|next=|return_url=|redirect_url=)""",
        "description": "A redirect uses user-supplied input without validating the target is within the allowed domain.",
        "impact": "Open redirect can be used for phishing or bypassing access controls.",
        "remediation": "Validate redirect targets against an allowlist of safe URLs. Use relative paths only. Never trust user-supplied 'next' or 'redirect' parameters.",
    },
    {
        "id": "BACCESS005",
        "title": "Missing Authorization on GraphQL Resolver / RPC Method",
        "severity": "High",
        "confidence": "Low",
        "extensions": {".js", ".ts", ".py", ".java", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:resolver|resolve|mutation|query)\s*[:=]\s*(?:async\s+)?\([^)]*\)\s*\{[\s\S]{0,100}(?:req\.|context\.|info\.)(?:user|id|email)(?![\s\S]{0,100}(?:check|authorize|permission|role|policy|guard))""",
        "description": "A GraphQL resolver or RPC method accesses user context but may not verify authorization.",
        "impact": "Attackers can invoke sensitive GraphQL mutations/queries without proper permissions.",
        "remediation": "Add authorization guards at the resolver level or use schema directives (@auth, @hasRole). Verify user permissions for each sensitive field/mutation.",
    },

    # -----------------------------------------------------------------------
    # BCLIENT — Client-Side Vulnerabilities (XSS, CSP, etc.)
    # -----------------------------------------------------------------------
    {
        "id": "BCLIENT001",
        "title": "Reflected Cross-Site Scripting (XSS) Risk",
        "severity": "High",
        "confidence": "Medium",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs", ".html", ".htm", ".jsp", ".cshtml", ".razor"},
        "pattern": r"""(?i)(?:render|response\.write|echo|print|out\.write|Response\.Write|@Html\.Raw|DangerouslySetInnerHTML|v-html\s*=\s*|innerHTML\s*=\s*|outerHTML\s*=\s*|document\.write\s*\([^)]*(?:req\.|request\.|params\.|query\.|_GET|_POST|_REQUEST|location\.|search|hash))""",
        "description": "User input is directly rendered into HTML/JavaScript context without output encoding.",
        "impact": "Attackers can inject malicious scripts executed in victims' browsers, leading to session hijacking, credential theft, or defacement.",
        "remediation": "Use context-aware output encoding (HTML entity, JavaScript, CSS, URL). Prefer template engines with auto-escaping. Never use dangerouslySetInnerHTML, v-html, or @Html.Raw with untrusted data.",
    },
    {
        "id": "BCLIENT002",
        "title": "Stored XSS Risk — User Input Stored and Later Rendered",
        "severity": "High",
        "confidence": "Low",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:save|create|update|insert|store)\s*\([^)]*(?:req\.|request\.|params\.|body\.|_POST|_REQUEST).*(?:comment|message|post|bio|description|review|feedback|name|title)(?![\s\S]{0,200}(?:sanitize|escape|encode|strip|validate))""",
        "description": "User-supplied content is stored without apparent sanitization and may be rendered later.",
        "impact": "Persistent XSS payloads execute whenever the stored content is viewed by any user.",
        "remediation": "Sanitize stored HTML content with a strict allowlist (e.g., DOMPurify, bleach). Apply output encoding when rendering. Store raw input, sanitize on output.",
    },
    {
        "id": "BCLIENT003",
        "title": "Content Security Policy (CSP) Missing or Weak",
        "severity": "Medium",
        "confidence": "High",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".conf", ".cfg", ".htaccess", ".cjs", ".mjs", ".html", ".htm"},
        "pattern": r"""(?i)(?:Content-Security-Policy|Content_Security_Policy|CSP)\s*[=:]\s*["']?(?:default-src\s+\*|script-src\s+\*|unsafe-inline|unsafe-eval|data:|http:|'self'\s+\*)|(?:csp\s*[=:]\s*\{[^}]*['"](?:default|script)-src['"]\s*:\s*["']\*)""",
        "description": "Content Security Policy allows unsafe-inline, unsafe-eval, wildcards, or HTTP sources.",
        "impact": "Weak CSP fails to mitigate XSS and data injection attacks.",
        "remediation": "Define a strict CSP: default-src 'self'; script-src 'self' (specific trusted domains); style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'. Avoid unsafe-inline/unsafe-eval.",
    },
    {
        "id": "BCLIENT004",
        "title": "Missing or Insecure Subresource Integrity (SRI)",
        "severity": "Low",
        "confidence": "Low",
        "extensions": {".html", ".htm", ".jsp", ".cshtml", ".razor", ".py", ".php", ".js", ".ts"},
        "pattern": r"""(?i)<script[^>]*src\s*=\s*["']https?://[^"']*["'][^>]*>(?!.*integrity\s*=)""",
        "description": "An external script is loaded without Subresource Integrity (integrity attribute).",
        "impact": "If the third-party CDN is compromised, malicious code executes on all pages using the script.",
        "remediation": "Add integrity and crossorigin attributes to all external script and link tags. Generate hashes via: sha384-<base64>.",
    },
    {
        "id": "BCLIENT005",
        "title": "Insecure Cookie Configuration — Missing HttpOnly/Secure/SameSite",
        "severity": "High",
        "confidence": "Medium",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs", ".conf", ".cfg"},
        "pattern": r"""(?i)(?:setcookie|cookie\s*\(\s*[^,]+,\s*[^,]+,\s*[^)]*\b(?:httponly\s*:\s*false|secure\s*:\s*false|samesite\s*:\s*['"]?(?:none|)['"]?))|(?:SESSION_COOKIE_HTTPONLY\s*=\s*False|SESSION_COOKIE_SECURE\s*=\s*False|SESSION_COOKIE_SAMESITE\s*=\s*['"]?None['"]?)""",
        "description": "Session/authentication cookies lack HttpOnly, Secure, or SameSite=Lax/Strict attributes.",
        "impact": "Cookies accessible to JavaScript (XSS), transmitted over HTTP, or sent cross-site (CSRF).",
        "remediation": "Set HttpOnly=True, Secure=True, SameSite='Lax' (or 'Strict') on all authentication cookies. Configure at framework level.",
    },
    {
        "id": "BCLIENT006",
        "title": "DOM-based XSS Sink",
        "severity": "High",
        "confidence": "Medium",
        "extensions": {".js", ".ts", ".cjs", ".mjs", ".html", ".htm"},
        "pattern": r"""(?i)(?:location\.(?:href|hash|search)|document\.(?:URL|referrer|domain)|window\.name|localStorage|sessionStorage|postMessage)\b.{0,100}(?:eval|setTimeout|setInterval|Function|innerHTML|outerHTML|insertAdjacentHTML|document\.write|execScript|jQuery|angular\.element|\$\()""",
        "description": "Data from a DOM XSS source (location, referrer, storage) flows into an execution sink without sanitization.",
        "impact": "Client-side code executes attacker-controlled payloads from URL fragments, storage, or cross-origin messages.",
        "remediation": "Validate/sanitize all data from DOM sources before using in sinks. Use textContent instead of innerHTML. Avoid eval/Function with dynamic input.",
    },

    # -----------------------------------------------------------------------
    # BSupply — Supply Chain Vulnerabilities
    # -----------------------------------------------------------------------
    {
        "id": "BSUPPLY001",
        "title": "Dependency Confusion — Internal/Private Package Identifier Indicator",
        "severity": "Medium",
        "confidence": "Low",
        "extensions": {".json", ".toml", ".xml", ".gradle", ".txt", ".lock", ".yaml", ".yml"},
        "pattern": r"""(?i)["'](?:internal|private|corp)[_-][a-z0-9._-]{2,}["']""",
        "description": "A manifest references an unscoped internal/corp-prefixed package name that could be vulnerable to dependency confusion.",
        "impact": "Attackers can publish packages with matching names to public registries unless scoped/pinned registry rules are enforced.",
        "remediation": "Use scoped packages (@org/package), configure private registry scoping, and verify lockfile integrity hashes.",
    },
    {
        "id": "BSUPPLY002",
        "title": "Unpinned / Floating Dependency Version",
        "severity": "Medium",
        "confidence": "High",
        "extensions": {".json", ".toml", ".xml", ".gradle", ".txt", ".yaml", ".yml"},
        "pattern": r"""(?i)(?:"(?:dependencies|devDependencies|peerDependencies|optionalDependencies)"\s*:\s*\{[^}]*":\s*["'](?:\^|~|>|>=|<|<=|\*|latest|x|X)["']|version\s*[=:]\s*["']?(?:\+|LATEST|RELEASE|SNAPSHOT|latest|[\^~]?\d+\.\d+\.\d+-(?:alpha|beta|rc|SNAPSHOT))|<version>[\^~]?\d+\.\d+\.\d+-(?:alpha|beta|rc|SNAPSHOT)</version>|implementation\s+["'][^"']+:[\^~]?\d+\.\d+\.\d+-(?:alpha|beta|rc|SNAPSHOT)["'])""",
        "description": "A dependency uses a version range, wildcard, or pre-release tag instead of a pinned exact version.",
        "impact": "Automatic updates can introduce breaking changes or malicious code without review.",
        "remediation": "Pin all dependencies to exact versions. Use lock files (package-lock.json, yarn.lock, poetry.lock). Enable Dependabot/Renovate for reviewed updates.",
    },
    {
        "id": "BSUPPLY003",
        "title": "Known Vulnerable Dependency Pattern",
        "severity": "High",
        "confidence": "Low",
        "extensions": {".json", ".toml", ".xml", ".gradle", ".txt", ".lock", ".yaml", ".yml"},
        "pattern": r"""(?i)(?:lodash@(?:4\.17\.(?:[0-9]|1[0-5])|3\.)|moment@2\.(?:[0-9]|1[0-9]|2[0-8])\.|jquery@(?:1\.(?:[0-9]\.)|2\.(?:[0-1]\.)|3\.(?:[0-3]\.))|axios@(?:0\.(?:[0-9]|1[0-9]|2[0-1])\.)|express@(?:4\.(?:[0-9]|1[0-6])\.)|request@2\.|node-fetch@2\.|minimist@(?:0\.|1\.2\.[0-4])|tar@(?:[0-3]\.|4\.[0-3]\.|5\.[0-1]\.)|adm-zip@(?:0\.(?:[0-3]\.)|0\.4\.[0-6])|shelljs@(?:0\.(?:[0-7]\.)|0\.8\.[0-3])|event-stream@(?:3\.3\.[0-5]|4\.0\.[0-1])|flatmap-stream@0\.1\.1|ua-parser-js@(?:0\.(?:[0-9]\.)|1\.(?:[0-9]\.)|2\.(?:[0-9]\.)))""",
        "description": "A dependency version matches a known vulnerable package/version pattern (e.g., lodash prototype pollution, event-stream supply chain attack).",
        "impact": "Known vulnerabilities in dependencies can be exploited to compromise the application.",
        "remediation": "Update to patched versions immediately. Run `npm audit`, `pip-audit`, `snyk test`, or `OWASP Dependency Check` regularly. Pin to fixed versions.",
    },
    {
        "id": "BSUPPLY004",
        "title": "Git Dependency Without Commit Hash",
        "severity": "Medium",
        "confidence": "High",
        "extensions": {".json", ".toml", ".txt", ".yaml", ".yml"},
        "pattern": r"""(?i)(?:git\+https?://|github:|gitlab:|bitbucket:).*#(?:main|master|develop|dev|HEAD|v?\d+\.\d+)(?![\w]{40})""",
        "description": "A Git dependency references a branch or tag instead of an immutable commit hash.",
        "impact": "The dependency can change without notice if the branch/tag is moved or force-pushed.",
        "remediation": "Always pin Git dependencies to full commit SHA (40-char hex). Use `git+https://...#<commit-sha>`.",
    },
    {
        "id": "BSUPPLY005",
        "title": "Insecure Package Registry Configuration",
        "severity": "Medium",
        "confidence": "Medium",
        "extensions": {".npmrc", ".yarnrc", ".pnpmrc", ".pip", "pip.conf", "requirements.txt", "pyproject.toml", "settings.xml", "gradle.properties"},
        "pattern": r"""(?i)(?:registry\s*[=:]\s*https?://(?:npm|pypi|maven|nuget|rubygems|crates|pkg|registry)\.(?!github\.gitlab\.bitbucket)[a-z0-9.-]+)|(?:index-url\s*[=:]\s*https?://(?!pypi\.org|files\.pythonhosted\.org))|(?:always-auth\s*=\s*true.*_auth\s*[=:])""",
        "description": "Package manager configured to use an unverified or non-standard registry.",
        "impact": "Dependencies may be resolved from untrusted sources, enabling supply chain attacks.",
        "remediation": "Use official registries only (npmjs.org, pypi.org, mavenCentral, nuget.org). Verify registry URLs. Enable 2FA on publish accounts.",
    },
    {
        "id": "BSUPPLY006",
        "title": "CI/CD Pipeline Uses Unpinned Action / Image",
        "severity": "High",
        "confidence": "High",
        "extensions": {".yml", ".yaml", ".github", "gitlab-ci", ".circleci", "azure-pipelines", "bitbucket-pipelines"},
        "pattern": r"""(?i)(?:uses:\s*[\w-]+/[\w-]+@(?:main|master|v?\d+(?:\.\d+)?$)|image:\s*[\w./-]+:(?:latest|main|master|[0-9]+$))""",
        "description": "A CI/CD workflow references a GitHub Action or Docker image by mutable tag (main, master, latest, major version) instead of immutable SHA/digest.",
        "impact": "The action/image can be modified by its maintainer, potentially injecting malicious code into the pipeline.",
        "remediation": "Pin GitHub Actions to full commit SHA (e.g., `uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683`). Pin Docker images by digest (`image: repo/image@sha256:...`).",
    },

    # -----------------------------------------------------------------------
    # BLOGGING — Logging and Monitoring Failures
    # -----------------------------------------------------------------------
    {
        "id": "BLOGGING001",
        "title": "Sensitive Data Logged",
        "severity": "High",
        "confidence": "Medium",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:log|logger|console\.(?:log|info|warn|error|debug)|System\.out\.print|print\s*\().*?(?:password|passwd|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|credit.?card|ssn|social.?security|pin|private.?key|authorization|bearer|cookie|session).*(?:=|:).*\w""",
        "description": "Logging statements may output sensitive data (passwords, tokens, PII, credentials).",
        "impact": "Secrets and PII exposed in log files, SIEM systems, and log aggregation platforms.",
        "remediation": "Never log sensitive values. Use structured logging with field redaction. Mask/secrets in log output. Implement log sanitization filters.",
    },
    {
        "id": "BLOGGING002",
        "title": "Missing Security Event Logging",
        "severity": "Medium",
        "confidence": "Low",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:login|authenticate|signin|logout|password.?change|password.?reset|permission.?change|role.?assign|admin.?action|privilege.?escalat|2fa|mfa|api.?key.?generat)(?![\s\S]{0,200}(?:log|audit|track|record|monitor|event))""",
        "description": "Security-relevant events (authentication, authorization changes, admin actions) may not be logged.",
        "impact": "Lack of audit trail hinders incident detection, investigation, and compliance.",
        "remediation": "Log all authentication events (success/failure), authorization changes, admin actions, and privileged operations. Include user ID, timestamp, IP, and outcome.",
    },
    {
        "id": "BLOGGING003",
        "title": "Insufficient Log Detail for Forensics",
        "severity": "Low",
        "confidence": "Low",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs", ".conf", ".cfg", ".yaml", ".yml"},
        "pattern": r"""(?i)(?:log(?:ging)?\.?(?:level|format|pattern)\s*[=:]\s*["']?(?:ERROR|WARN|WARNING|CRITICAL|FATAL)["']?)""",
        "description": "Log level is set to only capture errors/warnings, missing informational/debug events needed for forensics.",
        "impact": "Critical context for incident investigation is absent from logs.",
        "remediation": "Configure appropriate log levels (INFO for production, DEBUG for staging). Include request ID, user ID, IP, user-agent, and correlation IDs in structured JSON format.",
    },
    {
        "id": "BLOGGING004",
        "title": "Log Injection / Log Forging Risk",
        "severity": "Medium",
        "confidence": "Low",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:log|logger|console\.(?:log|info|warn|error)).*?(?:\n|\r|%n|%r).*?(?:req\.|request\.|params\.|query\.|_GET|_POST|_REQUEST|input\b)""",
        "description": "User-controlled input is logged without sanitization, allowing log injection (newlines, fake entries).",
        "impact": "Attackers can forge log entries, hide malicious activity, or corrupt log parsing/analysis.",
        "remediation": "Sanitize all user input before logging (strip newlines, carriage returns). Use structured logging with explicit fields rather than string interpolation.",
    },
    {
        "id": "BLOGGING005",
        "title": "Missing Log Integrity / Tamper Protection",
        "severity": "Medium",
        "confidence": "Low",
        "extensions": {".conf", ".cfg", ".yaml", ".yml", ".xml", ".properties", ".ini"},
        "pattern": r"""(?i)(?:log|audit|syslog|fluentd|logstash|filebeat|splunk|elasticsearch).*?(?:output|sink|handler|appender).*?(?:file|stdout|console)(?!.*(?:integrity|sign|hash|hmac|immutable|append.?only|WORM))""",
        "description": "Log output configuration lacks integrity protection (signing, hashing, immutable storage).",
        "impact": "Logs can be modified or deleted by attackers to cover tracks.",
        "remediation": "Forward logs to centralized, tamper-evident storage (SIEM, CloudWatch, Elastic with ILM). Enable log signing/hashing. Use append-only/WORM storage for critical audit logs.",
    },

    # -----------------------------------------------------------------------
    # BDOS — Rate Limiting / DoS Vulnerabilities
    # -----------------------------------------------------------------------
    {
        "id": "BDOS001",
        "title": "Unbounded Resource Allocation — Large Request Body",
        "severity": "Medium",
        "confidence": "Medium",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".conf", ".cfg", ".yaml", ".yml", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:body.?parser|json\(\)|urlencoded\(\)|multipart\(\)|raw\(\)|express\.json|express\.urlencoded|body-parser|koa-body|multer|busboy|formidable)(?![\s\S]{0,200}(?:limit|max|size)\s*[=:]\s*["']?\d)""",
        "description": "Request body parser configured without size limits, allowing arbitrarily large payloads.",
        "impact": "Memory exhaustion DoS via large request bodies (JSON, multipart, form data).",
        "remediation": "Set explicit body size limits (e.g., `limit: '1mb'` in Express, `client_max_body_size` in Nginx, `maxContentLength` in Spring).",
    },
    {
        "id": "BDOS002",
        "title": "Missing Rate Limiting on Expensive Operation",
        "severity": "Medium",
        "confidence": "Low",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:export|generate|render|convert|process|transform|compile|build|pdf|excel|report|search|analyze|ml|ai|encrypt|decrypt|hash|backup|import|bulk|batch)\s*\([^)]*(?:req\.|request\.)(?![\s\S]{0,300}(?:throttle|rate.?limit|RateLimit|slow.?down|limiter|queue|job))""",
        "description": "A potentially resource-intensive endpoint lacks rate limiting or queueing.",
        "impact": "Attackers can trigger expensive operations repeatedly, causing resource exhaustion and DoS.",
        "remediation": "Apply rate limiting to expensive endpoints. Offload heavy work to async job queues with concurrency limits. Implement request validation and timeouts.",
    },
    {
        "id": "BDOS003",
        "title": "Regular Expression DoS (ReDoS) Risk",
        "severity": "Medium",
        "confidence": "Low",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:re\.(?:compile|search|match|findall|sub|split)|new\s+RegExp\(|RegExp\(|/\^/.*(?:\*\+|\+\*|\(\?\:.*\)[\*\+]{2,}|\(.*[\*\+]\)[\*\+]{2,}|\[\^.*\]\+.*[\*\+]))""",
        "description": "A regular expression pattern may be vulnerable to catastrophic backtracking (ReDoS) on crafted input.",
        "impact": "A single malicious input can consume 100% CPU for extended periods, causing DoS.",
        "remediation": "Avoid nested quantifiers (`(a+)+`, `(a*)*`). Use possessive quantifiers or atomic groups. Prefer string methods (startsWith, includes) for simple checks. Set regex timeouts.",
    },
    {
        "id": "BDOS004",
        "title": "Unbounded Pagination / Result Set",
        "severity": "Low",
        "confidence": "Low",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:limit|take|top|max.?results|page.?size)\s*[=:]\s*(?:req\.|request\.|params\.|query\.|_GET|_POST)(?![\s\S]{0,100}(?:min|max|clamp|validate|Math\.min|min\())""",
        "description": "A query limit/pagination parameter accepts user input without upper bound validation.",
        "impact": "Attackers can request massive result sets, exhausting memory and database resources.",
        "remediation": "Enforce maximum page size (e.g., `min(requested_limit, 100)`). Validate and clamp all pagination parameters server-side.",
    },
    {
        "id": "BDOS005",
        "title": "Missing Timeout on External HTTP Call",
        "severity": "Medium",
        "confidence": "Medium",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:requests\.(?:get|post|put|patch|delete|request)|http\.(?:get|post|put|patch|delete|request)|axios\.(?:get|post|put|patch|delete|request)|fetch\s*\(|HttpClient|OkHttpClient|RestTemplate)(?![\s\S]{0,200}(?:timeout|read.?timeout|connect.?timeout|deadline)\s*[=:]\s*\d)""",
        "description": "An outbound HTTP call lacks a timeout, allowing slow/hanging external services to block threads indefinitely.",
        "impact": "Thread pool exhaustion and application hang when downstream services are slow or unresponsive.",
        "remediation": "Set explicit connect and read timeouts on all HTTP clients (e.g., `timeout=10` in requests, `timeout: 5000` in axios). Use circuit breakers for resilience.",
    },

    # -----------------------------------------------------------------------
    # BINJECTION — Additional Injection Variants (LDAP, XPath, NoSQL, Template)
    # -----------------------------------------------------------------------
    {
        "id": "BINJECTION001",
        "title": "LDAP Injection Risk",
        "severity": "High",
        "confidence": "Medium",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:ldap|directory).*(?:search|filter|bind).*?(?:\(|&|\||\!|\(|\))(?:req\.|request\.|params\.|query\.|_GET|_POST|_REQUEST)""",
        "description": "User input is incorporated into an LDAP search filter without sanitization.",
        "impact": "Attackers can manipulate LDAP queries to bypass authentication, enumerate directory, or modify entries.",
        "remediation": "Use LDAP escaping functions (e.g., `ldap3.utils.conv.escape_filter_chars` in Python, `LdapEncode` in Java). Never concatenate user input into LDAP filters.",
    },
    {
        "id": "BINJECTION002",
        "title": "XPath Injection Risk",
        "severity": "High",
        "confidence": "Medium",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:xpath|xmllint|etree|ElementTree|DOMDocument|SimpleXMLElement|javax\.xml\.xpath).*?(?:eval|query|select|compile).*?(?:req\.|request\.|params\.|query\.|_GET|_POST|_REQUEST)""",
        "description": "User input is used directly in an XPath expression without parameterization.",
        "impact": "Attackers can inject XPath expressions to access unauthorized XML data or bypass logic.",
        "remediation": "Use parameterized XPath (e.g., `//user[@id=$id]` with variable binding). Validate/sanitize input against allowlist.",
    },
    {
        "id": "BINJECTION003",
        "title": "NoSQL Injection — MongoDB $where / JavaScript Execution",
        "severity": "Critical",
        "confidence": "Medium",
        "extensions": {".js", ".ts", ".py", ".java", ".cjs", ".mjs"},
        "pattern": r"""(?i)\$where\s*:\s*(?:function|\().*?(?:req\.|request\.|params\.|query\.|body\.|this\.)""",
        "description": "A MongoDB $where clause uses JavaScript with user-controlled input.",
        "impact": "Arbitrary JavaScript execution in the database engine, leading to data exfiltration or DoS.",
        "remediation": "Never use $where with user input. Use native query operators ($eq, $in, $regex with allowlisted patterns). Validate all query parameters.",
    },
    {
        "id": "BINJECTION004",
        "title": "Template Injection (SSTI) — Jinja2 / Twig / Freemarker / Velocity",
        "severity": "Critical",
        "confidence": "Medium",
        "extensions": {".py", ".php", ".java", ".js", ".ts", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:render_template_string|from_string|Environment\(.*?\)|Template\(|compile_string|process|evaluate|render)\s*\([^)]*(?:req\.|request\.|params\.|query\.|_GET|_POST|_REQUEST|input\b)""",
        "description": "A server-side template engine renders user-supplied input as a template.",
        "impact": "Remote code execution via template injection (e.g., `{{7*7}}`, `${7*7}`, `#{7*7}`, `{{config.__class__.__init__.__globals__}}`).",
        "remediation": "Never pass user input as the template source. Use pre-compiled templates with user data as context variables only. Enable sandbox mode if available.",
    },
    {
        "id": "BINJECTION005",
        "title": "Header Injection / Response Splitting",
        "severity": "High",
        "confidence": "Medium",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:setHeader|addHeader|header\s*\(|response\.header|res\.setHeader|HttpServletResponse\.setHeader)\s*\([^)]*(?:req\.|request\.|params\.|query\.|_GET|_POST|_REQUEST)(?![\s\S]{0,100}(?:validate|sanitize|encode|strip))""",
        "description": "User input is used directly in HTTP response headers without validation.",
        "impact": "Attackers can inject CRLF sequences to split responses, set arbitrary headers, or perform cache poisoning.",
        "remediation": "Validate header values against strict allowlists. Strip/encode CR/LF characters. Use framework header-setting APIs that handle encoding.",
    },
    {
        "id": "BINJECTION006",
        "title": "Email Header Injection",
        "severity": "High",
        "confidence": "Medium",
        "extensions": {".py", ".js", ".ts", ".java", ".php", ".cjs", ".mjs"},
        "pattern": r"""(?i)(?:sendmail|mail\s*\(|send_mail|EmailMessage|MIMEText|nodemailer|mailgun|sendgrid|smtp).*?(?:to|from|subject|cc|bcc)\s*[=:]\s*(?:req\.|request\.|params\.|query\.|_GET|_POST|_REQUEST)(?![\s\S]{0,100}(?:validate|sanitize|strip))""",
        "description": "User input used in email headers (To, From, Subject, Cc, Bcc) without sanitization.",
        "impact": "Attackers can inject additional recipients, modify subject, or send spam via header injection (CRLF).",
        "remediation": "Validate email addresses strictly (RFC 5322). Strip newlines from all header fields. Use email libraries that handle encoding.",
    },
]

_COMPILED_RULES = {
    rule["id"]: re.compile(rule["pattern"], re.MULTILINE)
    for rule in RULES
}

# Rules whose negative-lookahead checks inspect surrounding multi-line context window
_MULTILINE_CTX_RULES: set[str] = {
    "BINFRA001", "BRATE001", "BACCESS001", "BACCESS003", "BACCESS005",
    "BLOGGING002", "BDOS001", "BDOS002", "BDOS005", "BLOGIC005",
}

# Proven necessary lowercase substrings per rule (checked via fast C `in` before regex engine)
_RULE_FAST_TOKENS: dict[str, tuple[str, ...]] = {
    "BENV001": ("key", "secret", "token", "pass"),
    "BENV002": ("akia", "asia", "aroa", "aida"),
    "BENV003": ("token", "secret", "pass", "pwd", "credential"),
    "BENV004": ("-----begin",),
    "BSQL001": ("execute", "raw", "query", "select", "insert", "update", "delete", "where", "sqlcommand"),
    "BSQL002": ("query", "oci_execute"),
    "BSQL003": ("find",),
    "BCMD001": ("shell",),
    "BCMD002": ("exec", "system", "passthru", "popen", "proc_open"),
    "BCMD003": ("exec",),
    "BCMD004": ("eval",),
    "BCRY001": ("md5", "sha1", "sha-1"),
    "BCRY002": ("ecb",),
    "BCRY003": ("key", "iv", "vector", "salt"),
    "BCRY004": ("random", "rand("),
    "BJWT001": ("algorithm",),
    "BJWT002": ("verify", "jwt.decode"),
    "BJWT003": ("jwt",),
    "BAUTH001": ("cookie", "httponly", "secure"),
    "BAUTH002": ("password",),
    "BAUTH003": ("pass",),
    "BSEC001": ("debug",),
    "BSEC002": ("ssl", "https", "listen"),
    "BSEC003": ("origin",),
    "BSEC004": ("csrf",),
    "BSEC005": ("0.0.0.0", "listen"),
    "BSEC006": ("include", "require"),
    "BSEC007": ("unserialize", "pickle", "yaml.load", "objectinputstream", "readobject", "json.parse"),
    "BSEC008": ("render_template_string", "from_string", "evaluate", "render("),
    "BPATH001": ("open", "readfile", "files.read"),
    "BXXE001": ("parse", "documentbuilderfactory", "simplexml_load", "xmlreader"),
    "BHTTP001": ("http://",),
    "BHTTP002": ("verify", "rejectunauthorized", "trustmanager"),
    "BRATE001": ("login", "authenticate", "signin", "token", "password"),
    "BWEB001": ("autoindex", "indexes"),
    "BWEB002": ("nosniff", "x-frame-options", "xss", "content-security-policy", "frame-ancestors"),
    "BWEB003": ("alias", "root", "documentroot", ".env"),
    "BAPI001": ("requests.", "urlopen", "httpx.", "axios.", "fetch", "http.", "curl_exec", "httpclient"),
    "BAPI002": (".create", ".update", "findoneandupdate", "updateone", "**"),
    "BAPI003": ("traceback", "stack", "getstacktrace", "str("),
    "BAPI004": ("introspection", "graphiql"),
    "BINFRA001": ("user", "from"),
    "BINFRA002": ("arg",),
    "BINFRA003": ("0.0.0.0/0", "public-read", "publicly_accessible"),
    "BINFRA004": ("privileged", "docker.sock", "sys_admin"),
    "BCICD001": ("github.event.",),
    "BCICD002": ("pull_request_target",),
    "BLOGIC001": ("except", "catch"),
    "BLOGIC002": ("get", "find", "fetch", "load", "delete", "update"),
    "BLOGIC003": ("@app.", "@router.", "@controller.", "router.", "app."),
    "BLOGIC004": ("price", "amount", "total", "quantity", "qty", "discount", "coupon"),
    "BLOGIC005": ("reset", "forgot"),
    "BLOGIC006": ("balance", "inventory", "stock", "credit", "quota", "limit"),
    "BACCESS001": ("@app.", "@router.", "@blueprint.", "@controller."),
    "BACCESS002": ("role", "permission", "policy", "authorize"),
    "BACCESS003": ("admin", "manage", "dashboard", "config", "setting", "user", "role", "permission", "audit"),
    "BACCESS004": ("redirect", "location.href", "window.location"),
    "BACCESS005": ("resolver", "resolve", "mutation", "query"),
    "BCLIENT001": ("render", "write", "echo", "print", "html", "innerhtml", "outerhtml"),
    "BCLIENT002": ("save", "create", "update", "insert", "store"),
    "BCLIENT003": ("content-security-policy", "content_security_policy", "csp"),
    "BCLIENT004": ("<script",),
    "BCLIENT005": ("cookie",),
    "BCLIENT006": ("location.", "document.", "window.name", "storage", "postmessage"),
    "BSUPPLY001": ("internal", "private", "corp"),
    "BSUPPLY002": ("dependencies", "version", "implementation"),
    "BSUPPLY003": ("lodash", "moment", "jquery", "axios", "express", "request", "node-fetch", "minimist", "tar", "adm-zip", "shelljs", "event-stream", "flatmap-stream", "ua-parser-js"),
    "BSUPPLY004": ("git+", "github:", "gitlab:", "bitbucket:"),
    "BSUPPLY005": ("registry", "index-url", "always-auth"),
    "BSUPPLY006": ("uses:", "image:"),
    "BLOGGING001": ("log", "print"),
    "BLOGGING002": ("login", "auth", "signin", "logout", "password", "permission", "role", "admin", "privilege", "2fa", "mfa", "api"),
    "BLOGGING003": ("log",),
    "BLOGGING004": ("log", "console."),
    "BLOGGING005": ("log", "audit", "syslog", "fluentd", "logstash", "filebeat", "splunk", "elasticsearch"),
    "BDOS001": ("body", "json(", "urlencoded(", "multipart(", "raw(", "multer", "busboy", "formidable"),
    "BDOS002": ("req.", "request."),
    "BDOS003": ("re.", "regexp(", "/^/"),
    "BDOS004": ("limit", "take", "top", "results", "size"),
    "BDOS005": ("requests.", "http.", "axios.", "fetch", "httpclient", "resttemplate"),
    "BINJECTION001": ("ldap", "directory"),
    "BINJECTION002": ("xpath", "xmllint", "etree", "elementtree", "domdocument", "simplexmlelement"),
    "BINJECTION003": ("$where",),
    "BINJECTION004": ("render", "from_string", "environment(", "template(", "compile_string", "process", "evaluate"),
    "BINJECTION005": ("header",),
    "BINJECTION006": ("mail", "emailmessage", "mimetext", "smtp"),
}


# ---------------------------------------------------------------------------
# Extension / filename routing
# ---------------------------------------------------------------------------

def is_backend_file(file_info: dict | str) -> bool:
    """Return True if the file should be analysed by the backend analyzer."""
    if isinstance(file_info, dict):
        path = file_info.get("path", "") or file_info.get("name", "")
    else:
        path = str(file_info)

    name = Path(path).name.lower()
    ext = Path(path).suffix.lower()

    if name in _SPECIAL_BACKEND_NAMES or name.startswith(("dockerfile", "docker-compose", ".env.")):
        return True
    return ext in _BACKEND_EXTENSIONS


# ---------------------------------------------------------------------------
# Single-file analysis
# ---------------------------------------------------------------------------

def analyze_backend_file(
    file_info: dict | str,
    *,
    max_file_bytes: Optional[int] = 5 * 1024 * 1024,
    cancel_check: Optional[Callable[[], bool]] = None,
) -> list[dict]:
    """
    Analyse one backend / API file via bounded O(1)-RAM streaming and return findings.
    """
    if isinstance(file_info, dict):
        file_path = file_info.get("path", "") or file_info.get("name", "")
        display_name = file_info.get("name", file_path)
    else:
        file_path = str(file_info)
        display_name = file_path

    path = Path(file_path)
    findings: list[dict] = []

    if not path.is_file():
        return findings

    try:
        size = path.stat().st_size
        if max_file_bytes is not None and max_file_bytes > 0 and size > max_file_bytes:
            return findings
    except OSError:
        return findings

    ext = path.suffix.lower()
    name_lower = path.name.lower()
    is_dockerfile = name_lower.startswith("dockerfile") or name_lower == "containerfile" or ext == ".dockerfile"
    is_manifest = name_lower in _DEPENDENCY_MANIFEST_FILENAMES or name_lower.endswith("-requirements.txt")
    applicable_rules: list[tuple[dict, re.Pattern[str], tuple[str, ...] | None]] = []
    for rule in RULES:
        rid = rule["id"]
        if rid == "BSUPPLY001" and not is_manifest:
            continue
        allowed_exts = rule.get("extensions")
        if allowed_exts is not None:
            matched_ext = (ext in allowed_exts) or (name_lower in allowed_exts) or (is_dockerfile and ".dockerfile" in allowed_exts)
            if not matched_ext and name_lower not in _SPECIAL_BACKEND_NAMES:
                continue
        compiled = _COMPILED_RULES.get(rid) or re.compile(rule["pattern"], re.MULTILINE)
        applicable_rules.append((rule, compiled, _RULE_FAST_TOKENS.get(rid)))

    if not applicable_rules:
        return findings

    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            window_lines: deque[tuple[int, str]] = deque(maxlen=7)

            def _process_center(center_idx: int) -> None:
                line_number, raw_line = window_lines[center_idx]
                line_stripped = raw_line.strip()
                if not line_stripped:
                    return
                if line_stripped.startswith(("#", "//", "*", "<!--", "rem ", "REM ")):
                    return
                line_lower = raw_line.lower()
                ctx: list[str] | None = None
                window_tail: str | None = None
                snippet = line_stripped[:500]
                for rule, compiled, fast_tokens in applicable_rules:
                    if fast_tokens is not None and not any(tok in line_lower for tok in fast_tokens):
                        continue
                    rid = rule["id"]
                    if rid == "BHTTP001" and is_safe_xml_namespace_url(raw_line):
                        continue
                    if not compiled.search(raw_line):
                        continue
                    # For rules whose negative-lookahead mitigation spans adjacent lines (decorators, timeout=, USER),
                    # re-check against remaining lines in the rolling window to suppress adjacent-line false positives.
                    if rid in _MULTILINE_CTX_RULES:
                        if ctx is None:
                            ctx = [l for _, l in window_lines]
                        if rid == "BINFRA001":
                            # Only flag FROM on Dockerfile if no non-root USER appears in nearby window context
                            ctx_blob = "".join(ctx)
                            if re.search(r"(?im)^\s*USER\s+(?!root\b)\S+", ctx_blob) and "user root" not in line_lower:
                                continue
                        else:
                            if window_tail is None:
                                # Join from matched line onward (and check surrounding lines for @decorators)
                                ahead = "".join(l for _, l in list(window_lines)[max(0, center_idx - 1):])
                                window_tail = ahead
                            if not compiled.search(window_tail):
                                continue
                    if ctx is None:
                        ctx = [l for _, l in window_lines]
                    evidence = (
                        f"Rule {rid} matched on line {line_number}: "
                        f"{line_stripped[:120]}"
                    )
                    intel = assess_finding_context(
                        rule_id=rid,
                        base_confidence=rule["confidence"],
                        line=raw_line,
                        context_lines=ctx,
                        file_path=display_name,
                    )
                    finding_id = generate_finding_id(
                        rule_id=rid,
                        affected_file=display_name,
                        line_number=line_number,
                        code_snippet=snippet,
                        evidence=evidence,
                        prefix="BAK",
                    )
                    findings.append(enrich_finding({
                        "id": finding_id,
                        "rule_id": rid,
                        "severity": rule["severity"],
                        "title": rule["title"],
                        "description": rule["description"],
                        "affected_file": display_name,
                        "line_number": line_number,
                        "code_snippet": snippet,
                        "evidence": redact_secrets(evidence),
                        "confidence": intel["confidence"],
                        "confidence_reason": intel["confidence_reason"],
                        "supporting_indicators": intel["supporting_indicators"],
                        "mitigating_indicators": intel["mitigating_indicators"],
                        "impact": rule["impact"],
                        "remediation": rule["remediation"],
                        "status": "Potential",
                        "proof_level": intel["proof_level"],
                        "analyzer": "Backend Analyzer",
                        "analysis_context": "backend_api",
                    }))

            total_seen = 0
            for line_number, raw_line in enumerate(f, 1):
                if cancel_check and (line_number & 0x1FFF) == 0 and cancel_check():
                    raise RuntimeError("Backend scan cancelled.")
                total_seen += 1
                window_lines.append((line_number, raw_line))
                if total_seen == 7:
                    for i in range(4):
                        _process_center(i)
                elif total_seen > 7:
                    _process_center(3)

            if total_seen < 7:
                for i in range(len(window_lines)):
                    _process_center(i)
            else:
                for i in range(4, len(window_lines)):
                    _process_center(i)
    except OSError:
        return findings

    return findings


# ---------------------------------------------------------------------------
# Multi-file analysis (called from ProjectScanWorker / source_analyzer)
# ---------------------------------------------------------------------------

def analyze_backend_files(
    files: list,
    *,
    max_file_bytes: int | None = 5 * 1024 * 1024,
    cancel_check=None,
    resource_manager=None,
) -> dict:
    """
    Analyse a list of backend / API files.

    Parameters
    ----------
    files : list
        List of file dicts (with ``path`` key) or path strings.

    Returns
    -------
    dict with keys:
        findings         list[dict]
        summary          dict
            files_analyzed   int
            files_failed     int
            total_findings   int
            rules_triggered  dict[str, int]   – rule_id → hit count
    """
    all_findings: list[dict] = []
    analyzed = 0
    failed = 0
    skipped = 0
    partial = False
    warnings: list[str] = []
    rules_triggered: dict[str, int] = {}

    backend_candidates = [fi for fi in files if is_backend_file(fi)]
    total_candidates = len(backend_candidates)
    for idx, file_info in enumerate(backend_candidates):
        if cancel_check and cancel_check():
            partial = True
            skipped += total_candidates - idx
            warnings.append("Backend scan cancelled.")
            break
        if resource_manager is not None and (idx % 10 == 0):
            ok_res, res_msg = resource_manager.check_budget()
            if not ok_res:
                partial = True
                skipped += total_candidates - idx
                warnings.append(res_msg)
                break
        try:
            if max_file_bytes == 5 * 1024 * 1024 and cancel_check is None:
                file_findings = analyze_backend_file(file_info)
            else:
                file_findings = analyze_backend_file(
                    file_info,
                    max_file_bytes=max_file_bytes,
                    cancel_check=cancel_check,
                )
            all_findings.extend(file_findings)
            analyzed += 1
            for f in file_findings:
                rid = f.get("rule_id", "?")
                rules_triggered[rid] = rules_triggered.get(rid, 0) + 1
        except Exception as exc:
            if "cancel" in str(exc).lower():
                partial = True
                skipped += total_candidates - idx
                break
            failed += 1

    return {
        "findings": all_findings,
        "summary": {
            "files_analyzed": analyzed,
            "files_failed": failed,
            "files_skipped": skipped,
            "partial": partial,
            "warnings": warnings,
            "total_findings": len(all_findings),
            "rules_triggered": rules_triggered,
        },
    }
