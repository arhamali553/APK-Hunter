
"""File validation, project classification, hashing and formatting helpers."""

import hashlib
import io
import os
import shutil
import stat
import tempfile
import zipfile
from pathlib import Path
from typing import Optional


ZIP_MAGIC = b"PK\x03\x04"

MAX_UPLOAD_SIZE = 2 * 1024 * 1024 * 1024
MAX_ARCHIVE_SIZE = 4 * 1024 * 1024 * 1024
MAX_ARCHIVE_FILES = 20000
MAX_COMPRESSION_RATIO = 200
MAX_ARCHIVE_NESTING_DEPTH = 3

# ─────────────────────────────────────────────────────────────────────────────
# LANGUAGE DEFINITIONS
# Each language maps to its file extensions, MIME types, and interpreter names
# ─────────────────────────────────────────────────────────────────────────────

LANGUAGE_DEFINITIONS: dict[str, dict] = {
    # ─── JVM Languages ───
    "java": {
        "extensions": {".java", ".class", ".jar"},
        "mime_types": {"text/x-java-source", "application/java-archive"},
        "interpreters": {"java"},
        "category": "jvm",
    },
    "kotlin": {
        "extensions": {".kt", ".kts", ".ktm"},
        "mime_types": {"text/x-kotlin"},
        "interpreters": {"kotlin"},
        "category": "jvm",
    },
    "scala": {
        "extensions": {".scala", ".sc"},
        "mime_types": {"text/x-scala"},
        "interpreters": {"scala"},
        "category": "jvm",
    },
    "groovy": {
        "extensions": {".groovy", ".gvy", ".gy", ".gsh"},
        "mime_types": {"text/x-groovy"},
        "interpreters": {"groovy"},
        "category": "jvm",
    },
    "clojure": {
        "extensions": {".clj", ".cljs", ".cljc", ".edn"},
        "mime_types": {"text/x-clojure"},
        "interpreters": {"clojure"},
        "category": "jvm",
    },

    # ─── Android ───
    "android_xml": {
        "extensions": {".xml"},
        "mime_types": {"application/xml", "text/xml"},
        "interpreters": set(),
        "category": "android",
        "special_filenames": {"AndroidManifest.xml", "build.gradle", "build.gradle.kts", "proguard-rules.pro", "gradle.properties", "settings.gradle", "settings.gradle.kts"},
    },

    # ─── Python ───
    "python": {
        "extensions": {".py", ".pyw", ".pyi", ".pyx", ".pxd", ".pxi", ".pyd", ".ipynb"},
        "mime_types": {"text/x-python", "application/x-python-code"},
        "interpreters": {"python", "python3", "python3.8", "python3.9", "python3.10", "python3.11", "python3.12", "python3.13", "pypy", "pypy3"},
        "category": "python",
        "special_filenames": {"requirements.txt", "requirements-dev.txt", "requirements-prod.txt", "setup.py", "setup.cfg", "pyproject.toml", "Pipfile", "Pipfile.lock", "poetry.lock", "conda.yaml", "conda.yml", "environment.yml", "tox.ini", "pytest.ini", "mypy.ini", ".pylintrc", "ruff.toml", "manage.py", "celery.py", "asgi.py", "wsgi.py", "gunicorn.conf.py"},
    },

    # ─── JavaScript/TypeScript ───
    "javascript": {
        "extensions": {".js", ".mjs", ".cjs", ".jsx"},
        "mime_types": {"text/javascript", "application/javascript", "application/x-javascript"},
        "interpreters": {"node", "nodejs", "bun", "deno"},
        "category": "javascript",
    },
    "typescript": {
        "extensions": {".ts", ".tsx", ".mts", ".cts", ".d.ts"},
        "mime_types": {"text/typescript", "application/typescript"},
        "interpreters": {"tsc", "ts-node", "tsx"},
        "category": "javascript",
    },
    "javascript_config": {
        "extensions": {".json", ".json5", ".jsonc"},
        "mime_types": {"application/json"},
        "interpreters": set(),
        "category": "javascript",
        "special_filenames": {"package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "pnpm-lock.json", "bun.lockb", "bun.lock", "tsconfig.json", "tsconfig.app.json", "tsconfig.lib.json", "jsconfig.json", "webpack.config.js", "webpack.config.ts", "vite.config.js", "vite.config.ts", "rollup.config.js", "rollup.config.ts", "esbuild.config.js", "esbuild.config.ts", "next.config.js", "next.config.ts", "nuxt.config.js", "nuxt.config.ts", "jest.config.js", "jest.config.ts", "vitest.config.js", "vitest.config.ts", "cypress.config.js", "cypress.config.ts", "playwright.config.js", "playwright.config.ts", ".eslintrc", ".eslintrc.js", ".eslintrc.json", ".eslintrc.yaml", ".eslintrc.yml", ".prettierrc", ".prettierrc.js", ".prettierrc.json", ".prettierrc.yaml", ".prettierrc.yml", "babel.config.js", "babel.config.json", "babel.config.ts", "metro.config.js", "metro.config.ts", ".nvmrc", ".node-version"},
    },

    # ─── Go ───
    "go": {
        "extensions": {".go"},
        "mime_types": {"text/x-go"},
        "interpreters": {"go", "golang"},
        "category": "go",
        "special_filenames": {"go.mod", "go.sum", "go.work", "go.work.sum", "Makefile", "makefile", "Taskfile.yml", "Taskfile.yaml", ".golangci.yml", ".golangci.yaml", "golangci.yml", "golangci.yaml"},
    },

    # ─── Rust ───
    "rust": {
        "extensions": {".rs", ".rlib"},
        "mime_types": {"text/x-rust"},
        "interpreters": {"rustc", "cargo"},
        "category": "rust",
        "special_filenames": {"Cargo.toml", "Cargo.lock", "rustfmt.toml", ".rustfmt.toml", "clippy.toml", ".clippy.toml"},
    },

    # ─── C/C++ ───
    "c": {
        "extensions": {".c", ".h"},
        "mime_types": {"text/x-c", "text/x-chdr"},
        "interpreters": {"gcc", "clang", "cc"},
        "category": "cpp",
    },
    "cpp": {
        "extensions": {".cpp", ".cc", ".cxx", ".c++", ".C", ".hpp", ".hh", ".hxx", ".h++", ".H", ".ipp", ".inl", ".tcc"},
        "mime_types": {"text/x-c++src", "text/x-c++hdr"},
        "interpreters": {"g++", "clang++", "c++"},
        "category": "cpp",
    },
    "cmake": {
        "extensions": {".cmake"},
        "mime_types": {"text/x-cmake"},
        "interpreters": {"cmake"},
        "category": "cpp",
        "special_filenames": {"CMakeLists.txt", "CMakePresets.json", "CMakeCache.txt", "CTestConfig.cmake"},
    },

    # ─── C#/.NET ───
    "csharp": {
        "extensions": {".cs", ".csx", ".cake"},
        "mime_types": {"text/x-csharp"},
        "interpreters": {"dotnet", "csc", "mono"},
        "category": "dotnet",
    },
    "vbnet": {
        "extensions": {".vb", ".vbs"},
        "mime_types": {"text/x-vb"},
        "interpreters": {"dotnet", "vbc"},
        "category": "dotnet",
    },
    "fsharp": {
        "extensions": {".fs", ".fsx", ".fsi"},
        "mime_types": {"text/x-fsharp"},
        "interpreters": {"dotnet", "fsharpc"},
        "category": "dotnet",
    },
    "dotnet_config": {
        "extensions": {".csproj", ".fsproj", ".vbproj", ".sln", ".slnx", ".props", ".targets", ".nuget.props", ".nuget.targets"},
        "mime_types": {"application/xml"},
        "interpreters": set(),
        "category": "dotnet",
        "special_filenames": {"NuGet.config", "packages.config", "Directory.Build.props", "Directory.Build.targets", "Directory.Packages.props", "global.json", "dotnet-tools.json", ".editorconfig"},
    },

    # ─── PHP ───
    "php": {
        "extensions": {".php", ".php3", ".php4", ".php5", ".php7", ".php8", ".phps", ".phtml", ".phpt", ".phar"},
        "mime_types": {"text/x-php", "application/x-httpd-php"},
        "interpreters": {"php", "php-fpm", "hhvm"},
        "category": "php",
        "special_filenames": {"composer.json", "composer.lock", "composer.phar", "phpunit.xml", "phpunit.xml.dist", "phpstan.neon", "phpstan.neon.dist", "psalm.xml", ".php-cs-fixer.php", ".php-cs-fixer.dist.php", "symfony.lock", ".env", ".env.local", ".env.prod", ".env.dev", ".env.test"},
    },

    # ─── Ruby ───
    "ruby": {
        "extensions": {".rb", ".rbw", ".rake", ".gemspec", ".ru", ".erb", ".rhtml", ".rxml", ".builder", ".jbuilder", ".podspec"},
        "mime_types": {"text/x-ruby", "application/x-ruby"},
        "interpreters": {"ruby", "jruby", "mruby"},
        "category": "ruby",
        "special_filenames": {"Gemfile", "Gemfile.lock", "Rakefile", "Thorfile", "Guardfile", "Capfile", "Vagrantfile", "Berksfile", "Cheffile", "Podfile", "Podfile.lock", "config.ru", ".ruby-version", ".rbenv-version", ".rvmrc", "rubocop.yml", ".rubocop.yml"},
    },

    # ─── Swift ───
    "swift": {
        "extensions": {".swift", ".swiftinterface"},
        "mime_types": {"text/x-swift"},
        "interpreters": {"swift", "swiftc"},
        "category": "swift",
        "special_filenames": {"Package.swift", "Package.resolved", "Package@swift-*.swift", "Podfile", "Podfile.lock", "Cartfile", "Cartfile.resolved", ".swiftlint.yml", ".swift-format"},
    },

    # ─── Dart/Flutter ───
    "dart": {
        "extensions": {".dart"},
        "mime_types": {"text/x-dart"},
        "interpreters": {"dart", "flutter"},
        "category": "dart",
        "special_filenames": {"pubspec.yaml", "pubspec.lock", "pubspec.yml", "analysis_options.yaml", "analysis_options.yml", "flutter_launcher_icons.yaml", "flutter_native_splash.yaml", "melos.yaml", "melos.yml"},
    },

    # ─── Shell/Scripting ───
    "bash": {
        "extensions": {".sh", ".bash", ".zsh", ".fish", ".ksh", ".csh", ".tcsh"},
        "mime_types": {"text/x-shellscript", "application/x-shellscript"},
        "interpreters": {"bash", "sh", "zsh", "fish", "ksh", "csh", "tcsh"},
        "category": "shell",
    },
    "powershell": {
        "extensions": {".ps1", ".psm1", ".psd1", ".ps1xml", ".pssc", ".psrc"},
        "mime_types": {"text/x-powershell", "application/x-powershell"},
        "interpreters": {"pwsh", "powershell", "powershell.exe"},
        "category": "shell",
    },
    "batch": {
        "extensions": {".bat", ".cmd"},
        "mime_types": {"application/x-msdos-program"},
        "interpreters": {"cmd.exe", "cmd"},
        "category": "shell",
    },

    # ─── Infrastructure/Config ───
    "yaml": {
        "extensions": {".yaml", ".yml"},
        "mime_types": {"text/yaml", "application/x-yaml"},
        "interpreters": set(),
        "category": "config",
    },
    "toml": {
        "extensions": {".toml"},
        "mime_types": {"application/toml"},
        "interpreters": set(),
        "category": "config",
    },
    "ini": {
        "extensions": {".ini", ".cfg", ".conf", ".config", ".properties", ".cnf"},
        "mime_types": {"text/plain", "application/x-ini"},
        "interpreters": set(),
        "category": "config",
    },
    "xml": {
        "extensions": {".xml", ".xsd", ".xsl", ".xslt", ".dtd", ".svg"},
        "mime_types": {"application/xml", "text/xml", "application/xslt+xml"},
        "interpreters": set(),
        "category": "config",
    },
    "json": {
        "extensions": {".json", ".jsonc", ".json5", ".geojson", ".topojson"},
        "mime_types": {"application/json", "application/geo+json"},
        "interpreters": set(),
        "category": "config",
    },
    "sql": {
        "extensions": {".sql", ".ddl", ".dml", ".plsql", ".tsql"},
        "mime_types": {"text/x-sql", "application/sql"},
        "interpreters": {"mysql", "psql", "sqlite3", "sqlcmd", "sqlplus"},
        "category": "database",
    },
    "dockerfile": {
        "extensions": {".dockerfile", ".dockerignore"},
        "mime_types": {"text/x-dockerfile"},
        "interpreters": {"docker"},
        "category": "container",
        "special_filenames": {"Dockerfile", "dockerfile", "Dockerfile.*", "docker-compose.yml", "docker-compose.yaml", "docker-compose.override.yml", "docker-compose.prod.yml", "docker-compose.dev.yml", "docker-bake.hcl", ".dockerignore", "Containerfile", "containerfile"},
    },
    "kubernetes": {
        "extensions": {".yaml", ".yml"},
        "mime_types": {"application/yaml"},
        "interpreters": {"kubectl", "kustomize", "helm"},
        "category": "kubernetes",
        "special_filenames": {"kustomization.yaml", "kustomization.yml", "Chart.yaml", "Chart.lock", "values.yaml", "values.yml", "values-*.yaml", "values-*.yml", "helmfile.yaml", "helmfile.yml", ".helmignore"},
    },
    "terraform": {
        "extensions": {".tf", ".tfvars", ".tfstate", ".tfbackend", ".tftpl", ".hcl"},
        "mime_types": {"text/x-terraform", "application/hcl"},
        "interpreters": {"terraform", "tofu"},
        "category": "iac",
        "special_filenames": {".terraform.lock.hcl", "terraform.tfstate", "terraform.tfstate.backup", ".terraform-version", "versions.tf", "provider.tf", "main.tf", "variables.tf", "outputs.tf", "locals.tf", "data.tf", "backend.tf"},
    },
    "ansible": {
        "extensions": {".yaml", ".yml"},
        "mime_types": {"application/yaml"},
        "interpreters": {"ansible", "ansible-playbook", "ansible-galaxy"},
        "category": "iac",
        "special_filenames": {"playbook.yaml", "playbook.yml", "site.yaml", "site.yml", "inventory.yaml", "inventory.yml", "hosts.yaml", "hosts.yml", "group_vars", "host_vars", "ansible.cfg", "ansible.cfg", "requirements.yaml", "requirements.yml", "galaxy.yaml", "galaxy.yml"},
    },

    # ─── Web/Frontend ───
    "html": {
        "extensions": {".html", ".htm", ".xhtml", ".shtml", ".jsp", ".asp", ".aspx", ".cshtml", ".vbhtml", ".razor", ".mustache", ".hbs", ".handlebars", ".twig", ".jinja", ".jinja2", ".j2", ".ejs", ".eta", ".liquid", ".njk", ".nunjucks"},
        "mime_types": {"text/html", "application/xhtml+xml"},
        "interpreters": set(),
        "category": "web",
    },
    "css": {
        "extensions": {".css", ".scss", ".sass", ".less", ".styl", ".stylus", ".pcss", ".postcss", ".module.css", ".module.scss", ".module.sass", ".module.less"},
        "mime_types": {"text/css", "text/x-scss", "text/x-sass", "text/x-less"},
        "interpreters": set(),
        "category": "web",
    },

    # ─── Mobile ───
    "objective_c": {
        "extensions": {".m", ".mm", ".h"},
        "mime_types": {"text/x-objective-c", "text/x-objective-c++"},
        "interpreters": {"clang", "gcc"},
        "category": "ios",
    },
    "swift_ios": {
        "extensions": {".swift"},
        "mime_types": {"text/x-swift"},
        "interpreters": {"swift", "swiftc", "xcodebuild"},
        "category": "ios",
    },

    # ─── Data/Serialization ───
    "protobuf": {
        "extensions": {".proto"},
        "mime_types": {"text/x-protobuf"},
        "interpreters": {"protoc"},
        "category": "serialization",
    },
    "graphql": {
        "extensions": {".graphql", ".gql", ".graphqls", ".graphqlconfig"},
        "mime_types": {"application/graphql"},
        "interpreters": set(),
        "category": "api",
    },
    "openapi": {
        "extensions": {".yaml", ".yml", ".json"},
        "mime_types": {"application/yaml", "application/json"},
        "interpreters": set(),
        "category": "api",
        "special_filenames": {"openapi.yaml", "openapi.yml", "openapi.json", "swagger.yaml", "swagger.yml", "swagger.json", "api.yaml", "api.yml", "api.json"},
    },

    # ─── Config/Env ───
    "env": {
        "extensions": {".env", ".env.local", ".env.production", ".env.development", ".env.test", ".env.staging", ".env.*.local"},
        "mime_types": {"text/plain"},
        "interpreters": set(),
        "category": "config",
        "special_filenames": {".env", ".env.example", ".env.sample", ".env.template", ".env.local", ".env.*.local", ".env.production", ".env.development", ".env.test", ".env.staging"},
    },
}

# Derived sets for backward compatibility
SOURCE_EXTENSIONS = set()
CONFIG_EXTENSIONS = set()
SPECIAL_FILENAMES = set()

for lang_def in LANGUAGE_DEFINITIONS.values():
    SOURCE_EXTENSIONS.update(lang_def.get("extensions", set()))
    if "special_filenames" in lang_def:
        SPECIAL_FILENAMES.update(lang_def["special_filenames"])

# Configuration-like extensions
CONFIG_EXTENSIONS = {
    ".json", ".yaml", ".yml", ".toml",
    ".ini", ".cfg", ".conf", ".properties", ".cnf",
    ".sql", ".env", ".sh", ".bat", ".ps1",
    ".xml", ".xsd", ".xsl", ".xslt", ".dtd",
    ".tf", ".tfvars", ".tfstate", ".tfbackend", ".tftpl", ".hcl",
    ".proto", ".graphql", ".gql", ".graphqls", ".graphqlconfig",
    ".dockerfile", ".dockerignore",
    ".gradle", ".gradle.kts",
    ".csproj", ".fsproj", ".vbproj", ".sln", ".slnx", ".props", ".targets",
    ".podspec", ".gemspec",
    ".cmake", ".cmake.in",
    ".editorconfig", ".gitignore", ".gitattributes", ".gitmodules",
    ".npmrc", ".yarnrc", ".pnpmrc",
    ".prettierrc", ".eslintrc", ".stylelintrc",
    ".rubocop.yml", ".swiftlint.yml",
    ".golangci.yml", ".rustfmt.toml",
    ".php-cs-fixer.php", ".php-cs-fixer.dist.php",
    "phpunit.xml", "phpstan.neon", "psalm.xml",
    "tox.ini", "pytest.ini", "mypy.ini", "ruff.toml",
    "pyproject.toml", "setup.cfg", "setup.py",
    "Pipfile", "Pipfile.lock", "poetry.lock",
    "conda.yaml", "conda.yml", "environment.yml",
    "Cargo.toml", "Cargo.lock", "rustfmt.toml", ".rustfmt.toml", "clippy.toml", ".clippy.toml",
    "go.mod", "go.sum", "go.work", "go.work.sum",
    "composer.json", "composer.lock",
    "Gemfile", "Gemfile.lock",
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "pnpm-lock.json", "bun.lockb", "bun.lock",
    "pubspec.yaml", "pubspec.lock", "pubspec.yml",
    "Podfile", "Podfile.lock", "Cartfile", "Cartfile.resolved",
    "Makefile", "makefile", "Taskfile.yml", "Taskfile.yaml",
    "Dockerfile", "dockerfile", "docker-compose.yml", "docker-compose.yaml", "Containerfile", "containerfile",
    "kustomization.yaml", "kustomization.yml", "Chart.yaml", "Chart.lock", "values.yaml", "values.yml", "helmfile.yaml", "helmfile.yml",
    "ansible.cfg", "requirements.yaml", "requirements.yml", "galaxy.yaml", "galaxy.yml",
    ".terraform.lock.hcl", "versions.tf", "provider.tf", "main.tf", "variables.tf", "outputs.tf", "locals.tf", "data.tf", "backend.tf",
    ".nvmrc", ".node-version", ".ruby-version", ".rbenv-version", ".rvmrc", ".terraform-version",
    "Directory.Build.props", "Directory.Build.targets", "Directory.Packages.props", "global.json", "dotnet-tools.json",
    "webpack.config.js", "webpack.config.ts", "vite.config.js", "vite.config.ts", "rollup.config.js", "rollup.config.ts",
    "esbuild.config.js", "esbuild.config.ts", "next.config.js", "next.config.ts", "nuxt.config.js", "nuxt.config.ts",
    "jest.config.js", "jest.config.ts", "vitest.config.js", "vitest.config.ts", "cypress.config.js", "cypress.config.ts", "playwright.config.js", "playwright.config.ts",
    "babel.config.js", "babel.config.json", "babel.config.ts", "metro.config.js", "metro.config.ts",
    "openapi.yaml", "openapi.yml", "openapi.json", "swagger.yaml", "swagger.yml", "swagger.json", "api.yaml", "api.yml", "api.json",
    ".env", ".env.example", ".env.sample", ".env.template", ".env.local", ".env.*.local", ".env.production", ".env.development", ".env.test", ".env.staging",
    "Vagrantfile", "Berksfile", "Cheffile", "Rakefile", "Thorfile", "Guardfile", "Capfile",
}

SUPPORTED_EXTENSIONS = SOURCE_EXTENSIONS | CONFIG_EXTENSIONS


def format_size(num_bytes):
    size = float(num_bytes)

    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return (
                f"{int(size)} {unit}"
                if unit == "B"
                else f"{size:.1f} {unit}"
            )
        size /= 1024


def classify_file(path):
    """Identify the type of an uploaded file."""

    filename = Path(path).name.lower()
    extension = Path(filename).suffix.lower()

    if extension == ".apk":
        return "apk"

    if extension == ".zip":
        return "project_archive"

    if filename in SPECIAL_FILENAMES:
        return "source_or_config"

    if filename.startswith(".env."):
        return "source_or_config"

    if extension in SOURCE_EXTENSIONS:
        return "source_code"

    if extension in CONFIG_EXTENSIONS:
        return "backend_or_config"

    return None


def _format_limit_text(num_bytes: int) -> str:
    if num_bytes % (1024 * 1024 * 1024) == 0:
        gb = num_bytes // (1024 * 1024 * 1024)
        return f"{gb} GB"
    if num_bytes % (1024 * 1024) == 0:
        mb = num_bytes // (1024 * 1024)
        return f"{mb} MB"
    return format_size(num_bytes)


def _resolve_upload_limit(path: str, adaptive: bool = False, max_upload_bytes: Optional[int] = None) -> int:
    if max_upload_bytes is not None:
        return max(1024 * 1024, int(max_upload_bytes))
    if adaptive:
        from app.core.resource_manager import AdaptiveResourceManager

        return max(1024 * 1024, int(AdaptiveResourceManager(target_path=path).budget.max_upload_bytes))
    return MAX_UPLOAD_SIZE


def _check_disk_space_for_path(path: str, required_bytes: int = 64 * 1024 * 1024) -> tuple[bool, str]:
    """Verify sufficient free disk space exists on the target or temp volume."""
    import tempfile

    probe = path if os.path.exists(path) else tempfile.gettempdir()
    if os.path.isfile(probe):
        probe = os.path.dirname(os.path.abspath(probe)) or tempfile.gettempdir()
    try:
        usage = shutil.disk_usage(probe)
    except OSError:
        return True, ""
    if usage.free < required_bytes:
        return (
            False,
            f"Insufficient disk space: {format_size(usage.free)} free, "
            f"at least {format_size(required_bytes)} required.",
        )
    return True, ""


def validate_apk(
    path,
    *,
    adaptive: bool = False,
    max_upload_bytes: Optional[int] = None,
):
    """Validate an APK file. Returns (ok, message)."""

    path = os.fspath(path)

    if not path.lower().endswith(".apk"):
        return False, "File extension must be .apk."

    if not os.path.isfile(path):
        return False, "Selected file does not exist."

    limit_bytes = _resolve_upload_limit(path, adaptive=adaptive, max_upload_bytes=max_upload_bytes)

    try:
        size = os.path.getsize(path)

        if size == 0:
            return False, "Selected APK is empty."

        if size > limit_bytes:
            return False, f"APK exceeds the {_format_limit_text(limit_bytes)} upload limit."

        with open(path, "rb") as apk_file:
            header = apk_file.read(4)

    except OSError as error:
        return False, f"Cannot read APK: {error}"

    if header != ZIP_MAGIC:
        return False, "Invalid APK: ZIP signature not found."

    try:
        with zipfile.ZipFile(path, "r") as apk_zip:
            # Reading central directory metadata only (does not decompress entries).
            if not apk_zip.namelist():
                return False, "Invalid or corrupted APK archive: archive has no entries."
    except (zipfile.BadZipFile, EOFError, OSError, RuntimeError) as error:
        return False, f"Invalid or corrupted APK archive: {error}"

    min_free = 64 * 1024 * 1024
    if adaptive:
        from app.core.resource_manager import AdaptiveResourceManager
        min_free = max(
            min_free,
            int(AdaptiveResourceManager(target_path=path).budget.min_free_disk_mb * 1024 * 1024),
        )
    ok_disk, disk_msg = _check_disk_space_for_path(path, required_bytes=min_free)
    if not ok_disk:
        return False, disk_msg

    return True, ""


def _inspect_nested_zip_stream(
    stream,
    *,
    depth: int,
    max_depth: int,
    max_ratio: float,
    remaining_budget: int,
    max_entries: int = MAX_ARCHIVE_FILES,
) -> Optional[str]:
    """Streamed, disk-spooled inspection of nested ZIP/JAR archives without silent size bypass."""
    if depth > max_depth:
        return f"Archive exceeds maximum nesting depth ({max_depth})."
    if remaining_budget <= 0:
        return "Nested archive expanded size exceeds archive budget."

    head = stream.read(4)
    if len(head) < 4 or head != ZIP_MAGIC:
        return None

    in_mem_cap = min(max(remaining_budget, 0), 8 * 1024 * 1024)
    written = len(head)
    with tempfile.SpooledTemporaryFile(max_size=in_mem_cap) as spooled:
        spooled.write(head)
        while True:
            chunk = stream.read(256 * 1024)
            if not chunk:
                break
            written += len(chunk)
            if written > remaining_budget:
                return "Nested archive expanded size exceeds archive budget."
            spooled.write(chunk)
        spooled.seek(0)
        try:
            with zipfile.ZipFile(spooled, "r") as nzf:
                entries = nzf.infolist()
                if len(entries) > max_entries:
                    return "Nested archive contains too many entries."
                sub_uncomp = 0
                for ne in entries:
                    nname = ne.filename.replace("\\", "/")
                    if not ne.filename or "\x00" in ne.filename:
                        return "Nested archive contains an invalid filename."
                    nparts = nname.split("/")
                    if nname.startswith("/") or ".." in nparts:
                        return "Nested archive contains unsafe path traversal."
                    if len(nparts[0]) >= 2 and nparts[0][1] == ":":
                        return "Nested archive contains a drive-based path."
                    if ne.flag_bits & 0x1:
                        return "Encrypted nested ZIP entries are not supported."
                    nmode = ne.external_attr >> 16
                    if stat.S_ISLNK(nmode):
                        return "Nested archive contains unsafe symbolic links."
                    if ne.file_size > 0 and ne.compress_size == 0:
                        return "Nested archive has suspicious compression ratio."
                    if ne.file_size > 0 and (ne.file_size / max(1, ne.compress_size)) > max_ratio:
                        return "Nested archive compression ratio exceeds the limit."
                    entry_start_budget = remaining_budget - sub_uncomp
                    sub_uncomp += ne.file_size
                    if sub_uncomp > remaining_budget:
                        return "Nested archive expanded size exceeds archive budget."
                    if nname.lower().endswith((".zip", ".jar")):
                        with nzf.open(ne, "r") as sub_s:
                            err = _inspect_nested_zip_stream(
                                sub_s,
                                depth=depth + 1,
                                max_depth=max_depth,
                                max_ratio=max_ratio,
                                remaining_budget=entry_start_budget,
                                max_entries=max_entries,
                            )
                            if err:
                                return err
        except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
            return f"Nested archive is corrupted or unreadable: {exc}"
    return None


def validate_project_archive(
    path,
    *,
    adaptive: bool = False,
    max_upload_bytes: Optional[int] = None,
    max_archive_bytes: Optional[int] = None,
    max_files: Optional[int] = None,
    max_nesting_depth: int = MAX_ARCHIVE_NESTING_DEPTH,
):
    """Validate ZIP project archives without extracting them.

    Returns (ok, message) where ok=True means archive is safe to process.
    Symbolic links are detected but do not cause rejection - they are reported
    so the caller can ask for user consent.
    """

    path = os.fspath(path)

    if not os.path.isfile(path):
        return False, "Selected archive does not exist."

    upload_limit = _resolve_upload_limit(path, adaptive=adaptive, max_upload_bytes=max_upload_bytes)
    if max_archive_bytes is not None:
        expanded_limit = max(1024 * 1024, int(max_archive_bytes))
    elif adaptive:
        from app.core.resource_manager import AdaptiveResourceManager

        expanded_limit = AdaptiveResourceManager(target_path=path).budget.max_expanded_bytes
    else:
        expanded_limit = MAX_ARCHIVE_SIZE

    if max_files is not None:
        entry_limit = int(max_files)
    elif adaptive:
        from app.core.resource_manager import AdaptiveResourceManager

        entry_limit = AdaptiveResourceManager(target_path=path).budget.max_archive_entries
    else:
        entry_limit = MAX_ARCHIVE_FILES

    try:
        archive_size = os.path.getsize(path)

        if archive_size == 0:
            return False, "Selected archive is empty."

        if archive_size > upload_limit:
            return False, f"ZIP upload exceeds the {_format_limit_text(upload_limit)} limit."

        if not zipfile.is_zipfile(path):
            return False, "Invalid ZIP archive."

        with zipfile.ZipFile(path, "r") as archive:
            entries = archive.infolist()

            if len(entries) > entry_limit:
                return False, "Archive contains too many files."

            total_uncompressed = 0
            symlink_count = 0

            for entry in entries:
                name = entry.filename
                normalized = name.replace("\\", "/")

                if not name or "\x00" in name:
                    return False, "Archive contains an invalid filename."

                if normalized.startswith("/"):
                    return False, "Archive contains an absolute path."

                parts = normalized.split("/")

                if ".." in parts:
                    return False, "Archive contains a path traversal entry."

                if len(parts[0]) >= 2 and parts[0][1] == ":":
                    return False, "Archive contains a drive-based path."

                mode = entry.external_attr >> 16

                if stat.S_ISLNK(mode):
                    symlink_count += 1
                    # Don't reject - just count for user consent

                if entry.flag_bits & 0x1:
                    return False, "Encrypted ZIP entries are not supported."

                total_uncompressed += entry.file_size

                if total_uncompressed > expanded_limit:
                    return False, f"Archive size limit exceeded: expands beyond the {_format_limit_text(expanded_limit)} limit."

                if entry.file_size > 0:
                    if entry.compress_size == 0:
                        return False, "Suspicious ZIP compression ratio."

                    ratio = entry.file_size / entry.compress_size

                    if ratio > MAX_COMPRESSION_RATIO:
                        return False, "ZIP compression ratio exceeds the limit."

                    if normalized.lower().endswith((".zip", ".jar")):
                        nested_budget = max(1, expanded_limit - (total_uncompressed - entry.file_size))
                        try:
                            with archive.open(entry, "r") as nstream:
                                nested_err = _inspect_nested_zip_stream(
                                    nstream,
                                    depth=2,
                                    max_depth=max_nesting_depth,
                                    max_ratio=MAX_COMPRESSION_RATIO,
                                    remaining_budget=nested_budget,
                                    max_entries=entry_limit,
                                )
                                if nested_err:
                                    return False, nested_err
                        except (OSError, zipfile.BadZipFile, RuntimeError) as nexc:
                            return False, f"Cannot validate nested archive '{name}': {nexc}"

            if total_uncompressed == 0:
                return False, "Archive contains no usable data."

            import tempfile
            min_free = 64 * 1024 * 1024
            if adaptive:
                from app.core.resource_manager import AdaptiveResourceManager
                min_free = max(
                    min_free,
                    int(AdaptiveResourceManager(target_path=path).budget.min_free_disk_mb * 1024 * 1024),
                )
            ok_disk, disk_msg = _check_disk_space_for_path(
                tempfile.gettempdir(),
                required_bytes=total_uncompressed + min_free,
            )
            if not ok_disk:
                return False, disk_msg

            # Archive is valid - return symlink count in message if any
            if symlink_count > 0:
                return True, f"Archive contains {symlink_count} symbolic link(s)"

    except (OSError, zipfile.BadZipFile, RuntimeError) as error:
        return False, f"Cannot validate ZIP archive: {error}"

    return True, ""


def get_archive_symlinks(path):
    """Get details about symbolic links in a ZIP archive.

    Returns a list of dicts with 'name' and 'target' for each symlink,
    or an empty list if none found or on error.
    """
    path = os.fspath(path)
    symlinks = []

    try:
        if not zipfile.is_zipfile(path):
            return symlinks

        with zipfile.ZipFile(path, "r") as archive:
            for entry in archive.infolist():
                mode = entry.external_attr >> 16
                if stat.S_ISLNK(mode):
                    # For symlinks, the target is stored in the file data
                    try:
                        with archive.open(entry, "r") as source:
                            target = source.read().decode("utf-8", errors="replace")
                    except Exception:
                        target = "(unreadable)"
                    symlinks.append({
                        "name": entry.filename,
                        "target": target,
                    })
    except Exception:
        pass

    return symlinks


def validate_upload(
    path,
    *,
    adaptive: bool = False,
    max_upload_bytes: Optional[int] = None,
    max_archive_bytes: Optional[int] = None,
    max_files: Optional[int] = None,
):
    """Validate an upload and return (ok, message, file_type)."""

    path = os.fspath(path)

    if not os.path.isfile(path):
        return False, "Selected file does not exist.", None

    limit_bytes = _resolve_upload_limit(path, adaptive=adaptive, max_upload_bytes=max_upload_bytes)

    try:
        size = os.path.getsize(path)
    except OSError as error:
        return False, f"Cannot access selected file: {error}", None

    if size == 0:
        return False, "Selected file is empty.", None

    if size > limit_bytes:
        return False, f"File exceeds the {_format_limit_text(limit_bytes)} upload limit.", None

    file_type = classify_file(path)

    if file_type is None:
        return (
            False,
            "Unsupported file type. Select an APK, source-code, "
            "backend/API file or ZIP project.",
            None,
        )

    if file_type == "apk":
        ok, message = validate_apk(path, adaptive=adaptive, max_upload_bytes=limit_bytes)
        return ok, message, file_type if ok else None

    if file_type == "project_archive":
        ok, message = validate_project_archive(
            path,
            adaptive=adaptive,
            max_upload_bytes=limit_bytes,
            max_archive_bytes=max_archive_bytes,
            max_files=max_files,
        )
        return ok, message, file_type if ok else None

    return True, "", file_type


_WINDOWS_RESERVED_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})


def sanitize_filename(name: str, *, fallback: str = "file", max_length: int = 180) -> str:
    """Return a safe, cross-platform basename stripped of traversal, control chars, and reserved names."""
    import re

    raw = str(name or "").replace("\x00", "").replace("\\", "/").rsplit("/", 1)[-1]
    cleaned = re.sub(r"[\x00-\x1f\x7f<>:\"/\\|?*]+", "_", raw).strip(" .")
    if not cleaned or cleaned in (".", ".."):
        cleaned = fallback
    stem, dot, ext = cleaned.partition(".")
    if stem.upper() in _WINDOWS_RESERVED_NAMES:
        cleaned = f"_{stem}{dot}{ext}"
    if len(cleaned) > max_length:
        if dot and len(ext) < 20:
            cleaned = cleaned[: max_length - len(ext) - 1] + "." + ext
        else:
            cleaned = cleaned[:max_length]
    return cleaned or fallback


def cleanup_expired_temp_dirs(
    *,
    prefix: str = "apk_hunter_project_",
    max_age_seconds: int = 3600,
    temp_root: Optional[str] = None,
) -> int:
    """Remove expired orphaned temporary extraction directories older than `max_age_seconds`."""
    import time

    base = Path(temp_root) if temp_root else Path(tempfile.gettempdir())
    if not base.is_dir():
        return 0
    cutoff = time.time() - max(60, int(max_age_seconds))
    removed = 0
    for entry in base.iterdir():
        try:
            if not entry.is_dir() or not entry.name.startswith(prefix):
                continue
            if entry.stat().st_mtime < cutoff:
                shutil.rmtree(entry, ignore_errors=True)
                if not entry.exists():
                    removed += 1
        except OSError:
            continue
    return removed


def sha256_file(path, progress=None, chunk_size=1024 * 1024):
    """Calculate SHA-256 with an optional percentage callback."""

    digest = hashlib.sha256()
    total = os.path.getsize(path) or 1
    done = 0

    with open(path, "rb") as file:
        while True:
            chunk = file.read(chunk_size)

            if not chunk:
                break

            digest.update(chunk)
            done += len(chunk)

            if progress:
                progress(int(done * 100 / total))

    return digest.hexdigest()
