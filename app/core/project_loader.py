"""Safe project archive loading and source file discovery."""

import os
import shutil
import stat
import tempfile
import zipfile

from pathlib import Path, PurePosixPath

from app.core.file_utils import (
    MAX_ARCHIVE_FILES,
    MAX_ARCHIVE_SIZE,
    MAX_COMPRESSION_RATIO,
    SUPPORTED_EXTENSIONS,
    SPECIAL_FILENAMES,
    LANGUAGE_DEFINITIONS,
    validate_project_archive,
)

SKIP_DIRECTORIES = {
    ".git", ".idea", ".vscode", "__pycache__",
    ".venv", "venv", "node_modules", "vendor",
    "build", "dist", ".dart_tool", "target",
}

MAX_SOURCE_FILE_SIZE = 5 * 1024 * 1024


def is_supported_source_file(filename):
    """Check if a file is a supported source or configuration file."""
    path = PurePosixPath(filename)
    name = path.name.lower()
    suffix = path.suffix.lower()

    # Check special filenames (exact match or pattern)
    for special in SPECIAL_FILENAMES:
        if "*" in special:
            import fnmatch
            if fnmatch.fnmatch(name, special.lower()):
                return True
        elif name == special.lower():
            return True

    # Check .env.* patterns
    if name.startswith(".env."):
        return True

    # Check supported extensions
    if suffix in SUPPORTED_EXTENSIONS:
        return True

    return False


def detect_language(filename: str) -> str | None:
    """Detect the programming language of a file based on extension and filename."""
    path = PurePosixPath(filename)
    name = path.name.lower()
    suffix = path.suffix.lower()

    for lang, definition in LANGUAGE_DEFINITIONS.items():
        # Check extension match
        if suffix in definition.get("extensions", set()):
            return lang

        # Check special filenames
        for special in definition.get("special_filenames", set()):
            if "*" in special:
                import fnmatch
                if fnmatch.fnmatch(name, special.lower()):
                    return lang
            elif name == special.lower():
                return lang

    return None


def get_language_category(filename: str) -> str | None:
    """Get the category of the file's language (e.g., 'jvm', 'python', 'javascript')."""
    lang = detect_language(filename)
    if lang:
        return LANGUAGE_DEFINITIONS[lang].get("category")
    return None


def should_skip_path(filename):
    parts = PurePosixPath(filename).parts
    return any(part.lower() in SKIP_DIRECTORIES for part in parts)


def extract_project_archive(
    archive_path,
    destination=None,
    cancel_check=None,
    *,
    adaptive=False,
    max_archive_bytes=None,
    max_files=None,
    max_source_file_size=None,
    chunk_bytes=None,
    resource_manager=None,
):
    """Safely extract supported project files from a ZIP archive using bounded streaming."""

    from app.core.resource_manager import AdaptiveResourceManager

    rm = resource_manager or (AdaptiveResourceManager(target_path=archive_path) if adaptive else None)
    archive_path = os.path.abspath(archive_path)
    valid, message = validate_project_archive(
        archive_path,
        adaptive=adaptive,
        max_archive_bytes=max_archive_bytes,
        max_files=max_files,
    )

    if not valid:
        return {
            "success": False,
            "project_dir": None,
            "files": [],
            "skipped_files": 0,
            "skipped_reasons": [],
            "error": message,
        }

    eff_archive_limit = (
        int(max_archive_bytes)
        if max_archive_bytes is not None
        else (rm.budget.max_expanded_bytes if rm is not None else MAX_ARCHIVE_SIZE)
    )
    eff_file_limit = (
        int(max_files)
        if max_files is not None
        else (rm.budget.max_archive_entries if rm is not None else MAX_ARCHIVE_FILES)
    )
    eff_source_limit = (
        int(max_source_file_size)
        if max_source_file_size is not None
        else (rm.budget.max_single_source_bytes if rm is not None else MAX_SOURCE_FILE_SIZE)
    )
    copy_chunk = (
        int(chunk_bytes)
        if chunk_bytes is not None
        else (rm.recommended_chunk_bytes() if rm is not None else 1024 * 1024)
    )

    if rm is not None:
        ok_res, res_msg = rm.check_budget()
        if not ok_res:
            return {
                "success": False,
                "project_dir": None,
                "files": [],
                "skipped_files": 0,
                "skipped_reasons": [],
                "error": res_msg,
            }

    temporary_directory = None

    try:
        if destination is None:
            temporary_directory = tempfile.mkdtemp(
                prefix="apk_hunter_project_"
            )
            project_dir = temporary_directory
        else:
            project_dir = os.path.abspath(destination)
            os.makedirs(project_dir, exist_ok=True)

        root = Path(project_dir).resolve()
        extracted_files = []
        skipped_files = 0
        skipped_reasons = []
        total_extracted = 0

        with zipfile.ZipFile(archive_path, "r") as archive:
            entries = archive.infolist()

            if len(entries) > eff_file_limit:
                raise ValueError("Archive contains too many entries.")

            for entry in entries:
                if cancel_check is not None and cancel_check():
                    raise RuntimeError("Project extraction cancelled.")
                if entry.is_dir():
                    continue

                filename = entry.filename.replace("\\", "/")

                if not filename or filename.startswith("/"):
                    skipped_files += 1
                    continue

                parts = PurePosixPath(filename).parts

                if ".." in parts:
                    raise ValueError("Archive path traversal detected.")

                if len(parts) > 0 and len(parts[0]) >= 2 and parts[0][1] == ":":
                    raise ValueError("Archive drive-based path detected.")

                if entry.flag_bits & 0x1:
                    raise ValueError("Encrypted ZIP entries are not supported.")

                mode = entry.external_attr >> 16
                if stat.S_ISLNK(mode):
                    skipped_files += 1
                    skipped_reasons.append(f"Skipped symbolic link: {filename}")
                    continue

                if should_skip_path(filename):
                    skipped_files += 1
                    continue

                if not is_supported_source_file(filename):
                    skipped_files += 1
                    continue

                if entry.file_size > eff_source_limit:
                    skipped_files += 1
                    skipped_reasons.append(f"Skipped oversized source file ({entry.file_size} bytes): {filename}")
                    continue

                if entry.file_size > 0:
                    if entry.compress_size == 0:
                        raise ValueError("Suspicious compression ratio.")

                    ratio = entry.file_size / entry.compress_size

                    if ratio > MAX_COMPRESSION_RATIO:
                        raise ValueError("Compression ratio exceeded.")

                if total_extracted + entry.file_size > eff_archive_limit:
                    raise ValueError("Extracted project exceeds size limit.")

                if rm is not None and (len(extracted_files) % 100 == 0):
                    ok_res, res_msg = rm.check_budget()
                    if not ok_res:
                        raise RuntimeError(res_msg)

                target = (root / filename).resolve()

                if os.path.commonpath(
                    [str(root), str(target)]
                ) != str(root):
                    raise ValueError("Extraction path escaped project folder.")

                target.parent.mkdir(parents=True, exist_ok=True)

                with archive.open(entry, "r") as source:
                    with open(target, "wb") as output:
                        actual_written = 0
                        while True:
                            if cancel_check is not None and cancel_check():
                                raise RuntimeError("Project extraction cancelled.")
                            buf = source.read(copy_chunk)
                            if not buf:
                                break
                            actual_written += len(buf)
                            if actual_written > eff_source_limit:
                                raise ValueError(f"Actual uncompressed entry size exceeds limit: {filename}")
                            if total_extracted + actual_written > eff_archive_limit:
                                raise ValueError("Extracted project exceeds size limit.")
                            output.write(buf)

                total_extracted += actual_written
                if total_extracted > eff_archive_limit:
                    raise ValueError("Extracted project exceeds size limit.")

                extracted_files.append({
                    "name": filename,
                    "path": str(target),
                    "size": actual_written,
                    "extension": Path(filename).suffix.lower(),
                })

        return {
            "success": True,
            "project_dir": str(root),
            "files": extracted_files,
            "skipped_files": skipped_files,
            "skipped_reasons": skipped_reasons[:100],
            "error": "",
        }

    except Exception as error:
        if temporary_directory:
            shutil.rmtree(temporary_directory, ignore_errors=True)

        return {
            "success": False,
            "project_dir": None,
            "files": [],
            "skipped_files": 0,
            "skipped_reasons": [],
            "error": str(error),
        }


def discover_project_files(
    project_dir,
    *,
    max_depth: int = 32,
    max_file_bytes: int | None = None,
    max_files: int | None = None,
    cancel_check=None,
    progress_callback=None,
    stats_out: dict | None = None,
):
    """Find supported source and configuration files across deeply nested trees cleanly."""

    root = Path(project_dir).resolve()
    files = []
    skipped_oversized = 0
    skipped_depth = 0
    skipped_unreadable = 0
    skipped_reasons: list[str] = []
    limit_reached = False
    eff_max_size = MAX_SOURCE_FILE_SIZE if max_file_bytes is None else int(max_file_bytes)

    if not root.is_dir():
        return files

    for current_root, directories, filenames in os.walk(root, followlinks=False):
        if cancel_check is not None and cancel_check():
            break

        cur_path = Path(current_root)
        try:
            depth = len(cur_path.relative_to(root).parts)
        except ValueError:
            depth = 0

        if depth >= max_depth:
            if directories:
                skipped_depth += len(directories)
                skipped_reasons.append(f"Directory traversal depth limit ({max_depth}) reached at {cur_path}")
            directories[:] = []
        else:
            directories[:] = [
                directory for directory in sorted(directories)
                if directory.lower() not in SKIP_DIRECTORIES and not (cur_path / directory).is_symlink()
            ]

        for filename in sorted(filenames):
            if cancel_check is not None and cancel_check():
                break

            full_path = cur_path / filename
            if full_path.is_symlink():
                continue

            relative_path = full_path.relative_to(root).as_posix()

            if not is_supported_source_file(relative_path):
                continue

            try:
                size = full_path.stat().st_size
            except OSError as exc:
                skipped_unreadable += 1
                if len(skipped_reasons) < 50:
                    skipped_reasons.append(f"Unreadable file {relative_path}: {exc}")
                continue

            if eff_max_size > 0 and size > eff_max_size:
                skipped_oversized += 1
                if len(skipped_reasons) < 50:
                    skipped_reasons.append(f"Skipped oversized file ({size} bytes): {relative_path}")
                continue

            if max_files is not None and len(files) >= int(max_files):
                limit_reached = True
                skipped_reasons.append(f"Discovery file cap ({max_files}) reached.")
                break

            files.append({
                "name": relative_path,
                "path": str(full_path),
                "size": size,
                "extension": full_path.suffix.lower(),
                "language": detect_language(relative_path) or "",
                "language_category": get_language_category(relative_path) or "",
            })
            if progress_callback and (len(files) % 250 == 0):
                progress_callback(len(files))

        if limit_reached:
            break

    if stats_out is not None:
        stats_out.update({
            "discovered": len(files),
            "skipped_oversized": skipped_oversized,
            "skipped_depth": skipped_depth,
            "skipped_unreadable": skipped_unreadable,
            "limit_reached": limit_reached,
            "warnings": skipped_reasons,
        })

    return files


_DEPENDENCY_MANIFEST_NAMES = {
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "requirements.txt", "pyproject.toml", "pipfile", "poetry.lock",
    "pom.xml", "build.gradle", "build.gradle.kts", "libs.versions.toml",
    "go.mod", "cargo.toml", "composer.json", "gemfile", "pubspec.yaml",
}


def detect_project_profile(files: list[dict] | list[str]) -> dict:
    """Summarize detected languages, categories, manifest files, and inferred project types."""
    lang_counts: dict[str, int] = {}
    cat_counts: dict[str, int] = {}
    manifest_files: list[str] = []
    basenames: set[str] = set()
    normalized_names: list[str] = []

    for item in files or []:
        if isinstance(item, dict):
            name = str(item.get("name") or item.get("path") or "")
            lang = item.get("language") or detect_language(name)
            cat = item.get("language_category") or get_language_category(name)
        else:
            name = str(item)
            lang = detect_language(name)
            cat = get_language_category(name)

        norm = name.replace("\\", "/")
        base = norm.rsplit("/", 1)[-1].lower()
        normalized_names.append(norm.lower())
        basenames.add(base)

        if base in _DEPENDENCY_MANIFEST_NAMES or base.endswith("-requirements.txt") or base.endswith((".csproj", ".sln")):
            manifest_files.append(name)
        if lang:
            lang_counts[lang] = lang_counts.get(lang, 0) + 1
        if cat:
            cat_counts[cat] = cat_counts.get(cat, 0) + 1

    project_types: list[str] = []
    if "androidmanifest.xml" in basenames or "android" in cat_counts:
        project_types.append("Android Application / Source")
    if "python" in lang_counts or any(b in basenames for b in ("requirements.txt", "pyproject.toml", "manage.py", "wsgi.py", "asgi.py")):
        project_types.append("Python Backend / Application")
    if any(k in lang_counts for k in ("javascript", "typescript")) or "package.json" in basenames:
        project_types.append("Node.js / TypeScript Application")
    if "go" in lang_counts or "go.mod" in basenames:
        project_types.append("Go Service / Module")
    if "rust" in lang_counts or "cargo.toml" in basenames:
        project_types.append("Rust Project")
    if "java" in lang_counts or "kotlin" in lang_counts or any(b in basenames for b in ("pom.xml", "build.gradle", "build.gradle.kts")):
        project_types.append("JVM / Maven / Gradle Project")
    if "php" in lang_counts or "composer.json" in basenames:
        project_types.append("PHP Web / Backend")
    if "dotnet" in cat_counts:
        project_types.append("C# / .NET Project")
    if "ruby" in lang_counts or "gemfile" in basenames:
        project_types.append("Ruby Project")
    if "dart" in lang_counts or "pubspec.yaml" in basenames:
        project_types.append("Dart / Flutter Project")
    if any(b.startswith("dockerfile") or b.startswith("docker-compose") or b == "containerfile" for b in basenames) or "dockerfile" in lang_counts:
        project_types.append("Docker / Containerized Project")
    if "terraform" in lang_counts or "ansible" in lang_counts or "iac" in cat_counts:
        project_types.append("Infrastructure as Code (IaC)")
    if "kubernetes" in lang_counts or any(b in basenames for b in ("chart.yaml", "kustomization.yaml", "kustomization.yml")):
        project_types.append("Kubernetes / Helm")
    if any(".github/workflows/" in n or b in (".gitlab-ci.yml", "azure-pipelines.yml", "jenkinsfile") for n, b in zip(normalized_names, [p.rsplit("/", 1)[-1] for p in normalized_names])):
        project_types.append("CI/CD Pipeline Configuration")

    if not project_types and lang_counts:
        project_types.append("General Software Project")

    sorted_langs = dict(sorted(lang_counts.items(), key=lambda kv: (-kv[1], kv[0])))
    return {
        "languages": sorted_langs,
        "categories": sorted(cat_counts.keys()),
        "project_types": project_types,
        "manifest_files": manifest_files[:100],
        "total_files": len(files or []),
    }
