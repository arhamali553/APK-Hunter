"""SBOM (Software Bill of Materials) generation and dependency extraction.

Extracts dependencies conservatively from Android/source/backend manifests:
- Gradle (`build.gradle`, `build.gradle.kts`, `libs.versions.toml`)
- Maven (`pom.xml`)
- Node/NPM (`package.json`, `package-lock.json`)
- Python (`requirements.txt`, `pyproject.toml`)
- APK metadata / bundled native `.so` or library hints (marked as inferred/partial when version is absent)

Generates CycloneDX 1.5 JSON and SPDX 2.3 JSON using stdlib `json` with no
external network requests.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from app.core.audit import log_event
from app.core.file_utils import get_archive_symlinks

_GRADLE_DEP_RE = re.compile(
    r"""(?:implementation|api|compileOnly|runtimeOnly|testImplementation|kapt|ksp)\s*\(?\s*['"]([^:'"]+):([^:'"]+):([^'"\s)]+)['"]""",
    re.IGNORECASE,
)
_GRADLE_UNVERSIONED_RE = re.compile(
    r"""(?:implementation|api|compileOnly|runtimeOnly)\s*\(?\s*['"]([^:'"]+):([^:'"]+)['"]""",
    re.IGNORECASE,
)
_REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.\-]+)\s*(?:==|>=|<=|~=|>|<)?\s*([A-Za-z0-9_.\-+]+)?")
_MAX_SCAN_FILE_BYTES = 5 * 1024 * 1024


@dataclass
class SBOMComponent:
    name: str
    version: str = ""
    ecosystem: str = "generic"
    group: str = ""
    purl: str = ""
    source: str = ""
    license_id: str = ""
    version_certain: bool = True

    def key(self) -> Tuple[str, str, str]:
        return (self.ecosystem.lower(), f"{self.group}:{self.name}".lower(), self.version.lower())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "ecosystem": self.ecosystem,
            "group": self.group,
            "purl": self.purl or _build_purl(self.ecosystem, self.group, self.name, self.version),
            "source": self.source,
            "license": self.license_id,
            "version_certain": self.version_certain,
        }


def _build_purl(ecosystem: str, group: str, name: str, version: str) -> str:
    eco = (ecosystem or "generic").lower()
    ver = f"@{version}" if version else ""
    if eco == "maven" and group:
        return f"pkg:maven/{group}/{name}{ver}"
    if eco == "npm":
        return f"pkg:npm/{name}{ver}"
    if eco == "pypi":
        return f"pkg:pypi/{name}{ver}"
    if eco == "golang":
        return f"pkg:golang/{name}{ver}"
    if eco == "cargo":
        return f"pkg:cargo/{name}{ver}"
    if eco == "composer":
        return f"pkg:composer/{name}{ver}"
    return f"pkg:generic/{name}{ver}"


def _parse_gradle_text(text: str, source: str) -> List[SBOMComponent]:
    comps: List[SBOMComponent] = []
    for grp, name, ver in _GRADLE_DEP_RE.findall(text):
        version_certain = not ver.startswith("$") and "{" not in ver
        comps.append(
            SBOMComponent(
                name=f"{grp}:{name}",
                group=grp,
                version=ver if version_certain else "",
                ecosystem="maven",
                source=source,
                version_certain=version_certain,
            )
        )
    if not comps:
        for grp, name in _GRADLE_UNVERSIONED_RE.findall(text):
            comps.append(
                SBOMComponent(
                    name=f"{grp}:{name}",
                    group=grp,
                    version="",
                    ecosystem="maven",
                    source=source,
                    version_certain=False,
                )
            )
    return comps


def _parse_pom_xml(text: str, source: str) -> List[SBOMComponent]:
    comps: List[SBOMComponent] = []
    if not text or len(text) > 5 * 1024 * 1024:
        return comps
    upper = text[:4096].upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        return comps
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return comps
    for dep in root.iter():
        if dep.tag.endswith("dependency"):
            grp = ""
            art = ""
            ver = ""
            for child in dep:
                tag = child.tag.rsplit("}", 1)[-1]
                val = (child.text or "").strip()
                if tag == "groupId":
                    grp = val
                elif tag == "artifactId":
                    art = val
                elif tag == "version":
                    ver = val
            if art:
                certain = bool(ver) and not ver.startswith("${")
                comps.append(
                    SBOMComponent(
                        name=f"{grp}:{art}" if grp else art,
                        group=grp,
                        version=ver if certain else "",
                        ecosystem="maven",
                        source=source,
                        version_certain=certain,
                    )
                )
    return comps


def _parse_package_json(text: str, source: str) -> List[SBOMComponent]:
    comps: List[SBOMComponent] = []
    try:
        data = json.loads(text)
    except Exception:
        return comps
    if not isinstance(data, dict):
        return comps
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for pkg_name, raw_ver in block.items():
            ver_str = str(raw_ver or "").strip()
            cleaned = ver_str.lstrip("^~>=< ")
            certain = bool(cleaned) and not any(ch in ver_str for ch in ("*", "x", "X", "||", " "))
            comps.append(
                SBOMComponent(
                    name=str(pkg_name),
                    version=cleaned if certain else ver_str,
                    ecosystem="npm",
                    source=source,
                    version_certain=certain,
                )
            )
    return comps


def _parse_requirements_txt(text: str, source: str) -> List[SBOMComponent]:
    comps: List[SBOMComponent] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http://", "https://")):
            continue
        m = _REQ_LINE_RE.match(line)
        if not m:
            continue
        name = m.group(1)
        ver = (m.group(2) or "").strip()
        certain = "==" in line and bool(ver)
        comps.append(
            SBOMComponent(
                name=name,
                version=ver,
                ecosystem="pypi",
                source=source,
                version_certain=certain,
            )
        )
    return comps


def _parse_go_mod(text: str, source: str) -> List[SBOMComponent]:
    comps: List[SBOMComponent] = []
    in_require = False
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        if line.startswith("require "):
            line = line[len("require "):].strip()
        elif not in_require:
            continue
        parts = line.split()
        if len(parts) >= 2:
            mod, ver = parts[0], parts[1].lstrip("v")
            comps.append(
                SBOMComponent(
                    name=mod,
                    version=ver,
                    ecosystem="golang",
                    source=source,
                    version_certain=bool(re.match(r"^\d+\.\d+", ver)),
                )
            )
    return comps


def _parse_cargo_toml(text: str, source: str) -> List[SBOMComponent]:
    comps: List[SBOMComponent] = []
    in_deps = False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            sec = line.strip("[] ").lower()
            in_deps = sec in ("dependencies", "dev-dependencies", "build-dependencies")
            continue
        if not in_deps or "=" not in line:
            continue
        pkg, rhs = [x.strip() for x in line.split("=", 1)]
        m_ver = re.search(r"""version\s*=\s*["']([^"']+)["']""", rhs) or re.match(r"""^["']([^"']+)["']$""", rhs)
        raw_ver = m_ver.group(1).strip() if m_ver else ""
        cleaned = raw_ver.lstrip("^~>=<= ")
        certain = bool(re.match(r"^\d+\.\d+\.\d+", cleaned)) and not any(c in raw_ver for c in ("*", "^", "~"))
        comps.append(
            SBOMComponent(
                name=pkg,
                version=cleaned if cleaned else raw_ver,
                ecosystem="cargo",
                source=source,
                version_certain=certain,
            )
        )
    return comps


def _parse_composer_json(text: str, source: str) -> List[SBOMComponent]:
    comps: List[SBOMComponent] = []
    try:
        data = json.loads(text)
    except Exception:
        return comps
    if not isinstance(data, dict):
        return comps
    for section in ("require", "require-dev"):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for pkg_name, raw_ver in block.items():
            if str(pkg_name).lower() == "php" or str(pkg_name).lower().startswith("ext-"):
                continue
            ver_str = str(raw_ver or "").strip()
            cleaned = ver_str.lstrip("^~>=<v ")
            certain = bool(re.match(r"^\d+\.\d+", cleaned)) and not any(ch in ver_str for ch in ("*", "x", "|", "^", "~"))
            comps.append(
                SBOMComponent(
                    name=str(pkg_name),
                    version=cleaned if certain else ver_str,
                    ecosystem="composer",
                    source=source,
                    version_certain=certain,
                )
            )
    return comps


def extract_dependencies_from_text(filename: str, content: str) -> List[SBOMComponent]:
    lower = filename.replace("\\", "/").lower()
    base = lower.rsplit("/", 1)[-1]
    if base.endswith(".gradle") or base.endswith(".gradle.kts"):
        return _parse_gradle_text(content, filename)
    if base == "pom.xml":
        return _parse_pom_xml(content, filename)
    if base == "package.json":
        return _parse_package_json(content, filename)
    if base == "requirements.txt" or base.endswith("-requirements.txt"):
        return _parse_requirements_txt(content, filename)
    if base == "go.mod":
        return _parse_go_mod(content, filename)
    if base == "cargo.toml":
        return _parse_cargo_toml(content, filename)
    if base == "composer.json":
        return _parse_composer_json(content, filename)
    return []


def extract_dependencies_from_path(target_path: Path) -> List[SBOMComponent]:
    """Safely inspect a directory, source ZIP, APK, or manifest file."""
    path = Path(target_path)
    collected: List[SBOMComponent] = []
    if not path.exists():
        return collected

    if path.is_file():
        lower = path.name.lower()
        if lower.endswith((".zip", ".apk")):
            try:
                symlinks = set(get_archive_symlinks(path))
            except Exception:
                symlinks = set()
            try:
                with zipfile.ZipFile(path, "r") as zf:
                    for info in zf.infolist():
                        if info.is_dir() or info.filename in symlinks:
                            continue
                        if ".." in Path(info.filename).parts:
                            continue
                        if info.file_size > _MAX_SCAN_FILE_BYTES:
                            continue
                        base = info.filename.rsplit("/", 1)[-1].lower()
                        if base in ("build.gradle", "build.gradle.kts", "pom.xml", "package.json", "requirements.txt", "go.mod", "cargo.toml", "composer.json"):
                            raw = zf.read(info.filename).decode("utf-8", errors="replace")
                            collected.extend(extract_dependencies_from_text(info.filename, raw))
                        elif lower.endswith(".apk") and info.filename.startswith("lib/") and info.filename.endswith(".so"):
                            so_name = info.filename.rsplit("/", 1)[-1]
                            collected.append(
                                SBOMComponent(
                                    name=so_name,
                                    version="",
                                    ecosystem="native-android",
                                    source=info.filename,
                                    version_certain=False,
                                )
                            )
            except Exception:
                return _deduplicate_components(collected)
        else:
            try:
                if path.stat().st_size <= _MAX_SCAN_FILE_BYTES:
                    raw = path.read_text(encoding="utf-8", errors="replace")
                    collected.extend(extract_dependencies_from_text(path.name, raw))
            except Exception:
                pass
    elif path.is_dir():
        for file_path in path.rglob("*"):
            if not file_path.is_file() or file_path.is_symlink():
                continue
            base = file_path.name.lower()
            if base in ("build.gradle", "build.gradle.kts", "pom.xml", "package.json", "requirements.txt", "go.mod", "cargo.toml", "composer.json"):
                try:
                    if file_path.stat().st_size <= _MAX_SCAN_FILE_BYTES:
                        raw = file_path.read_text(encoding="utf-8", errors="replace")
                        rel = str(file_path.relative_to(path)).replace("\\", "/")
                        collected.extend(extract_dependencies_from_text(rel, raw))
                except Exception:
                    continue

    return _deduplicate_components(collected)


def _deduplicate_components(components: Iterable[SBOMComponent]) -> List[SBOMComponent]:
    seen: Dict[Tuple[str, str, str], SBOMComponent] = {}
    for c in components:
        k = c.key()
        if k not in seen:
            seen[k] = c
    return sorted(seen.values(), key=lambda x: (x.ecosystem, x.name, x.version))


def build_cyclonedx_sbom(
    project_name: str,
    components: Sequence[SBOMComponent | Dict[str, Any]],
    *,
    project_version: str = "1.0.0",
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    cdx_components: List[Dict[str, Any]] = []
    for raw in components:
        comp = raw if isinstance(raw, dict) else raw.to_dict()
        name = str(comp.get("name") or "")
        version = str(comp.get("version") or "")
        eco = str(comp.get("ecosystem") or "generic")
        group = str(comp.get("group") or "")
        purl = str(comp.get("purl") or _build_purl(eco, group, name, version))
        entry: Dict[str, Any] = {
            "type": "library",
            "bom-ref": purl,
            "name": name,
            "purl": purl,
            "properties": [
                {"name": "apkhunter:ecosystem", "value": eco},
                {"name": "apkhunter:source", "value": str(comp.get("source") or "")},
                {"name": "apkhunter:version_certain", "value": str(bool(comp.get("version_certain", bool(version)))).lower()},
            ],
        }
        if version:
            entry["version"] = version
        if group:
            entry["group"] = group
        cdx_components.append(entry)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'apkhunter:{project_name}:{len(cdx_components)}')}",
        "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": [{"vendor": "APK Hunter", "name": "APK Hunter SBOM Generator", "version": "1.0"}],
            "component": {"type": "application", "name": project_name or "Unnamed Project", "version": project_version},
        },
        "components": cdx_components,
    }


def build_spdx_sbom(
    project_name: str,
    components: Sequence[SBOMComponent | Dict[str, Any]],
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc_ns = f"https://apkhunter.local/spdx/{hashlib.sha256((project_name or 'project').encode('utf-8')).hexdigest()[:16]}"
    packages: List[Dict[str, Any]] = []
    relationships: List[Dict[str, Any]] = []
    for idx, raw in enumerate(components, start=1):
        comp = raw if isinstance(raw, dict) else raw.to_dict()
        spdx_id = f"SPDXRef-Package-{idx}"
        name = str(comp.get("name") or f"package-{idx}")
        version = str(comp.get("version") or "NOASSERTION")
        purl = str(comp.get("purl") or _build_purl(str(comp.get("ecosystem") or "generic"), str(comp.get("group") or ""), name, str(comp.get("version") or "")))
        packages.append(
            {
                "SPDXID": spdx_id,
                "name": name,
                "versionInfo": version,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": str(comp.get("license") or "NOASSERTION"),
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": purl,
                    }
                ],
            }
        )
        relationships.append(
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": spdx_id,
            }
        )

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{project_name or 'APK Hunter Project'} SBOM",
        "documentNamespace": doc_ns,
        "creationInfo": {
            "created": now,
            "creators": ["Tool: APK Hunter-1.0"],
        },
        "packages": packages,
        "relationships": relationships,
    }


def export_sbom(
    output_path: Path,
    project_name: str,
    components: Sequence[SBOMComponent | Dict[str, Any]],
    *,
    fmt: str = "cyclonedx",
    record_audit: bool = True,
) -> Path:
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    norm_fmt = (fmt or "cyclonedx").strip().lower()
    if norm_fmt == "spdx":
        doc = build_spdx_sbom(project_name, components)
    else:
        doc = build_cyclonedx_sbom(project_name, components)
        norm_fmt = "cyclonedx"
    dest.write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")
    if record_audit:
        log_event(
            "sbom_exported",
            project=project_name,
            format=norm_fmt,
            changes={"component_count": len(components), "output": str(dest.name)},
        )
    return dest

