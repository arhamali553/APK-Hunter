"""Security Relationship Graph engine for APK Hunter.

Builds a traceable, evidence-backed security relationship graph from actual
scan results (APK metadata, manifest/permissions/components, source/backend/
config files, dependencies, findings, and endpoint references). Never invents
connections when evidence is absent, and distinguishes direct evidence edges
from inferred correlation edges.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from app.core.reporting import redact_sensitive_text

NODE_TYPES: Tuple[str, ...] = (
    "apk",
    "manifest",
    "component",
    "permission",
    "source_file",
    "backend_file",
    "config_file",
    "dependency",
    "finding",
    "endpoint",
)

RELATIONSHIP_TYPES: Tuple[str, ...] = (
    "DECLARES",
    "USES",
    "REFERENCES",
    "AFFECTED_BY",
    "DEPENDS_ON",
    "RELATED_TO",
)

_ENDPOINT_RE = re.compile(r"https?://[^\s'\"<>)\]]+", re.IGNORECASE)
_BACKEND_EXTS = (".py", ".php", ".js", ".ts", ".jsx", ".tsx", ".go", ".rb", ".java", ".cs")
_CONFIG_EXTS = (".env", ".json", ".yaml", ".yml", ".xml", ".properties", ".ini", ".toml", ".conf", ".cfg")


def _stable_node_id(node_type: str, key: str) -> str:
    digest = hashlib.sha1(f"{node_type}:{key}".encode("utf-8", errors="replace")).hexdigest()[:12]
    return f"{node_type}:{digest}"


def _classify_file_node_type(file_path: str) -> str:
    lower = (file_path or "").replace("\\", "/").lower()
    if lower.endswith("androidmanifest.xml") or lower == "manifest":
        return "manifest"
    base = lower.rsplit("/", 1)[-1]
    if base.startswith(".env") or any(lower.endswith(ext) for ext in _CONFIG_EXTS):
        return "config_file"
    if any(t in lower for t in ("/backend/", "/server/", "/api/", "routes", "controller", "views.py", "app.py", ".php")):
        return "backend_file"
    if any(lower.endswith(ext) for ext in _BACKEND_EXTS):
        return "source_file"
    return "source_file"


def _is_exported_component(comp: Any) -> bool:
    if isinstance(comp, dict):
        val = comp.get("exported")
        if isinstance(val, bool):
            return val
        return str(val or "").strip().lower() == "true"
    return False


def _component_name(comp: Any) -> str:
    if isinstance(comp, dict):
        return str(comp.get("name") or comp.get("component") or "").strip()
    return str(comp or "").strip()


@dataclass
class GraphNode:
    node_id: str
    node_type: str
    label: str
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_id": self.node_id,
            "node_type": self.node_type,
            "label": self.label,
            "metadata": dict(self.metadata),
        }


@dataclass
class GraphEdge:
    source_id: str
    target_id: str
    relationship: str
    inferred: bool = False
    trace_source: str = ""
    evidence: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_id": self.source_id,
            "target_id": self.target_id,
            "relationship": self.relationship,
            "inferred": bool(self.inferred),
            "trace_source": self.trace_source,
            "evidence": self.evidence,
        }


@dataclass
class SecurityGraph:
    nodes: Dict[str, GraphNode] = field(default_factory=dict)
    edges: List[GraphEdge] = field(default_factory=list)
    _edge_keys: Set[Tuple[str, str, str, bool]] = field(default_factory=set, repr=False)

    def add_node(
        self,
        node_type: str,
        key: str,
        label: str,
        *,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> GraphNode:
        if node_type not in NODE_TYPES:
            node_type = "source_file"
        nid = _stable_node_id(node_type, key)
        existing = self.nodes.get(nid)
        if existing is not None:
            if metadata:
                existing.metadata.update(metadata)
            return existing
        node = GraphNode(
            node_id=nid,
            node_type=node_type,
            label=str(label),
            metadata=dict(metadata or {}),
        )
        self.nodes[nid] = node
        return node

    def add_edge(
        self,
        source_id: str,
        target_id: str,
        relationship: str,
        *,
        inferred: bool = False,
        trace_source: str = "",
        evidence: str = "",
    ) -> None:
        if source_id == target_id:
            return
        if source_id not in self.nodes or target_id not in self.nodes:
            return
        if relationship not in RELATIONSHIP_TYPES:
            relationship = "RELATED_TO"
        dedup_key = (source_id, target_id, relationship, bool(inferred))
        if dedup_key in self._edge_keys:
            return
        self._edge_keys.add(dedup_key)
        self.edges.append(
            GraphEdge(
                source_id=source_id,
                target_id=target_id,
                relationship=relationship,
                inferred=bool(inferred),
                trace_source=str(trace_source or ""),
                evidence=redact_sensitive_text(str(evidence or ""))[:240],
            )
        )

    @property
    def is_empty(self) -> bool:
        return len(self.nodes) == 0

    def summary(self) -> Dict[str, Any]:
        by_type: Dict[str, int] = {}
        for node in self.nodes.values():
            by_type[node.node_type] = by_type.get(node.node_type, 0) + 1
        direct_edges = sum(1 for e in self.edges if not e.inferred)
        inferred_edges = sum(1 for e in self.edges if e.inferred)
        return {
            "node_count": len(self.nodes),
            "edge_count": len(self.edges),
            "direct_edges": direct_edges,
            "inferred_edges": inferred_edges,
            "nodes_by_type": by_type,
        }

    def filter_nodes(
        self,
        *,
        search: str = "",
        node_types: Optional[Iterable[str]] = None,
        include_inferred: bool = True,
    ) -> Tuple[List[GraphNode], List[GraphEdge]]:
        allowed_types = set(node_types) if node_types else None
        q = (search or "").strip().lower()
        selected_ids: Set[str] = set()
        for nid, node in self.nodes.items():
            if allowed_types and node.node_type not in allowed_types:
                continue
            if q:
                hay = f"{node.label} {node.node_type} {node.metadata}".lower()
                if q not in hay:
                    continue
            selected_ids.add(nid)

        filtered_edges: List[GraphEdge] = []
        for edge in self.edges:
            if not include_inferred and edge.inferred:
                continue
            if edge.source_id in selected_ids and edge.target_id in selected_ids:
                filtered_edges.append(edge)

        return [self.nodes[nid] for nid in selected_ids], filtered_edges

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary(),
            "nodes": [n.to_dict() for n in self.nodes.values()],
            "edges": [e.to_dict() for e in self.edges],
        }


def build_security_graph(
    *,
    findings: Optional[Sequence[Dict[str, Any]]] = None,
    apk_metadata: Optional[Dict[str, Any]] = None,
    permissions: Optional[Sequence[Any]] = None,
    components: Optional[Sequence[Any]] = None,
    dependencies: Optional[Sequence[Dict[str, Any]]] = None,
    max_nodes: int = 300,
) -> SecurityGraph:
    """Build a traceable security relationship graph from actual scan artifacts."""
    graph = SecurityGraph()
    findings_list = list(findings or [])
    meta = dict(apk_metadata or {})
    perms_list = list(permissions or [])
    if not perms_list and isinstance(meta.get("permissions"), list):
        perms_list = list(meta.get("permissions") or [])
    comps_list = list(components or [])
    if not comps_list:
        for ctype in ("activities", "services", "receivers", "providers"):
            for entry in (meta.get(ctype) or []):
                if isinstance(entry, dict):
                    comps_list.append({"type": ctype[:-1] if ctype != "activities" else "activity", **entry})
                elif isinstance(entry, str):
                    comps_list.append({"name": entry, "type": ctype[:-1] if ctype != "activities" else "activity"})
    deps_list = list(dependencies or [])

    if not any([findings_list, meta.get("package_name"), meta.get("file_name"), perms_list, comps_list, deps_list]):
        return graph

    root_label = (
        str(meta.get("package_name") or "").strip()
        or str(meta.get("project_name") or "").strip()
        or str(meta.get("file_name") or "").strip()
    )
    root_node: Optional[GraphNode] = None
    manifest_node: Optional[GraphNode] = None
    if root_label:
        root_node = graph.add_node(
            "apk",
            root_label,
            root_label,
            metadata={
                "package_name": meta.get("package_name", ""),
                "version_name": meta.get("version_name", ""),
                "file_name": meta.get("file_name", ""),
            },
        )
        if meta.get("has_manifest") or perms_list or comps_list:
            manifest_node = graph.add_node(
                "manifest",
                f"{root_label}:AndroidManifest.xml",
                "AndroidManifest.xml",
                metadata={"package_name": meta.get("package_name", "")},
            )
            graph.add_edge(
                root_node.node_id,
                manifest_node.node_id,
                "DECLARES",
                inferred=False,
                trace_source="apk_metadata",
                evidence="APK contains AndroidManifest.xml",
            )

    # Permissions
    perm_nodes: Dict[str, GraphNode] = {}
    for perm in perms_list:
        if len(graph.nodes) >= max_nodes:
            break
        if isinstance(perm, dict):
            pname = str(perm.get("name") or perm.get("permission") or "").strip()
            pmeta = {"dangerous": bool(perm.get("dangerous") or perm.get("protection_level") == "dangerous")}
        else:
            pname = str(perm or "").strip()
            pmeta = {}
        if not pname:
            continue
        pnode = graph.add_node("permission", pname, pname.rsplit(".", 1)[-1], metadata={"full_name": pname, **pmeta})
        perm_nodes[pname] = pnode
        parent = manifest_node or root_node
        if parent is not None:
            graph.add_edge(
                parent.node_id,
                pnode.node_id,
                "USES",
                inferred=False,
                trace_source="AndroidManifest.xml",
                evidence=f"Declares permission {pname}",
            )

    # Components
    comp_nodes: Dict[str, GraphNode] = {}
    for comp in comps_list:
        if len(graph.nodes) >= max_nodes:
            break
        cname = _component_name(comp)
        if not cname:
            continue
        exported = _is_exported_component(comp)
        ctype = comp.get("type", "component") if isinstance(comp, dict) else "component"
        cnode = graph.add_node(
            "component",
            cname,
            cname.rsplit(".", 1)[-1],
            metadata={"full_name": cname, "component_type": ctype, "exported": exported},
        )
        comp_nodes[cname] = cnode
        parent = manifest_node or root_node
        if parent is not None:
            graph.add_edge(
                parent.node_id,
                cnode.node_id,
                "DECLARES",
                inferred=False,
                trace_source="AndroidManifest.xml",
                evidence=f"Declares {ctype} {cname} (exported={exported})",
            )

    # Dependencies
    for dep in deps_list:
        if len(graph.nodes) >= max_nodes:
            break
        dname = str(dep.get("name") or "").strip()
        dver = str(dep.get("version") or "").strip()
        if not dname:
            continue
        dkey = f"{dname}@{dver}" if dver else dname
        dnode = graph.add_node(
            "dependency",
            dkey,
            dkey,
            metadata={"ecosystem": dep.get("ecosystem", ""), "source": dep.get("source", "")},
        )
        if root_node is not None:
            graph.add_edge(
                root_node.node_id,
                dnode.node_id,
                "DEPENDS_ON",
                inferred=False,
                trace_source=str(dep.get("source") or "sbom"),
                evidence=f"Dependency {dkey}",
            )

    # Findings, files, endpoints, and cross-file references
    file_nodes: Dict[str, GraphNode] = {}
    finding_nodes: Dict[str, GraphNode] = {}
    for f in findings_list:
        if len(graph.nodes) >= max_nodes:
            break
        fid = str(f.get("finding_id") or f.get("id") or f.get("rule_id") or f.get("title") or "").strip()
        if not fid:
            continue
        title = str(f.get("title") or f.get("rule_id") or "Finding")
        severity = str(f.get("severity") or "Informational")
        fnode = graph.add_node(
            "finding",
            fid,
            f"[{severity}] {title}",
            metadata={
                "finding_id": fid,
                "rule_id": str(f.get("rule_id") or ""),
                "severity": severity,
                "confidence": str(f.get("confidence") or ""),
                "proof_level": str(f.get("proof_level") or ""),
                "file": str(f.get("file") or f.get("file_path") or ""),
                "line": f.get("line"),
            },
        )
        finding_nodes[fid] = fnode

        affected_file = str(f.get("file") or f.get("file_path") or "").strip()
        if affected_file:
            ftype = _classify_file_node_type(affected_file)
            if ftype == "manifest" and manifest_node is not None:
                target_file_node = manifest_node
            else:
                target_file_node = file_nodes.get(affected_file)
                if target_file_node is None and len(graph.nodes) < max_nodes:
                    target_file_node = graph.add_node(
                        ftype,
                        affected_file,
                        affected_file.replace("\\", "/").rsplit("/", 1)[-1],
                        metadata={"full_path": affected_file},
                    )
                    file_nodes[affected_file] = target_file_node
            if target_file_node is not None:
                graph.add_edge(
                    target_file_node.node_id,
                    fnode.node_id,
                    "AFFECTED_BY",
                    inferred=False,
                    trace_source=f"finding:{fid}",
                    evidence=f"Finding reported at {affected_file}:{f.get('line') or '?'}",
                )
                if root_node is not None and target_file_node.node_id != manifest_node_id(manifest_node):
                    graph.add_edge(
                        root_node.node_id,
                        target_file_node.node_id,
                        "REFERENCES",
                        inferred=False,
                        trace_source="scan_artifact",
                        evidence=f"Scanned file {affected_file}",
                    )
        elif root_node is not None:
            graph.add_edge(
                root_node.node_id,
                fnode.node_id,
                "AFFECTED_BY",
                inferred=False,
                trace_source=f"finding:{fid}",
                evidence="Project-level finding",
            )

        # Endpoint references explicitly present in evidence/description
        evidence_text = f"{f.get('evidence', '')} {f.get('description', '')}"
        for match in _ENDPOINT_RE.findall(evidence_text):
            if len(graph.nodes) >= max_nodes:
                break
            ep = redact_sensitive_text(match.rstrip(".,;"))
            ep_node = graph.add_node("endpoint", ep, ep[:64], metadata={"url": ep})
            source_for_ep = file_nodes.get(affected_file) or fnode
            graph.add_edge(
                source_for_ep.node_id,
                ep_node.node_id,
                "REFERENCES",
                inferred=False,
                trace_source=f"finding:{fid}",
                evidence=f"URL literal in evidence: {ep[:120]}",
            )

        # Explicit cross-file correlations from Phase 8 intelligence/correlation
        for ref in f.get("cross_file_references") or []:
            if not isinstance(ref, dict) or len(graph.nodes) >= max_nodes:
                continue
            ref_file = str(ref.get("file") or "").strip()
            ref_id = str(ref.get("finding_id") or "").strip()
            if ref_id and ref_id in finding_nodes:
                graph.add_edge(
                    fnode.node_id,
                    finding_nodes[ref_id].node_id,
                    "RELATED_TO",
                    inferred=True,
                    trace_source="cross_file_correlation",
                    evidence=str(ref.get("reason") or "Cross-file correlation"),
                )
            elif ref_file and ref_file in file_nodes:
                graph.add_edge(
                    fnode.node_id,
                    file_nodes[ref_file].node_id,
                    "RELATED_TO",
                    inferred=True,
                    trace_source="cross_file_correlation",
                    evidence=str(ref.get("reason") or f"Correlated with {ref_file}"),
                )

        # Link permission nodes if finding explicitly names a permission
        combined_text = f"{title} {f.get('evidence', '')}".lower()
        for pname, pnode in perm_nodes.items():
            if pname.lower() in combined_text:
                graph.add_edge(
                    pnode.node_id,
                    fnode.node_id,
                    "AFFECTED_BY",
                    inferred=False,
                    trace_source=f"finding:{fid}",
                    evidence=f"Finding references permission {pname}",
                )

        # Link component nodes only on exact full-name or word-boundary class-name match
        for cname, cnode in comp_nodes.items():
            short_c = cname.rsplit(".", 1)[-1]
            full_hit = cname.lower() in combined_text
            short_hit = bool(len(short_c) >= 6 and re.search(rf"\b{re.escape(short_c)}\b", combined_text, re.IGNORECASE))
            if full_hit or short_hit:
                graph.add_edge(
                    cnode.node_id,
                    fnode.node_id,
                    "AFFECTED_BY",
                    inferred=not full_hit,
                    trace_source="component_name_match",
                    evidence=f"Finding references component {cname}",
                )

    return graph


def manifest_node_id(manifest_node: Optional[GraphNode]) -> Optional[str]:
    return manifest_node.node_id if manifest_node is not None else None

