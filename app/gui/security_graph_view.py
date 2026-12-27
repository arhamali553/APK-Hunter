"""Lightweight PySide6 Security Relationship Graph viewer for APK Hunter."""

from __future__ import annotations

import math
from typing import Any, Dict, List, Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QBrush, QColor, QPainter, QPen
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QGraphicsEllipseItem,
    QGraphicsLineItem,
    QGraphicsScene,
    QGraphicsSimpleTextItem,
    QGraphicsView,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QSplitter,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from app.core.security_graph import NODE_TYPES, SecurityGraph, build_security_graph
from app.core.theme import ACCENT, AMBER, GRAY_0, GRAY_1, GRAY_2, GRAY_4, GRAY_5, GRAY_6, GREEN, ORANGE, RED, SP_2, SP_3, SP_4
from app.gui.components import BentoPanel, Button, EmptyState, MetricTile

_NODE_COLORS: Dict[str, str] = {
    "apk": ACCENT,
    "manifest": "#4FC3F7",
    "component": AMBER,
    "permission": ORANGE,
    "source_file": GREEN,
    "backend_file": "#26A69A",
    "config_file": "#AB47BC",
    "dependency": "#7E57C2",
    "finding": RED,
    "endpoint": "#FF7043",
}


class _GraphCanvas(QGraphicsView):
    node_clicked = Signal(object)

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._scene = QGraphicsScene(self)
        self.setScene(self._scene)
        self.setRenderHint(QPainter.Antialiasing, True)
        self.setDragMode(QGraphicsView.ScrollHandDrag)
        self.setTransformationAnchor(QGraphicsView.AnchorUnderMouse)
        self.setStyleSheet(f"background: {GRAY_0}; border: 1px solid {GRAY_5}; border-radius: 6px;")

    def wheelEvent(self, event) -> None:
        factor = 1.15 if event.angleDelta().y() > 0 else 1 / 1.15
        self.scale(factor, factor)

    def zoom_in(self) -> None:
        self.scale(1.2, 1.2)

    def zoom_out(self) -> None:
        self.scale(1 / 1.2, 1 / 1.2)

    def reset_zoom(self) -> None:
        self.resetTransform()

    def render_graph(self, nodes: List[Any], edges: List[Any]) -> None:
        self._scene.clear()
        if not nodes:
            return

        # Deterministic circular/layered layout grouped by node type
        grouped: Dict[str, List[Any]] = {}
        for n in nodes:
            grouped.setdefault(n.node_type, []).append(n)

        positions: Dict[str, tuple[float, float]] = {}
        total = len(nodes)
        radius = max(180.0, min(520.0, 22.0 * total))
        idx = 0
        for ntype in sorted(grouped.keys()):
            for n in grouped[ntype]:
                angle = (2.0 * math.pi * idx) / max(1, total)
                r = radius if n.node_type != "apk" else 0.0
                positions[n.node_id] = (r * math.cos(angle), r * math.sin(angle))
                idx += 1

        # Draw edges first
        for e in edges:
            p1 = positions.get(e.source_id)
            p2 = positions.get(e.target_id)
            if not p1 or not p2:
                continue
            pen = QPen(QColor(AMBER if e.inferred else GRAY_4))
            pen.setWidthF(1.3)
            if e.inferred:
                pen.setStyle(Qt.DashLine)
            line = QGraphicsLineItem(p1[0], p1[1], p2[0], p2[1])
            line.setPen(pen)
            line.setToolTip(f"{e.relationship} ({'inferred' if e.inferred else 'direct'}): {e.evidence}")
            self._scene.addItem(line)

        # Draw nodes
        for n in nodes:
            x, y = positions[n.node_id]
            color = QColor(_NODE_COLORS.get(n.node_type, ACCENT))
            ellipse = _SelectableNodeItem(x - 14, y - 14, 28, 28, n, self.node_clicked)
            ellipse.setBrush(QBrush(color))
            ellipse.setPen(QPen(QColor(GRAY_1), 1.5))
            ellipse.setToolTip(f"[{n.node_type}] {n.label}")
            self._scene.addItem(ellipse)

            lbl = QGraphicsSimpleTextItem(n.label[:28])
            lbl.setBrush(QBrush(QColor(GRAY_6)))
            lbl.setPos(x + 18, y - 8)
            self._scene.addItem(lbl)

        self._scene.setSceneRect(self._scene.itemsBoundingRect().adjusted(-60, -60, 60, 60))


class _SelectableNodeItem(QGraphicsEllipseItem):
    def __init__(self, x: float, y: float, w: float, h: float, node: Any, sig: Signal):
        super().__init__(x, y, w, h)
        self._node = node
        self._sig = sig
        self.setFlag(QGraphicsEllipseItem.ItemIsSelectable, True)

    def mousePressEvent(self, event) -> None:
        self._sig.emit(self._node)
        super().mousePressEvent(event)


class SecurityGraphView(QWidget):
    """Interactive Security Relationship Graph page."""

    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self._graph = SecurityGraph()
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(SP_4, SP_4, SP_4, SP_4)
        root.setSpacing(SP_3)

        hdr = QHBoxLayout()
        tbox = QVBoxLayout()
        title = QLabel("Security Relationship Graph")
        title.setObjectName("PageTitle")
        sub = QLabel(
            "Traceable relationship map connecting APKs, manifests, permissions, components, "
            "source/backend files, dependencies, endpoints, and findings. Solid = direct evidence, Dashed = inferred."
        )
        sub.setWordWrap(True)
        sub.setObjectName("Muted")
        tbox.addWidget(title)
        tbox.addWidget(sub)
        hdr.addLayout(tbox, 1)

        self._zoom_in_btn = Button("Zoom +", variant="secondary")
        self._zoom_out_btn = Button("Zoom -", variant="secondary")
        self._reset_btn = Button("Reset View", variant="secondary")
        hdr.addWidget(self._zoom_in_btn)
        hdr.addWidget(self._zoom_out_btn)
        hdr.addWidget(self._reset_btn)
        root.addLayout(hdr)

        kpi = QHBoxLayout()
        kpi.setSpacing(SP_2)
        self._tile_nodes = MetricTile("Nodes", "0")
        self._tile_edges = MetricTile("Edges", "0")
        self._tile_direct = MetricTile("Direct Evidence", "0")
        self._tile_inferred = MetricTile("Inferred Links", "0", divider=False)
        for t in (self._tile_nodes, self._tile_edges, self._tile_direct, self._tile_inferred):
            kpi.addWidget(t)
        root.addLayout(kpi)

        controls = QHBoxLayout()
        controls.setSpacing(SP_2)
        self._search = QLineEdit()
        self._search.setPlaceholderText("Search nodes by label, type, or metadata...")
        self._search.textChanged.connect(self._render_filtered)
        self._type_filter = QComboBox()
        self._type_filter.addItems(["All Node Types", *NODE_TYPES])
        self._type_filter.currentTextChanged.connect(self._render_filtered)
        self._inferred_chk = QCheckBox("Show Inferred Links")
        self._inferred_chk.setChecked(True)
        self._inferred_chk.toggled.connect(self._render_filtered)
        controls.addWidget(self._search, 1)
        controls.addWidget(self._type_filter)
        controls.addWidget(self._inferred_chk)
        legend_lbl = QLabel("Legend: Solid = Direct Evidence | Dashed = Inferred | Cyan = APK | Red = Finding | Amber = Component | Orange = Permission")
        legend_lbl.setObjectName("Muted")
        root.addLayout(controls)
        root.addWidget(legend_lbl)

        self._empty = EmptyState(
            "No Graph Evidence Available",
            "Run an APK or Source/Backend scan to generate traceable relationship nodes and edges.",
            artwork=True,
        )
        root.addWidget(self._empty, 1)

        self._splitter = QSplitter(Qt.Horizontal)
        self._canvas = _GraphCanvas()
        self._canvas.node_clicked.connect(self._on_node_clicked)
        self._zoom_in_btn.clicked.connect(self._canvas.zoom_in)
        self._zoom_out_btn.clicked.connect(self._canvas.zoom_out)
        self._reset_btn.clicked.connect(self._canvas.reset_zoom)
        self._splitter.addWidget(self._canvas)

        inspector = BentoPanel("Selected Node & Traceable Edges")
        self._inspector_text = QTextEdit()
        self._inspector_text.setReadOnly(True)
        inspector.body.addWidget(self._inspector_text)
        self._splitter.addWidget(inspector)
        self._splitter.setSizes([700, 320])
        self._splitter.hide()
        root.addWidget(self._splitter, 1)

    def set_scan_data(
        self,
        *,
        findings: Optional[List[Dict[str, Any]]] = None,
        apk_metadata: Optional[Dict[str, Any]] = None,
        permissions: Optional[List[Any]] = None,
        components: Optional[List[Any]] = None,
        dependencies: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        self._graph = build_security_graph(
            findings=findings,
            apk_metadata=apk_metadata,
            permissions=permissions,
            components=components,
            dependencies=dependencies,
        )
        summary = self._graph.summary()
        self._tile_nodes.set_value(str(summary["node_count"]))
        self._tile_edges.set_value(str(summary["edge_count"]))
        self._tile_direct.set_value(str(summary["direct_edges"]))
        self._tile_inferred.set_value(str(summary["inferred_edges"]))

        has_data = not self._graph.is_empty
        self._empty.setVisible(not has_data)
        self._splitter.setVisible(has_data)
        self._render_filtered()

    def _render_filtered(self) -> None:
        if self._graph.is_empty:
            return
        nt = self._type_filter.currentText()
        node_types = None if nt == "All Node Types" else [nt]
        nodes, edges = self._graph.filter_nodes(
            search=self._search.text(),
            node_types=node_types,
            include_inferred=self._inferred_chk.isChecked(),
        )
        self._canvas.render_graph(nodes, edges)

    def _on_node_clicked(self, node: Any) -> None:
        connected = [
            e for e in self._graph.edges
            if e.source_id == node.node_id or e.target_id == node.node_id
        ]
        lines = [
            f"Node ID: {node.node_id}",
            f"Type: {node.node_type}",
            f"Label: {node.label}",
            "",
            "Metadata:",
            *[f"  • {k}: {v}" for k, v in (node.metadata or {}).items()],
            "",
            f"Connected Edges ({len(connected)}):",
        ]
        for e in connected[:30]:
            other_id = e.target_id if e.source_id == node.node_id else e.source_id
            other = self._graph.nodes.get(other_id)
            other_lbl = other.label if other else other_id
            kind = "Inferred" if e.inferred else "Direct"
            lines.append(f"  • [{kind}] {e.relationship} -> {other_lbl} (src: {e.trace_source})")
            if e.evidence:
                lines.append(f"      Evidence: {e.evidence}")
        self._inspector_text.setPlainText("\n".join(lines))
