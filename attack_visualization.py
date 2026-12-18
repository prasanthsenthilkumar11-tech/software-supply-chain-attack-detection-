"""
Feature 3: Attack Chain Visualization

Constructs a directed dependency relationship graph using NetworkX and
renders an interactive Plotly visualization highlighting safe, suspicious,
vulnerable, and known malicious dependencies along with real affected paths.

IMPORTANT: Never invents attack paths when dependency relationship data
is unavailable. Offline scans or leaf packages only display verified direct
manifest declarations (Project -> Declared Dependency).
"""

import json
import re
from typing import Any, Dict, List, Optional, Tuple

import networkx as nx
import plotly.graph_objects as go
import requests

from scanner import canonicalize_name


def _fetch_transitive_deps(
    package_name: str,
    ecosystem: str,
    normalized_version: str = "",
    timeout: float = 2.5,
) -> Tuple[List[str], bool]:
    """
    Safely query read-only PyPI/npm JSON metadata for declared transitive dependencies.
    Never executes package code or installs anything.
    Returns (list_of_dep_names, metadata_available).
    """
    try:
        if ecosystem == "pypi":
            url = (
                f"https://pypi.org/pypi/{package_name}/{normalized_version}/json"
                if normalized_version
                else f"https://pypi.org/pypi/{package_name}/json"
            )
            resp = requests.get(url, timeout=timeout)
            if resp.status_code != 200:
                return [], False
            requires = resp.json().get("info", {}).get("requires_dist") or []
            deps: List[str] = []
            for req in requires:
                # Skip optional extras (; extra == "...")
                if "extra ==" in req or "extra==" in req:
                    continue
                name_match = re.match(r"^\s*([A-Za-z0-9._-]+)", req)
                if name_match:
                    deps.append(name_match.group(1))
            return deps[:6], True

        if ecosystem == "npm":
            ver_seg = normalized_version if normalized_version else "latest"
            resp = requests.get(
                f"https://registry.npmjs.org/{package_name}/{ver_seg}",
                timeout=timeout,
            )
            if resp.status_code != 200:
                return [], False
            dep_dict = resp.json().get("dependencies") or {}
            return list(dep_dict.keys())[:6], True
    except requests.RequestException:
        return [], False

    return [], False


def build_dependency_relationships(
    project_name: str,
    ecosystem: str,
    dependencies: List[Dict[str, Any]],
    check_online: bool = False,
) -> Dict[str, Any]:
    """
    Build verified dependency edges for a scan.
    Always records Project -> Direct Dependency edges from the uploaded manifest.
    If check_online=True and registry metadata is reachable, records real declared
    transitive relationships between scanned packages (and top leaf transitive metadata).
    """
    root_label = f"Project: {project_name}"
    edges: List[Dict[str, str]] = []
    seen_edges = set()

    scanned_canon_map = {
        canonicalize_name(d["package_name"], ecosystem): d["package_name"]
        for d in dependencies
    }

    for dep in dependencies:
        pkg = dep["package_name"]
        section = dep.get("section", "direct_dependency")
        rel_type = (
            "dev_dependency" if section == "devDependencies" else "direct_dependency"
        )
        edge_key = (root_label, pkg, rel_type)
        if edge_key not in seen_edges:
            seen_edges.add(edge_key)
            edges.append(
                {
                    "source_node": root_label,
                    "target_node": pkg,
                    "relationship_type": rel_type,
                    "edge_evidence": f"Declared in uploaded manifest (line/entry #{dep.get('line_number', 0)})",
                }
            )

    transitive_fetched = False
    online_ok = check_online
    if check_online:
        for dep in dependencies[:20]:  # Cap API calls for fast responsiveness
            if dep.get("is_url_or_directive"):
                continue
            pkg = dep["package_name"]
            trans_list, ok = _fetch_transitive_deps(
                pkg, ecosystem, dep.get("normalized_version", "")
            )
            if not ok:
                continue
            transitive_fetched = True
            for t_pkg in trans_list:
                t_canon = canonicalize_name(t_pkg, ecosystem)
                target_name = scanned_canon_map.get(t_canon, t_pkg)
                if canonicalize_name(target_name, ecosystem) == canonicalize_name(pkg, ecosystem):
                    continue
                edge_key = (pkg, target_name, "transitive_dependency")
                if edge_key not in seen_edges:
                    seen_edges.add(edge_key)
                    edges.append(
                        {
                            "source_node": pkg,
                            "target_node": target_name,
                            "relationship_type": "transitive_dependency",
                            "edge_evidence": f"Declared in {ecosystem.upper()} registry metadata for '{pkg}'",
                        }
                    )

    return {
        "root_node": root_label,
        "edges": edges,
        "transitive_available": transitive_fetched,
        "note": (
            "Direct manifest relationships and verified registry transitive metadata loaded."
            if transitive_fetched
            else "Only direct manifest relationships are available (offline scan or leaf dependencies); no transitive attack paths were invented."
        ),
    }


def generate_attack_chain_plotly(
    project_name: str,
    relationships: List[Dict[str, Any]],
    scan_results: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Build a NetworkX DiGraph from stored relationships + scan results,
    compute impact paths, and return Plotly JSON + impact summary.
    """
    G = nx.DiGraph()
    root_node = f"Project: {project_name}"
    G.add_node(root_node, status="Root", details="Uploaded Application Manifest")

    status_by_pkg: Dict[str, Dict[str, Any]] = {}
    for r in scan_results:
        pkg = r["package_name"]
        status_by_pkg[pkg] = r
        G.add_node(
            pkg,
            status=r.get("risk_status", "Safe"),
            version=r.get("version", ""),
            severity=r.get("highest_severity", "None"),
            details=r.get("malicious_details", ""),
        )

    for rel in relationships:
        src = rel["source_node"]
        dst = rel["target_node"]
        if src not in G:
            G.add_node(src, status="Root" if src.startswith("Project:") else "External")
        if dst not in G:
            dst_status = status_by_pkg.get(dst, {}).get("risk_status", "External")
            G.add_node(dst, status=dst_status)
        G.add_edge(
            src,
            dst,
            relationship_type=rel["relationship_type"],
            evidence=rel.get("edge_evidence", ""),
        )

    # Hierarchical layered layout: Root (x=0), Direct (x=1), Transitive (x=2)
    pos: Dict[str, Tuple[float, float]] = {}
    layers: Dict[int, List[str]] = {0: [], 1: [], 2: []}
    for node in G.nodes():
        if node == root_node or str(node).startswith("Project:"):
            layers[0].append(node)
        elif G.has_edge(root_node, node):
            layers[1].append(node)
        else:
            layers[2].append(node)

    for layer_idx, nodes_in_layer in layers.items():
        count = len(nodes_in_layer)
        if count == 0:
            continue
        for i, node in enumerate(sorted(nodes_in_layer)):
            y_pos = (count - 1) / 2.0 - i
            # Stagger slightly to keep edge labels clear
            x_jitter = 0.08 * ((i % 2) - 0.5) if layer_idx > 0 else 0.0
            pos[node] = (float(layer_idx) * 2.2 + x_jitter, float(y_pos) * 1.15)

    # Identify affected paths to Malicious / Vulnerable / Suspicious nodes
    flagged_nodes = [
        n
        for n, attrs in G.nodes(data=True)
        if attrs.get("status") in ("Malicious", "Vulnerable", "Suspicious")
    ]
    affected_paths: List[Dict[str, Any]] = []
    highlighted_edges = set()

    for target in flagged_nodes:
        try:
            paths = list(nx.all_simple_paths(G, source=root_node, target=target, cutoff=4))
        except nx.NetworkXError:
            paths = []

        for p in paths[:3]:
            for u, v in zip(p[:-1], p[1:]):
                highlighted_edges.add((u, v))
            downstream = list(G.successors(target))
            affected_paths.append(
                {
                    "target": target,
                    "status": G.nodes[target].get("status"),
                    "severity": G.nodes[target].get("severity", "None"),
                    "path": " → ".join(p),
                    "downstream_count": len(downstream),
                    "downstream_nodes": downstream[:5],
                }
            )

    # Build Plotly edge traces (normal vs risk path)
    normal_x, normal_y = [], []
    risk_x, risk_y = [], []
    for u, v in G.edges():
        if u not in pos or v not in pos:
            continue
        x0, y0 = pos[u]
        x1, y1 = pos[v]
        if (u, v) in highlighted_edges:
            risk_x.extend([x0, x1, None])
            risk_y.extend([y0, y1, None])
        else:
            normal_x.extend([x0, x1, None])
            normal_y.extend([y0, y1, None])

    edge_trace_normal = go.Scatter(
        x=normal_x,
        y=normal_y,
        line=dict(width=1.4, color="#334155"),
        hoverinfo="none",
        mode="lines",
        name="Verified Dependency Link",
    )
    edge_trace_risk = go.Scatter(
        x=risk_x,
        y=risk_y,
        line=dict(width=2.4, color="#ef4444", dash="dot"),
        hoverinfo="none",
        mode="lines",
        name="Exposed Risk Path",
    )

    status_styles = {
        "Root": ("#06b6d4", "diamond", 22, "Application Root"),
        "Malicious": ("#ef4444", "star", 20, "Known Malicious"),
        "Vulnerable": ("#f97316", "square", 17, "Vulnerable (CVE)"),
        "Suspicious": ("#f59e0b", "triangle-up", 17, "Suspicious Indicator"),
        "Safe": ("#10b981", "circle", 15, "Safe Dependency"),
        "External": ("#64748b", "circle-open", 12, "Transitive Dependency (Metadata)"),
    }

    node_traces = []
    for status_key, (color_hex, symbol, size, label) in status_styles.items():
        nodes_group = [n for n, attrs in G.nodes(data=True) if attrs.get("status", "External") == status_key]
        if not nodes_group:
            continue
        nx_vals, ny_vals, texts, hovers = [], [], [], []
        for n in nodes_group:
            if n not in pos:
                continue
            x, y = pos[n]
            nx_vals.append(x)
            ny_vals.append(y)
            texts.append(n if len(n) <= 22 else n[:19] + "...")
            attrs = G.nodes[n]
            ver = attrs.get("version", "")
            sev = attrs.get("severity", "None")
            hover = f"<b>{n}</b><br>Status: {label}"
            if ver:
                hover += f"<br>Version: {ver}"
            if sev and sev != "None":
                hover += f"<br>Highest Severity: {sev}"
            hovers.append(hover)

        node_traces.append(
            go.Scatter(
                x=nx_vals,
                y=ny_vals,
                mode="markers+text",
                text=texts,
                textposition="top center",
                textfont=dict(color="#e2e8f0", size=10),
                hovertext=hovers,
                hoverinfo="text",
                name=label,
                marker=dict(
                    color=color_hex,
                    symbol=symbol,
                    size=size,
                    line=dict(width=1.5, color="#0f172a"),
                ),
            )
        )

    fig = go.Figure(data=[edge_trace_normal, edge_trace_risk, *node_traces])
    fig.update_layout(
        title=dict(
            text=f"Interactive Supply Chain Dependency Graph — {project_name}",
            font=dict(color="#f1f5f9", size=15),
        ),
        showlegend=True,
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=-0.18,
            xanchor="center",
            x=0.5,
            font=dict(color="#cbd5e1", size=11),
        ),
        hovermode="closest",
        margin=dict(b=60, l=20, r=20, t=50),
        paper_bgcolor="#131c2e",
        plot_bgcolor="#0b1120",
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        height=490,
    )

    has_transitive = len(layers[2]) > 0 or any(
        d.get("relationship_type") == "transitive_dependency" for d in relationships
    )

    return {
        "plotly_json": fig.to_json(),
        "total_nodes": G.number_of_nodes(),
        "total_edges": G.number_of_edges(),
        "flagged_count": len(flagged_nodes),
        "affected_paths": affected_paths,
        "has_transitive": has_transitive,
    }
