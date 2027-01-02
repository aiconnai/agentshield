#!/usr/bin/env python3
"""Fail-closed OMG BPMN 2.0.2 XSD + Table 9.1 + Semantic + Geometric + Security-Guard Validator + 19-Mutant Suite.

Portable for CI: resolves target directory relative to script/CWD or `--dir`/`BPMN_AUDIT_DIR` and
resolves OMG `BPMN20.xsd` via `--xsd`, `BPMN_XSD_PATH`, or the repository-vendored `xsd/BPMN20.xsd`
(zero personal workstation paths).
"""

from __future__ import annotations

import argparse
from collections import defaultdict, deque
import copy
import os
import pathlib
import subprocess
import sys
import xml.etree.ElementTree as ET

B = "{http://www.omg.org/spec/BPMN/20100524/MODEL}"
D = "{http://www.omg.org/spec/BPMN/20100524/DI}"
DC = "{http://www.omg.org/spec/DD/20100524/DC}"
DI = "{http://www.omg.org/spec/DD/20100524/DI}"

FLOW_KINDS = (
    "startEvent",
    "endEvent",
    "intermediateCatchEvent",
    "boundaryEvent",
    "exclusiveGateway",
    "parallelGateway",
    "eventBasedGateway",
    "task",
    "callActivity",
    "manualTask",
)

TASK_LIKE_KINDS = frozenset({"task", "callActivity", "manualTask"})
GATEWAY_KINDS = frozenset({"exclusiveGateway", "parallelGateway", "eventBasedGateway"})


def resolve_default_dir() -> pathlib.Path:
    env = os.environ.get("BPMN_AUDIT_DIR")
    if env:
        return pathlib.Path(env)
    script_dir = pathlib.Path(__file__).resolve().parent
    if (script_dir / "agentshield-to-be-suite.bpmn").is_file():
        return script_dir
    return pathlib.Path.cwd() / "docs/architecture/audit-2027-01-01"


def resolve_default_xsd() -> pathlib.Path | None:
    env = os.environ.get("BPMN_XSD_PATH")
    if env:
        return pathlib.Path(env)
    vendored = pathlib.Path(__file__).resolve().parent / "xsd" / "BPMN20.xsd"
    if vendored.is_file():
        return vendored
    return None


def validate_xsd(path: pathlib.Path, xsd_path: pathlib.Path | None) -> list[str]:
    if xsd_path is None or not xsd_path.is_file():
        return [
            f"Missing OMG BPMN20.xsd ({xsd_path}); pass --xsd <path>, set BPMN_XSD_PATH, or use --skip-xsd"
        ]
    r = subprocess.run(
        ["xmllint", "--noout", "--schema", str(xsd_path), str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if r.returncode != 0:
        return [f"XSD validation failed for {path.name}: {(r.stderr or r.stdout).strip()}"]
    return []


def local_tag(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def validate_tree(root: ET.Element, label: str, *, require_internal_calls: bool = False) -> tuple[list[str], dict]:
    errors: list[str] = []
    all_ids: dict[str, ET.Element] = {}
    proc_by_id: dict[str, ET.Element] = {}
    error_ids: set[str] = set()
    referenced_errors: set[str] = set()
    ds_ids: set[str] = set()

    for el in root.iter():
        eid = el.attrib.get("id")
        if eid:
            if eid in all_ids:
                errors.append(f"{label}: duplicate id {eid}")
            all_ids[eid] = el
    for err in root.findall(B + "error"):
        error_ids.add(err.attrib["id"])
    for ds in root.findall(B + "dataStore"):
        ds_ids.add(ds.attrib["id"])
    for proc in root.findall(B + "process"):
        proc_by_id[proc.attrib["id"]] = proc

    proc_has_error_end: dict[str, bool] = {}
    proc_has_none_start: dict[str, bool] = {}
    for pid, proc in proc_by_id.items():
        proc_has_error_end[pid] = any(
            ee.find(B + "errorEventDefinition") is not None for ee in proc.findall(B + "endEvent")
        )
        starts = proc.findall(B + "startEvent")
        proc_has_none_start[pid] = any(
            se.find(B + "messageEventDefinition") is None
            and se.find(B + "timerEventDefinition") is None
            and se.find(B + "errorEventDefinition") is None
            and se.find(B + "signalEventDefinition") is None
            for se in starts
        )

    elem_to_pool: dict[str, str] = {}
    part_is_blackbox: dict[str, bool] = {}
    for collab in root.findall(B + "collaboration"):
        for part in collab.findall(B + "participant"):
            pid = part.attrib["id"]
            elem_to_pool[pid] = pid
            pref = part.attrib.get("processRef")
            part_is_blackbox[pid] = not bool(pref)
            if pref:
                if pref not in proc_by_id:
                    errors.append(f"{label}: participant {pid} references missing process {pref}")
                else:
                    for el in proc_by_id[pref].iter():
                        if "id" in el.attrib:
                            elem_to_pool[el.attrib["id"]] = pid

        for mf in collab.findall(B + "messageFlow"):
            mfid = mf.attrib["id"]
            src, tgt = mf.attrib.get("sourceRef"), mf.attrib.get("targetRef")
            if src not in all_ids or tgt not in all_ids:
                errors.append(f"{label}: messageFlow {mfid} unresolved endpoints ({src} -> {tgt})")
                continue
            if elem_to_pool.get(src) == elem_to_pool.get(tgt):
                errors.append(f"{label}: messageFlow {mfid} is intra-pool ({elem_to_pool.get(src)})")

            src_el = all_ids[src]
            src_kind = local_tag(src_el.tag)
            if src_kind == "participant":
                if not part_is_blackbox.get(src, False):
                    errors.append(f"{label}: TABLE 9.1 messageFlow {mfid} source {src} is a white-box participant")
            elif src_kind in TASK_LIKE_KINDS:
                pass
            elif src_kind == "endEvent":
                if src_el.find(B + "messageEventDefinition") is None:
                    errors.append(
                        f"{label}: TABLE 9.1 messageFlow {mfid} originates from non-Message endEvent {src}"
                    )
            else:
                errors.append(
                    f"{label}: TABLE 9.1 messageFlow {mfid} invalid source {src} ({src_kind})"
                )

            tgt_el = all_ids[tgt]
            tgt_kind = local_tag(tgt_el.tag)
            if tgt_kind == "participant":
                if not part_is_blackbox.get(tgt, False):
                    errors.append(f"{label}: TABLE 9.1 messageFlow {mfid} target {tgt} is a white-box participant")
            elif tgt_kind in TASK_LIKE_KINDS:
                pass
            elif tgt_kind in ("startEvent", "intermediateCatchEvent"):
                if tgt_el.find(B + "messageEventDefinition") is None:
                    errors.append(
                        f"{label}: TABLE 9.1 messageFlow {mfid} targets non-Message {tgt_kind} {tgt}"
                    )
            else:
                errors.append(
                    f"{label}: TABLE 9.1 messageFlow {mfid} invalid target {tgt} ({tgt_kind})"
                )

    total_nodes = 0
    total_flows = 0
    total_calls = 0
    total_mfs = sum(len(c.findall(B + "messageFlow")) for c in root.findall(B + "collaboration"))
    boundary_host: dict[str, str] = {}
    node_to_lane: dict[str, str] = {}

    for pid, proc in proc_by_id.items():
        nodes_in_proc: dict[str, ET.Element] = {}
        error_boundaries_by_host: dict[str, list[ET.Element]] = defaultdict(list)

        for lane in proc.findall(f"{B}laneSet/{B}lane"):
            lid = lane.attrib["id"]
            for fnr in lane.findall(B + "flowNodeRef"):
                if fnr.text:
                    node_to_lane[fnr.text] = lid

        for k in FLOW_KINDS:
            for el in proc.findall(B + k):
                nid = el.attrib["id"]
                nodes_in_proc[nid] = el
                total_nodes += 1
                if k == "boundaryEvent":
                    host = el.attrib.get("attachedToRef")
                    if not host:
                        errors.append(f"{label}: boundaryEvent {nid} missing attachedToRef")
                    else:
                        boundary_host[nid] = host
                        if el.find(B + "errorEventDefinition") is not None:
                            error_boundaries_by_host[host].append(el)
                if k == "callActivity":
                    total_calls += 1
                    ce = el.attrib.get("calledElement")
                    if not ce:
                        errors.append(f"{label}: callActivity {nid} missing calledElement")
                    elif require_internal_calls:
                        if ce not in proc_by_id:
                            errors.append(f"{label}: callActivity {nid} unresolved calledElement={ce}")
                        elif not proc_has_none_start.get(ce, False):
                            errors.append(
                                f"{label}: §10.4.2 callActivity {nid} calls {ce} which lacks a None Start Event"
                            )
                for eed in el.findall(B + "errorEventDefinition"):
                    eref = eed.attrib.get("errorRef")
                    if eref:
                        referenced_errors.add(eref)
                        if eref not in error_ids:
                            errors.append(f"{label}: errorEventDefinition in {nid} references missing error {eref}")

                prop_ids = {p.attrib["id"] for p in el.findall(B + "property") if "id" in p.attrib}
                if prop_ids:
                    used_props = set()
                    for assoc_tag in ("dataInputAssociation", "dataOutputAssociation"):
                        for assoc in el.findall(B + assoc_tag):
                            for ref_tag in ("sourceRef", "targetRef"):
                                for ref in assoc.findall(B + ref_tag):
                                    if ref.text in prop_ids:
                                        used_props.add(ref.text)
                    for orphan_p in sorted(prop_ids - used_props):
                        errors.append(f"{label}: orphan <bpmn:property id='{orphan_p}'> on {nid}")

        for nid, el in nodes_in_proc.items():
            if el.tag == B + "boundaryEvent":
                host = el.attrib.get("attachedToRef")
                if host not in nodes_in_proc:
                    errors.append(f"{label}: boundaryEvent {nid} attachedToRef={host} not in process {pid}")
            if el.tag == B + "callActivity" and require_internal_calls:
                ce = el.attrib.get("calledElement")
                if ce in proc_by_id and proc_has_error_end.get(ce, False):
                    if not error_boundaries_by_host.get(nid):
                        errors.append(
                            f"{label}: callActivity {nid} calls {ce} (has Error End Event) without error boundaryEvent"
                        )

        for dsr in proc.findall(B + "dataStoreReference"):
            if dsr.attrib.get("dataStoreRef") not in ds_ids:
                errors.append(
                    f"{label}: dataStoreReference {dsr.attrib['id']} references missing dataStore {dsr.attrib.get('dataStoreRef')}"
                )

        out_by_src: dict[str, list[ET.Element]] = defaultdict(list)
        in_by_tgt: dict[str, list[ET.Element]] = defaultdict(list)
        for sf in proc.findall(B + "sequenceFlow"):
            total_flows += 1
            sfid = sf.attrib["id"]
            s, t = sf.attrib.get("sourceRef"), sf.attrib.get("targetRef")
            if s not in nodes_in_proc or t not in nodes_in_proc:
                errors.append(f"{label}: sequenceFlow {sfid} unresolved ({s} -> {t})")
            out_by_src[s].append(sf)
            in_by_tgt[t].append(sf)

        for nid, el in nodes_in_proc.items():
            kind = local_tag(el.tag)
            declared_in = [x.text for x in el.findall(B + "incoming") if x.text]
            declared_out = [x.text for x in el.findall(B + "outgoing") if x.text]
            actual_in = [sf.attrib["id"] for sf in in_by_tgt[nid]]
            actual_out = [sf.attrib["id"] for sf in out_by_src[nid]]
            if set(declared_in) != set(actual_in):
                errors.append(f"{label}: {nid} <incoming> mismatch ({declared_in} vs {actual_in})")
            if set(declared_out) != set(actual_out):
                errors.append(f"{label}: {nid} <outgoing> mismatch ({declared_out} vs {actual_out})")
            if kind in ("startEvent", "boundaryEvent") and actual_in:
                errors.append(f"{label}: {kind} {nid} must not have incoming sequenceFlow")
            if kind == "boundaryEvent" and not actual_out:
                errors.append(f"{label}: boundaryEvent {nid} missing outgoing sequenceFlow")
            if kind == "endEvent" and actual_out:
                errors.append(f"{label}: endEvent {nid} must not have outgoing sequenceFlow")

            # Strict gatewayDirection + eventBasedGateway / exclusiveGateway rules
            if kind in GATEWAY_KINDS:
                in_c, out_c = len(actual_in), len(actual_out)
                expected_dir = None
                if out_c > 1 and in_c <= 1:
                    expected_dir = "Diverging"
                elif in_c > 1 and out_c <= 1:
                    expected_dir = "Converging"
                elif in_c > 1 and out_c > 1:
                    expected_dir = "Mixed"
                declared_dir = el.attrib.get("gatewayDirection")
                if expected_dir and declared_dir != expected_dir:
                    errors.append(
                        f"{label}: gateway {nid} gatewayDirection={declared_dir!r} != expected {expected_dir!r} (in={in_c}, out={out_c})"
                    )

            if kind == "eventBasedGateway":
                outs = out_by_src[nid]
                if len(outs) < 2:
                    errors.append(f"{label}: eventBasedGateway {nid} must have >= 2 outgoing flows")
                for sf in outs:
                    if sf.find(B + "conditionExpression") is not None:
                        errors.append(f"{label}: eventBasedGateway {nid} outgoing {sf.attrib['id']} must not have conditionExpression")
                    tgt_el = nodes_in_proc.get(sf.attrib.get("targetRef", ""))
                    if tgt_el is None or local_tag(tgt_el.tag) != "intermediateCatchEvent":
                        errors.append(f"{label}: eventBasedGateway {nid} target {sf.attrib.get('targetRef')} must be intermediateCatchEvent")

            if kind == "exclusiveGateway":
                outs = out_by_src[nid]
                if len(outs) > 1:
                    dflt = el.attrib.get("default")
                    out_ids = {sf.attrib["id"] for sf in outs}
                    if not dflt or dflt not in out_ids:
                        errors.append(f"{label}: diverging exclusiveGateway {nid} missing valid default flow")
                    for sf in outs:
                        if sf.attrib["id"] != dflt and sf.find(B + "conditionExpression") is None:
                            errors.append(
                                f"{label}: diverging exclusiveGateway {nid} outgoing {sf.attrib['id']} missing conditionExpression"
                            )

    for orphan_err in sorted(error_ids - referenced_errors):
        errors.append(f"{label}: orphan root <bpmn:error id='{orphan_err}'> not referenced in file")

    for diag in root.findall(D + "BPMNDiagram"):
        plane = diag.find(D + "BPMNPlane")
        if plane is None:
            errors.append(f"{label}: diagram {diag.attrib.get('id')} missing BPMNPlane")
            continue
        shape_boxes: dict[str, tuple[float, float, float, float]] = {}
        node_boxes: list[tuple[str, tuple[float, float, float, float]]] = []
        collab_id = plane.attrib.get("bpmnElement")
        collab = next((c for c in root.findall(B + "collaboration") if c.attrib["id"] == collab_id), None)
        part_ids = {p.attrib["id"] for p in collab.findall(B + "participant")} if collab is not None else set()
        lane_ids = set()
        if collab is not None:
            for p in collab.findall(B + "participant"):
                pref = p.attrib.get("processRef")
                if pref and pref in proc_by_id:
                    for ln in proc_by_id[pref].findall(f"{B}laneSet/{B}lane"):
                        lane_ids.add(ln.attrib["id"])

        for sh in plane.findall(D + "BPMNShape"):
            be = sh.attrib["bpmnElement"]
            b = sh.find(DC + "Bounds")
            if b is None:
                errors.append(f"{label}: shape for {be} missing Bounds")
                continue
            box = (float(b.attrib["x"]), float(b.attrib["y"]), float(b.attrib["width"]), float(b.attrib["height"]))
            if box[2] <= 0 or box[3] <= 0:
                errors.append(f"{label}: shape {be} has non-positive dimensions {box}")
            shape_boxes[be] = box
            if be not in part_ids and be not in lane_ids:
                node_boxes.append((be, box))

        for i in range(len(node_boxes)):
            id1, (x1, y1, w1, h1) = node_boxes[i]
            for j in range(i + 1, len(node_boxes)):
                id2, (x2, y2, w2, h2) = node_boxes[j]
                if boundary_host.get(id1) == id2 or boundary_host.get(id2) == id1:
                    continue
                if x1 < x2 + w2 and x1 + w1 > x2 and y1 < y2 + h2 and y1 + h1 > y2:
                    errors.append(f"{label}: geometric overlap between {id1} and {id2}")

        for nid, (nx, ny, nw, nh) in node_boxes:
            lid = node_to_lane.get(nid)
            if lid and lid in shape_boxes:
                lx, ly, lw, lh = shape_boxes[lid]
                if nx < lx - 0.5 or ny < ly - 0.5 or nx + nw > lx + lw + 0.5 or ny + nh > ly + lh + 0.5:
                    errors.append(f"{label}: node {nid} escapes its lane {lid} bounds")

        if collab is not None:
            for p in collab.findall(B + "participant"):
                if p.attrib["id"] not in shape_boxes:
                    errors.append(f"{label}: participant {p.attrib['id']} missing BPMNShape")
                pref = p.attrib.get("processRef")
                if pref and pref in proc_by_id:
                    for k in FLOW_KINDS:
                        for el in proc_by_id[pref].findall(B + k):
                            if el.attrib["id"] not in shape_boxes:
                                errors.append(f"{label}: flow node {el.attrib['id']} missing BPMNShape")

        for ed in plane.findall(D + "BPMNEdge"):
            wps = ed.findall(DI + "waypoint")
            if len(wps) < 2:
                errors.append(f"{label}: edge {ed.attrib.get('id')} has < 2 waypoints")

    stats = {
        "file": label,
        "diagrams": len(root.findall(D + "BPMNDiagram")),
        "processes": len(proc_by_id),
        "nodes": total_nodes,
        "sequence_flows": total_flows,
        "call_activities": total_calls,
        "message_flows": total_mfs,
    }
    return errors, stats


def check_security_guards_on_suite(root: ET.Element) -> list[str]:
    """Fail-closed semantic checks on TO-BE security invariants (incl. host->boundaryEvent edges + positive reachability + predicates)."""
    errors: list[str] = []

    def get_proc(pid: str) -> ET.Element | None:
        proc = next((p for p in root.findall(B + "process") if p.attrib["id"] == pid), None)
        if proc is None:
            errors.append(f"GUARD VIOLATION: missing process {pid}")
        return proc

    def proc_adj(pid: str) -> tuple[ET.Element | None, dict[str, list[str]], dict[tuple[str, str], ET.Element]]:
        proc = get_proc(pid)
        if proc is None:
            return None, {}, {}
        adj: dict[str, list[str]] = defaultdict(list)
        edge_map: dict[tuple[str, str], ET.Element] = {}
        for sf in proc.findall(B + "sequenceFlow"):
            s, t = sf.attrib["sourceRef"], sf.attrib["targetRef"]
            adj[s].append(t)
            edge_map[(s, t)] = sf
        # Include implicit control-flow transitions from each activity to its attached boundaryEvents!
        for be in proc.findall(B + "boundaryEvent"):
            host = be.attrib.get("attachedToRef")
            if host:
                adj[host].append(be.attrib["id"])
        return proc, adj, edge_map

    def reachable_without(adj: dict[str, list[str]], start: str, target: str, blocked: set[str]) -> bool:
        if start in blocked:
            return False
        q = deque([start])
        seen = {start}
        while q:
            u = q.popleft()
            if u == target:
                return True
            for v in adj.get(u, []):
                if v not in blocked and v not in seen:
                    seen.add(v)
                    q.append(v)
        return False

    def assert_dominated(
        adj: dict[str, list[str]],
        start: str,
        target: str,
        dominator: str,
        ctx: str,
        *,
        exclude: set[str] | None = None,
    ) -> None:
        base_blocked = set(exclude) if exclude else set()
        if not reachable_without(adj, start, target, base_blocked):
            errors.append(f"GUARD VIOLATION ({ctx}): target {target} is unreachable from {start} (vacuous pass prevented)")
            return
        if reachable_without(adj, start, target, base_blocked | {dominator}):
            errors.append(f"GUARD VIOLATION ({ctx}): {target} reachable from {start} bypassing {dominator}")

    def flow_cond(edge_map: dict[tuple[str, str], ET.Element], src: str, tgt: str) -> str:
        sf = edge_map.get((src, tgt))
        if sf is None:
            return ""
        ce = sf.find(B + "conditionExpression")
        return (ce.text or "").strip() if ce is not None else ""

    # 0. T00: GX0_Exit default MUST be fail-closed (EE0_Exit2), NEVER EE0_Exit0
    p0, _, e0 = proc_adj("PR_T00")
    if p0 is not None:
        gx0 = next((g for g in p0.findall(B + "exclusiveGateway") if g.attrib["id"] == "GX0_Exit"), None)
        if gx0 is None:
            errors.append("GUARD VIOLATION (T00): missing GX0_Exit")
        else:
            dflt_sf = next((sf for sf in p0.findall(B + "sequenceFlow") if sf.attrib["id"] == gx0.attrib.get("default")), None)
            if dflt_sf is None or dflt_sf.attrib["targetRef"] != "EE0_Exit2":
                errors.append("GUARD VIOLATION (T00): GX0_Exit default must be fail-closed EE0_Exit2")
            if not flow_cond(e0, "GX0_Exit", "EE0_Exit0"):
                errors.append("GUARD VIOLATION (T00): GX0_Exit -> EE0_Exit0 must have explicit positive condition")

    # 1. T01: AnalysisIndex precedes sanitizers & taint; CoverageGate dominates BOTH CLI & Library; FingerprintV2 precedes RedactEvidence
    _, adj1, _ = proc_adj("PR_T01")
    assert_dominated(adj1, "SE1", "T1_ResolveSanitizers", "T1_BuildAnalysisIndex", "T01")
    assert_dominated(adj1, "SE1", "T1_EnrichTaintSSA", "T1_BuildAnalysisIndex", "T01")
    assert_dominated(adj1, "SE1", "T1_RedactEvidence", "T1_FingerprintV2", "T01")
    assert_dominated(adj1, "SE1", "EE1_Verdict", "GX1_CoverageGate", "T01")
    assert_dominated(adj1, "SE1", "EE1_ScanOutcome", "GX1_CoverageGate", "T01")

    # 2. T02: DSSE key form, signature, completeness, collision, suppression validation, root opening, Option<PolicyBinding>
    _, adj2, e2 = proc_adj("PR_T02")
    assert_dominated(adj2, "T2_ReadEnv", "T2_VerifyStrict", "GX2_KeyForm", "T02")
    assert_dominated(adj2, "T2_ReadEnv", "EE2_Done", "GX2_SigOk", "T02")
    assert_dominated(adj2, "CA2_ScanCert", "T2_WriteEnv", "GX2_Complete", "T02")
    assert_dominated(adj2, "CA2_ScanCert", "T2_WriteEnv", "GX2_Collision", "T02")
    assert_dominated(adj2, "T2_SupValidate", "T2_SupWriteAtomic", "GX2_SupValid", "T02")
    assert_dominated(adj2, "T2_OpenAllRoots", "T2_InspectOpenat", "GX2_RootsOk", "T02")
    if "is_exact_64_ascii_hex" not in flow_cond(e2, "GX2_KeyForm", "T2_InlineKey"):
        errors.append("GUARD VIOLATION (T02): GX2_KeyForm -> T2_InlineKey missing exact 64-hex predicate")
    if "signature_and_predicate_ok" not in flow_cond(e2, "GX2_SigOk", "GX2_Source"):
        errors.append("GUARD VIOLATION (T02): GX2_SigOk -> GX2_Source missing signature_and_predicate_ok predicate")
    if "policy_binding" not in flow_cond(e2, "GX2_Match", "EE2_Done"):
        errors.append("GUARD VIOLATION (T02): GX2_Match -> EE2_Done missing policy_binding verification predicate")

    # 3. T03: Raw-before-redact, positive auth, HTTP loop framing dominance, invalid-JSON audit, fail-closed exit default
    p3, adj3, e3 = proc_adj("PR_T03")
    assert_dominated(adj3, "GX3_InM", "T3_RedactEvidence", "T3_DetectRawFullArgs", "T03")
    for fwd in ("T3_FwdStdioBounded", "T3_FwdHttpPinned", "T3_EmitAllow"):
        assert_dominated(adj3, "SE3", fwd, "GX3_Blocked", "T03")
        assert_dominated(adj3, "SE3", fwd, "GX3_Valid", "T03")
    assert_dominated(adj3, "SE3", "EE3_Allow", "T3_DrainAudit", "T03")
    assert_dominated(adj3, "SE3", "EE3_Block", "T3_DrainAudit", "T03")
    # HTTP-mode subgraph (excluding eval/stdio entry tasks) must pass through GX3_Cap, T3_CheckFraming, and GX3_FramingOk.
    # Pin exact predecessors of the excluded non-HTTP entry tasks (and T3_StartStdio) so no HTTP node can route into them.
    stdin_preds = {src for (src, tgt) in e3 if tgt == "T3_ReadStdin"}
    start_stdio_preds = {src for (src, tgt) in e3 if tgt == "T3_StartStdio"}
    stdio_preds = {src for (src, tgt) in e3 if tgt == "T3_ReadStdioLine"}
    if stdin_preds != {"GX3_Mode"}:
        errors.append(f"GUARD VIOLATION (T03): T3_ReadStdin predecessors must be exactly {{'GX3_Mode'}}, got {sorted(stdin_preds)}")
    if start_stdio_preds != {"GX3_Mode"}:
        errors.append(f"GUARD VIOLATION (T03): T3_StartStdio predecessors must be exactly {{'GX3_Mode'}}, got {sorted(start_stdio_preds)}")
    if stdio_preds != {"T3_StartStdio", "GX3_LoopTransport"}:
        errors.append(
            f"GUARD VIOLATION (T03): T3_ReadStdioLine predecessors must be exactly {{'T3_StartStdio', 'GX3_LoopTransport'}}, got {sorted(stdio_preds)}"
        )
    http_other_transports = {"T3_ReadStdin", "T3_ReadStdioLine"}
    for gate in ("GX3_Cap", "T3_CheckFraming", "GX3_FramingOk"):
        assert_dominated(adj3, "T3_BindHttp", "T3_FwdHttpPinned", gate, "T03", exclude=http_other_transports)
        assert_dominated(adj3, "GX3_LoopTransport", "T3_FwdHttpPinned", gate, "T03", exclude=http_other_transports)
    assert_dominated(adj3, "T3_ParseStrictDup", "T3_AuditInvalidJson", "GX3_Valid", "T03")
    if "mode == 'http'" not in flow_cond(e3, "GX3_LoopTransport", "GX3_Cap"):
        errors.append("GUARD VIOLATION (T03): GX3_LoopTransport -> GX3_Cap must carry explicit mode == 'http' condition")
    if ("GX3_LoopTransport", "T3_ReadStdioLine") not in e3:
        errors.append("GUARD VIOLATION (T03): GX3_LoopTransport must route stdio loop to T3_ReadStdioLine")
    if p3 is not None:
        gx3 = next((g for g in p3.findall(B + "exclusiveGateway") if g.attrib["id"] == "GX3_Blocked"), None)
        if gx3 is not None:
            dflt_sf = next((sf for sf in p3.findall(B + "sequenceFlow") if sf.attrib["id"] == gx3.attrib.get("default")), None)
            if dflt_sf is None or dflt_sf.attrib["targetRef"] != "T3_RejectMsg":
                errors.append("GUARD VIOLATION (T03): GX3_Blocked default must fail-closed to T3_RejectMsg")
            if "inspection_complete" not in flow_cond(e3, "GX3_Blocked", "GX3_FwdMode"):
                errors.append("GUARD VIOLATION (T03): GX3_Blocked -> GX3_FwdMode must require explicit positive authorization")
        gx3_exit = next((g for g in p3.findall(B + "exclusiveGateway") if g.attrib["id"] == "GX3_ExitOutcome"), None)
        if gx3_exit is None:
            errors.append("GUARD VIOLATION (T03): missing GX3_ExitOutcome")
        else:
            dflt_ex = next((sf for sf in p3.findall(B + "sequenceFlow") if sf.attrib["id"] == gx3_exit.attrib.get("default")), None)
            if dflt_ex is None or dflt_ex.attrib["targetRef"] != "EE3_Block":
                errors.append("GUARD VIOLATION (T03): GX3_ExitOutcome default must be fail-closed EE3_Block (Exit 3)")
            if "inspection_complete" not in flow_cond(e3, "GX3_ExitOutcome", "EE3_Allow"):
                errors.append("GUARD VIOLATION (T03): GX3_ExitOutcome -> EE3_Allow must require inspection_complete for eval")
        # HTTP loop branch must return to GX3_Cap (not skip framing into GX3_InM!)
        if ("GX3_LoopTransport", "GX3_InM") in e3 or ("GX3_DaemonLoop", "GX3_InM") in e3:
            errors.append("GUARD VIOLATION (T03): HTTP loop must return to GX3_Cap/T3_CheckFraming, not GX3_InM")

    # 4. T04: Framing, Policy, DNS/IP validation dominate T4_DialPinned + exact DNS predicate
    _, adj4, e4 = proc_adj("PR_T04")
    for gate in ("GX4_Framing", "GX4_Policy", "GX4_Resolved"):
        assert_dominated(adj4, "SE4", "T4_DialPinned", gate, "T04")
    dns_cond = flow_cond(e4, "GX4_Resolved", "T4_DialPinned")
    if "len(ips) > 0" not in dns_cond or "all_ips_permitted" not in dns_cond:
        errors.append(f"GUARD VIOLATION (T04): weakened DNS predicate on GX4_Resolved -> T4_DialPinned ({dns_cond!r})")

    # 5. T05: PyScan schema + exit coherence; Action opt-in (no Opt-Out)
    _, adj5p, e5p = proc_adj("PR_T05_PyScan")
    assert_dominated(adj5p, "SE5P", "EE5P_Report", "GX5P_Valid", "T05")
    py_cond = flow_cond(e5p, "GX5P_Valid", "EE5P_Report")
    if "exit_code_coherent" not in py_cond or "verdict_present" not in py_cond:
        errors.append(f"GUARD VIOLATION (T05): weakened PyScan predicate ({py_cond!r})")
    p5a = get_proc("PR_T05_Action")
    if p5a is not None:
        trust_task = next((t for t in p5a.findall(B + "task") if t.attrib["id"] == "T5A_RunCliTrust"), None)
        if trust_task is None or "opt-out" in trust_task.attrib.get("name", "").lower():
            errors.append("GUARD VIOLATION (T05): T5A_RunCliTrust must enforce opt-in trust, never Opt-Out")

    # 6. T06: GX6_Gate and GX6_ArtOk dominate ALL 7 publish tasks (including across boundaryEvents!) + all 7 publish messageFlows
    _, adj6r, _ = proc_adj("PR_T06_Release")
    pub_tasks = ("T6_PubGH", "T6_PubGHCR", "T6_PubPyPI", "T6_PubVSM", "T6_PubOVSX", "T6_PubBrew", "T6_PubCrates")
    for pub in pub_tasks:
        for gate in ("GX6_Gate", "GX6_ArtOk"):
            assert_dominated(adj6r, "SE6_Tag", pub, gate, "T06")
    collab6 = next((c for c in root.findall(B + "collaboration") if c.attrib["id"] == "Collab_T06"), None)
    if collab6 is not None:
        mf_srcs = {mf.attrib["sourceRef"] for mf in collab6.findall(B + "messageFlow")}
        for pub in pub_tasks:
            if pub not in mf_srcs:
                errors.append(f"GUARD VIOLATION (T06): publish task {pub} missing messageFlow to registries")

    return errors


def run_negative_mutants(suite_path: pathlib.Path) -> list[str]:
    """Prove fail-closed validator rejects 19 deliberate semantic/security/OMG/geometric mutants."""
    base_root = ET.parse(suite_path).getroot()
    failures: list[str] = []

    def expect_rejected(
        name: str,
        mutate_fn,
        *,
        require_guard: bool = False,
        expect_substr: str | None = None,
        exact_single_error: bool = False,
    ) -> None:
        m = copy.deepcopy(base_root)
        mutate_fn(m)
        guard_errs = check_security_guards_on_suite(m)
        errs, _ = validate_tree(m, f"mutant:{name}", require_internal_calls=True)
        if require_guard:
            if not guard_errs:
                failures.append(f"GUARD MUTANT ESCAPED: {name} did not trigger check_security_guards_on_suite!")
            elif expect_substr and not any(expect_substr in e for e in guard_errs):
                failures.append(f"GUARD MUTANT WRONG REASON: {name} expected {expect_substr!r}, got {guard_errs}")
            else:
                matched = next((e for e in guard_errs if not expect_substr or expect_substr in e), guard_errs[0])
                print(f"  [GUARD MUTANT CAUGHT] {name} -> {matched}")
            return
        all_e = guard_errs + errs
        if not all_e:
            failures.append(f"MUTANT ESCAPED: {name} produced 0 validation errors!")
        elif expect_substr and not any(expect_substr in e for e in all_e):
            failures.append(f"MUTANT WRONG REASON: {name} expected {expect_substr!r}, got {all_e}")
        elif exact_single_error and len(all_e) != 1:
            failures.append(f"MUTANT NOT ISOLATED: {name} expected exactly 1 error, got {len(all_e)}: {all_e}")
        else:
            matched = next((e for e in all_e if not expect_substr or expect_substr in e), all_e[0])
            print(f"  [MUTANT CAUGHT] {name} -> {matched}")

    def proc_of(root: ET.Element, pid: str) -> ET.Element:
        return next(p for p in root.findall(B + "process") if p.attrib["id"] == pid)

    def m1(root):
        ET.SubElement(proc_of(root, "PR_T03"), B + "sequenceFlow", {"id": "SF_MUT1", "sourceRef": "T3_ParseStrictDup", "targetRef": "T3_RedactEvidence"})

    def m2(root):
        ET.SubElement(proc_of(root, "PR_T04"), B + "sequenceFlow", {"id": "SF_MUT2", "sourceRef": "T4_ResolveDns16", "targetRef": "T4_DialPinned"})

    def m3(root):
        ET.SubElement(proc_of(root, "PR_T01"), B + "sequenceFlow", {"id": "SF_MUT3", "sourceRef": "T1_RedactEvidence", "targetRef": "EE1_Verdict"})

    def m4(root):
        ET.SubElement(proc_of(root, "PR_T06_Release"), B + "sequenceFlow", {"id": "SF_MUT4", "sourceRef": "SE6_Tag", "targetRef": "T6_PubPyPI"})

    def m5(root):
        collab = root.find(B + "collaboration")
        ET.SubElement(collab, B + "messageFlow", {"id": "MF_MUT5", "sourceRef": "T0_ParseArgs", "targetRef": "T0_BuildOutcome"})

    def m6(root):
        for sf in root.iter(B + "sequenceFlow"):
            ce = sf.find(B + "conditionExpression")
            if ce is not None:
                sf.remove(ce)
                break

    def m7(root):
        plane = root.find(f"{D}BPMNDiagram/{D}BPMNPlane")
        shapes = [sh for sh in plane.findall(D + "BPMNShape") if not sh.attrib.get("isHorizontal")]
        b0 = shapes[0].find(DC + "Bounds")
        b1 = shapes[1].find(DC + "Bounds")
        b1.attrib["x"] = b0.attrib["x"]
        b1.attrib["y"] = b0.attrib["y"]

    def m8(root):
        ET.SubElement(proc_of(root, "PR_T01"), B + "sequenceFlow", {"id": "SF_MUT8", "sourceRef": "T1_ProjectTargets", "targetRef": "T1_ResolveSanitizers"})

    def m9(root):
        ET.SubElement(proc_of(root, "PR_T01"), B + "sequenceFlow", {"id": "SF_MUT9", "sourceRef": "T1_RedactEvidence", "targetRef": "EE1_ScanOutcome"})

    def m10(root):
        ET.SubElement(proc_of(root, "PR_T02"), B + "sequenceFlow", {"id": "SF_MUT10", "sourceRef": "T2_BuildManifest", "targetRef": "T2_WriteEnv"})

    def m11(root):
        for sf in proc_of(root, "PR_T04").findall(B + "sequenceFlow"):
            if sf.attrib["sourceRef"] == "GX4_Resolved" and sf.attrib["targetRef"] == "T4_DialPinned":
                sf.find(B + "conditionExpression").text = "len(ips) > 0"

    def m12(root):
        collab = next(c for c in root.findall(B + "collaboration") if c.attrib["id"] == "Collab_T00")
        ET.SubElement(collab, B + "messageFlow", {"id": "MF_MUT12", "sourceRef": "EE1_ScanError", "targetRef": "PT_T00_Clients"})

    # M13 (clean isolated mutant): remove BE0_ScanErr AND its flow/refs/shapes so ONLY missing-boundary fires!
    def m13(root):
        p0 = proc_of(root, "PR_T00")
        be = next(el for el in p0.findall(B + "boundaryEvent") if el.attrib["id"] == "BE0_ScanErr")
        removed_sfs = {sf.attrib["id"] for sf in p0.findall(B + "sequenceFlow") if sf.attrib["sourceRef"] == "BE0_ScanErr"}
        p0.remove(be)
        for sf in list(p0.findall(B + "sequenceFlow")):
            if sf.attrib["id"] in removed_sfs:
                p0.remove(sf)
        for el in p0.iter():
            for child in list(el):
                if child.tag in (B + "incoming", B + "outgoing") and child.text in removed_sfs:
                    el.remove(child)
                if child.tag == B + "flowNodeRef" and child.text == "BE0_ScanErr":
                    el.remove(child)
        for plane in root.findall(f"{D}BPMNDiagram/{D}BPMNPlane"):
            for sh in list(plane.findall(D + "BPMNShape")):
                if sh.attrib.get("bpmnElement") == "BE0_ScanErr":
                    plane.remove(sh)
            for ed in list(plane.findall(D + "BPMNEdge")):
                if ed.attrib.get("bpmnElement") in removed_sfs:
                    plane.remove(ed)

    def m14(root):
        p4 = proc_of(root, "PR_T04")
        for sf in list(p4.findall(B + "sequenceFlow")):
            if sf.attrib["targetRef"] == "T4_DialPinned":
                p4.remove(sf)

    # M15: Redirect BE6_CiFail straight to T6_PubPyPI (boundaryEvent escape!)
    def m15(root):
        p6 = proc_of(root, "PR_T06_Release")
        for sf in p6.findall(B + "sequenceFlow"):
            if sf.attrib["sourceRef"] == "BE6_CiFail":
                sf.attrib["targetRef"] = "T6_PubPyPI"

    # M16: Flip GX3_ExitOutcome default to fail-open EE3_Allow
    def m16(root):
        p3 = proc_of(root, "PR_T03")
        gx3_exit = next(g for g in p3.findall(B + "exclusiveGateway") if g.attrib["id"] == "GX3_ExitOutcome")
        allow_sf = next(sf for sf in p3.findall(B + "sequenceFlow") if sf.attrib["sourceRef"] == "GX3_ExitOutcome" and sf.attrib["targetRef"] == "EE3_Allow")
        gx3_exit.attrib["default"] = allow_sf.attrib["id"]

    # M17: Route HTTP loop straight into GX3_InM bypassing GX3_Cap / T3_CheckFraming
    def m17(root):
        p3 = proc_of(root, "PR_T03")
        for sf in p3.findall(B + "sequenceFlow"):
            if sf.attrib["sourceRef"] == "GX3_LoopTransport" and sf.attrib["targetRef"] == "GX3_Cap":
                sf.attrib["targetRef"] = "GX3_InM"

    # M18: Inject illegal edge from HTTP entry T3_BindHttp into excluded stdio entry T3_ReadStdioLine
    def m18(root):
        ET.SubElement(
            proc_of(root, "PR_T03"),
            B + "sequenceFlow",
            {"id": "SF_MUT18", "sourceRef": "T3_BindHttp", "targetRef": "T3_ReadStdioLine"},
        )

    # M19: Inject illegal edge from HTTP entry T3_BindHttp into T3_StartStdio
    def m19(root):
        ET.SubElement(
            proc_of(root, "PR_T03"),
            B + "sequenceFlow",
            {"id": "SF_MUT19", "sourceRef": "T3_BindHttp", "targetRef": "T3_StartStdio"},
        )

    for entry in [
        ("T03_bypass_raw_before_redact", m1, True, "T3_DetectRawFullArgs", False),
        ("T04_bypass_dns_ip_validation", m2, True, "GX4_Resolved", False),
        ("T01_bypass_coverage_gate_cli", m3, True, "GX1_CoverageGate", False),
        ("T06_direct_pypi_bypass_gate", m4, True, "GX6_Gate", False),
        ("intra_pool_message_flow", m5, False, "intra-pool", False),
        ("missing_gateway_condition", m6, False, "missing conditionExpression", False),
        ("geometric_shape_overlap", m7, False, "geometric overlap", False),
        ("T01_bypass_analysis_index_order", m8, True, "T1_BuildAnalysisIndex", False),
        ("T01_library_bypass_coverage_gate", m9, True, "GX1_CoverageGate", False),
        ("T02_bypass_collision_check", m10, True, "GX2_Collision", False),
        ("T04_weakened_dns_predicate", m11, True, "weakened DNS predicate", False),
        ("table91_msgflow_from_error_end", m12, False, "TABLE 9.1", False),
        ("call_activity_missing_error_boundary", m13, False, "without error boundaryEvent", True),
        ("disconnected_target_vacuous_pass", m14, True, "vacuous pass prevented", False),
        ("T06_boundary_escape_to_publish", m15, True, "T6_PubPyPI", False),
        ("T03_eval_exit_outcome_fail_open", m16, True, "fail-closed EE3_Block", False),
        ("T03_http_loop_bypass_framing", m17, True, "T3_CheckFraming", False),
        ("T03_http_bypass_into_stdio_entry", m18, True, "T3_ReadStdioLine predecessors", False),
        ("T03_http_bypass_into_start_stdio", m19, True, "T3_StartStdio predecessors", False),
    ]:
        name, fn, req_g, substr, isolated = entry
        expect_rejected(name, fn, require_guard=req_g, expect_substr=substr, exact_single_error=isolated)

    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate AgentShield OMG BPMN 2.0.2 XML models.")
    parser.add_argument("--dir", type=pathlib.Path, default=resolve_default_dir(), help="Directory containing .bpmn files")
    parser.add_argument("--xsd", type=pathlib.Path, default=resolve_default_xsd(), help="Path to OMG BPMN20.xsd (or BPMN_XSD_PATH)")
    parser.add_argument("--skip-xsd", action="store_true", help="Skip xmllint XSD check (use only when XSD is unavailable)")
    parser.add_argument("--test-mutants", action="store_true", help="Run 19 negative security/OMG/geometric mutants")
    args = parser.parse_args()

    audit_dir = args.dir.resolve()
    files = sorted(audit_dir.rglob("*.bpmn"))
    if not files:
        print(f"ERROR: No .bpmn files found in {audit_dir}", file=sys.stderr)
        return 1
    all_errors: list[str] = []

    print(f"Validating {len(files)} OMG BPMN 2.0.2 XML files in {audit_dir}...")
    for fp in files:
        rel = str(fp.relative_to(audit_dir))
        errs = [] if args.skip_xsd else validate_xsd(fp, args.xsd)
        root = ET.parse(fp).getroot()
        is_suite = fp.name == "agentshield-to-be-suite.bpmn"
        sem_errs, stats = validate_tree(root, rel, require_internal_calls=is_suite)
        errs.extend(sem_errs)
        if is_suite:
            errs.extend(check_security_guards_on_suite(root))
        status = "PASS" if not errs else f"FAIL ({len(errs)} errors)"
        print(
            f"  [{status}] {rel}: diagrams={stats['diagrams']} procs={stats['processes']} "
            f"nodes={stats['nodes']} flows={stats['sequence_flows']} calls={stats['call_activities']} msgs={stats['message_flows']}"
        )
        for e in errs:
            print(f"      ERROR: {e}")
        all_errors.extend(errs)

    if args.test_mutants:
        print("Running negative mutant test suite (19 security/OMG/structural/geometric mutants)...")
        mut_errs = run_negative_mutants(audit_dir / "agentshield-to-be-suite.bpmn")
        all_errors.extend(mut_errs)

    if all_errors:
        print(f"\nVALIDATION FAILED: {len(all_errors)} total error(s).", file=sys.stderr)
        return 1
    print("\nALL BPMN 2.0.2 XSD, TABLE 9.1, GATEWAY, SEMANTIC, GEOMETRIC, GUARD & 19 MUTANT CHECKS PASSED (0 errors).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
