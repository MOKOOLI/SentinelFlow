from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import streamlit as st
import streamlit.components.v1 as components

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sentinelflow.auth_gate import oidc_configured, validate_identity_claims  # noqa: E402
from sentinelflow.incident_graph import build_incident_graph  # noqa: E402
from sentinelflow.risk_cases import sync_risk_findings  # noqa: E402
from sentinelflow.security_correlation import correlate_security_events  # noqa: E402
from sentinelflow.tenant_access import Role  # noqa: E402
from sentinelflow.tenant_context import TenantContextError, load_tenant_context  # noqa: E402
from sentinelflow.threat_detection import load_detection_events  # noqa: E402

st.set_page_config(page_title="Unified Incident Graph | SentinelFlow", page_icon="◈", layout="wide")
st.markdown("""
<style>
.stApp {background:radial-gradient(ellipse at 12% 0%,#183449 0%,#0a1421 50%,#08111c 100%);}
.graph-hero {background:linear-gradient(135deg,#142a40,#101b2a);border:1px solid #2a4960;border-radius:18px;padding:22px;}
div[data-testid="stMetric"] {background:linear-gradient(145deg,#13263a,#0e1b2b);border:1px solid #29445a;padding:14px;border-radius:12px;}
</style>
""", unsafe_allow_html=True)


def render_incident_graph(graph):
    payload = {
        "nodes": [
            {"id": n.node_id, "type": n.node_type, "label": n.label,
             "severity": n.severity, "count": n.event_count, "detail": n.detail}
            for n in graph.nodes
        ],
        "edges": [
            {"source": e.source, "target": e.target, "weight": e.weight, "label": e.label}
            for e in graph.edges
        ],
    }
    encoded = json.dumps(payload, ensure_ascii=True).replace("<", "\\u003c")
    html = r"""
<!doctype html><html><head><meta charset="utf-8">
<style>
*{box-sizing:border-box}body{margin:0;background:#0b1725;color:#dce8f2;font:13px Inter,Arial,sans-serif}
.shell{border:1px solid #29445a;border-radius:16px;background:linear-gradient(145deg,#102235,#0b1725);padding:12px}
.legend{display:flex;gap:18px;flex-wrap:wrap;padding:4px 8px 12px;color:#a9bdce;font-size:12px}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px}
.actor{background:#45c6b0}.signal{background:#5b9de5}.incident{background:#e5a84e}
svg{width:100%;height:auto;display:block;min-height:360px}
.edge{stroke:#466078;stroke-opacity:.55;fill:none}.edge.active{stroke:#58d7c2;stroke-opacity:1}
.node{cursor:pointer;transition:opacity .15s}.node circle{stroke-width:2}
.node.actor circle{fill:#123e43;stroke:#45c6b0}.node.signal circle{fill:#173657;stroke:#5b9de5}
.node.incident.high circle{fill:#4a2b31;stroke:#f07878}.node.incident.medium circle{fill:#4a3b25;stroke:#e5a84e}
.node text{fill:#dce8f2;font-size:12px;pointer-events:none}.node .sub{fill:#8fa8bc;font-size:10px}
.node.selected circle{stroke:#ffffff;stroke-width:3}.node.dim{opacity:.18}.edge.dim{opacity:.08}
.detail{margin:8px 4px 2px;padding:12px 14px;border:1px solid #29445a;border-radius:12px;background:#102235;min-height:64px;color:#c5d5e2}
.detail b{color:#e9f4fb}.hint{color:#89a3b8;font-size:11px;padding:8px 4px}
</style></head><body><div class="shell">
<div class="legend"><span><i class="dot actor"></i>Actor reference</span><span><i class="dot signal"></i>Event family</span><span><i class="dot incident"></i>Correlated incident</span><span>Click a node to inspect connections</span></div>
<svg id="map" viewBox="0 0 1000 560" role="img" aria-label="Interactive security incident relationship graph"></svg>
<div class="detail" id="detail"><b>Incident graph</b><div class="hint">Select any actor, signal family or incident node to inspect its evidence connections.</div></div>
<div class="hint">Relationships represent shared pseudonymous actor and recorded event families, not proof of causation or malicious intent.</div>
</div>
<script>
const data = __PAYLOAD__;
const svg = document.getElementById("map");
const NS = "http://www.w3.org/2000/svg";
const detail = document.getElementById("detail");
const groups = {
  actor: data.nodes.filter(n=>n.type==="actor"),
  signal: data.nodes.filter(n=>n.type==="signal"),
  incident: data.nodes.filter(n=>n.type==="incident")
};
const positions = {};
function layout(list,x){
  const step = list.length>1 ? 440/(list.length-1) : 0;
  list.forEach((n,i)=>positions[n.id]={x,y:list.length>1?60+i*step:280});
}
layout(groups.actor,170); layout(groups.signal,500); layout(groups.incident,830);
function el(tag,attrs){
  const node=document.createElementNS(NS,tag);
  Object.entries(attrs||{}).forEach(([k,v])=>node.setAttribute(k,String(v)));
  return node;
}
data.edges.forEach(edge=>{
  const a=positions[edge.source],b=positions[edge.target];
  if(!a||!b)return;
  const line=el("line",{x1:a.x+22,y1:a.y,x2:b.x-22,y2:b.y,class:"edge","stroke-width":Math.min(7,1+edge.weight*.65)});
  line.dataset.source=edge.source;line.dataset.target=edge.target;svg.appendChild(line);
});
data.nodes.forEach(n=>{
  const p=positions[n.id];if(!p)return;
  const g=el("g",{class:"node "+n.type+(n.type==="incident"?" "+n.severity:""),transform:"translate("+p.x+","+p.y+")"});
  g.dataset.id=n.id;
  g.appendChild(el("circle",{r:n.type==="incident"?17:14}));
  const label=el("text",{x:25,y:4});label.textContent=n.label.length>30?n.label.slice(0,28)+"…":n.label;g.appendChild(label);
  const sub=el("text",{x:25,y:18,class:"sub"});sub.textContent=n.type==="actor"?n.count+" events":(n.type==="signal"?n.count+" records":"score "+(n.severity==="high"?"HIGH":"MEDIUM"));g.appendChild(sub);
  g.addEventListener("click",()=>{
    const connected=new Set([n.id]);
    data.edges.forEach(e=>{if(e.source===n.id)connected.add(e.target);if(e.target===n.id)connected.add(e.source)});
    svg.querySelectorAll(".node").forEach(el=>{el.classList.toggle("dim",!connected.has(el.dataset.id));el.classList.toggle("selected",el.dataset.id===n.id)});
    svg.querySelectorAll(".edge").forEach(el=>{const active=el.dataset.source===n.id||el.dataset.target===n.id;el.classList.toggle("dim",!active);el.classList.toggle("active",active)});
    detail.replaceChildren();
    const title=document.createElement("b");title.textContent=n.label;detail.appendChild(title);
    const line=document.createElement("div");line.className="hint";line.textContent=n.detail+" · "+n.count+" events";detail.appendChild(line);
  });
  svg.appendChild(g);
});
if(data.nodes.length===0){
  const t=el("text",{x:500,y:280,"text-anchor":"middle",fill:"#9bb1c4"});t.textContent="No graphable audit events in the selected window";svg.appendChild(t);
}
</script></body></html>
"""
    html = html.replace("__PAYLOAD__", encoded)
    components.html(html, height=650, scrolling=False)


st.markdown("# ◈ Unified Security Incident Graph")
st.caption("Interactive relationship map · pseudonymous actors · event families · correlated incidents")
st.markdown(
    '<div class="graph-hero"><b>See how security activity connects</b><br>'
    '<span style="color:#9bb0c2">Explore the relationship between actors, recorded event families and correlated review incidents in one bounded view.</span></div>',
    unsafe_allow_html=True,
)

try:
    app_secrets = st.secrets
except Exception:
    app_secrets = {}
if not oidc_configured(app_secrets) or not st.user.is_logged_in:
    st.error("Sign in through the configured identity provider to view the incident graph.")
    st.stop()

try:
    identity = validate_identity_claims(st.user.to_dict())
except (TypeError, ValueError):
    st.error("Your sign-in session could not be validated.")
    st.stop()

database_url = os.getenv("DATABASE_URL", "").strip()
tenant_id = st.session_state.get("sentinelflow_selected_tenant")
if not database_url or not tenant_id:
    st.error("Select an organization in the main workspace first.")
    st.stop()

st.info("Graph scope: the latest rolling 24 hours. Source scan: up to 5,000 tenant-scoped audit events from the preceding seven days. Only allowlisted event types and pseudonymous actor references are included.")
try:
    import psycopg
    with psycopg.connect(database_url, connect_timeout=5) as conn:
        context = load_tenant_context(
            conn, verified_idp_subject=identity.subject, tenant_id=str(tenant_id)
        )
        events = load_detection_events(conn, hours=168, limit=5000)
    if len(events) >= 5000:
        st.warning("The audit scan reached its 5,000-event limit. The graph is withheld because the actor/event relationships may be incomplete.")
        st.stop()
    correlation = correlate_security_events(events, sample_limit=5000)
    graph = build_incident_graph(events, correlation.incidents)
except TenantContextError:
    st.error("Your verified organization membership does not permit incident graph access.")
    st.stop()
except Exception:
    st.error("The incident graph is unavailable. No unscoped or synthetic fallback is shown.")
    st.stop()

a,b,c,d=st.columns(4)
a.metric("Actors",graph.actors_included)
b.metric("Events mapped",graph.events_included)
c.metric("Event families",sum(node.node_type=="signal" for node in graph.nodes))
d.metric("Correlated incidents",sum(node.node_type=="incident" for node in graph.nodes))

if graph.truncated:
    st.warning("The graph is limited to the 60 most active actors in the selected period. Lower-activity actors are omitted from this visualization.")
render_incident_graph(graph)

if correlation.incidents and context.role in {Role.OWNER,Role.ADMIN,Role.AUDITOR}:
    st.markdown("### Create incident review cases")
    st.caption("Explicit action only. New cases are idempotent per actor per UTC day; existing case decisions remain unchanged.")
    if st.button("Create review cases for correlated incidents",type="primary"):
        try:
            with psycopg.connect(database_url,connect_timeout=5) as conn:
                refreshed=load_tenant_context(conn,verified_idp_subject=identity.subject,tenant_id=str(tenant_id))
                created=sync_risk_findings(conn,correlation.incidents,opened_by=refreshed.user_id)
                conn.commit()
            st.success(f"{created} new review case(s) created.")
        except (TenantContextError,PermissionError):
            st.error("Your current role does not permit creating incident review cases.")
        except Exception:
            st.error("Incident review cases could not be saved. No success was assumed.")

st.markdown("### Data boundaries")
st.markdown(
    "- Actor references are pseudonymous hashes; raw identity values are not displayed.\n"
    "- Only six allowlisted event types are mapped. Unknown event types and actorless events are omitted.\n"
    "- The graph shows recorded relationships, not causal links or proof of compromise.\n"
    "- No automatic containment, role change, blocking, messaging, or external integration is performed."
)
st.caption("This visualization is derived only from the existing tenant audit ledger. It is not live IdP, endpoint, device or network telemetry.")
