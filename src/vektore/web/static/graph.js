"use strict";
// Engagement graph. Data comes from /api/engagements/<slug>/graph; node detail from
// /api/engagements/<slug>/entity/<kind>/<id>. No inline script, so this runs under the
// app's strict default-src 'self' CSP.

(function () {
  const cyEl = document.getElementById("cy");
  const slug = cyEl.dataset.slug;
  const sidebar = document.getElementById("sidebar");

  cytoscape.use(cytoscapeDagre);

  const style = [
    {
      selector: "node",
      style: {
        label: "data(label)",
        "font-size": 9,
        "text-valign": "center",
        "text-halign": "center",
        "text-wrap": "wrap",
        "text-max-width": 90,
        color: "#111",
        "text-outline-color": "#fff",
        "text-outline-width": 1.5,
        width: 26,
        height: 26,
      },
    },
    { selector: 'node[kind="host"]', style: { "background-color": "#2a9d4a", shape: "ellipse" } },
    { selector: 'node[kind="quarantine"]', style: { "background-color": "#e08a1e", shape: "ellipse" } },
    {
      selector: 'node[kind="domain"]',
      style: { "background-color": "#8458d8", shape: "hexagon", width: 46, height: 46, "font-size": 11 },
    },
    {
      selector: 'node[kind="service"]',
      style: { "background-color": "#5b7083", shape: "ellipse", width: 16, height: 16, "font-size": 8 },
    },
    { selector: 'node[kind="account"]', style: { "background-color": "#6b7280", shape: "diamond", width: 30, height: 30 } },
    { selector: 'node[kind="credential"]', style: { shape: "diamond", width: 30, height: 30 } },
    { selector: 'node[status="validated"]', style: { "background-color": "#2a9d4a" } },
    { selector: 'node[status="failed"]', style: { "background-color": "#e5484d" } },
    { selector: 'node[status="unknown"]', style: { "background-color": "#6b7280" } },
    { selector: "node[?is_dc]", style: { "border-color": "#d4a017", "border-width": 4 } },
    { selector: "node:selected", style: { "border-color": "#111", "border-width": 3 } },
    {
      selector: "edge",
      style: {
        width: 1.5,
        "line-color": "#99a",
        "target-arrow-color": "#99a",
        "target-arrow-shape": "triangle",
        "curve-style": "bezier",
        "arrow-scale": 0.8,
      },
    },
    { selector: 'edge[rel="belongs-to"]', style: { "line-style": "dashed" } },
    { selector: "edge[?admin]", style: { "line-color": "#e5484d", "target-arrow-color": "#e5484d", width: 3 } },
    { selector: ".hidden", style: { display: "none" } },
  ];

  let cy = null;
  let pivotIds = null;

  async function ensurePivot() {
    if (pivotIds !== null) return pivotIds;
    pivotIds = new Set();
    const resp = await fetch(`/api/engagements/${slug}/chains`);
    if (!resp.ok) return pivotIds;
    const chains = await resp.json();
    chains.forEach((c) => {
      (c.path || []).forEach((s) => {
        pivotIds.add(`cred:${s.credential_id}`);
        pivotIds.add(`host:${s.host_id}`);
      });
    });
    return pivotIds;
  }

  function layoutOptions(name) {
    if (name === "dagre") return { name: "dagre", rankDir: "LR", nodeSep: 25, rankSep: 60 };
    return { name: "cose", animate: false, nodeRepulsion: 6000, idealEdgeLength: 70 };
  }

  function runLayout() {
    const name = document.getElementById("layout").value;
    cy.layout(layoutOptions(name)).run();
  }

  async function applyFilters() {
    const enabled = {};
    document.querySelectorAll("input[data-kind]").forEach((cb) => {
      enabled[cb.dataset.kind] = cb.checked;
    });
    const onlyCve = document.getElementById("f-cve").checked;
    const onlyCred = document.getElementById("f-cred").checked;
    const onlyPivot = document.getElementById("f-pivot").checked;
    const pivot = onlyPivot ? await ensurePivot() : null;

    cy.batch(() => {
      cy.nodes().forEach((n) => {
        let show = enabled[n.data("kind")] !== false;
        if (show && onlyCve) show = !!n.data("has_cve");
        if (show && onlyCred) show = !!n.data("has_cred");
        if (show && pivot) show = pivot.has(n.id());
        n.toggleClass("hidden", !show);
      });
      cy.edges().forEach((e) => {
        const hidden = e.source().hasClass("hidden") || e.target().hasClass("hidden");
        e.toggleClass("hidden", hidden);
      });
    });
  }

  function renderDetail(detail) {
    const parts = [`<h2>${escapeHtml(detail.label || "")}</h2>`];
    parts.push(`<div class="k">${escapeHtml(detail.kind)}${detail.account_kind ? " · " + escapeHtml(detail.account_kind) : ""}</div>`);
    const lists = {
      services: "Services",
      credentials: "Credentials",
      cve_candidates: "CVE candidates",
      accounts: "Accounts",
      validated_on: "Validated on",
    };
    for (const key in lists) {
      if (Array.isArray(detail[key]) && detail[key].length) {
        parts.push(`<div class="section">${lists[key]}</div>`);
        parts.push("<div>" + detail[key].map((v) => `<code>${escapeHtml(String(v))}</code>`).join(" ") + "</div>");
      }
    }
    if (detail.secret_masked) {
      parts.push(`<div class="section">Secret</div><div><code>${escapeHtml(detail.secret_masked)}</code></div>`);
    }
    if (detail.facts && Object.keys(detail.facts).length) {
      parts.push('<div class="section">Facts</div>');
      for (const k of Object.keys(detail.facts).sort()) {
        parts.push(`<div><span class="k">${escapeHtml(k)}</span> <code>${escapeHtml(JSON.stringify(detail.facts[k]))}</code></div>`);
      }
    }
    sidebar.innerHTML = parts.join("\n");
  }

  function escapeHtml(s) {
    return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  async function showNode(node) {
    const [kind, id] = node.id().split(":");
    if (kind === "quar") {
      sidebar.innerHTML = `<h2>${escapeHtml(node.data("label"))}</h2><div class="k">quarantined (out of scope)</div>`;
      return;
    }
    sidebar.innerHTML = "<p class='empty'>Loading…</p>";
    const resp = await fetch(`/api/engagements/${slug}/entity/${kind}/${id}`);
    if (!resp.ok) {
      sidebar.innerHTML = "<p class='empty'>No detail available.</p>";
      return;
    }
    renderDetail(await resp.json());
  }

  async function load() {
    const resp = await fetch(`/api/engagements/${slug}/graph`);
    const data = await resp.json();
    cy = cytoscape({
      container: cyEl,
      elements: data,
      style: style,
      wheelSensitivity: 0.2,
    });
    cy.on("tap", "node", (evt) => showNode(evt.target));
    runLayout();
    applyFilters();

    document.getElementById("layout").addEventListener("change", runLayout);
    document.getElementById("relayout").addEventListener("click", runLayout);
    document.querySelectorAll("input[data-kind], #f-cve, #f-cred, #f-pivot").forEach((cb) => {
      cb.addEventListener("change", applyFilters);
    });
    document.getElementById("export").addEventListener("click", () => {
      const png = cy.png({ full: true, scale: 2, bg: "#ffffff" });
      const a = document.createElement("a");
      a.href = png;
      a.download = `${slug}-graph.png`;
      a.click();
    });
  }

  load();
})();
