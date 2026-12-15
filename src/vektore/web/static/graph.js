"use strict";
// Engagement attack graph. Data comes from /api/engagements/<slug>/graph; node detail from
// /api/engagements/<slug>/entity/<kind>/<id>; attack paths from /api/engagements/<slug>/paths.
// No inline script, so this runs under the app's strict default-src 'self' CSP.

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
        color: "#0b1220",
        "text-outline-color": "#e2e8f0",
        "text-outline-width": 1.6,
        width: 26,
        height: 26,
      },
    },
    { selector: 'node[kind="host"]', style: { "background-color": "#34d399", shape: "round-rectangle" } },
    { selector: 'node[kind="quarantine"]', style: { "background-color": "#f59e0b", shape: "ellipse" } },
    {
      selector: 'node[kind="domain"]',
      style: { "background-color": "#a78bfa", shape: "hexagon", width: 46, height: 46, "font-size": 11 },
    },
    {
      selector: 'node[kind="service"]',
      style: { "background-color": "#64748b", shape: "ellipse", width: 15, height: 15, "font-size": 8 },
    },
    { selector: 'node[kind="account"]', style: { "background-color": "#22d3ee", shape: "triangle", width: 28, height: 28 } },
    { selector: 'node[kind="credential"]', style: { "background-color": "#60a5fa", shape: "diamond", width: 30, height: 30 } },
    { selector: 'node[status="validated"]', style: { "background-color": "#34d399" } },
    { selector: 'node[status="failed"]', style: { "background-color": "#ef4444" } },
    { selector: 'node[status="unknown"]', style: { "background-color": "#94a3b8" } },
    { selector: "node[?has_cve]", style: { "border-color": "#ef4444", "border-width": 3 } },
    { selector: "node[?is_dc]", style: { "border-color": "#fbbf24", "border-width": 4 } },
    { selector: "node:selected", style: { "border-color": "#f8fafc", "border-width": 3 } },
    {
      selector: "edge",
      style: {
        width: 1.5,
        "line-color": "#475569",
        "target-arrow-color": "#475569",
        "target-arrow-shape": "triangle",
        "curve-style": "bezier",
        "arrow-scale": 0.8,
      },
    },
    { selector: 'edge[rel="belongs-to"]', style: { "line-style": "dashed" } },
    { selector: "edge[?admin]", style: { "line-color": "#ef4444", "target-arrow-color": "#ef4444", width: 3 } },
    // Attack-path overlay.
    { selector: ".faded", style: { opacity: 0.12 } },
    {
      selector: "node.on-path",
      style: { "border-color": "#22d3ee", "border-width": 4, opacity: 1 },
    },
    {
      selector: "edge.on-path",
      style: { "line-color": "#22d3ee", "target-arrow-color": "#22d3ee", width: 4, opacity: 1 },
    },
    { selector: ".hidden", style: { display: "none" } },
  ];

  let cy = null;
  let pivotIds = null;
  let paths = [];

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
    if (name === "circle") return { name: "circle", animate: false };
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

  // --- Attack-path overlay --------------------------------------------------

  function pathNodeSequence(path) {
    const seq = [];
    (path.steps || []).forEach((s, i) => {
      if (i === 0 && /^(host|cred):/.test(s.from_node)) seq.push(s.from_node);
      if (/^(host|cred):/.test(s.to_node)) seq.push(s.to_node);
    });
    return seq;
  }

  const EDGE_LABELS = {
    known_credential: "holds credential",
    validates_on: "validates on",
    looted_from_host: "loots credential from",
    exploit_cve: "exploits CVE on",
  };

  function selectPath(id) {
    cy.elements().removeClass("on-path faded");
    const path = paths.find((p) => String(p.id) === String(id));
    if (!path) {
      sidebar.innerHTML = "<p class='empty'>Click a node to see its facts and relationships.</p>";
      return;
    }
    const seq = pathNodeSequence(path);
    const onPath = cy.collection();
    cy.elements().addClass("faded");
    seq.forEach((nid) => {
      const n = cy.getElementById(nid);
      if (n.nonempty()) onPath.merge(n);
    });
    for (let i = 0; i < seq.length - 1; i++) {
      const a = seq[i];
      const b = seq[i + 1];
      const between = cy.edges().filter(
        (e) =>
          (e.source().id() === a && e.target().id() === b) ||
          (e.source().id() === b && e.target().id() === a),
      );
      onPath.merge(between);
    }
    onPath.removeClass("faded").addClass("on-path");

    const steps = (path.steps || [])
      .map(
        (s) =>
          `<div class="pathstep"><span class="k">${EDGE_LABELS[s.edge_type] || s.edge_type}</span>` +
          ` → <code>${escapeHtml(s.to_label)}</code></div>`,
      )
      .join("");
    sidebar.innerHTML =
      `<h2>Attack path → ${escapeHtml(path.target_label)}</h2>` +
      `<div class="k">${path.length} hops · weight ${path.weight}</div>` +
      `<div class="section">Steps</div>${steps}`;
  }

  function populatePaths() {
    const sel = document.getElementById("path");
    const kindName = { dc: "DC", admin: "Admin", cve: "CVE" };
    paths.forEach((p) => {
      const opt = document.createElement("option");
      opt.value = String(p.id);
      opt.textContent = `${kindName[p.target_kind] || p.target_kind} · ${p.target_label} · ${p.length} hops`;
      sel.appendChild(opt);
    });
  }

  // --- Node detail sidebar --------------------------------------------------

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
    return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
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
    const [graphResp, pathsResp] = await Promise.all([
      fetch(`/api/engagements/${slug}/graph`),
      fetch(`/api/engagements/${slug}/paths`),
    ]);
    const data = await graphResp.json();
    paths = pathsResp.ok ? await pathsResp.json() : [];

    cy = cytoscape({ container: cyEl, elements: data, style: style, wheelSensitivity: 0.2 });
    cy.on("tap", "node", (evt) => showNode(evt.target));
    runLayout();
    applyFilters();
    populatePaths();

    document.getElementById("layout").addEventListener("change", runLayout);
    document.getElementById("relayout").addEventListener("click", runLayout);
    document.getElementById("fit").addEventListener("click", () => cy.fit(undefined, 30));
    document.getElementById("path").addEventListener("change", (e) => selectPath(e.target.value));
    document.querySelectorAll("input[data-kind], #f-cve, #f-cred, #f-pivot").forEach((cb) => {
      cb.addEventListener("change", applyFilters);
    });
    document.getElementById("export").addEventListener("click", () => {
      const png = cy.png({ full: true, scale: 2, bg: "#0f172a" });
      const a = document.createElement("a");
      a.href = png;
      a.download = `${slug}-graph.png`;
      a.click();
    });

    // Preselect a path from the URL (?path=N), e.g. the "Show on graph" links.
    const wanted = new URLSearchParams(location.search).get("path");
    if (wanted) {
      const sel = document.getElementById("path");
      if (paths.some((p) => String(p.id) === wanted)) {
        sel.value = wanted;
        selectPath(wanted);
      }
    }
  }

  load();
})();
