"use strict";
// Small, non-interactive graph preview for the engagement dashboard. The whole preview is
// wrapped in a link to the full graph, so this only draws; it adds no click handlers.
// Runs under the app's strict default-src 'self' CSP (no inline script).

(function () {
  const el = document.getElementById("mini");
  if (!el || typeof cytoscape === "undefined") return;
  const slug = el.dataset.slug;

  const KIND = {
    host: "#2a9d4a",
    quarantine: "#e08a1e",
    domain: "#8458d8",
    service: "#5b7083",
    account: "#6b7280",
    credential: "#4a7fd4",
  };

  fetch(`/api/engagements/${slug}/graph`)
    .then((r) => (r.ok ? r.json() : { nodes: [], edges: [] }))
    .then((data) => {
      if (!data.nodes || !data.nodes.length) {
        el.innerHTML = "<p class='muted note' style='padding:1rem'>No entities to graph yet.</p>";
        return;
      }
      const cy = cytoscape({
        container: el,
        elements: data,
        autoungrabify: true,
        userZoomingEnabled: false,
        userPanningEnabled: false,
        boxSelectionEnabled: false,
        style: [
          {
            selector: "node",
            style: {
              width: 10,
              height: 10,
              "background-color": (n) => KIND[n.data("kind")] || "#6b7280",
            },
          },
          {
            selector: "edge",
            style: { width: 1, "line-color": "#c3c8d4", "curve-style": "haystack" },
          },
        ],
      });
      cy.layout({ name: "cose", animate: false, nodeRepulsion: 5000, idealEdgeLength: 40 }).run();
      cy.fit(undefined, 10);
    })
    .catch(() => {
      el.innerHTML = "<p class='muted note' style='padding:1rem'>Graph unavailable.</p>";
    });
})();
