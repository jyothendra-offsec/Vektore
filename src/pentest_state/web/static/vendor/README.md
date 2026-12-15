# Vendored JavaScript

Third-party libraries served locally so the graph works offline and under the app's
strict Content-Security-Policy (`default-src 'self'`). Nothing is fetched from a CDN at
runtime. All three are MIT-licensed.

| File | Library | Version | Source |
|---|---|---|---|
| `cytoscape.min.js` | Cytoscape.js | 3.30.2 | https://cdnjs.cloudflare.com/ajax/libs/cytoscape/3.30.2/cytoscape.min.js |
| `dagre.min.js` | dagre | 0.8.5 | https://cdnjs.cloudflare.com/ajax/libs/dagre/0.8.5/dagre.min.js |
| `cytoscape-dagre.min.js` | cytoscape-dagre | 2.5.0 | https://cdn.jsdelivr.net/npm/cytoscape-dagre@2.5.0/cytoscape-dagre.min.js |

To update, re-download from the source URL and bump the version here. `cytoscape-dagre`
is not published on cdnjs, so it comes from jsDelivr (the npm package).
