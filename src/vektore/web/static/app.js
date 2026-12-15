// Alpine CSP-build components for the Vektore shell.
// The strict CSP (default-src 'self', no unsafe-eval) forbids Alpine's
// default Function()-based evaluator, so every component is registered
// with Alpine.data() and templates use only property/method references.

// Apply dynamic offsets/widths from data attributes. Strict CSP forbids inline
// style attributes, but scripted CSSOM writes are allowed.
function applyDataStyles() {
  for (const el of document.querySelectorAll("[data-css-left]")) {
    el.style.left = el.dataset.cssLeft + "%";
  }
  for (const el of document.querySelectorAll("[data-css-width]")) {
    el.style.width = el.dataset.cssWidth + "%";
  }
}
document.addEventListener("DOMContentLoaded", applyDataStyles);

function summarize(s) {
  if (!s) {
    return "ingested";
  }
  const parts = [];
  const hosts = (s.hosts_created || 0) + (s.hosts_updated || 0);
  if (hosts) parts.push(hosts + " host" + (hosts === 1 ? "" : "s"));
  if (s.services) parts.push(s.services + " service" + (s.services === 1 ? "" : "s"));
  if (s.credentials) parts.push(s.credentials + " cred" + (s.credentials === 1 ? "" : "s"));
  if (s.facts) parts.push(s.facts + " fact" + (s.facts === 1 ? "" : "s"));
  if (s.attempts) parts.push(s.attempts + " attempt" + (s.attempts === 1 ? "" : "s"));
  if (s.quarantined) parts.push(s.quarantined + " quarantined");
  return parts.length ? parts.join(", ") : "ingested";
}

document.addEventListener("alpine:init", () => {
  Alpine.data("shell", () => ({
    open: true,
    toggle() {
      this.open = !this.open;
    },
  }));

  Alpine.data("credrow", () => ({
    slug: "",
    id: "",
    shown: "",
    canReveal: false,
    revealed: false,

    init() {
      this.slug = this.$el.dataset.slug || "";
      this.id = this.$el.dataset.id || "";
      this.shown = this.$el.dataset.masked || "";
      this.canReveal = this.$el.dataset.hasSecret === "1";
    },

    async reveal() {
      try {
        const resp = await fetch(
          "/api/engagements/" + this.slug + "/credentials/" + this.id + "/reveal",
          { method: "POST" },
        );
        const data = await resp.json().catch(() => null);
        if (resp.ok && data && data.secret !== null && data.secret !== undefined) {
          this.shown = data.secret;
          this.revealed = true;
        }
      } catch (err) {
        /* leave masked on failure */
      }
    },
  }));

  Alpine.data("uploader", () => ({
    slug: "",
    busy: false,
    results: [],
    dropClass: "border-slate-700",

    init() {
      this.slug = this.$el.dataset.slug || "";
    },

    get dashboardUrl() {
      return "/engagements/" + this.slug;
    },
    get graphUrl() {
      return "/engagements/" + this.slug + "/graph";
    },

    onDragOver() {
      this.dropClass = "border-cyan-400 bg-slate-800/60";
    },
    onDragLeave() {
      this.dropClass = "border-slate-700";
    },
    pick() {
      this.$refs.file.click();
    },
    onInput(e) {
      this.send(e.target.files);
    },
    onDrop(e) {
      this.dropClass = "border-slate-700";
      this.send(e.dataTransfer.files);
    },

    async send(fileList) {
      const files = Array.from(fileList || []);
      if (!files.length) {
        return;
      }
      this.busy = true;
      for (const file of files) {
        const row = { name: file.name, status: "uploading…", cls: "text-slate-400" };
        this.results.unshift(row);
        try {
          const body = new FormData();
          body.append("file", file, file.name);
          const resp = await fetch(
            "/api/engagements/" + this.slug + "/uploads",
            { method: "POST", body: body },
          );
          const data = await resp.json().catch(() => null);
          if (resp.ok && data) {
            row.status = data.parser + " · " + summarize(data.summary);
            row.cls = (data.summary && data.summary.quarantined)
              ? "text-amber-300"
              : "text-emerald-300";
          } else {
            const detail = data && data.detail ? data.detail : "HTTP " + resp.status;
            row.status = "rejected · " + detail;
            row.cls = "text-red-300";
          }
        } catch (err) {
          row.status = "failed · " + err;
          row.cls = "text-red-300";
        }
      }
      this.busy = false;
    },
  }));
});
