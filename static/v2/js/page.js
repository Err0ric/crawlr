// Standalone pages (privacy, not found) load this instead of the app. It applies an explicit
// theme choice made in Settings, as app.js does; with none the stylesheet follows the system.
try {
  const t = localStorage.getItem("crawlr_theme") ?? "";
  if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
} catch {
  // storage is blocked: the system setting applies
}
