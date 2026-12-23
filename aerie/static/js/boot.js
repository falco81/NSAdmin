// Runs before the first paint so the saved theme and language do not flash.
try {
  document.documentElement.dataset.theme = localStorage.theme || "dark";
  document.documentElement.lang = localStorage.lang || "en";
} catch (e) { /* storage is blocked, keep the defaults */ }
