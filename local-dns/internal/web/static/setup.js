(() => {
  "use strict";
  document.addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-copy-target]");
    if (!btn) return;
    const el = document.getElementById(btn.dataset.copyTarget);
    if (!el) return;
    const text = el.textContent.trim();
    const orig = btn.textContent;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        ta.remove();
      }
      btn.textContent = "Kopiert! Jetzt in Einstellungen einfügen";
      setTimeout(() => {
        btn.textContent = orig;
      }, 2200);
    } catch (_) {
      btn.textContent = "Bitte Text oben antippen & kopieren";
    }
  });
})();
