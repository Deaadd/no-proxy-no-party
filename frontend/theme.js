// Nonsecret appearance preference only. Loaded before CSS to prevent a theme flash.
(() => {
  try {
    const value = localStorage.getItem("no-proxy-no-party.theme");
    if (["system", "light", "dark"].includes(value)) document.documentElement.dataset.theme = value;
  } catch (_) {}
})();
