// The form remains mounted, so opening details never fetches credentials or resets a draft.
(() => {
  "use strict";
  const editor = document.getElementById("profile-editor");
  const summary = document.getElementById("profile-summary");
  const endpoint = document.getElementById("profile-endpoint");
  const disclosure = document.getElementById("profile-disclosure");
  const locked = document.getElementById("locked-hint");
  const save = document.getElementById("save-profile");
  const shell = document.querySelector(".shell");
  const selector = document.getElementById("profile-tools");
  const menu = document.getElementById("profile-menu");
  const heading = document.querySelector(".proxy-heading");
  const apps = document.querySelector(".applications");
  const profileSection = document.querySelector(".proxy-section");
  const connection = document.querySelector(".connection");
  const connect = document.getElementById("connection-action");
  const history = document.getElementById("history-button");
  const summaryName = document.getElementById("summary-name");
  let session = null;

  function arrange(active) {
    // Match reading and keyboard order. Move the controls only on a session change.
    if (active) {
      connect.before(selector);
      history.before(menu);
      connection.before(apps);
    } else {
      heading.append(selector);
      selector.append(menu);
      profileSection.after(apps);
    }
    heading.hidden = active;
    menu.className = active ? "button primary" : "button quiet small contextual-control";
    history.className = active ? "button secondary" : "button quiet small contextual-control";
  }

  function expand(show) {
    if (!show && editor.contains(document.activeElement)) disclosure.focus();
    editor.hidden = !show;
    disclosure.setAttribute("aria-expanded", String(show));
  }

  disclosure.addEventListener("click", () => expand(editor.hidden));
  window.updateSessionView = ({ connected, ready, dirty, selectedProfileId, profile, profiles }) => {
    // A disconnected bridge cannot establish an active route.
    const active = ready && connected && !!profile;
    const id = active ? selectedProfileId : null;
    disclosure.setAttribute("aria-describedby","summary-name profile-endpoint");
    if (shell.classList.contains("connected") !== active) arrange(active);
    shell.classList.toggle("connected", active);
    summary.hidden = !active;
    save.hidden = active;
    locked.hidden = !active;
    if (active) {
      const name = profiles.find(row => row.id === id)?.name || (window.pmI18n?.t("Профиль") ?? "Профиль");
      if (summaryName.textContent !== name) summaryName.textContent = name;
      const host = profile.host.includes(":") ? "[" + profile.host + "]" : profile.host;
      const value = profile.scheme.toUpperCase() + " · " + host + ":" + profile.port;
      if (value !== endpoint.textContent) endpoint.textContent = value;
      if (session !== id) expand(dirty || editor.contains(document.activeElement));
    } else {
      endpoint.textContent = "";
      if (editor.hidden) expand(true);
    }
    session = id;
  };
})();
