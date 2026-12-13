// Confirm dangerous buttons; show Bitwarden-only scope fields only for Bitwarden connections.
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-confirm]");
  if (b && !window.confirm(b.dataset.confirm)) e.preventDefault();
});
function syncScopes() {
  document.querySelectorAll(".conn-select").forEach((sel) => {
    const opt = sel.selectedOptions[0];
    const isBw = opt && opt.dataset.type === "bitwarden";
    document.querySelectorAll(`.bw-only[data-side="${sel.dataset.side}"]`).forEach((el) => { el.hidden = !isBw; });
  });
}
document.addEventListener("change", (e) => { if (e.target.matches(".conn-select")) syncScopes(); });
document.addEventListener("DOMContentLoaded", syncScopes);
