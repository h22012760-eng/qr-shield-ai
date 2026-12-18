// Sticky navbar scroll shadow behavior
document.addEventListener("DOMContentLoaded", () => {
  const header = document.querySelector(".site-header");
  if (!header) {
    return;
  }

  function updateNavbarShadow() {
    if (window.scrollY > 10) {
      header.classList.add("navbar-scrolled");
    } else {
      header.classList.remove("navbar-scrolled");
    }
  }

  window.addEventListener("scroll", updateNavbarShadow, { passive: true });
  updateNavbarShadow();
});
