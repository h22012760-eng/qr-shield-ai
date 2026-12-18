// Multi-open accordion with single active blue focus line and smooth max-height transition
document.addEventListener("DOMContentLoaded", () => {
  const items = document.querySelectorAll(".accordion-container .accordion-item");

  function toggleAccordionItem(item) {
    const header = item.querySelector(".accordion-header");
    const content = item.querySelector(".accordion-content");
    const icon = item.querySelector(".accordion-icon");

    if (!header || !content) {
      return;
    }

    item.classList.toggle("active");
    const isOpen = item.classList.contains("active");
    header.setAttribute("aria-expanded", String(isOpen));

    if (isOpen) {
      content.style.maxHeight = `${content.scrollHeight}px`;
      if (icon) {
        icon.textContent = "-";
      }
    } else {
      content.style.maxHeight = "0px";
      if (icon) {
        icon.textContent = "+";
      }
    }

    items.forEach((otherItem) => otherItem.classList.remove("is-focused"));
    if (isOpen) {
      item.classList.add("is-focused");
    }
  }

  items.forEach((item) => {
    const header = item.querySelector(".accordion-header");
    if (!header) {
      return;
    }

    header.addEventListener("click", () => {
      toggleAccordionItem(item);
    });

    header.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        toggleAccordionItem(item);
      }
    });
  });

  window.addEventListener("resize", () => {
    items.forEach((item) => {
      if (item.classList.contains("active")) {
        const content = item.querySelector(".accordion-content");
        if (content) {
          content.style.maxHeight = `${content.scrollHeight}px`;
        }
      }
    });
  });
});
