const menuButton = document.querySelector(".menu-button");
const mobileMenu = document.querySelector("#mobile-menu");

if (menuButton && mobileMenu) {
  menuButton.addEventListener("click", () => {
    const open = mobileMenu.classList.toggle("open");
    menuButton.setAttribute("aria-expanded", String(open));
  });
  mobileMenu.querySelectorAll("a").forEach((link) =>
    link.addEventListener("click", () => {
      mobileMenu.classList.remove("open");
      menuButton.setAttribute("aria-expanded", "false");
    })
  );
}

const form = document.querySelector("#contact-form");
const scopeSelect = form ? form.querySelector('select[name="scope"]') : null;
const messageField = form ? form.querySelector('textarea[name="message"]') : null;
const selectedStacks = new Set();

document.querySelectorAll(".stack-chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    const name = chip.getAttribute("data-stack");
    if (!name) return;
    if (selectedStacks.has(name)) {
      selectedStacks.delete(name);
      chip.classList.remove("is-selected");
      chip.setAttribute("aria-pressed", "false");
    } else {
      selectedStacks.add(name);
      chip.classList.add("is-selected");
      chip.setAttribute("aria-pressed", "true");
    }
  });
});

document.querySelectorAll("[data-scope]").forEach((link) => {
  link.addEventListener("click", () => {
    const targetScope = link.getAttribute("data-scope");
    if (scopeSelect && targetScope) {
      scopeSelect.value = targetScope;
    }
  });
});

if (form) {
  const status = form.querySelector(".form-status");
  const submit = form.querySelector('button[type="submit"]');
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!status || !submit) return;
    status.classList.remove("is-error");
    status.textContent = "Sending scoped enquiry...";
    submit.disabled = true;
    const rawData = Object.fromEntries(new FormData(form).entries());
    if (selectedStacks.size > 0 && rawData.message) {
      rawData.message = `Target Stack: ${Array.from(selectedStacks).join(", ")}\n\n${rawData.message}`;
    }
    try {
      const response = await fetch("/api/contact", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(rawData),
      });
      const result = await response.json();
      if (!response.ok) {
        throw new Error(result.detail || "Could not send message.");
      }
      form.reset();
      selectedStacks.clear();
      document.querySelectorAll(".stack-chip").forEach((c) => {
        c.classList.remove("is-selected");
        c.setAttribute("aria-pressed", "false");
      });
      status.textContent = result.message;
    } catch (error) {
      status.classList.add("is-error");
      status.textContent =
        error.message || "Could not send message. Please email contact@adxgroup.tech directly.";
    } finally {
      submit.disabled = false;
    }
  });
}

// Living isometric 3D infrastructure packet backdrop for the corporate hero
const heroCanvas = document.getElementById("hero-live-canvas");
if (heroCanvas && heroCanvas.getContext) {
  const ctx = heroCanvas.getContext("2d");
  const prefersReduced =
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const nodes = [
    { x: 0.08, y: 0.24, w: 34, h: 22, label: "EDGE" },
    { x: 0.24, y: 0.68, w: 36, h: 26, label: "WAF" },
    { x: 0.48, y: 0.18, w: 40, h: 24, label: "IAM" },
    { x: 0.56, y: 0.80, w: 42, h: 28, label: "VPC" },
    { x: 0.78, y: 0.22, w: 46, h: 34, label: "APP" },
    { x: 0.92, y: 0.66, w: 42, h: 30, label: "DB" },
  ];
  const links = [
    [0, 1, "#245bdb"],
    [1, 2, "#245bdb"],
    [1, 3, "#0ea5e9"],
    [2, 4, "#245bdb"],
    [3, 4, "#0ea5e9"],
    [4, 5, "#059669"],
    [0, 2, "#dc2626"],
  ];

  let width = 0;
  let height = 0;
  const resize = () => {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = heroCanvas.clientWidth || window.innerWidth;
    height = heroCanvas.clientHeight || 560;
    heroCanvas.width = Math.floor(width * dpr);
    heroCanvas.height = Math.floor(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  };
  resize();
  window.addEventListener("resize", resize);

  const drawIsoBlock = (cx, cy, w, h, bob) => {
    const y = cy + bob;
    const dx = w * 0.65;
    const dy = w * 0.34;
    // Soft shadow
    ctx.fillStyle = "rgba(16, 29, 51, 0.05)";
    ctx.beginPath();
    ctx.ellipse(cx, cy + h * 0.6 + 8, dx * 0.95, dy * 0.7, 0, 0, Math.PI * 2);
    ctx.fill();
    // Top face
    ctx.fillStyle = "rgba(255, 255, 255, 0.92)";
    ctx.strokeStyle = "rgba(148, 163, 184, 0.45)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(cx, y - dy);
    ctx.lineTo(cx + dx, y);
    ctx.lineTo(cx, y + dy);
    ctx.lineTo(cx - dx, y);
    ctx.closePath();
    ctx.fill();
    ctx.stroke();
    // Left face
    ctx.fillStyle = "rgba(226, 234, 246, 0.85)";
    ctx.beginPath();
    ctx.moveTo(cx - dx, y);
    ctx.lineTo(cx, y + dy);
    ctx.lineTo(cx, y + dy + h * 0.55);
    ctx.lineTo(cx - dx, y + h * 0.55);
    ctx.closePath();
    ctx.fill();
    ctx.stroke();
    // Right face
    ctx.fillStyle = "rgba(203, 217, 237, 0.82)";
    ctx.beginPath();
    ctx.moveTo(cx + dx, y);
    ctx.lineTo(cx, y + dy);
    ctx.lineTo(cx, y + dy + h * 0.55);
    ctx.lineTo(cx + dx, y + h * 0.55);
    ctx.closePath();
    ctx.fill();
    ctx.stroke();
  };

  const renderFrame = (now) => {
    const t = prefersReduced ? 0 : now * 0.00045;
    ctx.clearRect(0, 0, width, height);

    // Subtle isometric architectural floor lines
    ctx.strokeStyle = "rgba(36, 91, 219, 0.045)";
    ctx.lineWidth = 1;
    for (let i = -height; i < width + height; i += 72) {
      ctx.beginPath();
      ctx.moveTo(i, 0);
      ctx.lineTo(i + height * 1.4, height);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(i, height);
      ctx.lineTo(i + height * 1.4, 0);
      ctx.stroke();
    }

    // Fiber links and animated packet pulses
    links.forEach(([aIdx, bIdx, color], idx) => {
      const a = nodes[aIdx];
      const b = nodes[bIdx];
      const ax = a.x * width;
      const ay = a.y * height;
      const bx = b.x * width;
      const by = b.y * height;

      ctx.strokeStyle =
        color === "#dc2626" ? "rgba(220, 38, 38, 0.16)" : "rgba(36, 91, 219, 0.15)";
      ctx.lineWidth = 1.4;
      ctx.beginPath();
      ctx.moveTo(ax, ay);
      ctx.lineTo(bx, by);
      ctx.stroke();

      for (let p = 0; p < 2; p += 1) {
        let prog = (t * (color === "#dc2626" ? 1.1 : 0.72) + idx * 0.19 + p * 0.5) % 1;
        if (color === "#dc2626" && prog > 0.52) prog = 0.52;
        const px = ax + (bx - ax) * prog;
        const py = ay + (by - ay) * prog;
        ctx.fillStyle = color;
        ctx.beginPath();
        ctx.arc(px, py, 3.1, 0, Math.PI * 2);
        ctx.fill();
      }
    });

    // Isometric architectural hardware blocks
    nodes.forEach((n, idx) => {
      const bob = prefersReduced ? 0 : Math.sin(t * 2.2 + idx * 1.1) * 3.5;
      drawIsoBlock(n.x * width, n.y * height, n.w, n.h, bob);
    });

    if (!prefersReduced) {
      window.requestAnimationFrame(renderFrame);
    }
  };
  window.requestAnimationFrame(renderFrame);
}
