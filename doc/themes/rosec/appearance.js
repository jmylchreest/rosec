(() => {
  const control = document.querySelector(".appearance");
  if (!control) return;
  const choices = [...control.querySelectorAll("input")];
  const system = matchMedia("(prefers-color-scheme: dark)");
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const actor = control.querySelector(".rolling-icon");
  const glyph = actor.querySelector("svg");
  const sunMark = actor.querySelector(".sun-mark");
  const step = parseFloat(getComputedStyle(control).getPropertyValue("--step"));
  const storageKey = document.documentElement.dataset.appearanceKey;
  const shape = actor.querySelector(".shape");
  const bite = actor.querySelector(".bite");
  const screen = actor.querySelector(".screen");
  const stand = actor.querySelector(".stand");
  const modes = ["light", "dark", "system"];
  let selected;
  try {
    selected = localStorage.getItem(storageKey);
  } catch {}
  if (!modes.includes(selected)) selected = "system";
  let position = modes.indexOf(selected),
    frame;
  const clamp = (n) => Math.min(1, Math.max(0, n));
  function draw(p) {
    position = p;
    const moon = clamp(p),
      monitor = clamp(p - 1);
    glyph.style.transform = `scale(${0.9 - 0.16 * monitor})`;
    const colour = (a, b, c) =>
      Math.round(a + (b - a) * moon + (c - b) * monitor);
    actor.style.color =
      "rgb(" +
      [colour(211, 162, 134), colour(147, 164, 135), colour(24, 241, 197)].join(
        ",",
      ) +
      ")";
    actor.style.transform =
      "translateX(" + p * step + "px) rotate(" + p * 180 + "deg)";
    // At the middle stop the rolling disc has turned half a turn.
    bite.setAttribute("cx", 12 - 5.6 * moon);
    bite.setAttribute("cy", 12 + 4.2 * moon);
    bite.setAttribute("r", 9.2 * moon * (1 - monitor));
    shape.setAttribute("y", 3 - monitor * 0.5);
    shape.setAttribute("height", 18 - monitor * 4);
    shape.setAttribute("rx", 9 - monitor * 6.8);
    screen.setAttribute("opacity", monitor);
    stand.setAttribute("opacity", monitor);
    sunMark.style.opacity = 1 - moon;
  }
  function travel(target) {
    cancelAnimationFrame(frame);
    const start = position,
      distance = Math.abs(target - start);
    if (reduced.matches || !distance) return draw(target);
    const duration = 250 + distance * 235,
      begin = performance.now();
    function tick(now) {
      const t = clamp((now - begin) / duration);
      const eased = (1 - Math.cos(Math.PI * t)) / 2;
      draw(start + (target - start) * eased);
      if (t < 1) frame = requestAnimationFrame(tick);
    }
    frame = requestAnimationFrame(tick);
  }
  function palette() {
    document.documentElement.dataset.theme =
      selected === "system" ? (system.matches ? "dark" : "light") : selected;
  }
  function apply(animate) {
    control.dataset.choice = selected;
    choices.find((c) => c.value === selected).checked = true;
    palette();
    if (animate) travel(modes.indexOf(selected));
    else draw(modes.indexOf(selected));
  }
  control.addEventListener("change", (e) => {
    selected = e.target.value;
    try {
      if (selected === "system") localStorage.removeItem(storageKey);
      else localStorage.setItem(storageKey, selected);
    } catch {}
    apply(true);
  });
  window.addEventListener("storage", (event) => {
    if (event.key !== storageKey && event.key !== null) return;
    selected = modes.includes(event.newValue) ? event.newValue : "system";
    apply(true);
  });
  system.addEventListener("change", palette);
  reduced.addEventListener("change", () => {
    if (reduced.matches) travel(modes.indexOf(selected));
  });
  apply(false);
})();
