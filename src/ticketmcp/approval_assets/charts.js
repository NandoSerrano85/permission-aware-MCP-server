// Charts for the operator console: hand-drawn SVG, no library.
//
// Every chart is a figure with a one-line takeaway, a legend with totals, the plot, and
// the same numbers as a table. Marks are coloured by class (fill-s1…s4 in app.css), so
// nothing here writes a style attribute. Text from the server only ever goes in with
// textContent.
"use strict";

const SVG = "http://www.w3.org/2000/svg";

export function h(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else node.setAttribute(key, value === true ? "" : String(value));
  }
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

export function s(tag, attrs) {
  const node = document.createElementNS(SVG, tag);
  for (const [key, value] of Object.entries(attrs || {})) node.setAttribute(key, String(value));
  return node;
}

export function icon(name, extra) {
  const svg = s("svg", { class: "icon" + (extra ? " " + extra : ""), "aria-hidden": "true" });
  svg.append(s("use", { href: "#i-" + name }));
  return svg;
}

const count = new Intl.NumberFormat();
export const n = (value) => count.format(value);

// A rounded axis maximum and step, in whole numbers, with about four steps.
export function niceScale(top) {
  if (!(top > 0)) return { max: 4, step: 1 };
  const raw = top / 4;
  const magnitude = Math.pow(10, Math.floor(Math.log10(raw)));
  const steps = magnitude < 10 ? [1, 2, 5, 10] : [1, 2, 2.5, 5, 10];
  let step = magnitude * steps.find((m) => raw / magnitude <= m);
  step = Math.max(1, Math.round(step));
  return { max: Math.ceil(top / step) * step, step };
}

const tooltip = () => document.getElementById("tooltip");
const live = () => document.getElementById("live");

let scrollHides = false;

function placeTooltip(x, y, floor) {
  if (!scrollHides) {
    scrollHides = true;
    window.addEventListener("scroll", hideTooltip, { passive: true });
  }
  const tip = tooltip();
  const width = tip.offsetWidth;
  const height = tip.offsetHeight;
  let left = x + 14;
  if (left + width > window.innerWidth - 8) left = x - width - 14;
  // Never above the plot, where it would cover the chart's takeaway and legend.
  let top = Math.max(y - height - 12, floor);
  if (top < 8) top = y + 16;
  // CSSOM writes, which the page's style-src policy allows.
  tip.style.left = Math.max(8, left) + "px";
  tip.style.top = top + "px";
}

export function hideTooltip() {
  tooltip().hidden = true;
}

// Stacked columns over time: one column per bucket, one segment per series.
//
// spec: { title, sub, help, noun, empty, series: [{ key, label, slot }],
//         values: { key: [numbers] }, labels: [full bucket names], ticks: [short or ""],
//         unit: "day" | "hour" }
export function stackedColumns(spec) {
  const totals = spec.series.map((serie) => spec.values[serie.key].reduce((a, b) => a + b, 0));
  const perBucket = spec.labels.map((_, i) =>
    spec.series.reduce((sum, serie) => sum + spec.values[serie.key][i], 0)
  );
  const grand = totals.reduce((a, b) => a + b, 0);

  const titleId = "chart-" + spec.id + "-title";
  const legend = h(
    "ul",
    { class: "legend" },
    ...spec.series.map((serie, i) =>
      h(
        "li",
        {},
        h("span", { class: "key " + serie.slot, "aria-hidden": "true" }),
        serie.icon ? icon(serie.icon) : null,
        serie.label,
        h("span", { class: "count", text: n(totals[i]) })
      )
    )
  );

  const plot = h("div", {
    class: "plot",
    tabindex: grand ? "0" : null,
    role: "group",
    "aria-label": grand
      ? spec.title + ". Use the left and right arrow keys to read each " + spec.unit + "."
      : spec.empty,
  });

  const table = h(
    "table",
    {},
    h(
      "thead",
      {},
      h(
        "tr",
        {},
        h("th", { scope: "col", text: spec.unit === "hour" ? "Hour" : "Day" }),
        ...spec.series.map((serie) => h("th", { scope: "col", text: serie.label })),
        h("th", { scope: "col", text: "Total" })
      )
    ),
    h(
      "tbody",
      {},
      ...spec.labels.map((label, i) =>
        h(
          "tr",
          {},
          h("th", { scope: "row", text: label }),
          ...spec.series.map((serie) => h("td", { text: n(spec.values[serie.key][i]) })),
          h("td", { text: n(perBucket[i]) })
        )
      )
    )
  );

  const figure = h(
    "figure",
    { class: "chart", id: "chart-" + spec.id, "aria-labelledby": titleId },
    h(
      "figcaption",
      {},
      h("h3", { id: titleId, text: spec.title }),
      h("p", { class: "sub", text: spec.sub })
    ),
    spec.series.length > 1 ? legend : null,
    plot,
    spec.help ? h("p", { class: "help sub", text: spec.help }) : null,
    h(
      "details",
      { class: "table-view" },
      h("summary", { text: "Show as a table" }),
      h("div", { class: "table-scroll" }, table)
    )
  );

  let active = -1;
  let geometry = null;

  function draw() {
    plot.replaceChildren();
    if (!grand) {
      plot.append(h("p", { class: "plot-empty", text: spec.empty }));
      return;
    }
    const width = Math.max(240, plot.clientWidth || 440);
    const height = plot.clientHeight || 220;
    const margin = { top: 8, right: 4, bottom: 24, left: 36 };
    const innerW = width - margin.left - margin.right;
    const innerH = height - margin.top - margin.bottom;
    // At least four steps, so a quiet range does not draw every column full height.
    const { max, step } = niceScale(Math.max(4, ...perBucket));
    const band = innerW / spec.labels.length;
    const barW = Math.min(24, Math.max(2, band * 0.62));
    const y = (v) => margin.top + innerH - (v / max) * innerH;
    const baseline = y(0);

    const svg = s("svg", {
      viewBox: `0 0 ${width} ${height}`,
      width,
      height,
      "aria-hidden": "true",
      focusable: "false",
    });

    for (let v = step; v <= max; v += step) {
      const gy = Math.round(y(v)) + 0.5;
      svg.append(s("line", { class: "grid", x1: margin.left, x2: width - margin.right, y1: gy, y2: gy }));
    }
    for (let v = 0; v <= max; v += step) {
      const label = s("text", { x: margin.left - 8, y: y(v) + 4, "text-anchor": "end" });
      label.textContent = n(v);
      svg.append(label);
    }

    const bands = [];
    spec.labels.forEach((_, i) => {
      const rect = s("rect", { class: "band", x: margin.left + band * i, y: margin.top, width: band, height: innerH });
      bands.push(rect);
      svg.append(rect);
    });

    spec.labels.forEach((_, i) => {
      const x = margin.left + band * i + (band - barW) / 2;
      const drawn = spec.series.filter((serie) => spec.values[serie.key][i] > 0);
      let top = baseline;
      drawn.forEach((serie, k) => {
        const value = spec.values[serie.key][i];
        const segment = Math.max(1, (value / max) * innerH);
        const y0 = top;
        const y1 = top - segment;
        top = y1;
        const last = k === drawn.length - 1;
        // A 2px gap of page colour between stacked segments.
        const lower = k === 0 ? y0 : y0 - 1;
        const upper = last ? y1 : y1 + 1;
        if (lower - upper < 0.5) return;
        const r = last ? Math.min(4, (lower - upper) / 2, barW / 2) : 0;
        const d = r
          ? `M${x},${lower}V${upper + r}Q${x},${upper} ${x + r},${upper}H${x + barW - r}` +
            `Q${x + barW},${upper} ${x + barW},${upper + r}V${lower}Z`
          : `M${x},${lower}V${upper}H${x + barW}V${lower}Z`;
        const mark = s("path", { class: "fill-" + serie.slot, d });
        // An outlined mark keeps its stroke inside the bar's width.
        if (serie.slot === "partial") mark.setAttribute("transform", "translate(0.75 0)");
        svg.append(mark);
      });
    });

    svg.append(s("line", { class: "axis", x1: margin.left, x2: width - margin.right, y1: Math.round(baseline) + 0.5, y2: Math.round(baseline) + 0.5 }));

    spec.ticks.forEach((tick, i) => {
      if (!tick) return;
      const label = s("text", { x: margin.left + band * (i + 0.5), y: height - 6, "text-anchor": "middle" });
      label.textContent = tick;
      svg.append(label);
    });

    plot.append(svg);
    geometry = { svg, bands, band, margin };
    if (active >= 0) highlight(active);
  }

  function describe(i) {
    const parts = spec.series.map((serie) => serie.label.toLowerCase() + " " + n(spec.values[serie.key][i]));
    return `${spec.labels[i]}: ${n(perBucket[i])} ${spec.noun}; ${parts.join(", ")}.`;
  }

  function fillTooltip(i) {
    const tip = tooltip();
    tip.replaceChildren(
      h("div", { class: "tt-title", text: spec.labels[i] }),
      ...spec.series
        .slice()
        .reverse()
        .map((serie) =>
          h(
            "div",
            { class: "tt-row" },
            h("span", { class: "key " + serie.slot }),
            h("span", { text: serie.label }),
            h("b", { text: n(spec.values[serie.key][i]) })
          )
        ),
      h(
        "div",
        { class: "tt-row tt-total" },
        h("span"),
        h("span", { text: "Total" }),
        h("b", { text: n(perBucket[i]) })
      )
    );
    tip.hidden = false;
  }

  function highlight(i) {
    if (!geometry) return;
    geometry.bands.forEach((rect, k) => rect.classList.toggle("active", k === i));
  }

  function activate(i, point) {
    active = i;
    highlight(i);
    fillTooltip(i);
    const floor = plot.getBoundingClientRect().top;
    if (point) {
      placeTooltip(point.x, point.y, floor);
    } else {
      const box = geometry.bands[i].getBoundingClientRect();
      placeTooltip(box.right, box.top + box.height / 2, floor);
    }
  }

  function clear() {
    active = -1;
    highlight(-1);
    hideTooltip();
  }

  plot.addEventListener("pointermove", (event) => {
    if (!geometry) return;
    const box = geometry.svg.getBoundingClientRect();
    const x = event.clientX - box.left - geometry.margin.left;
    const i = Math.floor(x / geometry.band);
    if (i < 0 || i >= spec.labels.length) return clear();
    activate(i, { x: event.clientX, y: event.clientY });
  });
  plot.addEventListener("pointerleave", clear);
  plot.addEventListener("blur", clear);
  plot.addEventListener("focus", () => {
    if (!geometry) return;
    const i = active >= 0 ? active : spec.labels.length - 1;
    activate(i);
    live().textContent = describe(i);
  });
  plot.addEventListener("keydown", (event) => {
    if (!geometry) return;
    const last = spec.labels.length - 1;
    const moves = { ArrowLeft: active - 1, ArrowRight: active + 1, Home: 0, End: last };
    if (event.key === "Escape") return clear();
    if (!(event.key in moves)) return;
    event.preventDefault();
    const i = Math.min(last, Math.max(0, moves[event.key]));
    activate(i);
    live().textContent = describe(i);
  });

  let frame = 0;
  const observer = new ResizeObserver(() => {
    cancelAnimationFrame(frame);
    frame = requestAnimationFrame(draw);
  });
  observer.observe(plot);

  return {
    figure,
    draw,
    dispose: () => observer.disconnect(),
    focus: () => plot.focus(),
  };
}
