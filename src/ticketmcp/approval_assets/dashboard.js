// The dashboard: what is waiting, what happened over a range, and how close each user is
// to the rate limit. It only reads; every value comes from the page's api/overview and is
// put on the page as text.
"use strict";

import { h, s, icon, n, stackedColumns, hideTooltip } from "./charts.js";

// Where this script was served from: /approve, or /t/<tenant>/approve.
const PAGE = new URL(".", import.meta.url).pathname.replace(/\/$/, "");
const $ = (id) => document.getElementById(id);
const RISK_ORDER = { high: 0, normal: 1, low: 2 };
const RISK_ICON = { high: "alert", normal: "ring", low: "dot" };
const SOON_SECONDS = 5 * 60;

export function duration(seconds) {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return s + " s";
  const minutes = Math.floor(s / 60);
  if (minutes < 60) return minutes + " min";
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return hours + " h" + (minutes % 60 ? " " + (minutes % 60) + " min" : "");
  return Math.floor(hours / 24) + " d";
}

export function clock(seconds, withSeconds) {
  return new Date(seconds * 1000).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: withSeconds ? "2-digit" : undefined,
  });
}

export function riskWords(risk) {
  return { high: "High risk", normal: "Normal risk", low: "Low risk" }[risk] || "Risk: " + risk;
}

export function riskTag(risk) {
  const known = risk in RISK_ICON;
  return h(
    "span",
    { class: "risk risk-" + (known ? risk : "normal") },
    icon(RISK_ICON[risk] || "ring"),
    known ? risk[0].toUpperCase() + risk.slice(1) : String(risk)
  );
}

// The approvals a change has, as a short route of stations.
export function miniRoute(approved, needed, label) {
  const stations = [];
  for (let i = 0; i < needed; i += 1) stations.push(h("i", { class: i < approved ? "on" : null }));
  return h(
    "span",
    { class: "c-approvals" },
    h("span", { class: "mini", "aria-hidden": "true" }, ...stations),
    h("span", { class: "mini-text", text: label })
  );
}

function plural(count, one, many) {
  return n(count) + " " + (count === 1 ? one : many);
}

// --- the block instrument ---

const MODES = {
  normal: { icon: "check", text: "Normal" },
  "read-only": { icon: "pause", text: "Read-only: agents can't change tickets" },
  paused: { icon: "stop", text: "Paused: agents can't use any tool" },
};

function instrument(data) {
  const mode = MODES[data.server.mode] || { icon: "stop", text: "Unknown, treated as paused" };
  $("st-mode").replaceChildren(icon(mode.icon), mode.text);
  $("st-auto").replaceChildren(
    data.server.auto_approval ? "On for low-risk changes" : "Off"
  );
  const waiting = data.queue.length;
  $("st-waiting").replaceChildren(waiting ? plural(waiting, "change", "changes") : "None");
  $("st-updated").replaceChildren(clock(data.generated_at, true));
}

// --- the queue: a lever frame ---

function queue(data, openChange) {
  const rows = data.queue
    .slice()
    .sort(
      (a, b) =>
        (RISK_ORDER[a.risk] ?? 1) - (RISK_ORDER[b.risk] ?? 1) || b.waiting_seconds - a.waiting_seconds
    );
  const list = $("queue");
  list.replaceChildren(
    ...rows.map((row, index) => {
      const approved = row.approved_by.length;
      const done = row.status !== "awaiting approval";
      const label = done
        ? "Approved"
        : row.approvals_needed > 1
          ? approved + " of " + row.approvals_needed
          : approved
            ? "Approved"
            : "Needs 1";
      const soon = row.expires_in_seconds < SOON_SECONDS;
      const link = h(
        "a",
        {
          class: "plate" + (row.risk === "high" ? " high" : ""),
          href: PAGE + "?change=" + encodeURIComponent(row.change_id),
        },
        h("span", { class: "lever", "aria-hidden": "true", text: index + 1 }),
        h(
          "span",
          { class: "plate-main" },
          h("span", { class: "plate-ticket", text: row.ticket }),
          h("span", { class: "plate-id", text: row.change_id })
        ),
        h("span", { class: "c-asked" }, h("span", { class: "cell-label", text: "Asked by " }), row.requested_by),
        riskTag(row.risk),
        miniRoute(done ? row.approvals_needed : approved, row.approvals_needed, label),
        h(
          "span",
          { class: "c-waiting num" },
          h("span", { class: "cell-label", text: "Waiting " }),
          duration(row.waiting_seconds)
        ),
        h(
          "span",
          { class: "c-expires num" + (soon ? " soon" : "") },
          h("span", { class: "cell-label", text: "Expires in " }),
          soon ? icon("clock") : null,
          soon ? " " : null,
          duration(row.expires_in_seconds)
        )
      );
      link.setAttribute(
        "aria-label",
        `${index + 1}. ${row.ticket}, change ${row.change_id}, asked by ${row.requested_by}, ` +
          `${riskWords(row.risk).toLowerCase()}, approvals ${label.toLowerCase()}, waiting ` +
          `${duration(row.waiting_seconds)}, expires in ${duration(row.expires_in_seconds)}`
      );
      link.addEventListener("click", (event) => {
        if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button) return;
        event.preventDefault();
        openChange(row.change_id);
      });
      return h("li", {}, link);
    })
  );
  $("queue-empty").hidden = rows.length > 0;
  document.querySelector(".frame-head").hidden = rows.length === 0;

  const high = rows.filter((row) => row.risk === "high").length;
  const oldest = rows.reduce((most, row) => Math.max(most, row.waiting_seconds), 0);
  $("queue-summary").textContent = rows.length
    ? [
        plural(rows.length, "change", "changes"),
        high ? n(high) + " high risk" : null,
        "oldest waiting " + duration(oldest),
      ]
        .filter(Boolean)
        .join(" · ")
    : "";
}

// --- the charts ---

const RANGE_WORDS = { "24h": "last 24 hours", "7d": "last 7 days", "30d": "last 30 days" };

function bucketNames(data) {
  const hourly = data.bucket_seconds < 86400;
  const day = { weekday: "short", day: "numeric", month: "short" };
  const labels = data.buckets.map((start) => {
    const date = new Date(start * 1000);
    if (!hourly) return date.toLocaleDateString([], day);
    const end = new Date((start + data.bucket_seconds) * 1000);
    const time = { hour: "2-digit", minute: "2-digit" };
    return (
      date.toLocaleDateString([], { day: "numeric", month: "short" }) +
      ", " +
      date.toLocaleTimeString([], time) +
      "–" +
      end.toLocaleTimeString([], time)
    );
  });
  const last = data.buckets.length - 1;
  const ticks = data.buckets.map((start, i) => {
    const date = new Date(start * 1000);
    if (hourly) {
      return date.getHours() % 6 === 0 ? date.toLocaleTimeString([], { hour: "numeric" }) : "";
    }
    if (data.buckets.length <= 7) {
      return date.toLocaleDateString([], { weekday: "short" }) + " " + date.getDate();
    }
    return (last - i) % 7 === 0 ? date.toLocaleDateString([], { day: "numeric", month: "short" }) : "";
  });
  return { labels, ticks, unit: hourly ? "hour" : "day" };
}

let charts = [];
let shownSignature = "";

const sumOf = (values) => values.reduce((a, b) => a + b, 0);

function activity(data) {
  // A refresh with the same numbers changes nothing, so a reader keeps an open table and
  // the day they were reading.
  const signature = JSON.stringify([data.range, data.buckets, data.calls, data.approvals]);
  if (signature === shownSignature) return;
  shownSignature = signature;
  const open = new Set(
    [...document.querySelectorAll(".chart details[open]")].map((d) => d.closest(".chart").id)
  );
  const focused = document.activeElement && document.activeElement.closest(".chart");
  const focusedId = focused ? focused.id : "";

  for (const chart of charts) chart.dispose();
  hideTooltip();
  const { labels, ticks, unit } = bucketNames(data);
  const span = RANGE_WORDS[data.range] || data.range;
  const per = unit === "hour" ? "per hour" : "per day";

  const calls = data.calls;
  const allCalls = labels.map((_, i) =>
    ["completed", "denied", "refused", "error"].reduce((s, key) => s + calls[key][i], 0)
  );
  const total = sumOf(allCalls);
  const failed = sumOf(calls.denied) + sumOf(calls.refused) + sumOf(calls.error);

  const approvals = data.approvals;
  const approved = sumOf(approvals.approved);
  const refusedApprovals = sumOf(approvals.refused);
  const anyApprovals = approved + sumOf(approvals.recorded) + refusedApprovals;

  charts = [
    stackedColumns({
      id: "calls",
      title: total ? plural(total, "tool call", "tool calls") : "No tool calls",
      sub: "All tool calls " + per + ", " + span,
      noun: "tool calls",
      empty: "No tool calls in the " + span + ".",
      unit,
      labels,
      ticks,
      values: { all: allCalls },
      series: [{ key: "all", label: "Tool calls", slot: "quiet" }],
    }),
    stackedColumns({
      id: "failed",
      title: !total
        ? "Nothing to report"
        : failed
          ? plural(failed, "call", "calls") + " did not complete"
          : "Every call completed",
      sub: "Calls that did not complete " + per + ", " + span,
      help:
        "Denied: not allowed by the user's scope, a rate limit or the server's mode. " +
        "Refused: a check failed, such as a ticket that changed after its preview. " +
        "Error: the call failed; the server log has the cause.",
      noun: "calls that did not complete",
      empty: total ? "Every tool call in the " + span + " completed." : "No tool calls in the " + span + ".",
      unit,
      labels,
      ticks,
      values: calls,
      series: [
        { key: "denied", label: "Denied", slot: "denied", icon: "stop" },
        { key: "refused", label: "Refused", slot: "refused", icon: "alert" },
        { key: "error", label: "Error", slot: "error", icon: "error" },
      ],
    }),
    stackedColumns({
      id: "approvals",
      title: !anyApprovals
        ? "No approvals"
        : plural(approved, "change approved", "changes approved") +
          (refusedApprovals ? ", " + plural(refusedApprovals, "approval refused", "approvals refused") : ""),
      sub: "Operator approvals " + per + ", " + span,
      help:
        "Completed: the approval that finished a change and issued its token. " +
        "More needed: one of several approvals a high-risk change needs. " +
        "Refused: not recorded, for example the person who asked tried to approve.",
      noun: "approvals",
      empty: "No approvals in the " + span + ".",
      unit,
      labels,
      ticks,
      values: approvals,
      series: [
        { key: "approved", label: "Completed", slot: "done", icon: "check" },
        { key: "recorded", label: "More needed", slot: "partial", icon: "ring" },
        { key: "refused", label: "Refused", slot: "refused", icon: "alert" },
      ],
    }),
  ];
  $("charts").replaceChildren(...charts.map((chart) => chart.figure));
  charts.forEach((chart) => {
    chart.draw();
    if (open.has(chart.figure.id)) chart.figure.querySelector("details").open = true;
    if (focusedId === chart.figure.id) chart.focus();
  });
}

// --- rate limits: a meter list ---

function meter(name, calls, limit, all) {
  const share = limit ? calls / limit : 0;
  const state = !limit ? "" : share >= 1 ? " full" : share >= 0.8 ? " near" : "";
  const fill = h("span", { class: "meter-fill" });
  fill.style.width = Math.min(100, share * 100) + "%";
  const words = !limit ? "no limit" : share >= 1 ? "at the limit" : share >= 0.8 ? "near the limit" : "";
  return h(
    "li",
    {
      class: "meter" + state,
      role: "meter",
      "aria-label": name,
      "aria-valuemin": "0",
      "aria-valuemax": String(limit || calls || 1),
      "aria-valuenow": String(calls),
      "aria-valuetext": `${n(calls)} of ${limit ? n(limit) : "no limit"} calls this minute${words && limit ? ", " + words : ""}`,
    },
    h("span", { class: "meter-name" + (all ? " all" : ""), text: name }),
    h("span", { class: "meter-track", "aria-hidden": "true" }, fill),
    h(
      "span",
      { class: "meter-value" },
      state ? icon("alert") : null,
      limit ? n(calls) + " of " + n(limit) : n(calls) + " (no limit)"
    )
  );
}

function limits(data) {
  const l = data.limits;
  const rows = [meter("All users together", l.all_users_calls, l.all_users, true)];
  for (const user of l.users) rows.push(meter(user.user, user.calls, l.per_user, false));
  $("meters").replaceChildren(...rows);

  const near = l.users.filter((user) => l.per_user && user.calls / l.per_user >= 0.8).length;
  const started = data.generated_at - (l.window_seconds - l.window_resets_in_seconds);
  $("limits-summary").textContent =
    (l.users.length
      ? plural(l.users.length, "user", "users") + " active" + (near ? ", " + n(near) + " near the limit" : "")
      : "No one has called a tool") +
    " · minute from " +
    clock(started);

  $("holds").replaceChildren(
    ...l.holds.map((hold) => {
      const who =
        hold.account === "shared"
          ? "the shared ServiceNow account"
          : hold.account.replace(/^user:/, "") + "'s ServiceNow account";
      return h(
        "li",
        {},
        icon("clock"),
        `ServiceNow asked the server to slow down. Calls through ${who} wait ${duration(hold.seconds_left)} more.`
      );
    })
  );
}

// --- review health: one dot strip per operator ---

// Where a decision sits on the strip: its time over the skim time, on a log scale from
// 8 times quicker (0) to 8 times longer (1). Skim time is the middle.
export function stripPosition(seconds, reading) {
  const ratio = Math.min(8, Math.max(1 / 8, seconds / Math.max(reading, 0.001)));
  return (Math.log2(ratio) + 3) / 6;
}

function strip(decisions) {
  const svg = s("svg", { class: "strip", "aria-hidden": "true", focusable: "false" });
  svg.append(s("rect", { class: "strip-quick", x: "0", y: "0", width: "50%", height: "100%" }));
  svg.append(s("line", { class: "strip-skim", x1: "50%", x2: "50%", y1: "0", y2: "100%" }));
  decisions.forEach(([seconds, reading], i) => {
    const quick = seconds < reading;
    svg.append(
      s("circle", {
        class: quick ? "dot-quick" : "dot-read",
        // Kept a dot's width inside each end, so one at the edge is drawn whole.
        cx: (Math.min(0.985, Math.max(0.015, stripPosition(seconds, reading))) * 100).toFixed(2) + "%",
        cy: String(8 + ((i * 7) % 13)), // spread out, so equal times stay visible
        r: "3.5",
      })
    );
  });
  return svg;
}

function reviewRow(row) {
  const timed = row.decisions.length;
  const share = row.shown ? Math.round((row.approved / row.shown) * 100) + "%" : "–";
  const lines = [
    `Approved ${n(row.approved)} of ${n(row.shown)} shown (${share})`,
    timed
      ? `${n(row.quick)} of ${n(timed)} quicker than skimming · median ${duration(row.median_seconds)}, skim ${duration(row.median_reading)}`
      : "No timed approvals",
  ];
  if (row.untimed) lines.push(`${n(row.untimed)} from Slack or push, not timed`);
  return h(
    "li",
    { class: "review" + (row.flagged ? " flagged" : "") },
    h(
      "span",
      { class: "review-name" },
      h("span", { class: "review-who", text: row.operator }),
      row.flagged ? h("span", { class: "review-flag" }, icon("alert"), "Possible rubber-stamping") : null
    ),
    strip(row.decisions),
    h("span", { class: "review-value" }, ...lines.map((text) => h("span", { text })))
  );
}

function reviews(data) {
  const r = data.reviews;
  if (!r) return;
  const flagged = r.operators.filter((row) => row.flagged).length;
  $("reviews-summary").textContent = r.operators.length
    ? plural(r.operators.length, "operator", "operators") +
      " · " +
      (flagged ? n(flagged) + " flagged" : "none flagged") +
      " · last " +
      plural(r.window_days, "day", "days")
    : "Last " + plural(r.window_days, "day", "days");
  $("reviews-help").textContent =
    "Each dot is one approval, placed by how long it took against the time the change takes " +
    `to skim (${r.skim_words_per_second} words a second, at least ${r.min_reading_seconds} seconds). ` +
    "Dots left of the line came faster than the change could be skimmed. An operator is " +
    `flagged after at least ${r.rule.min_timed} timed approvals when they approved ` +
    `${Math.round(r.rule.approve_share * 100)}% or more of the changes shown to them and ` +
    `${Math.round(r.rule.quick_share * 100)}% or more came that quickly. ` +
    "Approvals from Slack or a push cannot be timed. A flag is a reason to talk, not a block.";
  const empty = r.operators.length === 0;
  $("reviews-empty").hidden = !empty;
  $("reviews-empty").textContent = empty ? `No one approved a change in the last ${plural(r.window_days, "day", "days")}.` : "";
  document.querySelector(".strip-axis").hidden = empty;
  $("reviews").replaceChildren(...r.operators.map(reviewRow));
}

export function renderOverview(data, openChange) {
  instrument(data);
  queue(data, openChange);
  activity(data);
  reviews(data);
  limits(data);
}
