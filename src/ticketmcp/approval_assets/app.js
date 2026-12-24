// The operator console. It signs the operator in (authorization code with PKCE), shows
// the dashboard, and records the operator's approval of exactly the change shown.
//
// Everything the server sends is put on the page with textContent, never as HTML. The
// access token lives in this script's memory only; sessionStorage holds the PKCE
// verifier, the state and the change id across the sign-in redirect, and nothing else.
"use strict";

import { h, icon } from "./charts.js";
import { clock, duration, miniRoute, renderOverview, riskWords } from "./dashboard.js";

// Where this script was served from: /approve, or /t/<tenant>/approve.
const PAGE = new URL(".", import.meta.url).pathname.replace(/\/$/, "");
const API = PAGE + "/api/changes/";
const OVERVIEW = PAGE + "/api/overview";
// Per page, so that tenants sharing an origin do not read each other's sign-in state.
const KEEP = "ticketmcp.approval." + PAGE + ".";
const REFRESH_MS = 30000;

let config = null;
let accessToken = null;
let you = "";
let shown = null; // the change on screen: its id and the fingerprint it was shown with
let tokenUncopied = false;
let refreshTimer = 0;
let range = "7d";

const $ = (id) => document.getElementById(id);

class SignedOut extends Error {}

// --- messages ---

function say(text) {
  $("message").textContent = text || "";
  $("message").hidden = !text;
}

function announce(text) {
  $("live").textContent = text;
}

// --- sign in ---

function base64url(bytes) {
  let text = "";
  for (const byte of new Uint8Array(bytes)) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomString() {
  return base64url(crypto.getRandomValues(new Uint8Array(32)));
}

async function settings() {
  const response = await fetch(PAGE + "/config.json", { cache: "no-store" });
  if (!response.ok) throw new Error("This console is not configured on the server.");
  return response.json();
}

async function discover(issuer) {
  const base = issuer.replace(/\/+$/, "");
  for (const path of ["/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"]) {
    try {
      const response = await fetch(base + path, { cache: "no-store" });
      if (response.ok) {
        const metadata = await response.json();
        if (metadata.authorization_endpoint && metadata.token_endpoint) return metadata;
      }
    } catch (error) {
      // Try the next well-known path.
    }
  }
  throw new Error("Could not reach the sign-in service. Try again in a moment.");
}

function pageUrl() {
  return window.location.origin + PAGE;
}

async function signIn(changeId) {
  const metadata = await discover(config.issuer);
  const verifier = randomString();
  const state = randomString();
  const challenge = base64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  sessionStorage.setItem(KEEP + "verifier", verifier);
  sessionStorage.setItem(KEEP + "state", state);
  sessionStorage.setItem(KEEP + "change", changeId || "");
  const url = new URL(metadata.authorization_endpoint);
  url.search = new URLSearchParams({
    response_type: "code",
    client_id: config.client_id,
    redirect_uri: pageUrl(),
    scope: config.scope,
    resource: config.resource,
    state: state,
    code_challenge: challenge,
    code_challenge_method: "S256",
  }).toString();
  window.location.assign(url.toString());
}

async function finishSignIn(params) {
  const expected = sessionStorage.getItem(KEEP + "state");
  const verifier = sessionStorage.getItem(KEEP + "verifier");
  const changeId = sessionStorage.getItem(KEEP + "change") || "";
  sessionStorage.removeItem(KEEP + "state");
  sessionStorage.removeItem(KEEP + "verifier");
  sessionStorage.removeItem(KEEP + "change");
  // The code and state leave the address bar and the history at once.
  window.history.replaceState(null, "", changeUrl(changeId));
  if (!expected || params.get("state") !== expected || !verifier) {
    throw new Error("That sign-in did not start on this page. Sign in again.");
  }
  const metadata = await discover(config.issuer);
  const response = await fetch(metadata.token_endpoint, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: params.get("code"),
      redirect_uri: pageUrl(),
      client_id: config.client_id,
      code_verifier: verifier,
      resource: config.resource,
    }),
  });
  if (!response.ok) throw new Error("The sign-in service refused the sign-in. Sign in again.");
  const tokens = await response.json();
  if (!tokens.access_token) throw new Error("The sign-in service sent no access token. Sign in again.");
  accessToken = tokens.access_token;
}

// --- the API ---

async function call(url, options) {
  if (!accessToken) throw new SignedOut();
  const response = await fetch(url, {
    ...options,
    cache: "no-store",
    headers: { ...(options && options.headers), authorization: "Bearer " + accessToken },
  });
  let body = {};
  try {
    body = await response.json();
  } catch (error) {
    // An empty or non-JSON answer: report the status below.
  }
  if (response.status === 401) {
    accessToken = null;
    throw new SignedOut(body.error || "Your sign-in has ended.");
  }
  if (!response.ok) {
    const error = new Error(sentence(body.error || "The server answered " + response.status + "."));
    error.status = response.status;
    throw error;
  }
  if (body.you) setYou(body.you);
  return body;
}

function sentence(text) {
  const trimmed = String(text).trim();
  if (!trimmed) return trimmed;
  const first = trimmed[0].toUpperCase() + trimmed.slice(1);
  return /[.!?]$/.test(first) ? first : first + ".";
}

function setYou(name) {
  you = name;
  $("you-name").textContent = name;
  $("you").hidden = false;
}

// --- views and addresses ---

function changeUrl(changeId) {
  return changeId ? PAGE + "?change=" + encodeURIComponent(changeId) : PAGE;
}

function showView(name) {
  for (const view of ["signin", "dashboard", "change"]) $("view-" + view).hidden = view !== name;
  if (name !== "dashboard") stopRefresh();
  $("tooltip").hidden = true;
  window.scrollTo(0, 0);
}

function navigate(url) {
  if (tokenUncopied && !window.confirm("You haven't copied the one-time token. It won't be shown again. Leave anyway?")) {
    return;
  }
  tokenUncopied = false;
  window.history.pushState(null, "", url);
  route();
}

function route() {
  say("");
  const changeId = new URLSearchParams(window.location.search).get("change") || "";
  if (!accessToken) return showSignIn(changeId);
  if (changeId) return openChange(changeId);
  return openDashboard();
}

function showSignIn(changeId, message) {
  $("you").hidden = true;
  $("signin-change").hidden = !changeId;
  $("signin-change-id").textContent = changeId;
  showView("signin");
  document.title = "Sign in · Operator console · ticket-mcp";
  if (message) say(message);
}

function failed(error) {
  if (error instanceof SignedOut) {
    const changeId = new URLSearchParams(window.location.search).get("change") || "";
    showSignIn(changeId, "Your sign-in has ended. Sign in again to continue.");
    return;
  }
  say(error.message);
}

// --- the dashboard ---

async function loadOverview(quiet) {
  const charts = $("charts");
  if (charts.childElementCount) charts.classList.add("loading");
  try {
    const tz = -new Date().getTimezoneOffset();
    const data = await call(OVERVIEW + "?range=" + encodeURIComponent(range) + "&tz=" + tz, { method: "GET" });
    renderOverview(data, (changeId) => navigate(changeUrl(changeId)));
    if (!quiet) say("");
  } finally {
    charts.classList.remove("loading");
  }
}

function stopRefresh() {
  window.clearInterval(refreshTimer);
  refreshTimer = 0;
}

function openDashboard() {
  showView("dashboard");
  document.title = "Waiting for approval · Operator console · ticket-mcp";
  loadOverview().catch(failed);
  stopRefresh();
  refreshTimer = window.setInterval(() => {
    if (document.visibilityState === "visible") loadOverview(true).catch(failed);
  }, REFRESH_MS);
}

// --- one change ---

const STATUS_WORDS = {
  "awaiting approval": "Awaiting approval",
  approved: "Approved, not yet written",
  committed: "Written to the ticket",
  rejected: "Rejected on an operator's device",
  expired: "Expired",
};

function stations(change) {
  const list = [{ name: "Proposed", sub: "for " + change.requested_by, state: "locked" }];
  const written = change.status === "committed";
  const issued = written || change.status === "approved";
  const rejected = change.status === "rejected";
  const expired = change.status === "expired" || rejected;
  for (let i = 0; i < change.approvals_needed; i += 1) {
    const who = change.approved_by[i];
    const name = change.approvals_needed > 1 ? "Approval " + (i + 1) + " of " + change.approvals_needed : "Approval";
    list.push({ name, sub: who || "waiting", state: who || issued ? "locked" : "" });
  }
  const released = change.by_push
    ? { name: "Released", sub: "to " + change.requested_by + ", by push" }
    : { name: "Token issued", sub: issued ? "to the last approver" : "after the last approval" };
  list.push({ ...released, state: issued ? "locked" : "" });
  const awaited = change.by_push ? "when " + change.requested_by + " has it written" : "when the token is used";
  list.push({ name: "Written", sub: written ? "to " + change.ticket : awaited, state: written ? "locked" : "" });
  const next = list.findIndex((station) => station.state !== "locked");
  if (next >= 0) {
    if (expired) {
      list[next].state = "halted";
      list[next].sub = rejected ? "rejected" : "expired";
    } else {
      list[next].state = "next";
      if (list[next].sub === "waiting") list[next].sub = "waiting for an operator";
    }
  }
  return list;
}

function renderRoute(change) {
  const list = stations(change);
  const route = $("route");
  // Reuse the stations when the route has the same length, so a newly locked segment
  // lights up instead of appearing.
  const reuse = route.children.length === list.length;
  if (!reuse) route.replaceChildren(...list.map(() => h("li", {}, h("span", { class: "station" }), h("span", { class: "route-name" }), h("span", { class: "route-sub" }))));
  list.forEach((station, i) => {
    const item = route.children[i];
    item.className = station.state;
    const dot = item.querySelector(".station");
    dot.replaceChildren(station.state === "locked" ? icon("check") : station.state === "halted" ? icon("stop") : "");
    item.querySelector(".route-name").textContent = station.name;
    item.querySelector(".route-sub").textContent = station.sub;
    item.setAttribute(
      "aria-label",
      station.name + ": " + (station.state === "locked" ? "done, " : station.state === "next" ? "next, " : "") + station.sub
    );
  });
}

function renderChange(change) {
  document.title = "Change to " + change.ticket + " · Operator console · ticket-mcp";
  $("change-title").textContent = "Change to " + change.ticket;
  $("change-id-text").textContent = change.change_id;
  renderRoute(change);

  const several = change.approvals_needed > 1;
  const line = $("risk-line");
  line.className = "risk-line risk-" + change.risk;
  line.replaceChildren(
    icon(change.risk === "high" ? "alert" : change.risk === "low" ? "dot" : "ring"),
    h(
      "span",
      {},
      riskWords(change.risk) +
        ". " +
        (several
          ? `It needs ${change.approvals_needed} different operators, and not ${change.requested_by}, who asked for it.`
          : "One operator's approval completes it.")
    )
  );

  $("f-requested").textContent = change.requested_by;
  $("f-status").textContent = STATUS_WORDS[change.status] || change.status;
  $("f-approved").textContent = change.approved_by.length ? change.approved_by.join(", ") : "Nobody yet";
  const expiresAt = Date.now() / 1000 + change.expires_in_seconds;
  $("f-expires").textContent =
    change.status === "expired" ? "Expired" : `At ${clock(expiresAt)}, in ${duration(change.expires_in_seconds)}`;
  $("screen").replaceChildren(
    ...change.screen.split("\n").map((line) => h("span", { class: "line", text: line || " " }))
  );

  const open = change.status === "awaiting approval";
  const yours = change.approved_by.includes(you);
  const asked = change.requested_by === you && (several || change.risk === "high");
  const button = $("approve-button");
  button.hidden = !open;
  button.disabled = !open || yours || asked;
  const left = change.approvals_needed - change.approved_by.length;
  let help;
  if (!open) {
    help =
      change.status === "expired"
        ? "This change expired before enough operators approved it. Nothing was written. The agent can propose it again."
        : change.status === "committed"
          ? "This change has been written to the ticket. There is nothing left to approve."
          : change.status === "rejected"
            ? "An operator rejected this change on their device. Nothing was written."
            : change.by_push
              ? "Approved by push. It is written when the person who asked has their agent commit it; no token is needed."
              : "Enough operators approved this change. It is written when the person who asked uses the one-time token.";
  } else if (yours) {
    help = `You approved this change. ${left} more operator${left === 1 ? "" : "s"} must approve it.`;
  } else if (asked) {
    help = "You asked for this change, so other operators must approve it.";
  } else {
    help =
      "Your approval binds to exactly the text above. If the change is altered afterwards, the approval is refused. " +
      `To decline, do nothing: it expires at ${clock(expiresAt)}.`;
  }
  $("decide-help").textContent = help;
}

async function openChange(changeId) {
  showView("change");
  $("approve-error").hidden = true;
  $("recorded").hidden = true;
  $("token-panel").hidden = true;
  $("copy-note").hidden = true;
  $("decide").hidden = false;
  $("route").replaceChildren();
  $("change-title").textContent = "Loading the change…";
  $("change-id-text").textContent = changeId;
  $("screen").textContent = "";
  shown = null;
  try {
    const change = await call(API + encodeURIComponent(changeId), { method: "GET" });
    shown = { id: change.change_id, fingerprint: change.fingerprint };
    renderChange(change);
  } catch (error) {
    if (error.status === 404) {
      $("change-title").textContent = "No change with this id";
      say("There is no pending change " + changeId + ". Check the id, or go back to the queue.");
      return;
    }
    failed(error);
  }
}

async function approve() {
  if (!shown) return;
  const button = $("approve-button");
  button.disabled = true;
  $("approve-error").hidden = true;
  let result;
  try {
    result = await call(API + encodeURIComponent(shown.id), {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ fingerprint: shown.fingerprint }),
    });
  } catch (error) {
    if (error instanceof SignedOut) return failed(error);
    $("approve-error").textContent = error.message;
    $("approve-error").hidden = false;
    button.disabled = false;
    return;
  }
  const count = result.approved_by.length;
  if (result.token) {
    $("decide").hidden = true;
    $("token").textContent = result.token;
    const until = clock(Date.now() / 1000 + result.token_minutes * 60);
    $("token-text").textContent =
      `Approved by ${result.approved_by.join(" and ")}. Give this token to the person who asked for the change. ` +
      `It works once, for this change only, until ${until} (${result.token_minutes} minutes).`;
    $("token-panel").hidden = false;
    tokenUncopied = true;
    announce("Change approved. The one-time token is below.");
    $("copy-button").focus();
  } else {
    const left = result.approvals_needed - count;
    $("recorded").replaceChildren(
      icon("check"),
      h(
        "span",
        {},
        `Your approval is recorded, ${count} of ${result.approvals_needed}. ` +
          `${left} more operator${left === 1 ? "" : "s"} must approve it; the last one gets the token. Nothing has been written yet.`
      )
    );
    $("recorded").hidden = false;
    announce("Approval recorded.");
  }
  // Show the route with this approval locked in.
  try {
    renderChange(await call(API + encodeURIComponent(shown.id), { method: "GET" }));
    if (result.token) $("decide").hidden = true;
  } catch (error) {
    // The approval is recorded; a failed refresh only leaves the old route on screen.
  }
}

async function copyToken() {
  const label = $("copy-label");
  try {
    await navigator.clipboard.writeText($("token").textContent);
    tokenUncopied = false;
    $("copy-note").hidden = true;
    label.textContent = "Copied";
    announce("Token copied.");
    window.setTimeout(() => {
      label.textContent = "Copy one-time token";
    }, 2000);
  } catch (error) {
    const selection = window.getSelection();
    const range = document.createRange();
    range.selectNodeContents($("token"));
    selection.removeAllRanges();
    selection.addRange(range);
    $("copy-note").textContent = "This browser blocked copying. The token is selected: press Ctrl+C, or ⌘C on a Mac.";
    $("copy-note").hidden = false;
  }
}

// --- start ---

async function main() {
  try {
    config = await settings();
  } catch (error) {
    say(error.message);
    return;
  }

  $("signin-button").addEventListener("click", () => {
    const changeId = new URLSearchParams(window.location.search).get("change") || "";
    signIn(changeId).catch((error) => say(error.message));
  });
  $("signout-button").addEventListener("click", () => {
    if (tokenUncopied && !window.confirm("You haven't copied the one-time token. Sign out anyway?")) return;
    tokenUncopied = false;
    accessToken = null;
    window.history.replaceState(null, "", PAGE);
    showSignIn("", "You are signed out of this console.");
  });
  for (const link of [$("brand"), $("back-link")]) {
    link.addEventListener("click", (event) => {
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button) return;
      event.preventDefault();
      if (accessToken) navigate(PAGE);
    });
  }
  $("open-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const changeId = $("change-id").value.trim();
    const error = $("change-id-error");
    if (!/^chg_[A-Za-z0-9_-]{1,60}$/.test(changeId)) {
      error.textContent = "A change id starts with chg_, as in the link or the agent's message.";
      error.hidden = false;
      $("change-id").setAttribute("aria-invalid", "true");
      return;
    }
    error.hidden = true;
    $("change-id").removeAttribute("aria-invalid");
    navigate(changeUrl(changeId));
  });
  $("range").addEventListener("change", (event) => {
    range = event.target.value;
    loadOverview().catch(failed);
  });
  $("approve-button").addEventListener("click", () => approve().catch(failed));
  $("copy-button").addEventListener("click", copyToken);
  window.addEventListener("popstate", () => {
    tokenUncopied = false;
    route();
  });
  window.addEventListener("beforeunload", (event) => {
    if (tokenUncopied) event.preventDefault();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") document.getElementById("tooltip").hidden = true;
  });

  const params = new URLSearchParams(window.location.search);
  if (params.get("error")) {
    window.history.replaceState(null, "", PAGE);
    showSignIn("", "The sign-in was not completed. Sign in again.");
    return;
  }
  if (params.get("code")) {
    try {
      await finishSignIn(params);
    } catch (error) {
      showSignIn(new URLSearchParams(window.location.search).get("change") || "", error.message);
      return;
    }
  }
  route();
}

main();
