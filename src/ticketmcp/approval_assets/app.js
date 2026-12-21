// The approval page. It signs the operator in (authorization code with PKCE), then
// shows one pending change and records the operator's approval of exactly that change.
//
// Everything the server sends is put on the page with textContent, never as HTML. The
// access token lives in this script's memory only; sessionStorage holds the PKCE
// verifier, the state and the change id across the sign-in redirect, and nothing else.
"use strict";

const API = "/approve/api/changes/";
const KEEP = "ticketmcp.approval.";
let accessToken = null;
let shownFingerprint = null;

const $ = (id) => document.getElementById(id);

function say(text) {
  $("message").textContent = text || "";
}

function show(id, visible) {
  $(id).hidden = !visible;
}

function base64url(bytes) {
  let text = "";
  for (const byte of new Uint8Array(bytes)) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomString() {
  return base64url(crypto.getRandomValues(new Uint8Array(32)));
}

async function settings() {
  const response = await fetch("/approve/config.json", { cache: "no-store" });
  if (!response.ok) throw new Error("the approval page is not configured");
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
  throw new Error("could not reach the sign-in service");
}

function pageUrl() {
  return window.location.origin + "/approve";
}

async function signIn(config, changeId) {
  const metadata = await discover(config.issuer);
  const verifier = randomString();
  const state = randomString();
  const challenge = base64url(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))
  );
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

async function finishSignIn(config, params) {
  const expected = sessionStorage.getItem(KEEP + "state");
  const verifier = sessionStorage.getItem(KEEP + "verifier");
  const changeId = sessionStorage.getItem(KEEP + "change") || "";
  sessionStorage.removeItem(KEEP + "state");
  sessionStorage.removeItem(KEEP + "verifier");
  sessionStorage.removeItem(KEEP + "change");
  // The code and state leave the address bar and the history at once.
  window.history.replaceState(null, "", "/approve");
  if (!expected || params.get("state") !== expected || !verifier) {
    throw new Error("the sign-in did not come from this page; sign in again");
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
  if (!response.ok) throw new Error("the sign-in service refused the sign-in");
  const tokens = await response.json();
  if (!tokens.access_token) throw new Error("the sign-in service sent no access token");
  accessToken = tokens.access_token;
  return changeId;
}

async function api(changeId, options) {
  const response = await fetch(API + encodeURIComponent(changeId), {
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
    show("change", false);
    show("lookup", false);
    show("signin", true);
  }
  if (!response.ok) throw new Error(body.error || "the server answered " + response.status);
  return body;
}

function minutes(seconds) {
  const whole = Math.floor(seconds / 60);
  return whole + " min " + (seconds % 60) + " s";
}

async function lookUp(changeId) {
  say("");
  show("result", false);
  shownFingerprint = null;
  const change = await api(changeId, { method: "GET" });
  $("who").textContent = "Signed in as " + change.you + ".";
  $("status").textContent = change.status;
  $("risk").textContent =
    change.risk + (change.approvals_needed > 1 ? " — needs " + change.approvals_needed + " different operators" : "");
  $("risk").className = change.risk === "high" ? "high" : "";
  $("approved-by").textContent = change.approved_by.length ? change.approved_by.join(", ") : "nobody yet";
  $("expires").textContent = minutes(change.expires_in_seconds);
  $("screen").textContent = change.screen;
  shownFingerprint = change.fingerprint;
  const open = change.status === "awaiting approval" && !change.approved_by.includes(change.you);
  $("approve-button").disabled = !open;
  show("change", true);
}

async function approve(changeId) {
  if (!shownFingerprint) return;
  $("approve-button").disabled = true;
  const result = await api(changeId, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ fingerprint: shownFingerprint }),
  });
  show("change", false);
  show("result", true);
  if (result.token) {
    $("result-text").textContent =
      "Approved by " + result.approved_by.join(" and ") + ". This is the one-time token. It is shown only here.";
    $("token").textContent = result.token;
    $("token-hint").textContent =
      "Give it to the person who asked for the change. It works once, for this change only, for " +
      result.token_minutes + " minutes.";
    show("token-box", true);
  } else {
    const left = result.approvals_needed - result.approved_by.length;
    $("result-text").textContent =
      "Your approval is recorded (" + result.approved_by.length + " of " + result.approvals_needed + "). " +
      left + " more operator(s) must approve it. The last of them is given the token. Nothing has been written.";
    show("token-box", false);
  }
}

async function main() {
  let config;
  try {
    config = await settings();
  } catch (error) {
    say(error.message);
    return;
  }
  const params = new URLSearchParams(window.location.search);
  let changeId = params.get("change") || "";
  $("signin-button").addEventListener("click", () => {
    signIn(config, $("change-id").value.trim() || changeId).catch((error) => say(error.message));
  });
  $("lookup-button").addEventListener("click", () => {
    changeId = $("change-id").value.trim();
    if (changeId) lookUp(changeId).catch((error) => say(error.message));
  });
  $("approve-button").addEventListener("click", () => {
    approve(changeId).catch((error) => say(error.message));
  });
  $("copy-button").addEventListener("click", () => {
    navigator.clipboard.writeText($("token").textContent).then(
      () => say("Copied."),
      () => say("Select the token and copy it.")
    );
  });
  if (params.get("error")) {
    window.history.replaceState(null, "", "/approve");
    say("The sign-in was not completed.");
  }
  if (params.get("code")) {
    try {
      changeId = await finishSignIn(config, params);
    } catch (error) {
      say(error.message);
      show("signin", true);
      return;
    }
    show("lookup", true);
    $("change-id").value = changeId;
    if (changeId) lookUp(changeId).catch((error) => say(error.message));
    return;
  }
  if (changeId) $("change-id").value = changeId;
  show("signin", true);
}

main();
