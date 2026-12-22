# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Operators of a ticket-mcp server: people trusted to approve changes that AI agents
propose to support tickets.

- **Occasional approvers** open the console from a link in Slack, chat or a terminal, a
  few times a week, often on a phone, to approve one change and hand its one-time token
  back. They have forgotten how it works since last time.
- **Leads and on-call operators** keep the dashboard open on a desktop during a shift,
  watch the queue of waiting changes, and look for refusals, errors and users near
  their rate limits.

Both kinds use the same console.

## Product Purpose

ticket-mcp is an MCP server that lets AI agents read and update support tickets in
ServiceNow, with nothing written until a human operator approves exactly the change
shown. The console is where operators approve changes and see what the server and its
agents have been doing. Success is an operator who reads the change before approving it,
and who can tell at a glance whether anything needs attention.

## Positioning

The approval binds to the exact change: the operator sees the stored change as it will
be written, not the agent's description of it, and if it changes afterwards the approval
is refused. The one-time token is shown only to the operator whose approval completes the
change. High-risk changes need several different operators, never the person who asked.

## Operating Context

- Approvals also happen in a terminal (`ticket-mcp approve`) and in Slack; the console
  must agree with both in wording and in what it shows.
- Operators sign in with the organization's identity provider (OAuth with PKCE); the
  console keeps the access token in memory only and sets no cookie.
- The audit log is the record of who did what; the console shows counts drawn from it.

## Capabilities and Constraints

- Served by the Python server itself as static HTML, CSS and vanilla JavaScript: no build
  step, no framework, no third-party scripts, fonts or CDNs.
- Content Security Policy: `default-src 'none'; script-src 'self'; style-src 'self'`;
  no inline scripts or styles. Charts are hand-written SVG.
- Everything the server sends is put on the page as text, never as HTML.
- Terminology: a *change* (proposed by an agent), its *risk* (low, normal, high),
  *approvals needed*, the *one-time token*, *operator*, *requester*, *tool call*
  outcomes (completed, denied, refused, error), the *rate limit* per user and for all
  users together.
- Light and dark mode follow the operating system.

## Brand Commitments

The owner will supply a brand (name, logo, colors or typeface). Until then the console
uses neutral placeholders defined in one place so the brand can be swapped in without
touching the components. Do not invent a logo or brand name.

## Evidence on Hand

- Research on what users and practitioners agree makes such a console readable
  ("Minimal operator dashboard design"), kept with the owner's notes outside this
  repository; its decisions are carried into `DESIGN.md`.
- No real usage data or screenshots from deployments; examples and test data are
  synthetic and must be labelled as such wherever shown.

## Product Principles

1. **Show what will be written, exactly.** The approval screen is built from the stored
   change, never from the agent's summary.
2. **Friction in proportion to risk.** Low-risk changes stay light; high-risk ones say
   why and how many operators they need.
3. **Every number answers a question.** No panel without a reason to look at it; one
   question per chart.
4. **Explain in place.** Occasional users get the next step written beside the control,
   not a tour.
5. **Calm until something needs you.** The quiet state is quiet; attention goes to
   waiting changes, refusals, errors and limits.

## Accessibility & Inclusion

WCAG 2.2 AA. Status never by color alone; every chart has a text summary and a data
table; keyboard and touch work everywhere; motion only when the user allows it.
