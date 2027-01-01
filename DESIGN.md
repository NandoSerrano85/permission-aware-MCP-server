---
name: ticket-mcp operator console
description: Approve agent-proposed ticket changes and watch the server, drawn as a signal box interlocking diagram.
colors:
  ground: "#f6f6f4"
  raised: "#ffffff"
  ink: "#1b1d1f"
  ink-2: "#565a5f"
  rule: "#dcdcd7"
  rule-strong: "#b4b5af"
  hover: "#ecece8"
  clear: "#1f6f5c"
  clear-ink: "#ffffff"
  caution: "#8a5a00"
  caution-mark: "#b07d0a"
  danger: "#b3261e"
  c-quiet: "#7d7f7a"
  c-done: "#0b7d57"
  c-denied: "#b07d0a"
  c-refused: "#7b4fc9"
  c-error: "#b3261e"
typography:
  display: { fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Helvetica Neue, Arial, sans-serif", fontSize: "2rem", fontWeight: 650, lineHeight: 1.2, letterSpacing: "-0.025em" }
  headline: { fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Helvetica Neue, Arial, sans-serif", fontSize: "1.85rem", fontWeight: 650, lineHeight: 1.2, letterSpacing: "-0.02em" }
  headline-sm: { fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Helvetica Neue, Arial, sans-serif", fontSize: "1.35rem", fontWeight: 650, lineHeight: 1.2, letterSpacing: "-0.015em" }
  title: { fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Helvetica Neue, Arial, sans-serif", fontSize: "1.15rem", fontWeight: 650, lineHeight: 1.3, letterSpacing: "-0.015em" }
  subtitle: { fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Helvetica Neue, Arial, sans-serif", fontSize: "1rem", fontWeight: 600, lineHeight: 1.35, letterSpacing: "-0.015em" }
  body: { fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Helvetica Neue, Arial, sans-serif", fontSize: "15px", fontWeight: 400, lineHeight: 1.5, fontFeature: "lnum" }
  label: { fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Helvetica Neue, Arial, sans-serif", fontSize: "0.85rem", fontWeight: 400, lineHeight: 1.5 }
  mono: { fontFamily: "ui-monospace, SF Mono, SFMono-Regular, Menlo, Consolas, Liberation Mono, monospace", fontSize: "0.95rem", fontWeight: 400 }
  mono-screen: { fontFamily: "ui-monospace, SF Mono, SFMono-Regular, Menlo, Consolas, Liberation Mono, monospace", fontSize: "0.88rem", fontWeight: 400, lineHeight: 1.65 }
  axis: { fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Helvetica Neue, Arial, sans-serif", fontSize: "11px", fontWeight: 400, fontFeature: "tnum, lnum" }
rounded:
  xs: "2px"
  lever: "3px"
  sm: "4px"
  md: "6px"
  full: "50%"
spacing:
  2xs: "4px"
  xs: "8px"
  sm: "12px"
  md: "16px"
  lg: "24px"
  xl: "32px"
  2xl: "40px"
  3xl: "64px"
components:
  button-primary: { backgroundColor: "{colors.clear}", textColor: "{colors.clear-ink}", rounded: "{rounded.md}", padding: "0 20px", height: "44px" }
  button-primary-hover: { backgroundColor: "color-mix(in oklab, #1f6f5c 86%, #1b1d1f)" }
  button-secondary: { backgroundColor: "{colors.raised}", textColor: "{colors.ink}", rounded: "{rounded.md}", padding: "0 20px", height: "44px" }
  button-disabled: { backgroundColor: "{colors.hover}", textColor: "{colors.ink-2}" }
  input-field: { backgroundColor: "{colors.raised}", textColor: "{colors.ink}", typography: "{typography.mono}", rounded: "{rounded.md}", padding: "0 12px", height: "44px" }
  range-option-selected: { backgroundColor: "{colors.ink}", textColor: "{colors.ground}", rounded: "{rounded.sm}", padding: "6px 14px", height: "36px" }
  lever: { textColor: "{colors.ink}", rounded: "{rounded.lever}", size: "32px" }
  lever-high: { textColor: "{colors.danger}" }
  plate-hover: { backgroundColor: "{colors.hover}" }
  station: { backgroundColor: "{colors.ground}", rounded: "{rounded.full}", size: "18px" }
  station-locked: { backgroundColor: "{colors.clear}", textColor: "{colors.clear-ink}" }
  screen: { backgroundColor: "{colors.raised}", textColor: "{colors.ink}", typography: "{typography.mono-screen}", rounded: "{rounded.md}", padding: "20px 24px" }
  token-value: { backgroundColor: "{colors.raised}", rounded: "{rounded.md}", padding: "8px 14px", height: "44px" }
  tooltip: { backgroundColor: "{colors.raised}", textColor: "{colors.ink}", rounded: "{rounded.md}", padding: "10px 12px", width: "160px" }
  meter-track: { backgroundColor: "{colors.hover}", rounded: "{rounded.xs}", height: "12px" }
---

# Design System: ticket-mcp operator console

## Overview

**Creative North Star: "Signal box interlocking"**

The console is a signal box. A route cannot clear until it is locked, and a change cannot be written until its approvals lock onto exactly what was shown. Every surface is drawn as part of that diagram: a block-instrument strip states the server at a glance, waiting changes sit in a lever frame of numbered plates, and one change's approvals run as a route whose stations light as each approval locks.

The world is calm, ruled and dense. A warm-neutral ground carries near-black ink; hairlines separate rows instead of boxes; hierarchy comes from size and weight in one sans. A single signal green means "locked / clear" and is the only colour for the primary action. Amber and red appear only as status, always with an icon and a word. The approval page makes the stored change, set in monospace, the dominant block, with "Approve change" directly beneath it.

The brand is a placeholder. Name, logo, colours and typeface will be supplied by the owner; every colour and both type stacks live in the token block at the top of `app.css`, which is the one place to change. Light and dark follow the operating system.

**Key Characteristics:**
- Hairline ruling, no cards, no shadows.
- One signal green, reserved for locked state and the primary action.
- Status in amber or red always carries an icon and a word.
- Tabular figures on every count; monospace only for ids and the exact text to be written.
- Hand-written SVG charts on a shared time axis, each with a sentence title and a table.

## Colors

A warm-grey instrument panel with one signal lamp: neutrals do the work, green means clear, amber and red mean attention.

### Primary
- **Signal Green** (`clear`): locked stations, lit route segments, the primary button, focus rings, the selection highlight, the text caret, and the 2px rule above the "recorded" notice and the token panel. Dark mode lifts it to #5cc2a6 with dark ink (#0b1a15) on it.

### Status
- **Caution Ink** (`caution`): awaiting text, the next station's sub-line, near-limit meter values, ServiceNow hold notices, the "shown once" token warning.
- **Caution Mark** (`caution-mark`): non-text amber: the next station's 3px ring and near-limit meter fills (3.4:1 on the ground).
- **Danger Red** (`danger`): high risk, halted stations, at-limit meters, expiring-soon times, field errors, the alert banner. Engraves the high-risk lever plate with a 2px border.

### Chart marks
Volume is quiet; colour is kept for what went wrong and for approvals that locked. The sets were validated for colour-vision deficiency on the light ground (#f6f6f4) and the dark ground (#161513).
- **Quiet Volume** (`c-quiet`): all tool calls.
- **Denied Ochre** (`c-denied`, stop icon), **Refused Violet** (`c-refused`, alert icon), **Error Red** (`c-error`, error icon): calls that did not complete.
- **Locked Green** (`c-done`, check icon): approvals that completed a change. **More needed** is the same green outlined (1.5px stroke, ground fill, ring icon). Refused approvals reuse Refused Violet.

### Neutral
- **Signal-box Ground** (`ground`): the page. Dark: #161513.
- **Raised White** (`raised`): input fields, the exact-text screen, the token value, the tooltip, secondary buttons.
- **Panel Ink** (`ink`) and **Secondary Ink** (`ink-2`, 6.5:1 on the ground): text, labels, axis text, low-risk tags.
- **Hairline** (`rule`): row separators, grid lines. **Strong Rule** (`rule-strong`): axes, unlit track, plate and field borders, station rings.
- **Hover Grey** (`hover`): plate hover, active chart band, disabled buttons, meter track.

### Named Rules
**The One Signal Rule.** Signal Green marks a locked or clear state and the one primary action on a view. It is never decoration, never a link colour, never a second button style.

**The Status Speaks Rule.** Amber and red are status only, and every use carries an icon and a word ("High", "near the limit", "expired"). Colour alone never carries meaning.

**The Quiet Volume Rule.** Counts of ordinary activity are grey. Colour in a chart means something went wrong or an approval locked.

## Typography

**Body Font:** system sans stack (`--font-sans`), provisional until the brand typeface arrives.
**Label/Mono Font:** system monospace stack (`--font-mono`).

**Character:** one plain sans throughout, ruled like a timetable; monospace is the voice of the machine: change ids, the id field and the exact text to be written.

### Hierarchy
- **Display** (650, 2rem, 1.2, -0.025em): the sign-in title only; 1.6rem under 640px.
- **Headline** (650, 1.85rem, 1.2): one change's title; 1.45rem under 640px. **Headline small** (1.35rem): the dashboard's "Waiting for approval".
- **Title** (650, 1.15rem, 1.3): section heads (Activity, Rate limits, Exactly what will be written, One-time token).
- **Subtitle** (600, 1rem, 1.35): chart titles, written as sentences ("126 calls did not complete").
- **Body** (400, 15px, 1.5; 16px under 640px): help text capped at 70ch, lede at 56ch.
- **Label** (400, 0.85rem, Secondary Ink): instrument and fact terms, column heads (0.8rem), route sub-lines.
- **Mono** (0.95rem in fields, 0.88rem/1.65 in the screen, 0.82rem for plate ids).
- **Axis** (11px, tabular): chart tick labels.

### Named Rules
**The Tabular Count Rule.** Every count, duration, lever numeral and axis label uses tabular lining figures.

**The Size-and-Weight Rule.** Hierarchy comes from size and weight alone (400, 500, 600, 650, 700). No uppercase labels, no letter-spaced kickers, no colour for emphasis.

## Layout

A single column, max 1200px, 24px side padding (16px under 640px). The dashboard runs top to bottom: block-instrument strip, lever frame, activity charts, rate-limit meters, each block 40px apart. The change view narrows to 920px; sign-in to 640px.

The lever frame is a seven-column grid (lever 44px, ticket and change, asked by, risk 120px, approvals 150px, waiting, expires) with a header row of column names. Under 860px the header hides and each plate reflows into a lever-led stack with inline cell labels. Charts sit in an auto-fit grid of columns at least 320px wide, 40px gap. Meters are a three-column grid (name, track, value) that stacks under 860px. Under 640px the route turns vertical and the primary action goes full width.

Spacing runs on 4 and 8 multiples (4, 8, 12, 16, 24, 32, 40, 64px), with 6, 10, 14 and 20px used for tight internal fits. Touch targets are 44px for buttons and fields, 36px for range options, at least 24px for text links.

## Elevation & Depth

Flat. There are no shadows anywhere; depth is conveyed by ruling and tone. The page is the ground; raised white marks only the things a reader types into or reads exactly (fields, the screen, the token value, the tooltip). The tooltip is a raised box with a strong-rule border, positioned with CSSOM writes and never placed above the plot.

### Named Rules
**The Hairline Rule.** Group with 1px rules and whitespace, never with cards. The only bordered boxes are fields, buttons, the exact-text screen, the token value, the range control and the tooltip.

## Shapes

Mostly square, gently eased. Controls, the screen, the token value and the tooltip take 6px corners; range options 4px; lever plates 3px, like engraved brass; legend keys, the meter track and the plot 2px. Stations, approval dots and the numbered sign-in steps are circles. Tracks are 2px, hairlines 1px, the high-risk plate 2px. Icons are 16px line drawings (1.6px stroke, round caps) from an inline SVG sprite.

## Components

### Buttons
- **Shape:** 6px corners, 44px tall, 20px side padding, weight 600, icon gap 8px.
- **Primary:** Signal Green fill and border, white ink. One per view: Sign in, Approve change, Copy one-time token.
- **Hover / Focus:** fill mixes 14% toward ink over 150ms; focus is a 2px Signal Green outline at 2px offset.
- **Secondary:** raised white, strong-rule border that darkens to Secondary Ink on hover ("Open").
- **Disabled:** hover-grey fill, hairline border, Secondary Ink text, not-allowed cursor.
- **Link button:** underlined ink text, no box ("Sign out").

### Inputs / Fields
- **Style:** raised white, strong-rule border, 6px corners, 44px tall, monospace text.
- **Focus:** border turns Signal Green with the focus outline drawn flush.
- **Error:** a Danger Red line beneath, weight 500, tied by `aria-describedby`.

### Navigation
A ruled top bar: wordmark text and "Operator console" left (the sub-label hides under 640px), "Signed in as" and Sign out right. The change view returns with a back link carrying a chevron icon.

### Block instrument
One line of term/value pairs (Mode, Automatic approval, Waiting, Updated), labels in Secondary Ink, values 600, ruled beneath. Mode carries an icon (check, pause, stop) and a sentence.

### Lever frame
An ordered list of plates, riskiest then oldest first. Each plate is a whole-row link with a 32px numbered lever, the ticket (600) over its mono change id, who asked, a risk tag (icon and word), a mini route of approval dots, and waiting / expiry times. High-risk levers are engraved: 2px Danger Red border and numeral. Expiring within five minutes turns the time red with a clock icon. Hover tints the row and underlines the ticket.

### Route diagram
One station per lock: Proposed, each approval, Token issued, Written. Stations are 18px rings on a 2px track; locked stations fill Signal Green with a check, and the segment between two locked stations lights left to right over 700ms. The next station gets a 3px amber ring and an amber sub-line; an expired route halts with a red stop icon. Horizontal on desktop, vertical under 640px.

### Charts
Stacked columns in hand-written SVG on a shared time axis: tool calls, calls that did not complete, approvals. Every chart has a sentence title, a sub-line naming range and unit, a legend with totals and icons, a help line defining each series, a focusable plot read with arrow keys, Home and End (tooltip shown, reading announced through a polite live region), and a "Show as a table" disclosure. Segments are separated by a 2px gap of ground; the top segment rounds to 4px. A refresh with the same numbers keeps open tables and the focused chart.

### Range control
A segmented radio group (24 hours, 7 days, 30 days) in a strong-rule frame; the selected option inverts to ink on ground.

### Meters
One bullet bar per user plus "All users together", out of the limit marked by a 2px ink tick at the track's right end. Fills are Secondary Ink, amber at 80% with an alert icon and the words "near the limit", red at the limit. Exposed as `role="meter"` with a sentence value.

### Exact-text screen and token
The stored change in a raised monospace block, wrapped lines hanging at the value column (12ch), max 60vh, scrollable and focusable. The one-time token panel opens under a 2px Signal Green rule, with a Signal Green-bordered value, a primary Copy button and an amber "shown once" warning.

## Do's and Don'ts

### Do:
- **Do** change brand colours and type stacks only in the token block at the top of `app.css`; dark values live in its `prefers-color-scheme: dark` block.
- **Do** give every chart a sentence title, a help line, a keyboard-operable tooltip announced to screen readers, and a "Show as a table".
- **Do** pair every amber or red with an icon and a word, and every count with tabular figures.
- **Do** set server text with `textContent` only, and position things with CSSOM writes, never style attributes.
- **Do** keep transitions on `cubic-bezier(0.16, 1, 0.3, 1)` and let reduced motion drop them to 0ms; keep keys, meter fills and stations visible in forced colours.
- **Do** meet WCAG 2.2 AA in both light and dark.

### Don't:
- **Don't** use Signal Green for anything but locked state and the single primary action.
- **Don't** group content in cards or lift anything with shadows; rule it with hairlines.
- **Don't** colour ordinary volume; grey counts, coloured failures and locked approvals.
- **Don't** add inline styles or scripts, third-party scripts, chart libraries or CDNs; the CSP is `default-src 'none'; script-src 'self'; style-src 'self'`.
- **Don't** load a web font. A brand typeface needs self-hosted files and `font-src 'self'` added to the CSP in `internal/remote/page.go`.
- **Don't** invent a logo, brand name or typeface; the owner will supply them.
