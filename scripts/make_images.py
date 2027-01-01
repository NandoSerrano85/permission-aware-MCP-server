"""Render the demo output as an image for the README.

A development aid: needs Playwright and a Chrome binary. The image is a rendering of
the story in real `ticket-mcp demo` output, without its audit log.
Usage: python scripts/make_images.py
"""

from __future__ import annotations

import html
import os
import subprocess
import tempfile
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent

PAGE = """<!doctype html><meta charset="utf-8"><style>
body {{ margin: 0; background: #ffffff; font: 13px/1.5 ui-monospace, Menlo, Consolas, monospace; }}
.frame {{ margin: 20px; border: 1px solid #d0d4da; border-radius: 8px; overflow: hidden;
          width: 1180px; }}
.bar {{ background: #f1f3f5; color: #5f6368; padding: 8px 14px; font: 12px system-ui, sans-serif;
        border-bottom: 1px solid #d0d4da; }}
pre {{ margin: 0; padding: 14px 16px; color: #191919; white-space: pre-wrap; }}
.no {{ color: #9a2a00; font-weight: 600; }} .yes {{ color: #1c6b3a; font-weight: 600; }}
</style><div class="frame">
<div class="bar">ticket-mcp demo &nbsp;·&nbsp; SYNTHETIC tickets, scripted agent, no model</div>
<pre>{body}</pre></div>"""


def demo_output() -> str:
    with tempfile.TemporaryDirectory() as scratch:
        state = str(Path(scratch) / "demo.sqlite")
        command = ["go", "run", "./cmd/ticket-mcp", "demo", "--state", state]
        done = subprocess.run(command, check=True, capture_output=True, text=True)  # noqa: S603
        return done.stdout


def main() -> None:
    os.chdir(ROOT)
    story = demo_output().split("\nAudit log\n")[0].strip()
    lines = []
    for line in story.splitlines():
        escaped = html.escape(line)
        if line.startswith("REFUSED"):
            escaped = '<span class="no">REFUSED</span>' + escaped[len("REFUSED") :]
        elif line.startswith("ok "):
            escaped = '<span class="yes">ok</span>' + escaped[2:]
        lines.append(escaped)
    out = ROOT / "docs/images/demo.png"
    out.parent.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome")
        page = browser.new_page(viewport={"width": 1220, "height": 400}, device_scale_factor=2)
        page.set_content(PAGE.format(body="\n".join(lines)))
        page.locator(".frame").screenshot(path=str(out))
        browser.close()
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
