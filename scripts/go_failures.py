"""Print what the tests that failed said, from the output of `go test -json`."""

from __future__ import annotations

import json
import sys
from collections import defaultdict


def main(path: str) -> None:
    said: dict[tuple[str, str], list[str]] = defaultdict(list)
    failed: list[tuple[str, str]] = []
    with open(path, encoding="utf-8") as results:
        for line in results:
            if not line.startswith("{"):  # what `go` prints itself
                print(line, end="")
                continue
            event = json.loads(line)
            test = (event.get("Package") or event.get("ImportPath", ""), event.get("Test", ""))
            said[test].append(event.get("Output", ""))
            if event["Action"] in ("fail", "build-fail"):
                failed.append(test)
    for package, name in failed:
        print(f"--- {package} {name}")
        print("".join(said[package, name]), end="")


if __name__ == "__main__":
    main(sys.argv[1])
