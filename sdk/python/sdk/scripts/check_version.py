"""Exits 0 when the package's two versions both equal the release tag without its leading ``v``.

    python scripts/check_version.py v1.2.3
"""

import os
import re
import sys

PACKAGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def version_of(name, pattern):
    with open(os.path.join(PACKAGE, name), encoding="utf-8") as file:
        found = re.search(pattern, file.read(), re.MULTILINE)
    return found.group(1) if found else None


def main(arguments):
    if len(arguments) != 1:
        print("usage: check_version.py <tag>")
        return 1
    tag = arguments[0]
    wanted = tag[1:] if tag.startswith("v") else tag
    project = version_of("pyproject.toml", r'^version\s*=\s*"([^"]*)"')
    source = version_of(os.path.join("src", "chabi", "_version.py"), r'^__version__\s*=\s*"([^"]*)"')
    if project == wanted and source == wanted:
        return 0
    print(f"tag: {tag}\npyproject.toml: {project}\nsrc/chabi/_version.py: {source}")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
