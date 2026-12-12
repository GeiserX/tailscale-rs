#!/usr/bin/env python3
"""Read a release-please changelog on stdin. Write the assembled file or one release."""

import argparse
from pathlib import Path
import re
import sys

# release-please uses either H2 or H3 for versions, and H3 for categories.
VERSION = re.compile(r"^#{2,3} v?\[?(\d+\.\d+\.\d+)(?=\]|[ \t]|$)", re.M)
START = "<!-- changelog.d -->"
END = "<!-- /changelog.d -->"


def validate_entry(path, entry):
    if not re.match(r"^[-*] \S", entry):
        raise ValueError(f"{path}: start with a Markdown bullet")
    # Section extraction scans the raw changelog, including any code samples.
    if START in entry or END in entry or VERSION.search(entry):
        raise ValueError(f"{path}: reserved changelog marker or version heading")

    fence = None
    for line in entry[2:].splitlines():  # Skip the first bullet marker.
        text = line.strip()
        if fence:
            if text.startswith(fence) and not text.strip(fence[0]):
                fence = None
            continue
        opening = re.match(r"`{3,}|~{3,}", text)
        if opening and (text[0] == "~" or "`" not in text[opening.end():]):
            fence = opening.group()
        elif re.match(r"#+(?:\s|$)", text):
            raise ValueError(f"{path}: omit headings outside code blocks")
    if fence:
        raise ValueError(f"{path}: unclosed code fence")


def fragments(directory):
    if directory.is_symlink():
        raise ValueError("expected a changelog.d directory")
    entries = []
    for path in sorted(directory.iterdir()):
        if path.name == "README.md":
            continue
        if path.is_symlink() or not path.is_file() or path.suffix != ".md":
            raise ValueError(f"{path}: expected a Markdown file")
        entry = path.read_text(encoding="utf-8").strip()
        validate_entry(path, entry)
        entries.append(entry)
    return "\n".join(entries)


def section(text, version):
    heading = VERSION.search(text)
    if not heading or heading[1] != version:
        raise ValueError(f"expected {version} as the first release in CHANGELOG.md")
    following = VERSION.search(text, heading.end())
    end = following.start() if following else len(text)
    return text[:heading.start()], text[heading.start():end], text[end:]


def assemble(text, version, entries):
    # Always rebuild from main, even if the standing PR has already deleted its copies.
    before, current, after = section(text, version)
    if START in current or END in current:
        if current.count(START) != 1 or current.count(END) != 1 or not current.rstrip().endswith(END):
            raise ValueError("unexpected changelog.d block in the release")
        current = current.split(START)[0]
    if entries:
        current = f"{current.rstrip()}\n\n{START}\n### Change details\n\n{entries}\n{END}"
        current += "\n\n" if after else "\n"
    return before + current + after


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("preview", "assemble", "notes"))
    parser.add_argument("version", nargs="?")
    parser.add_argument("--previous", help="main manifest version for assembly")
    args = parser.parse_args()
    if args.mode == "preview":
        print(fragments(Path("changelog.d")))
        return
    if not args.version:
        parser.error("provide the release version")
    text = sys.stdin.read()
    if args.mode == "notes":
        # Keep release-please's GitHub Release untouched for a release without fragments.
        _, current, _ = section(text, args.version)
        if START in current:
            print(current.replace(START + "\n", "").replace(END, "").rstrip())
        return
    if not args.previous:
        parser.error("provide --previous for assembly")
    if tuple(map(int, args.version.split("."))) <= tuple(map(int, args.previous.split("."))):
        raise ValueError("release PR must bump the version on main")
    sys.stdout.write(assemble(text, args.version, fragments(Path("changelog.d"))))


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        sys.exit(str(error))
