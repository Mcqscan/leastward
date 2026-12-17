"""Print the notes of a GitHub release, taken from CHANGELOG.md.

The notes are the section `## [<version>]` of the changelog, without its
heading. GitHub renders a line break inside a paragraph of release notes as
a break, so the changelog's wrapped paragraphs and list items are joined
into one line each; links relative to the repository are made absolute, to
the files at the release's tag, since the release page has no base path.

Usage, from the repository's root:

    python3 scripts/release_notes.py 0.9.0 > notes.md

The release workflow (.github/workflows/release.yaml) runs it for the
release's GitHub page; the script uses the standard library only.
"""

import argparse
import re
import sys
from pathlib import Path

REPOSITORY = "https://github.com/Mcqscan/leastward"
CHANGELOG = Path(__file__).resolve().parent.parent / "CHANGELOG.md"

RELATIVE_LINK = re.compile(r"\]\((?:\./)?([^)\s:#][^)\s:]*)\)")
BLOCK_START = re.compile(r"\s*(?:[-*+] |\d+[.)] |#|>|\||```)")


def get_section(changelog: str, version: str) -> list[str]:
    """Return the lines of the section of `version`, without its heading."""
    lines = changelog.splitlines()
    heading = f"## [{version}]"
    starts = [i for i, line in enumerate(lines) if line.startswith(heading)]
    if not starts:
        raise ValueError(f"no section {heading} in the changelog")

    section = []
    for line in lines[starts[0] + 1:]:
        if line.startswith("## [") or re.match(r"\[[^\]]+\]: ", line):
            break

        section.append(line)

    while section and not section[0].strip():
        section.pop(0)

    while section and not section[-1].strip():
        section.pop()

    return section


def join_wrapped_lines(lines: list[str]) -> list[str]:
    """Join each wrapped paragraph or list item into one line.

    A line continues the previous one when both hold text and the line
    starts no block of its own (list item, heading, quote, table or code
    fence). Code blocks are kept as they are.
    """
    joined: list[str] = []
    in_code = False
    for line in lines:
        if line.lstrip().startswith("```"):
            in_code = not in_code
            joined.append(line)
            continue

        previous = joined[-1] if joined else ""
        continues = (
            not in_code
            and line.strip()
            and previous.strip()
            and not previous.lstrip().startswith(("#", "```", "|"))
            and not BLOCK_START.match(line)
        )
        if continues:
            joined[-1] = f"{previous.rstrip()} {line.strip()}"
        else:
            joined.append(line)

    return joined


def make_links_absolute(text: str, version: str) -> str:
    """Point the links relative to the repository to the files at the tag."""
    return RELATIVE_LINK.sub(rf"]({REPOSITORY}/blob/v{version}/\1)", text)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("version", help="the release's version, without the v")
    args = parser.parse_args()

    try:
        section = get_section(CHANGELOG.read_text(encoding="utf-8"), args.version)
    except ValueError as error:
        sys.exit(str(error))

    notes = "\n".join(join_wrapped_lines(section))
    print(make_links_absolute(notes, args.version))


if __name__ == "__main__":
    main()
