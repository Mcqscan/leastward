# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "griffe2md==1.5.1",
#     "griffelib==2.4.1",
# ]
# ///
"""Writes the site's pages from the repository's Markdown and Python sources.

The READMEs, the profile and the related-work page stay the source of their
text: this script copies them into `website/docs/` (generated, not committed)
with front matter for the sidebar, and rewrites what only works on GitHub.
Links between copied files become links between pages; links to anything else
in the repository become GitHub URLs; images are copied under
`website/static/repo/`; a `<picture>` that switches on the system's colour
scheme becomes two images that follow the site's theme. The Python API
reference is generated from the sources of `python/leastward` with griffe,
one page per public module; the native module is read from its stubs.

Usage:
    cd website && uv run scripts/prepare_docs.py   (`pnpm build` runs it)
"""

import json
import logging
import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

from griffe import GriffeLoader, Parser
from griffe2md import render_object_docs

WEBSITE = Path(__file__).resolve().parent.parent
REPO = WEBSITE.parent
DOCS_DIR = WEBSITE / "docs"
STATIC_DIR = WEBSITE / "static" / "repo"
SITE = json.loads((WEBSITE / "site.json").read_text())

GITHUB_URL = f"{SITE['repository']}/{{kind}}/{SITE['branch']}/{{path}}"
IMAGE_SUFFIXES = {".png", ".svg", ".jpg", ".jpeg", ".gif", ".webp"}

# images the site uses outside the pages (logo, favicon, landing page)
SITE_ASSET_LIST = [
    "assets/logo/leastward_light.svg",
    "assets/logo/leastward_dark.svg",
    "assets/readme/hero_light.svg",
    "assets/readme/hero_dark.svg",
]


@dataclass(frozen=True)
class Page:
    """A Markdown file of the repository, as a page of the site."""

    source: str
    target: str
    label: str
    position: int


@dataclass(frozen=True)
class Category:
    """A folder of the sidebar; its `index.md` is the category's page."""

    folder: str
    label: str
    position: int


PAGE_LIST = [
    Page("README.md", "index.md", "Overview", 1),
    Page("python/leastward/README.md", "python-library.md", "Python library", 2),
    Page("deployments/gateway/README.md", "gateway.md", "Gateway", 3),
    Page("deployments/issuer/README.md", "issuer.md", "Issuer", 4),
    Page("integrations/README.md", "integrations/index.md", "Integrations", 1),
    Page("integrations/google_adk/README.md", "integrations/google-adk.md", "Google ADK", 2),
    Page("integrations/pydantic_ai/README.md", "integrations/pydantic-ai.md", "Pydantic AI", 3),
    Page("integrations/mcp_server/README.md", "integrations/mcp-server.md", "MCP server", 4),
    Page("demo/README.md", "demo.md", "Demo", 6),
    Page("benchmarks/README.md", "benchmarks/index.md", "Benchmarks", 1),
    Page("benchmarks/overhead/README.md", "benchmarks/overhead.md", "Overhead", 2),
    Page("benchmarks/agentdojo/README.md", "benchmarks/agentdojo.md", "AgentDojo", 3),
    Page("benchmarks/agentdyn/README.md", "benchmarks/agentdyn.md", "AgentDyn", 4),
    Page("benchmarks/load/README.md", "benchmarks/load.md", "Load", 5),
    Page("spec/README.md", "profile/index.md", "Profile", 1),
    Page("spec/profile.md", "profile/specification.md", "Specification", 2),
    Page("spec/rationale.md", "profile/rationale.md", "Rationale", 3),
    Page("spec/CHANGELOG.md", "profile/changelog.md", "Changelog", 4),
    Page("docs/related_work.md", "related-work.md", "Related work", 9),
]

CATEGORY_LIST = [
    Category("integrations", "Integrations", 5),
    Category("benchmarks", "Benchmarks", 7),
    Category("profile", "Profile", 8),
    Category("api", "Python API", 10),
]

# the public modules of the Python package, one API page each
API_MODULE_LIST = [
    "biscuit",
    "caveats",
    "functions",
    "holder",
    "resource_server",
    "mcp_server",
    "sessions",
    "budgets",
    "audit",
    "tool_schema",
    "compression",
]

API_CONFIG = {
    "show_root_heading": False,
    "show_root_full_path": False,
    "show_root_members_full_path": False,
    "show_object_full_path": False,
    "show_submodules": False,
    "show_signature_annotations": True,
    "heading_level": 2,
    "members_order": "source",
    "summary": False,
}

PICTURE_PATTERN = re.compile(
    r"<picture>\s*"
    r'<source media="\(prefers-color-scheme: dark\)" srcset="(?P<dark>[^"]+)">\s*'
    r'<img src="(?P<light>[^"]+)" alt="(?P<alt>[^"]*)"[^>]*>\s*'
    r"</picture>",
)
LINK_PATTERN = re.compile(r'\]\((?P<target>[^)\s]+)(?P<title>\s+"[^"]*")?\)')
IMG_SRC_PATTERN = re.compile(r'(?P<attribute>\b(?:src|srcset))="(?P<target>[^"]+)"')
FENCE_PATTERN = re.compile(r"^\s*(```|~~~)")
# griffe2md's cross-references: anchors of mkdocstrings, not of these pages
CROSS_REFERENCE_PATTERN = re.compile(r"\[([^\]]+)\]\(#[^)]*\)")
USAGE_TIPS_PATTERN = re.compile(
    r"(<summary>Usage tips</summary>\n\n)(?P<code>.*?)(\n\n</details>)", re.DOTALL
)


def main() -> None:
    shutil.rmtree(DOCS_DIR, ignore_errors=True)
    shutil.rmtree(STATIC_DIR, ignore_errors=True)

    target_by_source = {page.source: page.target for page in PAGE_LIST}
    for page in PAGE_LIST:
        write_page(page, target_by_source)

    for category in CATEGORY_LIST:
        write_category(category)

    for asset in SITE_ASSET_LIST:
        copy_asset(REPO / asset)

    write_api_reference()


def write_page(page: Page, target_by_source: dict[str, str]) -> None:
    source = REPO / page.source
    text = source.read_text()
    text = convert_pictures(text)
    text = rewrite_links(text, source, page.target, target_by_source)

    front_matter = [
        "---",
        f"sidebar_label: {json.dumps(page.label)}",
        f"sidebar_position: {page.position}",
    ]
    if page.target == "index.md":
        front_matter.append("slug: /")

    front_matter.append("---")
    write_text(DOCS_DIR / page.target, "\n".join(front_matter) + "\n\n" + text)


def write_category(category: Category) -> None:
    data = {
        "label": category.label,
        "position": category.position,
    }
    write_text(DOCS_DIR / category.folder / "_category_.json", json.dumps(data, indent=2) + "\n")


def convert_pictures(text: str) -> str:
    """A `<picture>` with a dark variant as two images, each shown in one
    theme; a picture inside a heading (the README's logo) is dropped."""

    def replace(match: re.Match[str]) -> str:
        line_start = text.rfind("\n", 0, match.start()) + 1
        if text[line_start:match.start()].lstrip().startswith("#"):
            return ""

        alt = match["alt"].replace("[", "\\[").replace("]", "\\]")
        return (
            f"![{alt}]({match['light']}#gh-light-mode-only)"
            f"![{alt}]({match['dark']}#gh-dark-mode-only)"
        )

    text = PICTURE_PATTERN.sub(replace, text)
    # a heading left with a leading space by a dropped picture
    return re.sub(r"^(#+) +", r"\1 ", text, flags=re.MULTILINE)


def rewrite_links(text: str, source: Path, target: str, target_by_source: dict[str, str]) -> str:
    """Links and image sources of the text, outside code, as the site
    serves them."""
    line_list = []
    is_code = False
    for line in text.split("\n"):
        if FENCE_PATTERN.match(line):
            is_code = not is_code
            line_list.append(line)
            continue

        if is_code:
            line_list.append(line)
            continue

        # code spans are the odd segments between backticks
        segment_list = line.split("`")
        for index in range(0, len(segment_list), 2):
            segment_list[index] = rewrite_segment(
                segment_list[index], source, target, target_by_source
            )

        line_list.append("`".join(segment_list))

    return "\n".join(line_list)


def rewrite_segment(
    segment: str, source: Path, target: str, target_by_source: dict[str, str]
) -> str:
    def replace_link(match: re.Match[str]) -> str:
        new_target = resolve(match["target"], source, target, target_by_source, is_html=False)
        return f"]({new_target}{match['title'] or ''})"

    def replace_src(match: re.Match[str]) -> str:
        new_target = resolve(match["target"], source, target, target_by_source, is_html=True)
        return f'{match["attribute"]}="{new_target}"'

    segment = LINK_PATTERN.sub(replace_link, segment)
    return IMG_SRC_PATTERN.sub(replace_src, segment)


def resolve(
    link: str,
    source: Path,
    target: str,
    target_by_source: dict[str, str],
    is_html: bool,
) -> str:
    """The link as the site serves it: a page, a copied image or GitHub."""
    if re.match(r"^[a-z][a-z0-9+.-]*:", link) or link.startswith("#"):
        return link

    path_text, _, fragment = link.partition("#")
    fragment = f"#{fragment}" if fragment else ""
    path = (source.parent / path_text).resolve()
    if not path.is_relative_to(REPO) or not path.exists():
        raise SystemExit(f"{source.relative_to(REPO)}: link to a missing path: {link}")

    relative = path.relative_to(REPO).as_posix()
    if relative in target_by_source:
        page_target = target_by_source[relative]
        link_from = (DOCS_DIR / target).parent
        return Path(os.path.relpath(DOCS_DIR / page_target, link_from)).as_posix() + fragment

    if path.suffix.lower() in IMAGE_SUFFIXES:
        copy_asset(path)
        # Docusaurus adds the base URL to Markdown images, not to raw HTML
        prefix = SITE["baseUrl"] if is_html else "/"
        return f"{prefix}repo/{relative}{fragment}"

    kind = "tree" if path.is_dir() else "blob"
    return GITHUB_URL.format(kind=kind, path=relative) + fragment


def copy_asset(path: Path) -> None:
    destination = STATIC_DIR / path.relative_to(REPO)
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(path, destination)


def write_api_reference() -> None:
    # griffe warns about every `Returns:` section without a type
    logging.getLogger("griffe").setLevel(logging.ERROR)
    loader = GriffeLoader(
        search_paths=[str(REPO / "python" / "leastward" / "src")],
        docstring_parser=Parser.google,
        docstring_options={"ignore_init_summary": True},
        allow_inspection=False,
    )
    package = loader.load("leastward")
    loader.resolve_aliases(external=False)

    index_line_list = [
        "---",
        'sidebar_label: "Overview"',
        "sidebar_position: 1",
        "---",
        "",
        "# Python API",
        "",
        "The public modules of the `leastward` package, generated from its sources.",
        "",
    ]
    for position, name in enumerate(API_MODULE_LIST, start=2):
        module = package[name]
        path = f"leastward.{name}"
        body = render_object_docs(module, API_CONFIG)
        body = CROSS_REFERENCE_PATTERN.sub(r"\1", body)
        # the usage tips of the module docstrings are code
        body = USAGE_TIPS_PATTERN.sub(r"\1```python\n\g<code>\n```\3", body)
        front_matter = (
            f"---\nsidebar_label: {json.dumps(path)}\nsidebar_position: {position}\n---\n\n"
        )
        write_text(DOCS_DIR / "api" / f"{name}.md", f"{front_matter}# `{path}`\n\n{body}\n")

        summary = module.docstring.value.split("\n", 1)[0] if module.docstring else ""
        index_line_list.append(f"- [`{path}`](./{name}.md): {summary}")

    write_text(DOCS_DIR / "api" / "index.md", "\n".join(index_line_list) + "\n")


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


if __name__ == "__main__":
    main()
