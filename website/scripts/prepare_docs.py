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
Links between copied files become links between pages, GitHub URLs of copied
files included; links to anything else in the repository become GitHub URLs;
images are copied under `website/static/repo/`; a `<picture>` that switches on
the system's colour scheme becomes two images that follow the site's theme. A
file marked `split` becomes a folder: its introduction is the folder's page,
with a list of its sections, and each `##` section a page of its own; links to
its anchors go to the section's page. The Python API reference is generated
from the sources of `python/leastward` with griffe, one page per public
module; the native module is read from its stubs. The TypeScript API reference
is generated with TypeDoc (`typedoc.config.mjs`), one page per entry point of
each package, from type declarations `scripts/build_typescript_types.sh`
builds first.

Usage:
    cd website && uv run scripts/prepare_docs.py   (`pnpm build` runs it)
"""

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from griffe import GriffeLoader, Parser
from griffe2md import render_object_docs

WEBSITE = Path(__file__).resolve().parent.parent
REPO = WEBSITE.parent
DOCS_DIR = WEBSITE / "docs"
STATIC_DIR = WEBSITE / "static" / "repo"
SITE = json.loads((WEBSITE / "site.json").read_text())

GITHUB_URL = f"{SITE['repository']}/{{kind}}/{SITE['branch']}/{{path}}"
GITHUB_FILE_PATTERN = re.compile(
    rf"^{re.escape(SITE['repository'])}/(?:blob|tree)/{re.escape(SITE['branch'])}/(?P<path>.+)$"
)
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
    """A Markdown file of the repository, as a page of the site; a split
    file's target is the `index.md` of its folder."""

    source: str
    target: str
    label: str
    position: int
    split: bool = False
    # pages under a split file's folder that are not its sections:
    # (label, path from the folder), listed after them
    child_list: tuple[tuple[str, str], ...] = ()
    # sections of a split file left out, such as a table of contents that
    # the folder's page replaces
    skip_list: tuple[str, ...] = ()


@dataclass(frozen=True)
class Category:
    """A folder of the sidebar; its `index.md` is the category's page."""

    folder: str
    label: str
    position: int


@dataclass
class Piece:
    """A page written from a source: the whole file, or one part of a split
    file."""

    target: str
    label: str
    position: int
    text: str
    # written after the links are rewritten: links between the pages
    appendix: str = ""


@dataclass
class Source:
    """A copied file: its pages, and the page and anchor of each of its
    anchors on GitHub."""

    page: Page
    piece_list: list[Piece] = field(default_factory=list)
    anchor_by_slug: dict[str, tuple[str, str | None]] = field(default_factory=dict)


PAGE_LIST = [
    Page("README.md", "index.md", "Overview", 1),
    Page(
        "python/leastward/README.md",
        "python-library/index.md",
        "Python library",
        2,
        split=True,
        child_list=(("API reference", "api/index.md"),),
    ),
    Page("typescript/leastward/README.md", "typescript/index.md", "TypeScript library", 1),
    Page("typescript/mcp/README.md", "typescript/mcp.md", "MCP middleware", 2),
    Page("deployments/gateway/README.md", "gateway/index.md", "Gateway", 4, split=True),
    Page("deployments/issuer/README.md", "issuer/index.md", "Issuer", 5, split=True),
    Page("integrations/README.md", "integrations/index.md", "Integrations", 1),
    Page("integrations/google_adk/README.md", "integrations/google-adk/index.md", "Google ADK", 2, split=True),
    Page("integrations/pydantic_ai/README.md", "integrations/pydantic-ai.md", "Pydantic AI", 3),
    Page("integrations/mcp_server/README.md", "integrations/mcp-server.md", "MCP server", 4),
    Page("demo/README.md", "demo.md", "Demo", 7),
    Page("benchmarks/README.md", "benchmarks/index.md", "Benchmarks", 1),
    Page("benchmarks/overhead/README.md", "benchmarks/overhead.md", "Overhead", 2),
    Page("benchmarks/agentdojo/README.md", "benchmarks/agentdojo.md", "AgentDojo", 3),
    Page("benchmarks/agentdyn/README.md", "benchmarks/agentdyn.md", "AgentDyn", 4),
    Page("benchmarks/load/README.md", "benchmarks/load.md", "Load", 5),
    Page("spec/README.md", "profile/index.md", "Profile", 1),
    Page(
        "spec/profile.md",
        "profile/specification/index.md",
        "Specification",
        2,
        split=True,
        skip_list=("Contents",),
    ),
    Page("spec/rationale.md", "profile/rationale.md", "Rationale", 3),
    Page("spec/CHANGELOG.md", "profile/changelog.md", "Changelog", 4),
    Page("docs/related_work.md", "related-work.md", "Related work", 10),
]

API_FOLDER = "python-library/api"
TYPESCRIPT_API_FOLDER = "typescript/api"

# the folders of split files are categories too, written from their page
CATEGORY_LIST = [
    Category(API_FOLDER, "API reference", 100),
    Category(TYPESCRIPT_API_FOLDER, "API reference", 100),
    Category("typescript", "TypeScript library", 3),
    Category("integrations", "Integrations", 6),
    Category("benchmarks", "Benchmarks", 8),
    Category("profile", "Profile", 9),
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



@dataclass(frozen=True)
class TypeScriptPackage:
    """A TypeScript package of the API reference: its folder, its entry
    points, and the page of each TypeDoc output file, by its import path."""

    name: str
    folder: str
    entry_list: tuple[str, ...]
    # TypeDoc's file name: (page file name, import path)
    page_by_file: dict[str, tuple[str, str]]
    summary: str


TYPESCRIPT_PACKAGE_LIST = [
    TypeScriptPackage(
        "@leastward/core",
        "typescript/leastward",
        ("src/api.ts",),
        {"index.md": ("core.md", "@leastward/core")},
        "the core compiled to WebAssembly: tokens, decisions, listings, caveat blocks, "
        "audit events.",
    ),
    TypeScriptPackage(
        "@leastward/mcp",
        "typescript/mcp",
        ("src/index.ts", "src/node.ts"),
        {
            "index.md": ("mcp.md", "@leastward/mcp"),
            "node.md": ("mcp-node.md", "@leastward/mcp/node"),
        },
        "the embedded mode for the MCP TypeScript SDK, and its Node entry.",
    ),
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
HEADING_PATTERN = re.compile(r"^(?P<level>#{1,6}) +(?P<text>.+?) *#* *$")
# griffe2md's cross-references: anchors of mkdocstrings, not of these pages
CROSS_REFERENCE_PATTERN = re.compile(r"\[([^\]]+)\]\(#[^)]*\)")
USAGE_TIPS_PATTERN = re.compile(
    r"(<summary>Usage tips</summary>\n\n)(?P<code>.*?)(\n\n</details>)", re.DOTALL
)


def main() -> None:
    shutil.rmtree(DOCS_DIR, ignore_errors=True)
    shutil.rmtree(STATIC_DIR, ignore_errors=True)

    source_by_path = {page.source: read_source(page) for page in PAGE_LIST}
    for source in source_by_path.values():
        for piece in source.piece_list:
            source_path = REPO / source.page.source
            text = rewrite_links(piece.text, source_path, piece.target, source_by_path)
            write_piece(piece, text + piece.appendix)

    split_category_list = [
        Category(Path(page.target).parent.as_posix(), page.label, page.position)
        for page in PAGE_LIST
        if page.split
    ]
    for category in CATEGORY_LIST + split_category_list:
        write_category(category)

    for asset in SITE_ASSET_LIST:
        copy_asset(REPO / asset)

    write_api_reference()
    write_typescript_reference()


# ---------------------------------------------------------------- sources


def read_source(page: Page) -> Source:
    """The pages of a file, and where each of its GitHub anchors went."""
    text = convert_pictures((REPO / page.source).read_text())
    source = Source(page)
    if not page.split:
        source.piece_list.append(Piece(page.target, page.label, page.position, text))
        for slug in get_heading_slug_list(text):
            source.anchor_by_slug[slug] = (page.target, slug)

        return source

    folder = Path(page.target).parent
    intro, section_list = split_sections(text)
    link_list = []
    section_list = [
        (heading, body)
        for heading, body in section_list
        if plain_text(heading) not in page.skip_list
    ]
    for position, (heading, body) in enumerate(section_list, start=2):
        name = slugify(heading)
        target = (folder / f"{name}.md").as_posix()
        source.piece_list.append(
            Piece(target, plain_text(heading), position, f"# {heading}\n{demote(body)}")
        )
        link_list.append(f"- [{plain_text(heading)}](./{name}.md)")

    link_list += [f"- [{label}](./{path})" for label, path in page.child_list]
    index_list = "\n\n" + "\n".join(link_list) + "\n"
    source.piece_list.insert(0, Piece(page.target, page.label, 1, intro.rstrip(), index_list))

    # GitHub numbers repeated headings across the file, Docusaurus per page
    github_counter: dict[str, int] = {}
    for piece in source.piece_list:
        page_counter: dict[str, int] = {}
        for index, heading in enumerate(get_heading_text_list(piece.text)):
            github_slug = count_slug(slugify(heading), github_counter)
            page_slug = count_slug(slugify(heading), page_counter)
            # a page's title is its top: no anchor
            is_title = index == 0 and piece.target != page.target
            source.anchor_by_slug[github_slug] = (piece.target, None if is_title else page_slug)

    return source


def split_sections(text: str) -> tuple[str, list[tuple[str, str]]]:
    """The text before the first `##` heading, and each `##` section as its
    heading and the lines below it."""
    intro_line_list: list[str] = []
    section_list: list[tuple[str, list[str]]] = []
    for line, is_code in iterate_lines(text):
        match = None if is_code else HEADING_PATTERN.match(line)
        if match and len(match["level"]) == 2:
            section_list.append((match["text"], []))
            continue

        if section_list:
            section_list[-1][1].append(line)
        else:
            intro_line_list.append(line)

    return "\n".join(intro_line_list), [
        (heading, "\n".join(line_list)) for heading, line_list in section_list
    ]


def demote(text: str) -> str:
    """Headings one level up, outside code: a section's `###` becomes `##`."""
    line_list = []
    for line, is_code in iterate_lines(text):
        if not is_code and HEADING_PATTERN.match(line) and line.startswith("##"):
            line = line[1:]

        line_list.append(line)

    return "\n".join(line_list)


def iterate_lines(text: str):
    """Each line, and whether it is inside a fenced code block."""
    is_code = False
    for line in text.split("\n"):
        if FENCE_PATTERN.match(line):
            is_code = not is_code
            yield line, True
            continue

        yield line, is_code


def get_heading_text_list(text: str) -> list[str]:
    return [
        match["text"]
        for line, is_code in iterate_lines(text)
        if not is_code and (match := HEADING_PATTERN.match(line))
    ]


def get_heading_slug_list(text: str) -> list[str]:
    counter: dict[str, int] = {}
    return [count_slug(slugify(heading), counter) for heading in get_heading_text_list(text)]


def plain_text(heading: str) -> str:
    """A heading's text without its Markdown: links, code, emphasis, HTML."""
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    text = re.sub(r"<[^>]+>", "", text)
    return text.replace("`", "").replace("**", "").strip()


def slugify(heading: str) -> str:
    """The anchor GitHub and Docusaurus give a heading (github-slugger)."""
    text = plain_text(heading).lower()
    return re.sub(r"[^\w\- ]", "", text).replace(" ", "-")


def count_slug(slug: str, counter: dict[str, int]) -> str:
    """A repeated anchor gets `-1`, `-2`…, as github-slugger numbers them."""
    count = counter.get(slug, 0)
    counter[slug] = count + 1
    return slug if count == 0 else f"{slug}-{count}"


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


# ---------------------------------------------------------------- links


def rewrite_links(
    text: str, source_path: Path, target: str, source_by_path: dict[str, Source]
) -> str:
    """Links and image sources of the text, outside code, as the site
    serves them from the page `target`."""
    line_list = []
    for line, is_code in iterate_lines(text):
        if is_code:
            line_list.append(line)
            continue

        # code spans are the odd segments between backticks
        segment_list = line.split("`")
        for index in range(0, len(segment_list), 2):
            segment_list[index] = rewrite_segment(
                segment_list[index], source_path, target, source_by_path
            )

        line_list.append("`".join(segment_list))

    return "\n".join(line_list)


def rewrite_segment(
    segment: str, source_path: Path, target: str, source_by_path: dict[str, Source]
) -> str:
    def replace_link(match: re.Match[str]) -> str:
        new_target = resolve(match["target"], source_path, target, source_by_path, is_html=False)
        return f"]({new_target}{match['title'] or ''})"

    def replace_src(match: re.Match[str]) -> str:
        new_target = resolve(match["target"], source_path, target, source_by_path, is_html=True)
        return f'{match["attribute"]}="{new_target}"'

    segment = LINK_PATTERN.sub(replace_link, segment)
    return IMG_SRC_PATTERN.sub(replace_src, segment)


def resolve(
    link: str,
    source_path: Path,
    target: str,
    source_by_path: dict[str, Source],
    is_html: bool,
) -> str:
    """The link as the site serves it: a page, a copied image or GitHub."""
    github_match = GITHUB_FILE_PATTERN.match(link)
    if github_match:
        path_text, _, fragment = github_match["path"].partition("#")
        path = REPO / path_text
        if path.relative_to(REPO).as_posix() not in source_by_path:
            return link

    elif re.match(r"^[a-z][a-z0-9+.-]*:", link):
        return link

    else:
        path_text, _, fragment = link.partition("#")
        path = (source_path.parent / path_text).resolve() if path_text else source_path

    if not path.is_relative_to(REPO) or not path.exists():
        raise SystemExit(f"{source_path.relative_to(REPO)}: link to a missing path: {link}")

    relative = path.relative_to(REPO).as_posix()
    if relative in source_by_path:
        return link_to_page(source_by_path[relative], fragment, target, link, source_path)

    if path.suffix.lower() in IMAGE_SUFFIXES:
        copy_asset(path)
        # Docusaurus adds the base URL to Markdown images, not to raw HTML
        prefix = SITE["baseUrl"] if is_html else "/"
        fragment = f"#{fragment}" if fragment else ""
        return f"{prefix}repo/{relative}{fragment}"

    kind = "tree" if path.is_dir() else "blob"
    fragment = f"#{fragment}" if fragment else ""
    return GITHUB_URL.format(kind=kind, path=relative) + fragment


def link_to_page(source: Source, fragment: str, target: str, link: str, source_path: Path) -> str:
    """A link to a copied file, or to one of its anchors, from `target`."""
    if not fragment:
        page_target, anchor = source.page.target, None
    elif fragment in source.anchor_by_slug:
        page_target, anchor = source.anchor_by_slug[fragment]
    else:
        raise SystemExit(f"{source_path.relative_to(REPO)}: link to a missing anchor: {link}")

    if page_target == target and anchor:
        return f"#{anchor}"

    relative = os.path.relpath(DOCS_DIR / page_target, (DOCS_DIR / target).parent)
    return Path(relative).as_posix() + (f"#{anchor}" if anchor else "")


def copy_asset(path: Path) -> None:
    destination = STATIC_DIR / path.relative_to(REPO)
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(path, destination)


# ---------------------------------------------------------------- output


def write_piece(piece: Piece, text: str) -> None:
    front_matter = [
        "---",
        f"sidebar_label: {json.dumps(piece.label)}",
        f"sidebar_position: {piece.position}",
    ]
    if piece.target == "index.md":
        front_matter.append("slug: /")

    front_matter.append("---")
    write_text(DOCS_DIR / piece.target, "\n".join(front_matter) + "\n\n" + text)


def write_category(category: Category) -> None:
    data = {
        "label": category.label,
        "position": category.position,
    }
    write_text(DOCS_DIR / category.folder / "_category_.json", json.dumps(data, indent=2) + "\n")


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
        'sidebar_label: "API reference"',
        "sidebar_position: 1",
        "---",
        "",
        "# API reference",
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
        write_text(DOCS_DIR / API_FOLDER / f"{name}.md", f"{front_matter}# `{path}`\n\n{body}\n")

        summary = module.docstring.value.split("\n", 1)[0] if module.docstring else ""
        index_line_list.append(f"- [`{path}`](./{name}.md): {summary}")

    write_text(DOCS_DIR / API_FOLDER / "index.md", "\n".join(index_line_list) + "\n")


def write_typescript_reference() -> None:
    """Write one page per entry point of each TypeScript package, by TypeDoc."""
    if not (REPO / "typescript" / "leastward" / "dist" / "index.d.ts").exists():
        raise SystemExit("TypeScript declarations missing: run scripts/build_typescript_types.sh")

    index_line_list = [
        "---",
        'sidebar_label: "API reference"',
        "sidebar_position: 1",
        "---",
        "",
        "# API reference",
        "",
        "The entry points of the TypeScript packages, generated from their sources.",
        "",
    ]
    position = 2
    for package in TYPESCRIPT_PACKAGE_LIST:
        folder = REPO / package.folder
        with tempfile.TemporaryDirectory() as output_dir:
            subprocess.run(
                ["pnpm", "exec", "typedoc", "--options", str(WEBSITE / "typedoc.config.mjs"),
                 "--tsconfig", str(folder / "tsconfig.json"),
                 "--entryPoints", *(str(folder / entry) for entry in package.entry_list),
                 "--name", package.name, "--out", output_dir],
                cwd=WEBSITE, check=True,
            )
            output_path_list = sorted(Path(output_dir).rglob("*.md"))
            if {path.name for path in output_path_list} != set(package.page_by_file):
                raise SystemExit(f"unexpected TypeDoc pages of {package.name}: "
                                 f"{[path.name for path in output_path_list]}")

            for path in output_path_list:
                page, import_path = package.page_by_file[path.name]
                body = path.read_text().split("\n", 1)[1]
                body = rename_page_links(body, package.page_by_file)
                front_matter = (f"---\nsidebar_label: {json.dumps(import_path)}\n"
                                f"sidebar_position: {position}\n---\n\n")
                write_text(DOCS_DIR / TYPESCRIPT_API_FOLDER / page,
                           f"{front_matter}# `{import_path}`\n{body}")
                position += 1

        main_page = package.page_by_file["index.md"][0]
        index_line_list.append(f"- [`{package.name}`](./{main_page}): {package.summary}")

    write_text(DOCS_DIR / TYPESCRIPT_API_FOLDER / "index.md", "\n".join(index_line_list) + "\n")


def rename_page_links(text: str, page_by_file: dict[str, tuple[str, str]]) -> str:
    """Point TypeDoc's links between the pages of a package at their new names."""

    def rename(match: re.Match) -> str:
        target = match.group("target")
        file_name, separator, anchor = target.partition("#")
        if file_name not in page_by_file:
            return match.group(0)
        page = page_by_file[file_name][0]
        return f"]({page}{separator}{anchor}{match.group('title') or ''})"

    return LINK_PATTERN.sub(rename, text)


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


if __name__ == "__main__":
    main()
