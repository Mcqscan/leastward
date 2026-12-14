"""Put the built consent page into the issuer package, with its licences.

Copies the consent page built by `pnpm build` into the issuer's package
(`src/leastward_issuer/studio`), where the issuer serves it from when
`LW_ISSUER_STUDIO_DIR` is not set, and writes `THIRD_PARTY_LICENSES.txt`
beside it: the licence texts of the libraries bundled into the page (React and
its dependencies), which the minified build does not keep.

Implementation details:
    - the libraries are those `pnpm licenses list --prod --json` lists: the
      runtime dependencies of the page, transitive ones included. Each must
      have a licence file (`LICENSE`, `LICENCE`, with or without an
      extension) in its package directory; a library without one fails.
    - the destination is replaced as a whole, so no asset of an earlier build
      stays.

Usage tips:
    # from deployments/issuer/studio/frontend, as release.yaml runs it
    pnpm install --frozen-lockfile && pnpm build
    pnpm licenses list --prod --json > licenses.json
    python3 ../../scripts/bundle_consent_page.py dist licenses.json \\
        ../../src/leastward_issuer/studio
"""

import argparse
import json
import shutil
from pathlib import Path

LICENSES_FILE_NAME = "THIRD_PARTY_LICENSES.txt"


def get_license_text(package_dir):
    """Return the text of the licence file of a package directory."""
    path_list = sorted(
        path for path in Path(package_dir).iterdir()
        if path.is_file() and path.name.upper().startswith(("LICENSE", "LICENCE"))
    )
    if not path_list:
        raise SystemExit(f"no licence file in {package_dir}")

    return path_list[0].read_text()


def build_licenses_text(licenses_dict):
    """Return the licence texts of the libraries `pnpm licenses list` gives.

    `licenses_dict` is its JSON output: library entries grouped by licence
    name. Libraries are listed by name, then version.
    """
    section_list = []
    for entry_list in licenses_dict.values():
        for entry in entry_list:
            for version, package_dir in zip(entry["versions"], entry["paths"], strict=True):
                section_list.append((entry["name"], version, entry["license"],
                                     get_license_text(package_dir)))

    section_list.sort(key=lambda section: (section[0], section[1]))
    return "\n".join(
        f"{name} {version} ({license_name})\n\n{text.strip()}\n"
        for name, version, license_name, text in section_list
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("dist_dir", type=Path, help="the page built by `pnpm build`")
    parser.add_argument("licenses_json", type=Path,
                        help="output of `pnpm licenses list --prod --json`")
    parser.add_argument("output_dir", type=Path, help="the page's directory in the package")
    args = parser.parse_args()

    if not (args.dist_dir / "index.html").is_file():
        raise SystemExit(f"{args.dist_dir}: no index.html (run `pnpm build` first)")

    licenses_text = build_licenses_text(json.loads(args.licenses_json.read_text()))

    shutil.rmtree(args.output_dir, ignore_errors=True)
    shutil.copytree(args.dist_dir, args.output_dir)
    (args.output_dir / LICENSES_FILE_NAME).write_text(licenses_text)
    print(f"{args.output_dir}: consent page and {LICENSES_FILE_NAME}")


if __name__ == "__main__":
    main()
