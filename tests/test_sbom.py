# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

from __future__ import annotations

import re
import unittest
from pathlib import Path
from typing import Any

from pythonbuild.downloads import DOWNLOADS
from pythonbuild.sbom import create_sbom, unix_components
from pythonbuild.utils import get_targets, target_needs

TARGETS = Path(__file__).parent.parent / "cpython-unix" / "targets.yml"

PYTHON_INFO = {
    "python_version": "3.14.0",
    "target_triple": "x86_64-unknown-linux-gnu",
    "build_options": "pgo+lto",
}
PYTHON_ENTRY = {
    "url": "https://example.com/Python-3.14.0.tar.xz",
    "sha256": "0" * 64,
    "cpe": "python:python",
    "licenses": ["Python-2.0"],
}


def components(names: set[str], **info: str) -> dict[str, dict[str, Any]]:
    sbom = create_sbom(PYTHON_INFO | info, PYTHON_ENTRY, names)
    return {component["name"]: component for component in sbom["components"]}


class SbomTests(unittest.TestCase):
    def test_component(self) -> None:
        entry = DOWNLOADS["openssl-3.5"]
        version = entry["version"]
        self.assertEqual(
            components({"openssl-3.5"})["openssl"],
            {
                "type": "library",
                "bom-ref": f"pkg:generic/openssl@{version}",
                "name": "openssl",
                "version": version,
                "purl": f"pkg:generic/openssl@{version}",
                "cpe": f"cpe:2.3:a:openssl:openssl:{version}:*:*:*:*:*:*:*",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "externalReferences": [
                    {
                        "type": "distribution",
                        "url": entry["url"],
                        "hashes": [{"alg": "SHA-256", "content": entry["sha256"]}],
                    }
                ],
            },
        )

    def test_versions_match_vulnerability_databases(self) -> None:
        sqlite = components({"sqlite"})["sqlite"]
        self.assertRegex(sqlite["version"], r"^3\.\d+\.\d+$")

        python = components(set(), python_version="3.16.0a3")["cpython"]
        self.assertEqual(python["version"], "3.16.0a3")
        self.assertEqual(
            python["cpe"], "cpe:2.3:a:python:python:3.16.0:alpha3:*:*:*:*:*:*"
        )

    def test_is_reproducible(self) -> None:
        first = create_sbom(PYTHON_INFO, PYTHON_ENTRY, ["zlib", "xz"])
        second = create_sbom(PYTHON_INFO, PYTHON_ENTRY, ["xz", "zlib"])
        self.assertEqual(first, second)
        other = create_sbom(PYTHON_INFO, PYTHON_ENTRY, ["xz"])
        self.assertNotEqual(first["serialNumber"], other["serialNumber"])

    def test_local_python_source_has_no_archive(self) -> None:
        sbom = create_sbom(PYTHON_INFO, {"licenses": ["Python-2.0"]}, [])
        self.assertNotIn("externalReferences", sbom["components"][0])

    def test_unix_components(self) -> None:
        gnu, musl = "x86_64-unknown-linux-gnu", "x86_64-unknown-linux-musl"
        needs = target_needs(TARGETS, gnu)

        new = unix_components(needs, "3.14.0", gnu, static=False)
        self.assertLessEqual({"openssl-3.5", "tcl", "tk", "zstd", "pip"}, new)
        # Build tools and headers aren't redistributed.
        self.assertTrue(new.isdisjoint({"autoconf", "m4", "patchelf", "xorgproto"}))

        old = unix_components(needs, "3.11.0", gnu, static=False)
        # build/lib/ has zstd for every version, though only 3.14+ links it.
        self.assertEqual(old, new | {"setuptools"})
        self.assertEqual(unix_components(needs, "3.12.0", gnu, static=False), new)

        static = unix_components(needs, "3.14.0", musl, static=True)
        self.assertEqual(static - new, {"musl-static"})
        self.assertEqual(unix_components(needs, "3.14.0", musl, static=False), new)

    def test_every_target(self) -> None:
        for target in get_targets(TARGETS):
            with self.subTest(target=target):
                names = unix_components(
                    target_needs(TARGETS, target), "3.14.0", target, static=False
                )
                self.assertEqual(len(components(names)), len(names) + 1)

    def test_cpe_metadata(self) -> None:
        for name, entry in DOWNLOADS.items():
            if cpe := entry.get("cpe"):
                with self.subTest(name=name):
                    self.assertTrue(re.fullmatch(r"[a-z0-9._-]+:[a-z0-9._-]+", cpe))
