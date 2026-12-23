# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Describe the contents of a distribution as a CycloneDX SBOM."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Iterable
from typing import Any

from pythonbuild.cpython import meets_python_maximum_version
from pythonbuild.downloads import DOWNLOADS

# Path of the SBOM within a distribution, next to PYTHON.json.
SBOM_FILENAME = "SBOM.cdx.json"

# Upstream names of entries whose key in downloads.json is specific to us.
UPSTREAM_NAMES = {
    "musl-static": "musl",
    "openssl-3.5": "openssl",
    "tk-windows-bin-8615": "tcl-tk",
    "tk-windows-bin-904": "tcl-tk",
    "zlib-ng-windows": "zlib-ng",
}

PYPI_PACKAGES = {"pip", "setuptools"}


def installed_wheels(python_version: str) -> set[str]:
    """Obtain the PyPI packages installed in a distribution."""
    if meets_python_maximum_version(python_version, "3.11"):
        return {"pip", "setuptools"}
    return {"pip"}


def unix_components(
    packages: Iterable[str], python_version: str, target_triple: str, static: bool
) -> set[str]:
    """Obtain the downloads.json entries that a Unix distribution contains.

    `packages` are the packages needed to build the target. Those without license
    metadata are build tools and headers, which aren't redistributed.
    """
    components = {name for name in packages if "licenses" in DOWNLOADS[name]}

    # Static builds embed libc. Others use the one provided by the system.
    if static and "musl" in target_triple:
        components.add("musl-static")

    return components | installed_wheels(python_version)


def _cpe(product: str, version: str) -> str:
    """Obtain the CPE that vulnerability databases know a version by."""
    # CPEs have a separate field for pre-releases: 3.16.0a3 is 3.16.0:alpha3.
    if match := re.fullmatch(r"([\d.]+)(a|b|rc)(\d+)", version):
        release, phase, number = match.groups()
        phase = {"a": "alpha", "b": "beta"}.get(phase, phase)
        return f"cpe:2.3:a:{product}:{release}:{phase}{number}:*:*:*:*:*:*"
    return f"cpe:2.3:a:{product}:{version}:*:*:*:*:*:*:*"


def _component(name: str, version: str, entry: dict[str, Any]) -> dict[str, Any]:
    ecosystem = "pypi" if name in PYPI_PACKAGES else "generic"
    purl = f"pkg:{ecosystem}/{name}@{version}"

    component: dict[str, Any] = {
        "type": "library",
        "bom-ref": purl,
        "name": name,
        "version": version,
        "purl": purl,
    }

    if cpe := entry.get("cpe"):
        component["cpe"] = _cpe(cpe, version)

    licenses = [{"license": {"id": license}} for license in entry.get("licenses", [])]
    if entry.get("license_public_domain"):
        licenses.append({"license": {"name": "Public Domain"}})
    if licenses:
        component["licenses"] = licenses

    # Absent when building from a local CPython checkout.
    if "url" in entry:
        # The hash is of the archive we built from, not of what we ship.
        component["externalReferences"] = [
            {
                "type": "distribution",
                "url": entry.get("upstream_url", entry["url"]),
                "hashes": [{"alg": "SHA-256", "content": entry["sha256"]}],
            }
        ]

    return component


def create_sbom(
    python_info: dict[str, Any],
    python_entry: dict[str, Any],
    component_names: Iterable[str],
) -> dict[str, Any]:
    """Create a CycloneDX SBOM for a distribution.

    `python_info` is the content of PYTHON.json, `python_entry` the downloads.json
    entry for CPython and `component_names` the other entries it contains.

    The result depends only on its inputs so that builds remain reproducible.
    """
    python_version = python_info["python_version"]

    python = _component("cpython", python_version, python_entry)
    python["type"] = "platform"

    components = [python]
    for key in sorted(component_names):
        entry = DOWNLOADS[key]
        version = entry["version"]
        if key == "sqlite":
            # 3550000 is only used in URLs. `actual_version` is 3.55.0.0.
            version = entry["actual_version"].removesuffix(".0")
        components.append(_component(UPSTREAM_NAMES.get(key, key), version, entry))

    root = "python-build-standalone"
    sbom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "platform",
                "bom-ref": root,
                "name": root,
                "version": python_version,
                "properties": [
                    {"name": f"{root}:{key}", "value": python_info[key]}
                    for key in ("target_triple", "build_options")
                ],
            },
        },
        "components": components,
        "dependencies": [
            {"ref": root, "dependsOn": [c["bom-ref"] for c in components]}
        ],
        # Compiler runtimes and code vendored by the components aren't listed.
        "compositions": [{"aggregate": "incomplete", "assemblies": [root]}],
    }
    serial = uuid.uuid5(uuid.NAMESPACE_URL, json.dumps(sbom, sort_keys=True))
    sbom["serialNumber"] = f"urn:uuid:{serial}"

    return sbom
