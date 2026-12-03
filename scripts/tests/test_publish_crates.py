# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Exercise the release order and archive verification without uploading."""

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import publish_crates as publication


class CratePublicationTests(unittest.TestCase):
    @staticmethod
    def packages() -> list[dict]:
        packages = [{"name": name, "version": "0.1.0", "publish": None, "dependencies": []}
                    for name in publication.PUBLISH_ORDER]
        packages[0]["dependencies"].append({"name": "registry-primitive", "kind": None})
        facade = next(package for package in packages if package["name"] == "rmrtd")
        facade["dependencies"] = [
            {"name": name, "kind": None, "path": f"../{name.removeprefix('rmrtd-')}"}
            for name in publication.PUBLISH_ORDER if name != facade["name"]
        ]
        return packages

    def test_release_set_and_dependency_order(self) -> None:
        packages = self.packages()
        publication.validate_order(packages, "0.1.0")
        packages[0]["dependencies"].append({"name": "rmrtd-core", "kind": "build", "path": "../core"})
        with self.assertRaises(publication.ReleaseError) as error:
            publication.validate_order(packages, "0.1.0")
        self.assertIs(error.exception.reason, publication.Reason.ORDER)

    def test_release_rejects_unreviewed_packages_and_wrong_versions(self) -> None:
        packages = self.packages()
        with self.assertRaises(publication.ReleaseError) as error:
            publication.validate_order(packages, "0.2.0")
        self.assertIs(error.exception.reason, publication.Reason.WORKSPACE)
        packages.append({"name": "unreviewed", "version": "0.1.0", "publish": None, "dependencies": []})
        with self.assertRaises(publication.ReleaseError) as error:
            publication.validate_order(packages, "0.1.0")
        self.assertIs(error.exception.reason, publication.Reason.WORKSPACE)

    def test_only_unpublished_earlier_dependencies_allow_index_retry(self) -> None:
        missing = "error: no matching package named `rmrtd-core` found"
        external = "error: failed to select a version for the requirement `external = 1.0.0`"
        self.assertTrue(publication.needs_index_update(missing, ("rmrtd-core",)))
        self.assertFalse(publication.needs_index_update(missing, ("rmrtd-proto",)))
        self.assertFalse(publication.needs_index_update(missing + "\n" + external, ("rmrtd-core",)))

    def test_registry_verification_rejects_different_bytes(self) -> None:
        candidate = publication.Candidate("0.1.0", "a" * 40, Path("/reviewed"))
        with patch.object(publication, "registry_digest", return_value="a" * 64):
            self.assertTrue(publication.verify_registry(candidate, "rmrtd-core", "a" * 64, wait=False))
            with self.assertRaises(publication.ReleaseError) as error:
                publication.verify_registry(candidate, "rmrtd-core", "b" * 64, wait=False)
            self.assertIs(error.exception.reason, publication.Reason.DIGEST)


if __name__ == "__main__":
    unittest.main()
