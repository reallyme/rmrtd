# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Exercise publication policy against real Git indexes, histories, and hooks."""
from __future__ import annotations

import importlib.util
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "repository_privacy", ROOT / "scripts/check_repository_privacy.py")
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("privacy_test_module_unavailable")
PRIVACY = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = PRIVACY
SPEC.loader.exec_module(PRIVACY)


class RepositoryPrivacyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="privacy-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.environment = {
            key: value for key, value in os.environ.items()
            if not key.startswith("GIT_")
        }
        self.environment.update({
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_AUTHOR_NAME": "ReallyMe Technologies Limited",
            "GIT_AUTHOR_EMAIL": "engineering@reallyme.example",
            "GIT_COMMITTER_NAME": "ReallyMe Technologies Limited",
            "GIT_COMMITTER_EMAIL": "engineering@reallyme.example",
        })
        self.run_git("init", "--quiet")
        self.write(".gitignore", ".local/\n.build/\n*.secret\n")
        self.write("source.txt", "public source\n")
        self.run_git("add", ".gitignore", "source.txt")
        self.run_git("commit", "--quiet", "-m", "Initial fixture")

    def run_git(self, *args: str, data: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(["git", "-C", str(self.root), *args],
                              input=data, env=self.environment, capture_output=True, check=True)

    def write(self, path: str, content: str = "private fixture\n") -> None:
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    def check(self, *, index: bool = True, tips: tuple[str, ...] = ()) -> list[dict[str, str]]:
        return PRIVACY.check(self.root, index=index, tips=tips)

    def install_hooks(self) -> None:
        shutil.copytree(ROOT / ".githooks", self.root / ".githooks")
        (self.root / "scripts").mkdir()
        for name in ("check_repository_privacy.py", "install_privacy_hooks.py"):
            shutil.copy2(ROOT / "scripts" / name, self.root / "scripts" / name)
        self.install()

    def install(self) -> subprocess.CompletedProcess[bytes]:
        result = subprocess.run([sys.executable, str(self.root / "scripts/install_privacy_hooks.py")],
                                cwd=self.root, env=self.environment, capture_output=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def test_clean_index_and_history(self) -> None:
        self.assertEqual(self.check(tips=("HEAD",)), [])

    def test_reserved_name_matching_without_repository_exclusions(self) -> None:
        paths = {
            "Private-Notes.md", "nested/PRIVATE-NOTES.MD", "a/.session/cache",
            "a/.LOCAL/note", "a/.build/log", "a/journal/internal/report",
        }
        allowed = {"a/journal/public/report", "public-notes.md"}
        for path in paths | allowed:
            self.write(path)
            self.run_git("add", "-f", "--", path)
        with patch.multiple(
            PRIVACY,
            PRIVATE_COMPONENT_DIGESTS=frozenset(map(PRIVACY.fingerprint, (
                "private-notes.md", ".session",
            ))),
            PRIVATE_PAIR_DIGESTS=frozenset({PRIVACY.fingerprint("journal/internal")}),
        ):
            self.assertEqual({item["path"] for item in self.check()}, paths)

    def test_arbitrary_patterns_and_nested_ignore_negation(self) -> None:
        self.write("nested/.gitignore", "*.cache\n!public.cache\n")
        for path in ("credentials.secret", "nested/private.cache", "nested/public.cache"):
            self.write(path)
            self.run_git("add", "-f", "--", path)
        self.run_git("add", "nested/.gitignore")
        self.assertEqual({item["path"] for item in self.check()},
                         {"credentials.secret", "nested/private.cache"})

    def test_staged_policy_is_authoritative(self) -> None:
        self.write("credentials.secret")
        self.run_git("add", "-f", "credentials.secret")
        self.write(".gitignore", "")
        self.assertEqual(self.check()[0]["path"], "credentials.secret")

    def test_new_staged_rule_applies_before_commit(self) -> None:
        self.write("previous.txt")
        self.run_git("add", "previous.txt")
        self.run_git("commit", "--quiet", "-m", "Public fixture")
        self.write(".gitignore", "previous.txt\n")
        self.run_git("add", ".gitignore")
        self.assertEqual(self.check()[0]["path"], "previous.txt")

    def test_path_delimiters_are_not_record_delimiters(self) -> None:
        path = "nested/a\n\t.secret"
        self.write(path)
        self.run_git("add", "-f", "--", path)
        self.assertEqual(self.check()[0]["path"], path)

    def test_private_directory_cannot_be_replaced_by_a_symlink(self) -> None:
        (self.root / ".local").symlink_to("source.txt")
        self.run_git("add", "-f", ".local")
        self.assertEqual(self.check()[0]["path"], ".local")

    def test_negation_cannot_allow_private_instructions(self) -> None:
        self.write(".gitignore", "!.local/\n!.local/notes.txt\n")
        self.write(".local/notes.txt")
        self.run_git("add", ".gitignore", ".local/notes.txt")
        self.assertEqual(self.check()[0]["path"], ".local/notes.txt")

    def test_reject_symlink_ignore_file(self) -> None:
        (self.root / ".gitignore").unlink()
        (self.root / ".gitignore").symlink_to("source.txt")
        self.run_git("add", ".gitignore")
        with self.assertRaises(PRIVACY.PrivacyError) as caught:
            self.check()
        self.assertIs(caught.exception.reason, PRIVACY.PrivacyErrorReason.INVALID_IGNORE)

    def test_deleted_private_file_remains_blocked_in_history(self) -> None:
        self.write(".local/notes.txt")
        self.run_git("add", "-f", ".local/notes.txt")
        self.run_git("commit", "--quiet", "-m", "Excluded fixture")
        exposed = self.run_git("rev-parse", "HEAD").stdout.decode().strip()
        self.run_git("rm", "--cached", ".local/notes.txt")
        self.run_git("commit", "--quiet", "-m", "Untrack fixture")
        self.assertEqual(self.check(), [])
        self.assertEqual(self.check(index=False, tips=("HEAD",)),
                         [{"snapshot": exposed, "path": ".local/notes.txt"}])
        self.assertTrue((self.root / ".local/notes.txt").is_file())

    def test_new_ignore_rule_blocks_old_versions_after_untracking(self) -> None:
        self.write("private.txt")
        self.run_git("add", "private.txt")
        self.run_git("commit", "--quiet", "-m", "Old fixture")
        exposed = self.run_git("rev-parse", "HEAD").stdout.decode().strip()
        self.write(".gitignore", "private.txt\n")
        self.run_git("add", ".gitignore")
        self.run_git("rm", "--cached", "private.txt")
        self.run_git("commit", "--quiet", "-m", "Updated policy")
        self.assertEqual(self.check(index=False, tips=("HEAD",)),
                         [{"snapshot": exposed, "path": "private.txt"}])

    def test_historical_policy_cannot_be_weakened_at_tip(self) -> None:
        self.write("credentials.secret")
        self.run_git("add", "-f", "credentials.secret")
        self.run_git("commit", "--quiet", "-m", "Excluded fixture")
        self.write(".gitignore", "")
        self.run_git("add", ".gitignore")
        self.run_git("rm", "--cached", "credentials.secret")
        self.run_git("commit", "--quiet", "-m", "Weakened policy fixture")
        self.assertEqual(self.check(index=False, tips=("HEAD",))[0]["path"], "credentials.secret")

    def test_annotated_tag_is_checked(self) -> None:
        self.write(".local/notes.txt")
        self.run_git("add", "-f", ".local/notes.txt")
        self.run_git("commit", "--quiet", "-m", "Excluded fixture")
        self.run_git("tag", "-a", "fixture-v1", "-m", "Fixture tag")
        self.assertEqual(self.check(index=False, tips=("fixture-v1",))[0]["path"], ".local/notes.txt")

    def test_push_parser_checks_new_refs_and_skips_deletions(self) -> None:
        one, zero = "1" * 40, "0" * 40
        self.assertEqual(PRIVACY.push_tips(
            f"refs/heads/topic {one} refs/heads/topic {zero}\n"
            f"(delete) {zero} refs/heads/old {one}\n"), [one])
        with self.assertRaises(PRIVACY.PrivacyError):
            PRIVACY.push_tips("malformed\n")

    def test_installed_pre_commit_rejects_force_add(self) -> None:
        self.install_hooks()
        self.write(".local/notes.txt")
        self.run_git("add", "-f", ".local/notes.txt")
        result = subprocess.run(["git", "commit", "--quiet", "-m", "Must fail"],
                                cwd=self.root, env=self.environment, capture_output=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"[excluded]", result.stderr)
        self.assertNotIn(b".local/notes.txt", result.stderr)
        self.assertTrue((self.root / ".local/notes.txt").exists())

    def test_pre_push_works_with_git_without_templates(self) -> None:
        self.install_hooks()
        templates = self.root / "empty-templates"
        templates.mkdir()
        git_executable = shutil.which("git", path=self.environment.get("PATH"))
        if git_executable is None:
            self.fail("Git is required for the pre-push test")
        self.write("bin/git", '#!/bin/sh\n'
                   'export GIT_TEMPLATE_DIR="$PRIVACY_TEST_TEMPLATES"\n'
                   'exec "$PRIVACY_TEST_GIT" "$@"\n')
        (self.root / "bin/git").chmod(0o755)
        environment = self.environment | {
            "PATH": str(self.root / "bin") + os.pathsep + self.environment.get("PATH", ""),
            "PRIVACY_TEST_GIT": git_executable,
            "PRIVACY_TEST_TEMPLATES": str(templates),
        }
        oid = self.run_git("rev-parse", "HEAD").stdout.decode().strip()
        update = f"refs/heads/main {oid} refs/heads/main {'0' * 40}\n".encode()
        result = subprocess.run(
            [str(self.root / ".githooks/pre-push"), "origin", "unused"],
            input=update, cwd=self.root, env=environment, capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_installed_pre_push_rejects_dirty_ancestor(self) -> None:
        self.install_hooks()
        self.write(".local/notes.txt")
        self.run_git("add", "-f", ".local/notes.txt")
        self.run_git("-c", "core.hooksPath=/dev/null", "commit", "--quiet", "-m", "Excluded fixture")
        self.run_git("rm", "--cached", ".local/notes.txt")
        self.run_git("commit", "--quiet", "-m", "Untrack fixture")
        oid = self.run_git("rev-parse", "HEAD").stdout.decode().strip()
        update = f"refs/heads/topic {oid} refs/heads/topic {'0' * 40}\n".encode()
        result = subprocess.run([str(self.root / ".githooks/pre-push"), "origin", "unused"],
                                input=update, cwd=self.root, env=self.environment,
                                capture_output=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"[excluded]", result.stderr)
        self.assertNotIn(b".local/notes.txt", result.stderr)

    def test_installer_preserves_existing_hooks(self) -> None:
        (self.root / "scripts").mkdir()
        for name in ("check_repository_privacy.py", "install_privacy_hooks.py"):
            shutil.copy2(ROOT / "scripts" / name, self.root / "scripts" / name)
        self.write(".git/hooks/pre-commit", "existing hook\n")
        result = subprocess.run([sys.executable, str(self.root / "scripts/install_privacy_hooks.py")],
                                cwd=self.root, env=self.environment, capture_output=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.root / ".git/hooks/pre-commit").read_text(), "existing hook\n")

    def test_missing_root_policy_fails_closed(self) -> None:
        self.run_git("rm", ".gitignore")
        with self.assertRaises(PRIVACY.PrivacyError) as caught:
            self.check()
        self.assertIs(caught.exception.reason, PRIVACY.PrivacyErrorReason.MISSING_POLICY)

    def test_tar_and_zip_artifacts_reject_private_and_ignored_members(self) -> None:
        for kind in ("tar", "zip"):
            with self.subTest(kind=kind):
                archive = self.root / ("release." + kind)
                if kind == "tar":
                    with tarfile.open(archive, "w") as output:
                        for name in ("package/source.txt", "package/.local/notes.txt", "package/key.secret"):
                            item = tarfile.TarInfo(name)
                            item.size = 7
                            output.addfile(item, io.BytesIO(b"fixture"))
                else:
                    with zipfile.ZipFile(archive, "w") as output:
                        for name in ("package/source.txt", "package/.local/notes.txt", "package/key.secret"):
                            output.writestr(name, "fixture")
                self.assertEqual({item["path"] for item in PRIVACY.check_artifact(self.root, archive)},
                                 {"package/.local/notes.txt", "package/key.secret"})

    def test_artifact_traversal_is_rejected_without_extraction(self) -> None:
        archive = self.root / "release.zip"
        with zipfile.ZipFile(archive, "w") as output:
            output.writestr("../outside", "fixture")
        with self.assertRaises(PRIVACY.PrivacyError) as caught:
            PRIVACY.check_artifact(self.root, archive)
        self.assertIs(caught.exception.reason, PRIVACY.PrivacyErrorReason.INVALID_ARTIFACT)

    def test_artifact_directory_inspection_preserves_local_files(self) -> None:
        self.write("distribution/.local/note")
        self.write("distribution/source.txt")
        self.assertEqual(PRIVACY.check_artifact(self.root, self.root / "distribution"),
                         [{"snapshot": "artifact", "path": ".local/"},
                          {"snapshot": "artifact", "path": ".local/note"}])
        self.assertTrue((self.root / "distribution/.local/note").is_file())

    def test_empty_ignored_directories_are_rejected_in_artifacts(self) -> None:
        (self.root / "distribution/.build").mkdir(parents=True)
        self.assertEqual(PRIVACY.check_artifact(self.root, self.root / "distribution"),
                         [{"snapshot": "artifact", "path": ".build/"}])

    def test_artifact_links_cannot_disguise_private_contents(self) -> None:
        self.write(".local/notes.txt")
        (self.root / "distribution").mkdir()
        (self.root / "distribution/source.txt").symlink_to(self.root / ".local/notes.txt")
        with self.assertRaises(PRIVACY.PrivacyError) as caught:
            PRIVACY.check_artifact(self.root, self.root / "distribution")
        self.assertIs(caught.exception.reason, PRIVACY.PrivacyErrorReason.INVALID_ARTIFACT)

    def test_repository_rules_cover_local_material_at_every_depth(self) -> None:
        self.write(".gitignore", (ROOT / ".gitignore").read_text())
        paths = (
            "nested/build/output", "nested/.build/output", "nested/.local/config",
            "nested/.cargo/config.toml", "nested/.release-readiness/source",
            "nested/target/output", "nested/debug/output", "nested/__pycache__/cache",
        )
        for path in paths:
            self.write(path)
            self.run_git("add", "-f", "--", path)
        self.run_git("add", ".gitignore")
        self.assertEqual({item["path"] for item in self.check()}, set(paths))

    def test_local_excludes_cover_index_history_and_artifacts(self) -> None:
        path = "nested/personal.cache"
        self.write(path)
        self.run_git("add", path)
        self.run_git("commit", "--quiet", "-m", "Historical fixture")
        exposed = self.run_git("rev-parse", "HEAD").stdout.decode().strip()

        self.write(".git/info/exclude", "*.cache\n!public.cache\n")
        self.write(".gitignore", "!personal.cache\n")
        self.run_git("add", ".gitignore")
        self.write("nested/public.cache")
        self.run_git("add", "nested/public.cache")
        self.assertEqual(self.check(), [{"snapshot": "index", "path": path}])
        self.run_git("rm", "--cached", path)
        self.run_git("commit", "--quiet", "-m", "Untrack fixture")
        self.assertEqual(self.check(index=False, tips=("HEAD",)),
                         [{"snapshot": exposed, "path": path}])

        self.write("distribution/personal.cache")
        self.write("distribution/public.cache")
        self.assertEqual(PRIVACY.check_artifact(self.root, self.root / "distribution"),
                         [{"snapshot": "artifact", "path": "personal.cache"}])

    def test_linked_worktrees_use_shared_local_excludes(self) -> None:
        self.write(".git/info/exclude", "*.cache\n")
        worktree = self.root / "linked"
        self.run_git("worktree", "add", "--detach", str(worktree), "HEAD")
        self.write("linked/personal.cache")
        self.run_git("-C", str(worktree), "add", "-f", "personal.cache")
        self.assertEqual(PRIVACY.check(worktree, index=True, tips=()),
                         [{"snapshot": "index", "path": "personal.cache"}])

    def test_invalid_local_exclude_file_is_rejected(self) -> None:
        path = self.root / ".git/info/exclude"
        path.unlink(missing_ok=True)
        path.mkdir()
        with self.assertRaises(PRIVACY.PrivacyError) as caught:
            self.check()
        self.assertIs(caught.exception.reason, PRIVACY.PrivacyErrorReason.INVALID_IGNORE)

    def test_shallow_history_is_rejected(self) -> None:
        clone = self.root / "shallow"
        self.run_git("clone", "--quiet", "--depth=1", self.root.as_uri(), str(clone))
        with self.assertRaises(PRIVACY.PrivacyError) as caught:
            PRIVACY.check(clone, index=False, tips=("HEAD",))
        self.assertIs(caught.exception.reason, PRIVACY.PrivacyErrorReason.GIT_FAILED)

    def test_non_commit_tag_is_rejected(self) -> None:
        tree = self.run_git("rev-parse", "HEAD^{tree}").stdout.decode().strip()
        self.run_git("tag", "fixture-tree", tree)
        with self.assertRaises(PRIVACY.PrivacyError):
            self.check(index=False, tips=("fixture-tree",))


if __name__ == "__main__":
    unittest.main()
