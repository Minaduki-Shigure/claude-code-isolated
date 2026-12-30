import copy
import contextlib
import importlib.util
import io
import hashlib
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "upstream", Path(__file__).resolve().parents[1] / "scripts" / "upstream.py"
)
upstream = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(upstream)


class ReleaseInputsTests(unittest.TestCase):
    def setUp(self):
        self.manifest = {
            "version": "2.1.304",
            "platforms": {
                platform: {"binary": "claude", "checksum": "a" * 64, "size": 12345}
                for platform in upstream.TARGETS.values()
            },
        }

    def test_signed_manifest_maps_architectures_to_fixed_official_urls(self):
        inputs = upstream.release_inputs("2.1.304", self.manifest)
        self.assertEqual(
            inputs["packages"]["amd64"]["url"],
            upstream.RELEASE_ROOT + "/2.1.304/linux-x64/claude",
        )
        self.assertEqual(
            inputs["packages"]["arm64"]["url"],
            upstream.RELEASE_ROOT + "/2.1.304/linux-arm64/claude",
        )

    def test_prerelease_traversal_and_unsupported_old_releases_are_rejected(self):
        for version in ("2.1.304-beta", "../../latest", "2.1.88", "2.1.284",
                        "latest", "2.1.304\nbad"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                upstream.validate_version(version)
        self.assertEqual(upstream.validate_version("2.1.285"), "2.1.285")

    def test_manifest_version_must_match_channel_resolution(self):
        with self.assertRaises(ValueError):
            upstream.release_inputs("2.1.305", self.manifest)

    def test_invalid_binary_checksum_or_size_is_rejected(self):
        for field, value in (("binary", "../claude"), ("checksum", "bad"),
                             ("size", True), ("size", -1), ("size", 2**40)):
            manifest = copy.deepcopy(self.manifest)
            manifest["platforms"]["linux-x64"][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                upstream.release_inputs("2.1.304", manifest)

    def test_changed_lock_url_or_checksum_is_rejected(self):
        for field, value in (("url", "https://untrusted.example/claude"),
                             ("checksum", "b" * 64)):
            inputs = upstream.release_inputs("2.1.304", self.manifest)
            inputs["signing_fingerprint"] = upstream.SIGNING_FINGERPRINT
            inputs["packages"]["amd64"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                upstream.validate_lock(inputs, self.manifest)

    def test_base_must_be_digest_pinned_and_support_both_architectures(self):
        manifest = {
            "digest": "sha256:" + "c" * 64,
            "manifests": [
                {"platform": {"os": "linux", "architecture": arch}}
                for arch in upstream.TARGETS
            ],
        }
        self.assertEqual(
            upstream.locked_base("node:24-bookworm-slim", manifest),
            "node:24-bookworm-slim@sha256:" + "c" * 64,
        )
        manifest["manifests"].pop()
        with self.assertRaises(ValueError):
            upstream.locked_base("node:24-bookworm-slim", manifest)


class NpmSecurityPatchTests(unittest.TestCase):
    def setUp(self):
        mock = patch.object(upstream, "prepare_tar_migration", return_value=({}, {}))
        mock.start()
        self.addCleanup(mock.stop)

    def test_tarball_cannot_write_outside_package_or_create_links(self):
        for name, kind in (("package/../../escape", tarfile.REGTYPE),
                           ("package/link", tarfile.SYMTYPE)):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                with tarfile.open(root / "bad.tgz", "w:gz") as package:
                    info = tarfile.TarInfo(name)
                    info.type, info.linkname = kind, "/tmp/escape"
                    package.addfile(info)
                with self.assertRaises(ValueError):
                    upstream.extract_npm_archive(root / "bad.tgz", root / "out")
                self.assertFalse((root / "escape").exists())

    def tree(self, root, newer=False, wrong_deps=False):
        npm, patches = root / "npm", root / "patches"
        for name, asset in upstream.NPM_SECURITY_PATCHES.items():
            current, patch = npm / "node_modules" / name, patches / name
            current.mkdir(parents=True)
            patch.mkdir(parents=True)
            version = asset["version"] if newer and name != "tar" else {"brace-expansion": "5.0.9", "undici": "6.28.1", "tar": "7.5.22"}[name]
            if newer and name != "tar":
                version = ".".join(version.split(".")[:2] + ["999"])
            metadata = {"name": name, "version": version}
            (current / "package.json").write_text(json.dumps(metadata))
            metadata["version"] = asset["version"]
            if wrong_deps:
                metadata["dependencies"] = {"unexpected": "^1"}
            (patch / "package.json").write_text(json.dumps(metadata))
        return npm, patches

    def test_patches_installed_versions_and_lock_metadata_together(self):
        with tempfile.TemporaryDirectory() as temp:
            npm, patches = self.tree(Path(temp))
            lock = {"lockfileVersion": 3, "packages": {
                "node_modules/brace-expansion": {"version": "5.0.9"},
                "node_modules/undici": {"version": "6.28.1"},
                "node_modules/tar": {"version": "7.5.22"},
            }}
            path = npm / "package-lock.json"
            path.write_text(json.dumps(lock))
            with contextlib.redirect_stdout(io.StringIO()):
                upstream.apply_npm_patches(npm, patches)
            lock = json.loads(path.read_text())
            for name, asset in upstream.NPM_SECURITY_PATCHES.items():
                installed = json.loads((npm / "node_modules" / name / "package.json").read_text())
                self.assertEqual(installed["version"], asset["version"])
                entry = lock["packages"]["node_modules/" + name]
                self.assertEqual(entry["version"], asset["version"])
                self.assertEqual(entry["integrity"], asset["integrity"])
    def test_newer_dependencies_are_never_downgraded(self):
        with tempfile.TemporaryDirectory() as temp:
            npm, patches = self.tree(Path(temp), newer=True)
            with contextlib.redirect_stdout(io.StringIO()):
                upstream.apply_npm_patches(npm, patches)
            for name in upstream.NPM_SECURITY_PATCHES:
                installed = json.loads((npm / "node_modules" / name / "package.json").read_text())
                if name == "tar":
                    self.assertEqual(installed["version"], "8.2.3")
                else:
                    self.assertTrue(installed["version"].endswith(".999"))

    def test_stale_tar_archive_is_rejected_before_install(self):
        with tempfile.TemporaryDirectory() as temp:
            npm, patches = self.tree(Path(temp))
            (patches / "tar/package.json").write_text(json.dumps({"name": "tar", "version": "8.1.3"}))
            with self.assertRaisesRegex(ValueError, "Invalid verified npm patch: tar"):
                upstream.apply_npm_patches(npm, patches)
            installed = json.loads((npm / "node_modules/tar/package.json").read_text())
            self.assertEqual(installed["version"], "7.5.22")

    def test_unexpected_dependency_graph_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            npm, patches = self.tree(Path(temp), wrong_deps=True)
            with self.assertRaisesRegex(ValueError, "transitive requirements"):
                upstream.apply_npm_patches(npm, patches)


class TarConsumerMigrationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for rel in upstream.TAR_CONSUMER_PACKAGES:
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"name": "npm" if rel == "package.json" else "fixture",
                "version": "11.21.3", "dependencies": {"tar": "^7.5.22"}}))
        self.source = self.root / "consumer.js"
        self.source.write_text("old consumer\n")
        self.spec = {"sources": ["https://example.invalid/reviewed-change"], "files": {
            "consumer.js": {"before_sha256": upstream.sha256(self.source),
                "after_sha256": hashlib.sha256(b"new consumer\n").hexdigest(),
                "replacements": [{"old": "old consumer", "new": "new consumer"}]}}}

    def test_preflight_does_not_write_and_updates_tar_requirements(self):
        files, record = upstream.prepare_tar_migration(self.root, self.spec)
        self.assertEqual(self.source.read_text(), "old consumer\n")
        self.assertEqual(files[self.source], "new consumer\n")
        for rel in upstream.TAR_CONSUMER_PACKAGES:
            self.assertEqual(json.loads(files[self.root / rel])["dependencies"]["tar"], "^8.2.3")
        self.assertEqual(record["files"]["consumer.js"], self.spec["files"]["consumer.js"]["after_sha256"])

    def test_changed_consumer_or_output_hash_is_rejected(self):
        for field in ("before_sha256", "after_sha256"):
            spec = copy.deepcopy(self.spec)
            spec["files"]["consumer.js"][field] = "0" * 64
            with self.subTest(field=field), self.assertRaises(ValueError):
                upstream.prepare_tar_migration(self.root, spec)
        self.assertEqual(self.source.read_text(), "old consumer\n")

    def test_unreviewed_npm_version_is_rejected(self):
        path = self.root / "package.json"
        data = json.loads(path.read_text()); data["version"] = "11.21.4"
        path.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "bundle changed"):
            upstream.prepare_tar_migration(self.root, self.spec)

    def test_unknown_lockfile_is_rejected(self):
        (self.root / "package-lock.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "lockfile"):
            upstream.prepare_tar_migration(self.root, self.spec)

    def test_symlink_consumer_is_rejected(self):
        actual = self.root / "actual.js"
        self.source.rename(actual); self.source.symlink_to(actual)
        with self.assertRaisesRegex(ValueError, "consumer input"):
            upstream.prepare_tar_migration(self.root, self.spec)


if __name__ == "__main__":
    unittest.main()
