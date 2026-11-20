import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("archive_check", Path(__file__).resolve().parents[1] / "archive_check.py")
archive_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(archive_check)


class ArchiveTests(unittest.TestCase):
    def archive(self, directory, tags=None, docker_count=1, oci_count=1, nested=False):
        path = Path(directory) / "fixture.tar.gz"
        manifest = [{"Config": "blobs/sha256/" + "a" * 64, "RepoTags": tags if tags is not None else ["lansu-bench:latest"], "Layers": []}] * docker_count
        media = "application/vnd.oci.image.index.v1+json" if nested else "application/vnd.oci.image.manifest.v1+json"
        index = {"schemaVersion": 2, "manifests": [{"mediaType": media, "digest": "sha256:" + "b" * 64}] * oci_count}
        with tarfile.open(str(path), "w:gz") as archive:
            for name, value in (("manifest.json", manifest), ("index.json", index), ("oci-layout", {"imageLayoutVersion": "1.0.0"})):
                data = json.dumps(value).encode()
                header = tarfile.TarInfo(name)
                header.size = len(data)
                archive.addfile(header, io.BytesIO(data))
        return path

    def test_single_tag_single_image_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            result = archive_check.inspect_archive(self.archive(directory), "sha256:" + "a" * 64, "lansu-bench:latest")
            self.assertTrue(result["single_image"])
            self.assertEqual(result["oci_manifest_entries"], 1)

    def test_rejects_the_two_tag_archive_that_platform_cannot_select(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "exactly one requested image tag"):
                archive_check.inspect_archive(self.archive(directory, tags=["lansu-bench:latest", "lansu-bench:20261113"], oci_count=2))

    def test_rejects_multiple_oci_descriptors_even_with_one_docker_tag(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "exactly one image descriptor"):
                archive_check.inspect_archive(self.archive(directory, oci_count=2))

    def test_rejects_multiple_images_and_platform_indexes(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "one Docker image"):
                archive_check.inspect_archive(self.archive(directory, docker_count=2))
            with self.assertRaisesRegex(ValueError, "single platform"):
                archive_check.inspect_archive(self.archive(directory, nested=True))

    def test_rejects_a_different_verified_image(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "differs"):
                archive_check.inspect_archive(self.archive(directory), "sha256:" + "c" * 64)


if __name__ == "__main__":
    unittest.main()
