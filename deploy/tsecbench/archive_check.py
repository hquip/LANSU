"""Check the single-image upload contract without extracting image layers."""
import json
from pathlib import PurePosixPath
import tarfile


def inspect_archive(path, expected_image_id=None, expected_tag=None):
    metadata = {}
    with tarfile.open(str(path), "r|gz") as archive:
        for entry in archive:
            name = entry.name
            if name.startswith("./"):
                name = name[2:]
            if name not in ("manifest.json", "index.json", "oci-layout"):
                continue
            if name in metadata or not entry.isfile() or entry.size > 8 * 1024 * 1024:
                raise ValueError("Invalid or duplicate image archive metadata: " + name)
            metadata[name] = json.load(archive.extractfile(entry))
    manifest = metadata.get("manifest.json")
    if not isinstance(manifest, list) or len(manifest) != 1:
        raise ValueError("Upload archive must contain exactly one Docker image")
    tags = manifest[0].get("RepoTags") or []
    if len(tags) != 1 or (expected_tag is not None and tags != [expected_tag]):
        raise ValueError("Upload archive must contain exactly one requested image tag")
    config = PurePosixPath(manifest[0].get("Config", "")).name
    config_digest = config[:-5] if config.endswith(".json") else config
    if expected_image_id and config_digest != expected_image_id.split(":", 1)[-1]:
        raise ValueError("Upload archive image differs from the verified image")
    oci_count = None
    if "index.json" in metadata:
        index = metadata["index.json"]
        manifests = index.get("manifests", [])
        oci_count = len(manifests)
        if oci_count != 1:
            raise ValueError("OCI archive must contain exactly one image descriptor")
        media_type = manifests[0].get("mediaType", "")
        if media_type.endswith("image.index.v1+json") or "manifest.list" in media_type:
            raise ValueError("Upload archive must select a single platform image")
    return {"docker_manifest_entries": 1, "repo_tags": tags,
            "oci_manifest_entries": oci_count, "image_config_digest": config_digest,
            "single_image": True}
