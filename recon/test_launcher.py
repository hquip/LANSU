import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("recon_launch", Path(__file__).parent / "sources/launch.py")
launch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launch)


class LauncherTests(unittest.TestCase):
    def test_secret_reference_allowlist_precedence_and_utf8(self):
        with tempfile.TemporaryDirectory(prefix="recon-中文-") as directory:
            path = Path(directory) / "secret.env"
            path.write_text("\ufeffASSETX_TOKEN='fake-file-token'\nASSETX_BASE=https://example.test\nOTHER_SECRET=no\nCEHUI_PROXY=http://proxy.test\n", encoding="utf-8")
            with patch.dict(os.environ, {"ASSETX_TOKEN": "explicit-token"}, clear=True):
                launch.load_secret_file(str(path), launch.ASSETX_KEYS)
                self.assertEqual(os.environ["ASSETX_TOKEN"], "explicit-token")
                self.assertEqual(os.environ["ASSETX_BASE"], "https://example.test")
                self.assertNotIn("OTHER_SECRET", os.environ)
                self.assertNotIn("CEHUI_PROXY", os.environ)
            with patch.dict(os.environ, {"CEHUI_PROXY": ""}, clear=True):
                launch.load_secret_file(str(path), launch.CEHUI_KEYS)
                self.assertEqual(os.environ["CEHUI_PROXY"], "")

    def test_requires_existing_absolute_file(self):
        with self.assertRaises(ValueError):
            launch.load_secret_file("relative.env", launch.ASSETX_KEYS)


if __name__ == "__main__":
    unittest.main()
