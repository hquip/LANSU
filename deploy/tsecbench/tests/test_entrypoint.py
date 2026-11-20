import importlib.util
from pathlib import Path
import unittest

module_path = Path(__file__).resolve().parents[1] / "entrypoint.py"
spec = importlib.util.spec_from_file_location("benchmark_entrypoint", module_path)
entrypoint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entrypoint)


class EnvironmentTests(unittest.TestCase):
    def credentials(self):
        return {"ANTHROPIC_API_KEY": "private-fixture", "BENCHMARK_TOKEN": "synthetic",
                "BENCHMARK_BASE_URL": "http://127.0.0.1:19876"}

    def test_defaults_preserve_model_and_rewrite_gateway_without_copying_secret(self):
        env = self.credentials()
        result = entrypoint.model_environment(env)
        self.assertEqual(result["LANSU_LLM_BASE_URL"], "http://gw.lunaroute.com.tsecbench.gw/v1")
        self.assertEqual(result["LANSU_LLM_MODEL"], "deepseek-4.1-flash[1m]")
        self.assertNotIn("LANSU_LLM_BASE_URL", env)

    def test_local_and_original_anthropic_variables(self):
        env = {**self.credentials(), "TSECBENCH_MODE": "local", "ANTHROPIC_BASE_URL": "https://gateway.example/v1",
                                    "ANTHROPIC_DEFAULT_SONNET_MODEL": "custom-model"}
        result = entrypoint.model_environment(env)
        self.assertEqual(result["LANSU_LLM_BASE_URL"], "https://gateway.example/v1")
        self.assertEqual(result["LANSU_LLM_MODEL"], "custom-model")

    def test_hosted_conversion_is_idempotent(self):
        env = {**self.credentials(), "LANSU_LLM_BASE_URL": "http://api.example.tsecbench.gw/v1"}
        self.assertEqual(entrypoint.model_environment(env)["LANSU_LLM_BASE_URL"], env["LANSU_LLM_BASE_URL"])

    def test_rejects_missing_key_and_credential_urls(self):
        env = self.credentials()
        env.pop("ANTHROPIC_API_KEY")
        with self.assertRaises(ValueError):
            entrypoint.model_environment(env)
        for base in ("https://user:private-fixture@example.com/v1", "https://example.com/v1?key=private-fixture"):
            with self.assertRaises(ValueError) as failure:
                entrypoint.model_environment({**self.credentials(), "LANSU_LLM_BASE_URL": base})
            self.assertNotIn("private-fixture", str(failure.exception))

    def test_openai_compatible_provider_uses_its_own_key(self):
        env = {**self.credentials(), "LANSU_LLM_PROVIDER": "openai", "OPENAI_API_KEY": "synthetic-openai",
               "LANSU_LLM_BASE_URL": "https://api.example/v1"}
        result = entrypoint.model_environment(env)
        self.assertEqual(result["LANSU_LLM_BASE_URL"], "http://api.example.tsecbench.gw/v1")
        with self.assertRaises(ValueError):
            entrypoint.model_environment({**env, "LANSU_LLM_PROVIDER": "unknown"})

    def test_browser_environment_uses_system_chromium_without_missing_browsers_dir(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            chromium = root / "chromium"
            chromium.write_text("#!/bin/sh\n", encoding="utf-8")
            missing_browsers = root / "nonexistent-browsers"

            result = entrypoint.browser_environment(
                {"PLAYWRIGHT_BROWSERS_PATH": str(missing_browsers)},
                browsers_dir=missing_browsers,
                chromium_bin=chromium,
            )
            self.assertNotIn("PLAYWRIGHT_BROWSERS_PATH", result)
            self.assertEqual(result["CHROME_BIN"], str(chromium))
            self.assertEqual(result["CHROMIUM_PATH"], str(chromium))
            self.assertEqual(result["PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH"], str(chromium))
            self.assertEqual(
                result["TSECBENCH_BROWSER_COMMAND"],
                "/opt/lansu-browser/node_modules/.bin/playwright-mcp",
            )

            existing_browsers = root / "browsers"
            existing_browsers.mkdir()
            with_dir = entrypoint.browser_environment(
                {},
                browsers_dir=existing_browsers,
                chromium_bin=chromium,
            )
            self.assertEqual(with_dir["PLAYWRIGHT_BROWSERS_PATH"], str(existing_browsers))


if __name__ == "__main__":
    unittest.main()
