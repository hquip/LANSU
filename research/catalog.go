package research

import (
	"io/fs"
	"strings"
)

// SourceCatalog distinguishes executable native replacements from maintenance sources.
func SourceCatalog() []map[string]string {
	out := []map[string]string{}
	fs.WalkDir(helperSources, "sources", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		status, entrypoint := "source_only", ""
		switch {
		case strings.HasSuffix(path, "/report/template.docx"):
			status = "native_report_template"
			entrypoint = "export_finding_docx"
		case strings.Contains(path, "/report/") && (strings.HasSuffix(path, ".md") || strings.HasSuffix(path, "/LICENSE")):
			status = "report_guidance"
			entrypoint = "research_get_report_template"
		case strings.Contains(path, "signature_vectors."):
			status = "native"
			entrypoint = "-research-helper=sign"
		case strings.HasSuffix(path, "race_probe.py"):
			status = "native_loopback_only"
			entrypoint = "-research-helper=race-fixture"
		case strings.HasSuffix(path, "scripts/dnslog_client.py"):
			status = "native_private_config"
			entrypoint = "dnslog_observe"
		case strings.Contains(path, "/tests/") || strings.Contains(path, "/test_") || strings.Contains(path, "/selftest-"):
			status = "offline_test_source"
		case strings.Contains(path, "/rigs/") || strings.Contains(path, "browser-evidence"):
			status = "manual_device_or_browser"
		}
		out = append(out, map[string]string{"path": strings.TrimPrefix(path, "sources/"), "status": status, "entrypoint": entrypoint})
		return nil
	})
	return out
}
