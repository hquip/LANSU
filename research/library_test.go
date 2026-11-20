package research

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"xbai/skill"
)

func TestSkillLibraryLoadsWithoutReferencePollutionAndBrokenLocalLinks(t *testing.T) {
	root := filepath.Join("..", "skills")
	registry, err := skill.Load(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"research-workflow", "website-analysis", "component-analysis", "sql-injection", "capture-workflow", "desktop-security", "server-browser-security", "vulnerability-report", "ssrf-observation", "api-testing"} {
		if _, ok := registry.Lookup(name); !ok {
			t.Fatal("missing adapted skill", name)
		}
	}
	if _, ok := registry.Lookup("src-report-template"); ok {
		t.Fatal("retired platform template skill still advertised")
	}
	for _, entry := range registry.All() {
		if strings.Contains(filepath.ToSlash(entry.Path), "/references/") {
			t.Fatal("reference became top-level skill")
		}
	}
	inline := regexp.MustCompile(`\]\(([^)\r\n]+)\)`)
	definitions := regexp.MustCompile(`(?m)^\[[^\]]+\]:\s*(\S+)`)
	err = filepath.WalkDir(filepath.Join(root, "research-workflow"), func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || filepath.Ext(path) != ".md" {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		matches := inline.FindAllSubmatch(body, -1)
		matches = append(matches, definitions.FindAllSubmatch(body, -1)...)
		for _, match := range matches {
			link := strings.Trim(string(match[1]), "<>")
			if strings.Contains(link, ":") || strings.HasPrefix(link, "#") {
				continue
			}
			link = strings.SplitN(link, "#", 2)[0]
			link = strings.SplitN(link, " \"", 2)[0]
			decoded, e := url.PathUnescape(link)
			if e != nil {
				return e
			}
			if _, e = os.Stat(filepath.Join(filepath.Dir(path), filepath.FromSlash(decoded))); e != nil {
				t.Errorf("broken reference %s: %s", path, link)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
