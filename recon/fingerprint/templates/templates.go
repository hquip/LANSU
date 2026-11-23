// Package templates maps fingerprints to offline defensive review references.
// Entries are metadata, not scanner templates, and cannot issue requests.
package templates

import (
	_ "embed"
	"slices"
	"strings"

	"lansu/recon/fingerprint"

	"gopkg.in/yaml.v3"
)

type Template struct {
	ID             string   `json:"id" yaml:"id"`
	Name           string   `json:"name" yaml:"name"`
	Tech           []string `json:"tech" yaml:"tech"`
	Severity       string   `json:"severity" yaml:"severity"`
	Type           string   `json:"type" yaml:"type"`
	Reference      string   `json:"reference" yaml:"reference"`
	MatcherSummary string   `json:"matcher_summary" yaml:"matcher_summary"`
}

//go:embed templates.yaml
var embedded []byte

var catalog = loadCatalog()

func loadCatalog() []Template {
	var entries []Template
	d := yaml.NewDecoder(strings.NewReader(string(embedded)))
	d.KnownFields(true)
	if err := d.Decode(&entries); err != nil {
		panic(err)
	}
	slices.SortFunc(entries, func(a, b Template) int { return strings.Compare(a.ID, b.ID) })
	return entries
}

// SelectTemplates returns deduplicated defensive references for an exact
// technology tag, in ID order. It does not determine whether an asset is
// affected and never runs a check.
func SelectTemplates(matches []fingerprint.Match) []Template {
	tags := fingerprint.Tags(matches)
	result := make([]Template, 0)
	seen := map[string]bool{}
	for _, entry := range catalog {
		if seen[entry.ID] || !slices.ContainsFunc(entry.Tech, func(tech string) bool {
			_, present := slices.BinarySearch(tags, tech)
			return present
		}) {
			continue
		}
		seen[entry.ID] = true
		entry.Tech = slices.Clone(entry.Tech)
		result = append(result, entry)
	}
	return result
}
