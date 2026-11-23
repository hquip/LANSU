package templates

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"lansu/recon/fingerprint"
)

func TestSelectTemplates(t *testing.T) {
	in := []fingerprint.Match{{Tech: "spring"}, {Tech: "JENKINS"}, {Tech: "spring"}, {Tech: "nginx-plus"}}
	want := []string{
		"jenkins-access-policy-review", "jenkins-supported-release-review",
		"spring-management-access-review", "spring-supported-release-review",
	}
	got := SelectTemplates(in)
	var ids []string
	for _, entry := range got {
		ids = append(ids, entry.ID)
	}
	if !slices.Equal(want, ids) {
		t.Fatalf("got %v, want %v", ids, want)
	}
	got[0].Tech[0] = "mutated"
	if next := SelectTemplates(in); len(next) != len(want) || !slices.Equal(next[0].Tech, []string{"jenkins"}) {
		t.Fatalf("mutation leaked into catalog: %+v", next)
	}
	if got := SelectTemplates(nil); len(got) != 0 {
		t.Fatalf("unexpected entries without fingerprints: %+v", got)
	}
}

func TestTemplateCatalogMetadata(t *testing.T) {
	ids := map[string]bool{}
	count := map[string]int{}
	for _, entry := range catalog {
		if entry.ID == "" || ids[entry.ID] || entry.Name == "" || len(entry.Tech) == 0 ||
			entry.Severity == "" || entry.Type != "review" || !strings.HasPrefix(entry.Reference, "https://") ||
			entry.MatcherSummary == "" {
			t.Errorf("invalid template: %+v", entry)
		}
		ids[entry.ID] = true
		for _, tech := range entry.Tech {
			count[tech]++
		}
	}
	for _, tech := range []string{"spring", "jenkins", "tomcat", "nginx", "wordpress"} {
		if count[tech] < 2 || count[tech] > 4 {
			t.Errorf("got %d entries for %s", count[tech], tech)
		}
	}
}

func TestFingerprintExampleEvidence(t *testing.T) {
	matches := fingerprint.Fingerprint(fingerprint.Signals{
		Headers: map[string]string{"sErVeR": "nginx/1.28", "X-Application-Context": "owner-fixture"},
		Cookies: []string{"JSESSIONID=owner-fixture"},
	})
	tags := fingerprint.Tags(matches)
	if !slices.Equal(tags, []string{"java", "nginx", "spring"}) {
		t.Fatalf("incorrect fixture tags: %v", tags)
	}
	reviews := SelectTemplates(matches)
	if len(reviews) != 4 {
		t.Fatalf("incorrect fixture review count: %d", len(reviews))
	}
	output, err := json.Marshal(struct {
		Matches []fingerprint.Match `json:"matches"`
		Tags    []string            `json:"memory_tags"`
		Reviews []string            `json:"review_ids"`
	}{
		Matches: matches, Tags: tags,
		Reviews: []string{reviews[0].ID, reviews[1].ID, reviews[2].ID, reviews[3].ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Log(string(output))
}
