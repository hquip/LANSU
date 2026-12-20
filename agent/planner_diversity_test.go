package agent

import "testing"

func TestNormalizeAndExtractDiversityHosts(t *testing.T) {
	if got := normalizeDiversityHost("https://WWW.Kaggle.com:443/api/v1"); got != "www.kaggle.com" {
		t.Fatalf("got %q, want www.kaggle.com", got)
	}
	if got := normalizeDiversityHost(".google.com."); got != "google.com" {
		t.Fatalf("got %q, want google.com", got)
	}
	if got := diversityRootBucket("aistudio.google.com"); got != "google.com" {
		t.Fatalf("got root bucket %q, want google.com", got)
	}

	known := map[string]bool{
		"www.kaggle.com":            true,
		"aistudio.google.com":       true,
		"colab.research.google.com": true,
	}
	hosts := extractDiversityHosts("测试 https://www.kaggle.com/api/i/kernels 与 https://aistudio.google.com/app", known)
	if len(hosts) != 2 || hosts[0] != "www.kaggle.com" || hosts[1] != "aistudio.google.com" {
		t.Fatalf("unexpected extracted hosts: %v", hosts)
	}

	hostsPlain := extractDiversityHosts("继续排查 colab.research.google.com 笔记本接口", known)
	if len(hostsPlain) != 1 || hostsPlain[0] != "colab.research.google.com" {
		t.Fatalf("unexpected plain host match: %v", hostsPlain)
	}
}
