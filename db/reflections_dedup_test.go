package db

import "testing"

func TestNormalizeReflectionTargetKeyAndJaccard(t *testing.T) {
	k1 := normalizeReflectionTargetKey("www.kaggle.com /api/i 组织域（organizationsV2Service → 线路径）")
	k2 := normalizeReflectionTargetKey("https://www.kaggle.com/api/i/organizations/members")
	k3 := normalizeReflectionTargetKey("www.kaggle.com /api/i 组织域（organizationsV2Service）")
	if k1 != "www.kaggle.com/api/i" || k3 != "www.kaggle.com/api/i" {
		t.Fatalf("unexpected normalized keys: k1=%q k3=%q", k1, k3)
	}
	if k2 != "www.kaggle.com/api/i/organizations" {
		t.Fatalf("unexpected k2=%q", k2)
	}

	m1 := normalizeReflectionTargetKey("api.prod.horizon.mandiant.com/data/v1/graphql、api.prod.abi.mandiant.com/graphql（Mandiant）")
	m2 := normalizeReflectionTargetKey("api.prod.horizon.mandiant.com/data/v1/graphql、api.prod.abi.mandiant.com/graphql、api.prod.mtie.mandiant.com")
	if m1 != m2 || m1 != "api.prod.horizon.mandiant.com/data/v1/graphql" {
		t.Fatalf("expected identical Mandiant keys, got m1=%q m2=%q", m1, m2)
	}

	a := reflectionTokens("POST api.prod.horizon.mandiant.com graphql 记录代理 DNS 解析失败 no such host")
	b := reflectionTokens("用 batch_probe POST api.prod.horizon.mandiant.com graphql 记录代理 DNS 解析失败 no such host")
	if sim := reflectionJaccard(a, b); sim < 0.65 {
		t.Fatalf("expected high Jaccard similarity for near-duplicate reflections, got %f", sim)
	}
}
