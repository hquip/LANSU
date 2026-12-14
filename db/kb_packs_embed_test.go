package db

import (
	"strings"
	"testing"
)

func TestLoadEmbeddedKBPacks(t *testing.T) {
	packs, errs := LoadEmbeddedKBPacks()
	if len(errs) > 0 {
		t.Fatalf("LoadEmbeddedKBPacks errors: %v", errs)
	}
	if len(packs) != 12 {
		t.Fatalf("expected 12 embedded packs, got %d", len(packs))
	}
	total, approved, draft := 0, 0, 0
	for _, p := range packs {
		for _, e := range p.Entries {
			total++
			if e.Status == KBStatusApproved {
				approved++
			} else if e.Status == KBStatusDraft {
				draft++
			}
		}
	}
	if total != 151 || approved != 145 || draft != 6 {
		t.Fatalf("expected 151 total (145 approved, 6 draft), got %d (%d approved, %d draft)", total, approved, draft)
	}
}

func TestKBSeedEntryFourPartFields(t *testing.T) {
	in := kbSeedEntryToInput(kbSeedEntry{
		Title:          "SQL 消费语义四段式核验",
		Description:    "通过正常对照与单输入位变更区分语义注入与普通报错",
		Precondition:   "参数进入动态拼接 SQL 的 ORDER BY 或 WHERE 子句",
		Mechanism:      "输入脱离参数化绑定直接进入 SQL 语法树",
		Baseline:       "保留身份与对象约束，构造正常/变体/恢复三份独立证据",
		BypassVariants: "注释与等价函数仅用于穿过噪声做语义验证，不拖库",
		Commands:       []string{"curl -sS 'https://{{TARGET}}/api/items?sort=name'"},
		Source:         "https://owasp.org/www-project-web-security-testing-guide/",
		Layer:          KBLayerWeakness,
	})
	for _, want := range []string{"前置指纹/触发特征：", "底层机理/缺陷根因：", "基础验证构造与对照：", "常见拦截点与等价变形："} {
		if !strings.Contains(in.Detail, want) {
			t.Fatalf("expected %q in Detail, got %q", want, in.Detail)
		}
	}
	errs := ValidateKBPack(&KBPack{
		Manifest: KBPackManifest{
			ID:           "test-four-part",
			Name:         "Test Four Part",
			Version:      "1.0.0",
			Schema:       1,
			License:      "CC0-1.0",
			ReviewStatus: "approved",
			Sources:      []string{"https://owasp.org/www-project-web-security-testing-guide/"},
			EntryCount:   1,
		},
		Entries: []KBEntryInput{in},
	})
	if len(errs) > 0 {
		t.Fatalf("ValidateKBPack failed for four-part entry: %v", errs)
	}
}
