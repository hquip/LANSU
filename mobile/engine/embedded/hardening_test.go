package embedded

import (
	"io"
	"lansu/mobileengine/internal/decompile"
	"testing"
)

func TestStructuredPartialAndExportQuota(t *testing.T) {
	out := Result{}
	source := &decompile.ClassSrc{Type: decompile.Type{Desc: "Ldemo/Partial;"}, Warnings: []string{"class warning"}, Methods: []decompile.MethodSrc{{Name: "broken", Warnings: []string{"failed"}, Fallback: []string{"return-void"}}}}
	renderClass(source, &out)
	if !out.Partial || out.FallbackMethods != 1 || out.WarningCount != 2 {
		t.Fatal("quality degradation not reported", out)
	}
	writer := &quotaWriter{writer: io.Discard, remaining: 2}
	if _, err := writer.Write([]byte("abc")); err == nil {
		t.Fatal("export quota ignored")
	}
}
