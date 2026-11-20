package research

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestObservedSignatureVectorsAndKeyPrivacy(t *testing.T) {
	value := map[string]any{"isVip": false, "ids": []any{json.Number("1"), json.Number("2"), nil}, "label": "中文", "empty": nil}
	canonical, err := Canonical(value)
	if err != nil || canonical != "empty=null&ids=1,2,&isVip=false&label=中文" {
		t.Fatal(canonical, err)
	}
	result, err := SignSuffixExample(value, "test-key")
	if err != nil || result.Signature != "96a37e66b225fa2ff0e2fa31bb687fc1" {
		t.Fatal(result, err)
	}
	if got := SignHMACExample("what do ya want for nothing?", "Jefe", "", "").Signature; got != "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843" {
		t.Fatal(got)
	}
	for _, value := range []any{map[string]any{"nested": 1}, json.Number("1.0"), json.Number("9007199254740992")} {
		if _, err = Canonical(map[string]any{"x": value}); err == nil {
			t.Fatal("unsupported serialization silently accepted")
		}
	}
	t.Setenv("LANSU_SIGNING_KEY", "fixture-private-key")
	var output bytes.Buffer
	if err = RunHelper(context.Background(), "sign", strings.NewReader(`{"mode":"md5","params":{"x":"中文"}}`), &output); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), "fixture-private-key") {
		t.Fatal("signing key leaked")
	}
	if err = RunHelper(context.Background(), "sign", strings.NewReader(`{"mode":"md5","params":{},"secret_env":"LANSU_PG_DSN"}`), &output); err == nil {
		t.Fatal("unrelated environment secret accepted")
	}
}
