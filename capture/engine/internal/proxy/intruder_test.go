package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func TestParseTemplateAndRender(t *testing.T) {
	tp := parseTemplate("GET /?a=§x§&b=§y§ HTTP/1.1")
	if tp.markers() != 2 {
		t.Fatalf("markers = %d, want 2", tp.markers())
	}
	if tp.bases[0] != "x" || tp.bases[1] != "y" {
		t.Fatalf("bases = %v", tp.bases)
	}
	got := tp.render([]string{"1", "2"})
	if got != "GET /?a=1&b=2 HTTP/1.1" {
		t.Fatalf("render = %q", got)
	}
}

func TestPayloadProcessing(t *testing.T) {
	cases := []struct {
		p    PayloadProcessing
		in   string
		want string
	}{
		{PayloadProcessing{Encode: "url"}, "a b&c", "a+b%26c"},
		{PayloadProcessing{Encode: "urlall"}, "AB", "%41%42"},
		{PayloadProcessing{Encode: "base64"}, "hi", "aGk="},
		{PayloadProcessing{Encode: "hex"}, "AB", "4142"},
		{PayloadProcessing{Prefix: "<", Suffix: ">"}, "x", "<x>"},
		{PayloadProcessing{Case: "upper"}, "ab", "AB"},
		{PayloadProcessing{Case: "lower", Prefix: "P"}, "AB", "Pab"},
	}
	for i, c := range cases {
		if got := c.p.apply(c.in); got != c.want {
			t.Errorf("case %d: apply(%q) = %q, want %q", i, c.in, got, c.want)
		}
	}
}

func TestBuildVectorsSniper(t *testing.T) {
	sets := [][]string{{"p1", "p2"}}
	v, err := buildVectors(IntruderSniper, 2, sets, nil)
	if err != nil {
		t.Fatal(err)
	}
	// 2 positions x 2 payloads = 4; non-target slots empty (filled later).
	if len(v) != 4 {
		t.Fatalf("sniper vectors = %d, want 4", len(v))
	}
	if v[0][0] != "p1" || v[0][1] != "" {
		t.Fatalf("first sniper vector = %v, want [p1 \"\"]", v[0])
	}
	if v[2][1] != "p1" || v[2][0] != "" {
		t.Fatalf("third sniper vector = %v, want [\"\" p1]", v[2])
	}
}

func TestBuildVectorsBattering(t *testing.T) {
	v, err := buildVectors(IntruderBattering, 2, [][]string{{"p1", "p2"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"p1", "p1"}, {"p2", "p2"}}
	if !reflect.DeepEqual(v, want) {
		t.Fatalf("battering = %v, want %v", v, want)
	}
}

func TestBuildVectorsPitchfork(t *testing.T) {
	sets := [][]string{{"a1", "a2", "a3"}, {"b1", "b2"}}
	v, err := buildVectors(IntruderPitchfork, 2, sets, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"a1", "b1"}, {"a2", "b2"}} // lockstep, min length 2
	if !reflect.DeepEqual(v, want) {
		t.Fatalf("pitchfork = %v, want %v", v, want)
	}
}

func TestBuildVectorsCluster(t *testing.T) {
	sets := [][]string{{"a1", "a2"}, {"b1", "b2"}}
	v, err := buildVectors(IntruderCluster, 2, sets, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(v) != 4 {
		t.Fatalf("cluster vectors = %d, want 4", len(v))
	}
	var got []string
	for _, x := range v {
		got = append(got, strings.Join(x, "+"))
	}
	sort.Strings(got)
	want := []string{"a1+b1", "a1+b2", "a2+b1", "a2+b2"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("cluster = %v, want %v", got, want)
	}
}

func TestRunIntruderSniperWithGrep(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("u")
		if q == "admin" {
			fmt.Fprint(w, "WELCOME token=SECRET123 home")
			return
		}
		http.Error(w, "denied", http.StatusForbidden)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	cfg := IntruderConfig{
		Scheme:      "http",
		Host:        host,
		Template:    fmt.Sprintf("GET /?u=§guest§ HTTP/1.1\r\nHost: %s\r\n\r\n", host),
		Mode:        IntruderSniper,
		PayloadSets: [][]string{{"guest", "admin"}},
		GrepMatch:   []string{"WELCOME"},
		GrepExtract: []string{`token=(\w+)`},
		Concurrency: 4,
	}
	res, err := RunIntruder(cfg)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(res) != 2 {
		t.Fatalf("results = %d, want 2", len(res))
	}
	// results are index-ordered: 0 = guest (403), 1 = admin (200, matched)
	if res[0].Status != http.StatusForbidden || res[0].Matched {
		t.Fatalf("guest result = %+v", res[0])
	}
	if res[1].Status != http.StatusOK || !res[1].Matched {
		t.Fatalf("admin result = %+v", res[1])
	}
	if len(res[1].Extracts) != 1 || res[1].Extracts[0] != "SECRET123" {
		t.Fatalf("admin extracts = %v, want [SECRET123]", res[1].Extracts)
	}
}

func TestRunIntruderErrors(t *testing.T) {
	if _, err := RunIntruder(IntruderConfig{Template: "nokers"}); err == nil {
		t.Fatal("expected error for missingkers")
	}
	if _, err := RunIntruder(IntruderConfig{Template: "a=§x§ b=§y§", Mode: IntruderPitchfork, PayloadSets: [][]string{{"1"}}}); err == nil {
		t.Fatal("expected error for too few payload sets in pitchfork")
	}
}

func TestClusterProductLimitAndOverflowPreCheck(t *testing.T) {
	makeSet := func(n int) []string {
		s := make([]string, n)
		for i := range s {
			s[i] = fmt.Sprintf("v%d", i)
		}
		return s
	}

	// 20*20*20 = 8000 > intruderMaxRequests (5000): must fail immediately.
	if _, err := buildVectors(IntruderCluster, 3, [][]string{makeSet(20), makeSet(20), makeSet(20)}, nil); err == nil {
		t.Fatal("expected cluster limit error for 8000 combinations")
	}

	// 10^20 overflows int64: must fail immediately without overflowing or allocating.
	sets20 := make([][]string, 20)
	for i := range sets20 {
		sets20[i] = makeSet(10)
	}
	if _, err := buildVectors(IntruderCluster, 20, sets20, nil); err == nil {
		t.Fatal("expected cluster overflow/limit error for 10^20 combinations")
	}

	// Exact boundary 50 * 100 == 5000 must succeed.
	v, err := buildVectors(IntruderCluster, 2, [][]string{makeSet(50), makeSet(100)}, nil)
	if err != nil || len(v) != intruderMaxRequests {
		t.Fatalf("exact boundary 5000 should succeed: len=%d err=%v", len(v), err)
	}
}

func TestSniperAndBatteringProcessingAllPositions(t *testing.T) {
	procs := []PayloadProcessing{{Case: "upper", Prefix: "P_"}}

	sniper, err := buildVectors(IntruderSniper, 3, [][]string{{"ab"}}, procs)
	if err != nil {
		t.Fatal(err)
	}
	wantSniper := [][]string{
		{"P_AB", "", ""},
		{"", "P_AB", ""},
		{"", "", "P_AB"},
	}
	if !reflect.DeepEqual(sniper, wantSniper) {
		t.Fatalf("sniper processing across positions = %v, want %v", sniper, wantSniper)
	}

	battering, err := buildVectors(IntruderBattering, 3, [][]string{{"ab"}}, procs)
	if err != nil {
		t.Fatal(err)
	}
	wantBattering := [][]string{{"P_AB", "P_AB", "P_AB"}}
	if !reflect.DeepEqual(battering, wantBattering) {
		t.Fatalf("battering processing across positions = %v, want %v", battering, wantBattering)
	}
}
