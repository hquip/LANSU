package axml

import "testing"

func TestSignedComplexValues(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  uint8
		data uint32
		want string
	}{
		{"negative-dimension", typeDimension, 0xfffff001, "-16dip"},
		{"positive-dimension", typeDimension, 0x00001001, "16dip"},
		{"negative-fraction", typeFraction, 0xc0000030, "-50%"},
		{"positive-fraction", typeFraction, 0x40000031, "50%p"},
		{"negative-radix-1", typeDimension, 0xfffe8012, "-3sp"},
		{"negative-radix-2", typeDimension, 0xff400022, "-1.5sp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := (resValue{dataType: tc.typ, data: tc.data}).format(nil, 0xffffffff); got != tc.want {
				t.Fatalf("format(%#x) = %q, want %q", tc.data, got, tc.want)
			}
		})
	}
}
