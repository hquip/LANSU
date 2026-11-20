package axml

import (
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"io"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"
)

// These fixtures exercise the entire binary-XML path, including START_NS /
// END_NS chunks. All string references, chunk sizes and attribute extensions
// are encoded in the same format as an aapt-produced document.
type xmlFixture struct {
	strings []string
	indexes map[string]uint32
	nodes   []byte
}

type fixtureAttr struct{ ns, name, value string }

func (f *xmlFixture) ref(s string) uint32 {
	if f.indexes == nil {
		f.indexes = map[string]uint32{}
	}
	if i, ok := f.indexes[s]; ok {
		return i
	}
	i := uint32(len(f.strings))
	f.indexes[s] = i
	f.strings = append(f.strings, s)
	return i
}

func (f *xmlFixture) nsRef(s string) uint32 {
	if s == "" {
		return 0xffffffff
	}
	return f.ref(s)
}

func fixtureChunk(typ uint16, header, size int) []byte {
	b := make([]byte, size)
	binary.LittleEndian.PutUint16(b, typ)
	binary.LittleEndian.PutUint16(b[2:], uint16(header))
	binary.LittleEndian.PutUint32(b[4:], uint32(size))
	return b
}

func (f *xmlFixture) node(typ uint16, first, second uint32, attrs []fixtureAttr) {
	size := 24
	if typ == chunkXMLStartTag {
		size = 36 + 20*len(attrs)
	}
	b := fixtureChunk(typ, 16, size)
	binary.LittleEndian.PutUint32(b[8:], 1)
	binary.LittleEndian.PutUint32(b[12:], 0xffffffff)
	binary.LittleEndian.PutUint32(b[16:], first)
	binary.LittleEndian.PutUint32(b[20:], second)
	if typ == chunkXMLStartTag {
		binary.LittleEndian.PutUint16(b[24:], 20)
		binary.LittleEndian.PutUint16(b[26:], 20)
		binary.LittleEndian.PutUint16(b[28:], uint16(len(attrs)))
		for i, a := range attrs {
			p := 36 + i*20
			binary.LittleEndian.PutUint32(b[p:], f.nsRef(a.ns))
			binary.LittleEndian.PutUint32(b[p+4:], f.ref(a.name))
			binary.LittleEndian.PutUint32(b[p+8:], f.ref(a.value))
			binary.LittleEndian.PutUint16(b[p+12:], 8)
			b[p+15] = typeString
			binary.LittleEndian.PutUint32(b[p+16:], f.ref(a.value))
		}
	}
	f.nodes = append(f.nodes, b...)
}

func (f *xmlFixture) startNS(prefix, uri string) {
	f.node(chunkXMLStartNS, f.ref(prefix), f.ref(uri), nil)
}

func (f *xmlFixture) endNS(prefix, uri string) {
	f.node(chunkXMLEndNS, f.ref(prefix), f.ref(uri), nil)
}

func (f *xmlFixture) start(ns, name string, attrs ...fixtureAttr) {
	f.node(chunkXMLStartTag, f.nsRef(ns), f.ref(name), attrs)
}

func (f *xmlFixture) end(ns, name string) {
	f.node(chunkXMLEndTag, f.nsRef(ns), f.ref(name), nil)
}

func (f *xmlFixture) text(value string) {
	b := fixtureChunk(chunkXMLCData, 16, 28)
	binary.LittleEndian.PutUint32(b[8:], 1)
	binary.LittleEndian.PutUint32(b[12:], 0xffffffff)
	binary.LittleEndian.PutUint32(b[16:], f.ref(value))
	binary.LittleEndian.PutUint16(b[20:], 8)
	b[23] = typeString
	binary.LittleEndian.PutUint32(b[24:], f.ref(value))
	f.nodes = append(f.nodes, b...)
}

func fixtureLen8(b []byte, n int) []byte {
	if n >= 128 {
		b = append(b, byte(n>>8)|0x80)
	}
	return append(b, byte(n))
}

func (f *xmlFixture) binary() []byte {
	pool := fixtureChunk(chunkStringPool, 28, 28+4*len(f.strings))
	binary.LittleEndian.PutUint32(pool[8:], uint32(len(f.strings)))
	binary.LittleEndian.PutUint32(pool[16:], flagUTF8)
	start := len(pool)
	binary.LittleEndian.PutUint32(pool[20:], uint32(start))
	for i, s := range f.strings {
		binary.LittleEndian.PutUint32(pool[28+4*i:], uint32(len(pool)-start))
		pool = fixtureLen8(pool, len(utf16.Encode([]rune(s))))
		pool = fixtureLen8(pool, len(s))
		pool = append(pool, s...)
		pool = append(pool, 0)
	}
	for len(pool)%4 != 0 {
		pool = append(pool, 0)
	}
	binary.LittleEndian.PutUint32(pool[4:], uint32(len(pool)))
	b := fixtureChunk(chunkXML, 8, 8)
	b = append(b, pool...)
	b = append(b, f.nodes...)
	binary.LittleEndian.PutUint32(b[4:], uint32(len(b)))
	return b
}

func fixtureXML(t *testing.T, f *xmlFixture) string {
	t.Helper()
	d, err := Parse(f.binary())
	if err != nil || d.Truncated {
		t.Fatalf("valid binary XML did not parse completely: %v, %#v", err, d)
	}
	return d.XML()
}

type xmlValue struct {
	Space string
	Name  string
	Value string
}

type xmlElement struct {
	Space string
	Name  string
	Attrs []xmlValue
}

type xmlRecord struct {
	Elements []xmlElement
	Text     string
}

func decodeXML(t *testing.T, text string) xmlRecord {
	t.Helper()
	var out xmlRecord
	d := xml.NewDecoder(strings.NewReader(text))
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatalf("XML rejected: %v\n%s", err, text)
		}
		switch v := tok.(type) {
		case xml.StartElement:
			e := xmlElement{Space: v.Name.Space, Name: v.Name.Local}
			for _, a := range v.Attr {
				if a.Name.Space != "xmlns" && a.Name.Local != "xmlns" {
					e.Attrs = append(e.Attrs, xmlValue{a.Name.Space, a.Name.Local, a.Value})
				}
			}
			out.Elements = append(out.Elements, e)
		case xml.CharData:
			out.Text += string(v)
		}
	}
}

type namespaceCase struct {
	name string
	data xmlFixture
	want []xmlElement
}

func namespaceFixtures() []namespaceCase {
	var def xmlFixture
	def.startNS("", "urn:outer")
	def.start("urn:outer", "root", fixtureAttr{"", "plain", "one"}, fixtureAttr{"urn:outer", "qualified", "two"}, fixtureAttr{xmlNamespace, "lang", "zh"})
	def.startNS("", "")
	def.start("", "child", fixtureAttr{"", "plain", "three"})
	def.end("", "child")
	def.endNS("", "")
	def.start("urn:outer", "sibling")
	def.end("urn:outer", "sibling")
	def.end("urn:outer", "root")
	def.endNS("", "urn:outer")

	var rebound xmlFixture
	rebound.startNS("x", "urn:outer")
	rebound.start("urn:outer", "root")
	rebound.startNS("x", "urn:inner")
	rebound.start("urn:inner", "child", fixtureAttr{"urn:inner", "value", "one"})
	rebound.end("urn:inner", "child")
	rebound.endNS("x", "urn:inner")
	rebound.start("urn:outer", "sibling", fixtureAttr{"urn:outer", "value", "two"})
	rebound.end("urn:outer", "sibling")
	rebound.end("urn:outer", "root")
	rebound.endNS("x", "urn:outer")

	var aliases xmlFixture
	aliases.startNS("a", "urn:shared")
	aliases.startNS("b", "urn:shared")
	aliases.start("urn:shared", "root")
	aliases.startNS("a", "urn:other")
	aliases.start("urn:shared", "child", fixtureAttr{"urn:other", "value", "one"}, fixtureAttr{"urn:shared", "value", "two"})
	aliases.end("urn:shared", "child")
	aliases.endNS("a", "urn:other")
	aliases.start("urn:shared", "sibling")
	aliases.end("urn:shared", "sibling")
	aliases.end("urn:shared", "root")
	aliases.endNS("b", "urn:shared")
	aliases.endNS("a", "urn:shared")

	var local xmlFixture
	local.start("", "root")
	local.startNS("p", "urn:first")
	local.start("urn:first", "child")
	local.end("urn:first", "child")
	local.endNS("p", "urn:first")
	local.startNS("p", "urn:second")
	local.start("urn:second", "sibling")
	local.end("urn:second", "sibling")
	local.endNS("p", "urn:second")
	local.end("", "root")

	return []namespaceCase{
		{"default", def, []xmlElement{
			{"urn:outer", "root", []xmlValue{{"", "plain", "one"}, {"urn:outer", "qualified", "two"}, {xmlNamespace, "lang", "zh"}}},
			{"", "child", []xmlValue{{"", "plain", "three"}}}, {"urn:outer", "sibling", nil},
		}},
		{"rebound", rebound, []xmlElement{
			{"urn:outer", "root", nil}, {"urn:inner", "child", []xmlValue{{"urn:inner", "value", "one"}}},
			{"urn:outer", "sibling", []xmlValue{{"urn:outer", "value", "two"}}},
		}},
		{"aliases", aliases, []xmlElement{
			{"urn:shared", "root", nil}, {"urn:shared", "child", []xmlValue{{"urn:other", "value", "one"}, {"urn:shared", "value", "two"}}},
			{"urn:shared", "sibling", nil},
		}},
		{"local", local, []xmlElement{{"", "root", nil}, {"urn:first", "child", nil}, {"urn:second", "sibling", nil}}},
	}
}

func TestXMLNamespaceScopes(t *testing.T) {
	for _, tc := range namespaceFixtures() {
		t.Run(tc.name, func(t *testing.T) {
			text := fixtureXML(t, &tc.data)
			if got := decodeXML(t, text).Elements; !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("expanded names changed: got %#v, want %#v\n%s", got, tc.want, text)
			}
			if text != fixtureXML(t, &tc.data) {
				t.Fatal("serialization is not deterministic")
			}
		})
	}
}

const whitespaceAttr = "first\nsecond\tthird\rlast\r\n &<>\" &#10; 中文"
const whitespaceText = " \n\tfirst\r\nsecond\t\r "

func whitespaceFixture() xmlFixture {
	var f xmlFixture
	f.start("", "root", fixtureAttr{"", "value", whitespaceAttr})
	f.text(whitespaceText)
	f.end("", "root")
	return f
}

func TestXMLWhitespaceRoundTrip(t *testing.T) {
	f := whitespaceFixture()
	text := fixtureXML(t, &f)
	got := decodeXML(t, text)
	if got.Elements[0].Attrs[0].Value != whitespaceAttr || strings.TrimSuffix(strings.TrimPrefix(got.Text, "\n"), "\n") != whitespaceText {
		t.Fatalf("XML values changed: %#v\n%s", got, text)
	}
	// Go's encoding/xml leaves literal attribute LF/TAB untouched, unlike XML
	// 1.0 normalization. Check references too, so that decoder behavior cannot
	// conceal the regression on systems without the strict parser below.
	for _, ref := range []string{"first&#10;second&#9;third&#13;last&#13;&#10;", "&amp;#10;", "first&#13;\nsecond"} {
		if !strings.Contains(text, ref) {
			t.Fatalf("missing normalization-safe reference %q\n%s", ref, text)
		}
	}
}

func TestXMLProgrammaticNamespaceFallback(t *testing.T) {
	d := &Doc{
		NSPrefix: map[string]string{"urn:outer": "", "urn:first": "p", "urn:second": "p"},
		Root: &Element{
			NS: "urn:outer", Name: "root",
			Attrs:    []Attr{{NS: "urn:outer", Name: "value", Value: "one"}},
			Children: []*Element{{NS: "urn:first", Name: "first"}, {NS: "urn:second", Name: "second"}, {Name: "plain"}},
		},
	}
	want := []xmlElement{
		{"urn:outer", "root", []xmlValue{{"urn:outer", "value", "one"}}},
		{"urn:first", "first", nil}, {"urn:second", "second", nil}, {"", "plain", nil},
	}
	if got := decodeXML(t, d.XML()).Elements; !reflect.DeepEqual(got, want) {
		t.Fatalf("programmatic namespace mappings lost expanded names: got %#v, want %#v\n%s", got, want, d.XML())
	}
}

func TestXMLStrictDotNetRoundTrip(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip(".NET XML normalization check requires Windows PowerShell")
	}
	shell, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Skip("Windows PowerShell is unavailable")
	}
	var texts []string
	cases := namespaceFixtures()
	for _, tc := range cases {
		texts = append(texts, fixtureXML(t, &tc.data))
	}
	f := whitespaceFixture()
	texts = append(texts, fixtureXML(t, &f))
	whitespaceIndex := len(texts) - 1
	// Real manifests retain their namespace-qualified attributes too. Optional
	// sample files must not prevent the synthetic strict-parser checks from running.
	var realWant [][]xmlElement
	paths, _ := filepath.Glob(filepath.Join("..", "..", "testdata", "*.apk"))
	for _, path := range paths {
		data, err := readZipEntry(path, "AndroidManifest.xml")
		if err != nil {
			continue
		}
		doc, err := Parse(data)
		if err != nil || doc.Truncated {
			t.Fatalf("real manifest %s did not parse completely: %v", path, err)
		}
		var want []xmlElement
		var walk func(*Element)
		walk = func(e *Element) {
			value := xmlElement{Space: e.NS, Name: e.Name}
			for _, a := range e.Attrs {
				value.Attrs = append(value.Attrs, xmlValue{a.NS, a.Name, a.Value})
			}
			want = append(want, value)
			for _, c := range e.Children {
				walk(c)
			}
		}
		walk(doc.Root)
		realWant = append(realWant, want)
		texts = append(texts, doc.XML())
	}
	input, err := json.Marshal(texts)
	if err != nil {
		t.Fatal(err)
	}
	// XmlDocument enforces namespace constraints (including duplicate xmlns)
	// and performs the attribute/end-of-line normalization specified by XML.
	const script = `
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$texts = ConvertFrom-Json ([Console]::In.ReadToEnd())
$records = @()
foreach ($text in $texts) {
    $doc = New-Object System.Xml.XmlDocument
    $doc.PreserveWhitespace = $true
    $doc.LoadXml($text)
    $elements = @()
    foreach ($element in $doc.SelectNodes('//*')) {
        $attrs = @()
        foreach ($attr in $element.Attributes) {
            if ($attr.NamespaceURI -ne 'http://www.w3.org/2000/xmlns/') {
                $attrs += @{Space = $attr.NamespaceURI; Name = $attr.LocalName; Value = $attr.Value}
            }
        }
        $elements += @{Space = $element.NamespaceURI; Name = $element.LocalName; Attrs = $attrs}
    }
    $records += @{Elements = $elements; Text = $doc.DocumentElement.InnerText}
}
ConvertTo-Json -InputObject $records -Depth 8 -Compress
`
	cmd := exec.Command(shell, "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.Stdin = strings.NewReader(string(input))
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("strict XML parser rejected output: %v\n%s", err, output)
	}
	var records []xmlRecord
	if err := json.Unmarshal(output, &records); err != nil {
		t.Fatalf("strict XML parser returned invalid JSON: %v\n%s", err, output)
	}
	if len(records) != len(texts) {
		t.Fatalf("strict XML parser returned %d records, want %d", len(records), len(texts))
	}
	for i, tc := range cases {
		// .NET encodes an empty attribute list as [], rather than null.
		for j := range records[i].Elements {
			if len(records[i].Elements[j].Attrs) == 0 {
				records[i].Elements[j].Attrs = nil
			}
		}
		if !reflect.DeepEqual(records[i].Elements, tc.want) {
			t.Errorf("%s expanded names changed in strict parser: got %#v, want %#v", tc.name, records[i].Elements, tc.want)
		}
	}
	for i, want := range realWant {
		got := records[whitespaceIndex+1+i].Elements
		for j := range got {
			if len(got[j].Attrs) == 0 {
				got[j].Attrs = nil
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("real manifest %d changed expanded names or attribute values", i)
		}
	}
	last := records[whitespaceIndex]
	if last.Elements[0].Attrs[0].Value != whitespaceAttr || last.Text != whitespaceText {
		t.Fatalf("XML normalization changed values: %#v", last)
	}
}
