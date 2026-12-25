package cfb_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/xo/magic/cfb"
)

func TestParsePropertySet(t *testing.T) {
	t.Parallel()
	ps, err := cfb.ParsePropertySet(summary(cfb.CFMetafilePict, []byte("metafile")))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if len(ps.Sections) != 1 || ps.SystemID != 0x00020006 {
		t.Fatalf("expected 1 section from Windows, got: %d, %#x", len(ps.Sections), ps.SystemID)
	}
	s := ps.Section(cfb.FMTIDSummaryInformation)
	if s == nil {
		t.Fatalf("expected the section %s, got: none", cfb.FMTIDSummaryInformation)
	}
	if s.CodePage != 1252 {
		t.Errorf("expected the code page 1252, got: %d", s.CodePage)
	}
	text := func(id uint32) string {
		t.Helper()
		p, ok := s.Property(id)
		if !ok {
			t.Fatalf("expected the property %#x, got: none", id)
		}
		switch v := p.Value.(type) {
		case cfb.CodePageString:
			got, ok := v.Text()
			if !ok {
				t.Fatalf("expected the text of %q, got: none", v.Bytes)
			}
			return got
		case string:
			return v
		}
		t.Fatalf("expected a string, got: %T", p.Value)
		return ""
	}
	if exp, got := "Café €", text(cfb.PIDSITitle); got != exp {
		t.Errorf("expected %q, got: %q", exp, got)
	}
	if exp, got := "Microsoft Office Word", text(cfb.PIDSIAppName); got != exp {
		t.Errorf("expected %q, got: %q", exp, got)
	}
	values := map[uint32]any{
		cfb.PIDCodePage:    int16(1252),
		cfb.PIDSIEditTime:  cfb.Filetime(90 * 60 * 1e7),
		cfb.PIDSIPageCount: int32(3),
		0x40:               []byte("rawbytes"),
	}
	for id, exp := range values {
		p, ok := s.Property(id)
		if !ok || !reflect.DeepEqual(p.Value, exp) {
			t.Errorf("expected %#v for %#x, got: %#v", exp, id, p.Value)
		}
	}
	p, _ := s.Property(cfb.PIDSIEditTime)
	if d := p.Value.(cfb.Filetime).Duration(); d != 90*time.Minute {
		t.Errorf("expected %v, got: %v", 90*time.Minute, d)
	}
	p, _ = s.Property(cfb.PIDSICreateTime)
	if exp, got := time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC), p.Value.(cfb.Filetime).Time(); !got.Equal(exp) {
		t.Errorf("expected %v, got: %v", exp, got)
	}
	thumb, ok := ps.Thumbnail()
	if !ok {
		t.Fatalf("expected a thumbnail, got: none")
	}
	if exp := (cfb.ClipboardData{Tag: -1, Format: cfb.CFMetafilePict, Data: []byte("metafile")}); !reflect.DeepEqual(thumb, exp) {
		t.Errorf("expected %+v, got: %+v", exp, thumb)
	}
}

func TestParsePropertySetVectors(t *testing.T) {
	t.Parallel()
	ps, err := cfb.ParsePropertySet(docSummary())
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if len(ps.Sections) != 2 {
		t.Fatalf("expected 2 sections, got: %d", len(ps.Sections))
	}
	s := ps.Section(cfb.FMTIDDocSummaryInformation)
	str := func(s string) cfb.CodePageString {
		return cfb.CodePageString{CodePage: 1252, Bytes: append([]byte(s), 0)}
	}
	values := map[uint32]any{
		0x0C: []any{cfb.Variant{Type: cfb.VTLPSTR, Value: str("Title")}, cfb.Variant{Type: cfb.VTI4, Value: int32(1)}},
		0x0D: []any{str("Intro"), str("Body")},
		0x0F: []any{int16(1), int16(2), int16(-1)},
		0x10: true,
	}
	for id, exp := range values {
		p, ok := s.Property(id)
		if !ok || !reflect.DeepEqual(p.Value, exp) {
			t.Errorf("expected %#v for %#x, got: %#v", exp, id, p.Value)
		}
	}
	u := ps.Section(cfb.FMTIDUserDefinedProperties)
	if exp := map[uint32]string{2: "Client", 3: "Due"}; !reflect.DeepEqual(u.Names, exp) {
		t.Errorf("expected %v, got: %v", exp, u.Names)
	}
	if len(u.Properties) != 3 {
		t.Errorf("expected 3 properties without the dictionary, got: %d", len(u.Properties))
	}
	p, _ := u.Property(3)
	if !p.Value.(cfb.Filetime).Time().IsZero() {
		t.Errorf("expected the zero time, got: %v", p.Value.(cfb.Filetime).Time())
	}
}

// TestThumbnail reads the thumbnail of a document from its Compound File.
func TestThumbnail(t *testing.T) {
	t.Parallel()
	emf := append([]byte{1, 0, 0, 0}, pattern(5000, 9)...)
	l := build(t, 9, stream("WordDocument", pattern(600, 1)), stream("\x05SummaryInformation", summary(cfb.CFEnhMetafile, emf)))
	f := open(t, l.b, cfb.Limits{})
	data, err := f.ReadFile("\x05summaryinformation")
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	ps, err := cfb.ParsePropertySet(data)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	thumb, ok := ps.Thumbnail()
	if !ok || thumb.Format != cfb.CFEnhMetafile || !bytes.Equal(thumb.Data, emf) {
		t.Errorf("expected the %d bytes of the EMF, got: %v, format %d, %d bytes", len(emf), ok, thumb.Format, len(thumb.Data))
	}
}

func TestParsePropertySetDamaged(t *testing.T) {
	t.Parallel()
	good := summary(cfb.CFDIB, []byte("dib"))
	change := func(fn func(b []byte) []byte) []byte {
		return fn(bytes.Clone(good))
	}
	tests := []struct {
		name string
		b    []byte
	}{
		{"short", good[:20]},
		{"byte order", change(func(b []byte) []byte { b[0] = 0; return b })},
		{"sections", change(func(b []byte) []byte { le.PutUint32(b[24:], 1000); return b })},
		{"section offset", change(func(b []byte) []byte { le.PutUint32(b[44:], 1<<30); return b })},
		{"section size", change(func(b []byte) []byte { le.PutUint32(b[48:], 4); return b })},
		{"properties", change(func(b []byte) []byte { le.PutUint32(b[52:], 1<<20); return b })},
	}
	for _, test := range tests {
		if _, err := cfb.ParsePropertySet(test.b); !errors.Is(err, cfb.ErrCorrupt) {
			t.Errorf("%s: expected %v, got: %v", test.name, cfb.ErrCorrupt, err)
		}
	}
	// A section that the stream cuts keeps the properties before the cut.
	ps, err := cfb.ParsePropertySet(good[:len(good)-10])
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if _, ok := ps.Thumbnail(); !ok {
		t.Errorf("expected the thumbnail, got: none")
	}
	if p, ok := ps.Sections[0].Property(0x40); ok {
		t.Errorf("expected no property 0x40, got: %#v", p.Value)
	}
}

func TestCodePageStringText(t *testing.T) {
	t.Parallel()
	tests := []struct {
		cp   uint16
		b    []byte
		exp  string
		isOK bool
	}{
		{1252, []byte("na\xefve \x93q\x94\x00junk"), "naïve “q”", true},
		{28591, []byte("\x93\xe9\x00"), "\u0093é", true},
		{65001, []byte("日本\x00"), "日本", true},
		{65001, []byte("\xff\x00"), "\xff", false},
		{1200, []byte{0x2c, 0x67, 0x41, 0, 0, 0, 0x42, 0}, "本A", true},
		{874, []byte("\xca\xc7\xd1\xca\xb4\xd5\x00"), "สวัสดี", true},
		{874, []byte("\xdb\x00"), "", false},
		{1250, []byte("P\xf8\xedli\x9a \x9elu\x9dou\xe8k\xfd\x00"), "Příliš žluťoučký", true},
		{1251, []byte("\xcf\xf0\xe8\xe2\xe5\xf2\x00"), "Привет", true},
		{1253, []byte("\xca\xe1\xeb\xe7\xec\xdd\xf1\xe1\x00"), "Καλημέρα", true},
		{1253, []byte("a\xd2\x00"), "", false},
		{1254, []byte("\xdd\xfe\xfd\xf0\x00"), "İşığ", true},
		{1255, []byte("\xf9\xec\xe5\xed\x00"), "שלום", true},
		{1256, []byte("\xe3\xd1\xcd\xc8\xc7\x00"), "مرحبا", true},
		{1257, []byte("\xc2\xf0ma\xe8\xe2t\xe2js\x00"), "Āšmačātājs", true},
		{1258, []byte("Vi\xea\xf2t Nam \xfe\x00"), "Viê\u0323t Nam ₫", true},
		// 0x81 has no character in 1252, and Windows maps it to U+0081.
		{1252, []byte("\x81\x00"), "\u0081", true},
		{10000, []byte("Caf\x8e \xdb\x00"), "Café €", true},
		{932, []byte("plain\x00"), "plain", true},
		{932, []byte("\x93\xfa\x96\x7b\x00"), "", false},
	}
	for _, test := range tests {
		got, ok := cfb.CodePageString{CodePage: test.cp, Bytes: test.b}.Text()
		if got != test.exp || ok != test.isOK {
			t.Errorf("code page %d: expected %q, %v, got: %q, %v", test.cp, test.exp, test.isOK, got, ok)
		}
	}
}

// TestParsePropertySetArrays reads properties with VTArray. An array that is
// damaged, or that holds a type that the package does not read, keeps its
// bytes.
func TestParsePropertySetArrays(t *testing.T) {
	t.Parallel()
	str := func(s string) cfb.CodePageString {
		return cfb.CodePageString{CodePage: 1251, Bytes: append([]byte(s), 0)}
	}
	// header returns an ArrayHeader for elements of type typ, with a size and
	// an index offset for each dimension.
	header := func(typ cfb.PropertyType, dims ...uint32) []byte {
		b := append(u32(uint32(typ)), u32(uint32(len(dims)/2))...)
		for _, d := range dims {
			b = append(b, u32(d)...)
		}
		return b
	}
	one := []cfb.ArrayDimension{{Size: 1}}
	two := []cfb.ArrayDimension{{Size: 2, IndexOffset: 1}}
	for _, test := range []struct {
		name string
		typ  cfb.PropertyType
		b    [][]byte
		exp  any // nil when the property keeps its bytes
	}{
		{"i2", cfb.VTI2, [][]byte{header(cfb.VTI2, 3, 0), u16(1), u16(2), u16(0xFFFF)}, cfb.Array{
			Dims: []cfb.ArrayDimension{{Size: 3}}, Values: []any{int16(1), int16(2), int16(-1)},
		}},
		{"r8", cfb.VTR8, [][]byte{header(cfb.VTR8, 1, 0), u64(0x3FF8000000000000)}, cfb.Array{Dims: one, Values: []any{1.5}}},
		{"bool", cfb.VTBool, [][]byte{header(cfb.VTBool, 2, 1), u16(0xFFFF), u16(0)}, cfb.Array{Dims: two, Values: []any{true, false}}},
		{"bstr", cfb.VTBSTR, [][]byte{header(cfb.VTBSTR, 2, 1), pad4(lpstr("\xe4\xe0")), pad4(lpstr("four"))}, cfb.Array{
			Dims: two, Values: []any{str("\xe4\xe0"), str("four")},
		}},
		{"variant", cfb.VTVariant, [][]byte{header(cfb.VTVariant, 1, 0, 2, 1), typed(cfb.VTBSTR, lpstr("ab")), typed(cfb.VTUI1, []byte{7})}, cfb.Array{
			Dims:   []cfb.ArrayDimension{{Size: 1}, {Size: 2, IndexOffset: 1}},
			Values: []any{cfb.Variant{Type: cfb.VTBSTR, Value: str("ab")}, cfb.Variant{Type: cfb.VTUI1, Value: uint8(7)}},
		}},
		{"empty", cfb.VTI4, [][]byte{header(cfb.VTI4, 0, 0)}, cfb.Array{Dims: []cfb.ArrayDimension{{}}, Values: []any{}}},
		{"decimal", 0x000E, [][]byte{header(0x000E, 1, 0), make([]byte, 16)}, nil},
		{"filetime", cfb.VTFiletime, [][]byte{header(cfb.VTFiletime, 1, 0), u64(1)}, nil},
		{"no element", cfb.VTEmpty, [][]byte{header(cfb.VTEmpty, 1<<31, 0)}, nil},
		{"another type", cfb.VTI2, [][]byte{header(cfb.VTI4, 1, 0), u32(1)}, nil},
		{"no dimension", cfb.VTI2, [][]byte{header(cfb.VTI2)}, nil},
		{"32 dimensions", cfb.VTI2, [][]byte{header(cfb.VTI2, make([]uint32, 64)...)}, nil},
		{"cut dimensions", cfb.VTI2, [][]byte{u32(2), u32(31), u32(1)}, nil},
		{"too long", cfb.VTI4, [][]byte{header(cfb.VTI4, 3, 0), u32(1), u32(2)}, nil},
		{"product", cfb.VTUI1, [][]byte{header(cfb.VTUI1, 1<<31, 0, 1<<31, 0, 4, 0), u32(0)}, nil},
	} {
		value := typed(cfb.VTArray|test.typ, test.b...)
		ps, err := cfb.ParsePropertySet(propertySet(section{cfb.FMTIDUserDefinedProperties, []prop{
			{cfb.PIDCodePage, typed(cfb.VTI2, u16(1251))},
			{2, value},
		}}))
		if err != nil {
			t.Fatalf("%s: expected no error, got: %v", test.name, err)
		}
		exp := test.exp
		if exp == nil {
			exp = value[4:]
		}
		p, ok := ps.Sections[0].Property(2)
		if !ok || p.Type != cfb.VTArray|test.typ || !reflect.DeepEqual(p.Value, exp) {
			t.Errorf("%s: expected %#v, got: %#v", test.name, exp, p.Value)
		}
	}
}

func FuzzParsePropertySet(f *testing.F) {
	f.Add(summary(cfb.CFMetafilePict, pattern(40, 1)))
	f.Add(docSummary())
	bag, err := hex.DecodeString(strings.Join(strings.Fields(propertyBag), ""))
	if err != nil {
		f.Fatalf("expected no error, got: %v", err)
	}
	f.Add(bag)
	f.Fuzz(func(t *testing.T, b []byte) {
		ps, err := cfb.ParsePropertySet(b)
		if err != nil {
			if !errors.Is(err, cfb.ErrCorrupt) {
				t.Fatalf("expected %v, got: %v", cfb.ErrCorrupt, err)
			}
			return
		}
		for _, s := range ps.Sections {
			for _, p := range s.Properties {
				if v, ok := p.Value.(cfb.CodePageString); ok {
					_, _ = v.Text()
				}
			}
		}
		_, _ = ps.Thumbnail()
	})
}
