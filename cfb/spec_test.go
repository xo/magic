package cfb_test

import (
	"encoding/hex"
	"reflect"
	"strings"
	"testing"

	"github.com/xo/magic/cfb"
)

// propertyBag is the stream "CONTENTS" of the example of a property set in
// [MS-OLEPS] 3.2.2.1, revision 20240423. The terms of the Open Specifications
// of Microsoft let an implementation distribute portions of them.
const propertyBag = `
	FEFF01000600020053FF4B99F9DDAD42A56AFFEA3617AC160100000001180020
	E65DD1118E3800C04FB9386D30000000DC0100000A0000000100000058000000
	0000008060000000010000806800000000000000700000000400000038010000
	060000004C01000007000000700100000C0000007C0100002700000094010000
	92000000C001000002000000B004000013000000000009081300000001000000
	06000000040000000E00000044006900730070006C006100790043006F006C00
	6F0075007200000006000000090000004D007900530074007200650061006D00
	00000000070000000B0000005000720069006300650028004700420050002900
	000000000C0000000A0000004D007900530074006F0072006100670065000000
	270000000E0000004300610073006500530065006E0073006900740069007600
	65000000920000000E0000004300410053004500530045004E00530049005400
	4900560045000000080000000A00000047007200650079000000000049000000
	CA8495F923CA0B478394220177907AAD0C000000700072006F00700036000000
	060000000050140000000000450000000E000000700072006F00700031003200
	0000000010200000100000000200000003000000FFFFFFFF0500000000000000
	03F81417128745292511335679A29C000C1000000200000011000000A9000000
	14000000A90076993B22109C
`

// TestSpecification reads the property set that [MS-OLEPS] gives as its
// example. It has an array, a vector of variants, a dictionary in UTF-16, and
// types that the package does not read.
func TestSpecification(t *testing.T) {
	t.Parallel()
	b, err := hex.DecodeString(strings.Join(strings.Fields(propertyBag), ""))
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	ps, err := cfb.ParsePropertySet(b)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if ps.Version != 1 || len(ps.Sections) != 1 {
		t.Fatalf("expected version 1 and 1 section, got: %d and %d", ps.Version, len(ps.Sections))
	}
	s := ps.Sections[0]
	if s.CodePage != 1200 {
		t.Errorf("expected the code page 1200, got: %d", s.CodePage)
	}
	names := map[uint32]string{
		4: "DisplayColour", 6: "MyStream", 7: "Price(GBP)", 0xC: "MyStorage", 0x27: "CaseSensitive", 0x92: "CASESENSITIVE",
	}
	if !reflect.DeepEqual(s.Names, names) {
		t.Errorf("expected %v, got: %v", names, s.Names)
	}
	exp := []cfb.Property{
		{ID: cfb.PIDCodePage, Type: cfb.VTI2, Value: int16(1200)},
		{ID: cfb.PIDLocale, Type: cfb.VTUI4, Value: uint32(0x08090000)},
		// The behavior: the names of the properties compare with case.
		{ID: 0x80000001, Type: cfb.VTUI4, Value: uint32(1)},
		{ID: 4, Type: cfb.VTBSTR, Value: cfb.CodePageString{CodePage: 1200, Bytes: []byte("G\x00r\x00e\x00y\x00\x00\x00")}},
		// VT_VERSIONED_STREAM and VT_STORED_OBJECT keep their bytes.
		{ID: 6, Type: 0x49, Value: b[384:416]},
		{ID: 7, Type: cfb.VTCY, Value: int64(1331200)},
		{ID: 0xC, Type: 0x45, Value: b[432:452]},
		{ID: 0x27, Type: cfb.VTArray | cfb.VTI1, Value: cfb.Array{
			Dims: []cfb.ArrayDimension{{Size: 3, IndexOffset: -1}, {Size: 5}},
			Values: []any{
				int8(3), int8(-8), int8(20), int8(23), int8(18),
				int8(-121), int8(69), int8(41), int8(37), int8(17),
				int8(51), int8(86), int8(121), int8(-94), int8(-100),
			},
		}},
		{ID: 0x92, Type: cfb.VTVector | cfb.VTVariant, Value: []any{
			cfb.Variant{Type: cfb.VTUI1, Value: uint8(0xA9)},
			cfb.Variant{Type: cfb.VTI8, Value: int64(-7201218164792360791)},
		}},
	}
	if len(s.Properties) != len(exp) {
		t.Fatalf("expected %d properties, got: %d", len(exp), len(s.Properties))
	}
	for i, p := range s.Properties {
		if !reflect.DeepEqual(p, exp[i]) {
			t.Errorf("expected %#v, got: %#v", exp[i], p)
		}
	}
}
