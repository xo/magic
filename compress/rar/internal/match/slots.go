// Copyright 2026 Gareth Davidson and the rars contributors. Under the Apache
// License 2.0, in the LICENSE file of compress/rar.
//
// This file translates src/codec/lz_slots.rs of the crate rars, at the commit
// that docs/upstream/upstreams.tsv names (D74).

package match

import "math/bits"

// The slots of the lengths and the offsets of RAR 2.0 and 2.9. RAR 2.0 uses
// the first 48 slots of offsets, and RAR 2.9 all 60.
var (
	LengthBases = [28]int{
		0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112,
		128, 160, 192, 224,
	}
	LengthBits = [28]uint8{
		0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
	}
	OffsetBases = [60]int{
		0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024,
		1536, 2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304,
		131072, 196608, 262144, 327680, 393216, 458752, 524288, 589824, 655360, 720896, 786432,
		851968, 917504, 983040, 1048576, 1310720, 1572864, 1835008, 2097152, 2359296, 2621440,
		2883584, 3145728, 3407872, 3670016, 3932160,
	}
	OffsetBits = [60]uint8{
		0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
		13, 13, 14, 14, 15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 18, 18,
		18, 18, 18, 18, 18, 18, 18, 18, 18, 18,
	}
	ShortBases = [8]int{0, 4, 8, 16, 32, 64, 128, 192}
	ShortBits  = [8]uint8{2, 2, 3, 4, 5, 6, 6, 6}
)

var (
	lengthSlots = slotsOf(LengthBases[:])
	shortSlots  = slotsOf(ShortBases[:])
)

// slotsOf gives the last slot whose base is not above each value.
func slotsOf(bases []int) (slots [256]uint8) {
	slot := 0
	for v := range slots {
		for slot+1 < len(bases) && bases[slot+1] <= v {
			slot++
		}
		slots[v] = uint8(slot)
	}
	return slots
}

// LengthSlot gives the slot and the extra value of a length less the minimum
// of its format, which is at most 255.
func LengthSlot(adjusted int) (slot, extra int) {
	slot = int(lengthSlots[adjusted])
	return slot, adjusted - LengthBases[slot]
}

// ShortSlot gives the slot and the extra value of the offset less one of a
// match of two bytes, which is at most 255.
func ShortSlot(adjusted int) (slot, extra int) {
	slot = int(shortSlots[adjusted])
	return slot, adjusted - ShortBases[slot]
}

// OffsetSlot gives the slot and the extra value of an offset less one, which
// is below 4 MiB.
func OffsetSlot(adjusted int) (slot, extra int) {
	switch {
	case adjusted < 4:
		slot = adjusted
	case adjusted < 0x40000:
		top := bits.Len32(uint32(adjusted)) - 1
		slot = 2*top + adjusted>>(top-1)&1
	case adjusted < 0x100000:
		slot = 32 + adjusted>>16
	default:
		slot = 44 + adjusted>>18
	}
	return slot, adjusted - OffsetBases[slot]
}
