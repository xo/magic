package pack50

// goldens are archives that were compared with those of rars, byte for byte.
var goldens = []struct {
	name    string
	members func() [][]byte
	options Options
	sum     string
}{
	{"small 0", smallSamples, Options{Level: 0}, "3acdecb69ab88b42"},
	{"small 1", smallSamples, Options{Level: 1}, "a9154cf69bf477cf"},
	{"small 2", smallSamples, Options{Level: 2}, "acc9c3fe9fbce763"},
	{"small 3", smallSamples, Options{Level: 3}, "cd66512ce5fc06ae"},
	{"small 4", smallSamples, Options{Level: 4}, "099cedf97e2aa3ad"},
	{"small 5", smallSamples, Options{Level: 5}, "e8b804e4ed88094b"},
	{"small 3 plain", smallSamples, Options{Level: 3, Search: None}, "2c081319942100bd"},
	{"small 5 plain", smallSamples, Options{Level: 5, Search: None}, "9a0c29f6c3a2a935"},
	{"small 1 solid", smallSamples, Options{Level: 1, Solid: true}, "984cd1c02f8e84f9"},
	{"small 2 solid", smallSamples, Options{Level: 2, Solid: true}, "75dc8b62878bcfb4"},
	{"small 3 solid", smallSamples, Options{Level: 3, Solid: true}, "eec448a5fa2163a1"},
	{"small 5 solid", smallSamples, Options{Level: 5, Solid: true}, "e2f79b7618aec563"},
	{"small 3 rar7", smallSamples, Options{Level: 3, V7: true, Dict: 132 << 10}, "9c05eb0651c3c6d0"},
	{"small 4 rar7 solid", smallSamples, Options{Level: 4, V7: true, Dict: 132 << 10, Solid: true}, "6a27e735b0c8a1bd"},
	{"small 3 e8", smallSamples, Options{Level: 3, Search: Named, Filter: Filter{Kind: E8}}, "47b92a7ea92586e5"},
	{"small 1 e8e9", smallSamples, Options{Level: 1, Search: Named, Filter: Filter{Kind: E8E9}}, "31387a28cdb2a7ac"},
	{"small 3 arm", smallSamples, Options{Level: 3, Search: Named, Filter: Filter{Kind: ARM}}, "b8f3c41c723741df"},
	{"small 2 delta", smallSamples, Options{Level: 2, Search: Named, Filter: Filter{Kind: Delta, Channels: 2}}, "e452e7f679aacf66"},
	{"large 1", largeSamples, Options{Level: 1}, "8f133bd91d3ad940"},
	{"large 3", largeSamples, Options{Level: 3}, "cf6f15686d5e1dcb"},
	{"large 3 solid", largeSamples, Options{Level: 3, Solid: true, Dict: 128 << 10}, "7d9170acfc0de8f1"},
	{"long 1", longSamples, Options{Level: 1}, "ff54497415ee65da"},
	{"long 2", longSamples, Options{Level: 2}, "5db5fa600d11dec0"},
	{"long 3 plain", longSamples, Options{Level: 3, Search: None, Dict: 128 << 10}, "0a76606883ccc9ca"},
	{"long 3", longSamples, Options{Level: 3, Dict: 1 << 20}, "96ebe25a650a9f4b"},
}
