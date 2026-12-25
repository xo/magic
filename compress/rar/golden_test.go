package rar

import "time"

// goldenArchives holds the start of the SHA-256 of archives. rars writes the
// same bytes for each of them, except for the flag of rebuilt50 in RAR 5.
var goldenArchives = []struct {
	name    string
	options WriterOptions
	one     bool // The archive holds only the first file.
	digest  string
}{
	{"rar13 default", WriterOptions{Format: RAR13}, false, "104faa634dc6a3e4"},
	{"rar15 default", WriterOptions{Format: RAR15}, false, "1d3b0440caea3611"},
	{"rar20 default", WriterOptions{Format: RAR20}, false, "a0a650dc66fe469e"},
	{"rar29 default", WriterOptions{Format: RAR29}, false, "25e859c843e4e630"},
	{"rar50 default", WriterOptions{Format: RAR50}, false, "87e3eb2bcacc248d"},
	{"rar70 default", WriterOptions{Format: RAR70}, false, "87e3eb2bcacc248d"},
	{"rar13 level 1", WriterOptions{Format: RAR13, Level: 1}, false, "73f8a9b2fa969a82"},
	{"rar15 level 1", WriterOptions{Format: RAR15, Level: 1}, false, "ebd1e52773cecd7d"},
	{"rar20 level 1", WriterOptions{Format: RAR20, Level: 1}, false, "78e6590cdddc1876"},
	{"rar29 level 1", WriterOptions{Format: RAR29, Level: 1}, false, "1d38bd5584848a68"},
	{"rar50 level 1", WriterOptions{Format: RAR50, Level: 1}, false, "44c7a2ee1086aad7"},
	{"rar13 level 5", WriterOptions{Format: RAR13, Level: 5}, false, "104faa634dc6a3e4"},
	{"rar15 level 5", WriterOptions{Format: RAR15, Level: 5}, false, "a7e692c8da100ac1"},
	{"rar20 level 5", WriterOptions{Format: RAR20, Level: 5}, false, "e81459c521a2e4aa"},
	{"rar29 level 5", WriterOptions{Format: RAR29, Level: 5}, false, "050d0fddd1c87ebc"},
	{"rar50 level 5", WriterOptions{Format: RAR50, Level: 5}, false, "e1f31760274f011f"},
	{"rar13 solid", WriterOptions{Format: RAR13, Solid: true}, false, "bfa6a328a11304df"},
	{"rar15 solid", WriterOptions{Format: RAR15, Solid: true}, false, "e8e32cf7666213ba"},
	{"rar20 solid", WriterOptions{Format: RAR20, Solid: true}, false, "5fa21b413264a7a1"},
	{"rar29 solid", WriterOptions{Format: RAR29, Solid: true}, false, "a67687a97fdbc8bd"},
	{"rar50 solid", WriterOptions{Format: RAR50, Solid: true}, false, "3cd0e3138e80a6e6"},
	{"rar13 password comment", WriterOptions{Format: RAR13, Password: "sesame", Comment: "a comment"}, false, "36075b13b8ade49f"},
	{"rar15 password comment", WriterOptions{Format: RAR15, Password: "sesame", Comment: "a comment"}, false, "ba4e0f11a0e305e6"},
	{"rar20 password comment", WriterOptions{Format: RAR20, Password: "sesame", Comment: "a comment"}, false, "cf4d5099f530bc91"},
	{"rar29 password comment", WriterOptions{Format: RAR29, Password: "sesame", Comment: "a comment"}, false, "4921ff76e2bd9f2a"},
	{"rar50 password comment", WriterOptions{Format: RAR50, Password: "sesame", Comment: "a comment"}, false, "62555395e85fe4a2"},
	{"rar29 headers comment", WriterOptions{Format: RAR29, Password: "sesame", EncryptHeaders: true, Comment: "a comment"}, false, "eb30aea0ace6b3ba"},
	{"rar50 headers comment", WriterOptions{Format: RAR50, Password: "sesame", EncryptHeaders: true, Comment: "a comment"}, false, "b8608ced282264da"},
	{"rar20 recovery", WriterOptions{Format: RAR20, Store: true, Recovery: 10}, false, "4bf6e71ca3d204a2"},
	{"rar29 recovery", WriterOptions{Format: RAR29, Store: true, Recovery: 10}, false, "b154c2f1d260305b"},
	{"rar50 recovery", WriterOptions{Format: RAR50, Store: true, Recovery: 10}, false, "23aeadb1e90dce0e"},
	{"rar50 quick open", WriterOptions{Format: RAR50, Name: "first.rar", Created: time.Unix(1700000000, 0), BLAKE2sp: true, QuickOpen: true}, false, "b3c4d205f5d9daef"},
	{"rar15 volumes", WriterOptions{Format: RAR15, VolumeSize: 4000}, false, "8e089dbb56484573"},
	{"rar20 volumes", WriterOptions{Format: RAR20, VolumeSize: 4000}, false, "90b8778186acb8ca"},
	{"rar29 volumes", WriterOptions{Format: RAR29, VolumeSize: 4000}, false, "7738a1d610ad34d4"},
	{"rar50 volumes", WriterOptions{Format: RAR50, VolumeSize: 4000}, false, "b0154e9ac3ab6008"},
	{"rar50 recovery volumes", WriterOptions{Format: RAR50, Password: "sesame", Recovery: 20, VolumeSize: 4000}, false, "bdb46dfaeec613d6"},
	{"rar13 volumes", WriterOptions{Format: RAR13, VolumeSize: 4000}, true, "7b351c0abbaef3ca"},
	{"rar29 ppmd", WriterOptions{Format: RAR29, Coding: CodingPPMd}, false, "0bc22c4801711b84"},
	{"rar29 ppmd solid", WriterOptions{Format: RAR29, Level: 5, Solid: true, Coding: CodingPPMd}, false, "78a2d2ca71fdcd62"},
	{"rar29 no filter", WriterOptions{Format: RAR29, Filter: Filter{Kind: FilterNone}}, false, "2458e5d5e05880c1"},
	{"rar50 no filter", WriterOptions{Format: RAR50, Filter: Filter{Kind: FilterNone}}, false, "02d2457e324d9efb"},
	{"rar29 no filter solid", WriterOptions{Format: RAR29, Solid: true, Filter: Filter{Kind: FilterNone}}, false, "3aa419ba42c27279"},
	{"rar50 no filter solid", WriterOptions{Format: RAR50, Solid: true, Filter: Filter{Kind: FilterNone}}, false, "841dd651ad68513e"},
	{"rar29 e8", WriterOptions{Format: RAR29, Filter: Filter{Kind: FilterE8}}, false, "83dd56718e5671c3"},
	{"rar50 e8", WriterOptions{Format: RAR50, Filter: Filter{Kind: FilterE8}}, false, "5159c8542a1b0c67"},
	{"rar29 e8e9", WriterOptions{Format: RAR29, Filter: Filter{Kind: FilterE8E9}}, false, "cca9d93cb3526ccc"},
	{"rar50 e8e9", WriterOptions{Format: RAR50, Filter: Filter{Kind: FilterE8E9}}, false, "198e7fe35b0c45f5"},
	{"rar29 delta", WriterOptions{Format: RAR29, Filter: Filter{Kind: FilterDelta, Channels: 2}}, false, "026305c2734214b6"},
	{"rar50 delta", WriterOptions{Format: RAR50, Filter: Filter{Kind: FilterDelta, Channels: 2}}, false, "178d03de6f227968"},
	{"rar50 arm", WriterOptions{Format: RAR50, Filter: Filter{Kind: FilterARM}}, false, "1e3fffa26dd9f1d0"},
	{"rar70 arm", WriterOptions{Format: RAR70, Filter: Filter{Kind: FilterARM}}, false, "1e3fffa26dd9f1d0"},
	{"rar29 itanium", WriterOptions{Format: RAR29, Filter: Filter{Kind: FilterItanium}}, false, "f37d5ca461514d35"},
	{"rar29 audio", WriterOptions{Format: RAR29, Filter: Filter{Kind: FilterAudio, Channels: 2}}, false, "e2f87a899a7870bb"},
	{"rar50 e8e9 volumes", WriterOptions{Format: RAR50, Filter: Filter{Kind: FilterE8E9}, VolumeSize: 4000}, false, "90b096a4f1e96150"},
	{"rar70 dictionary", WriterOptions{Format: RAR70, Dictionary: 6291456}, false, "20c6d3556f25d254"},
	{"rar29 rgb", WriterOptions{Format: RAR29, Filter: Filter{Kind: FilterRGB, Width: 600}}, true, "7049455d1e048c51"},
}

// goldenCopies holds the start of the SHA-256 of archives that goldenCopy
// changed. rars writes the same bytes for each of them, except for the flag of
// rebuilt50 in RAR 5.
var goldenCopies = []struct {
	name    string
	options WriterOptions
	digest  string
}{
	{"rar13", WriterOptions{Format: RAR13}, "5f91f6c0d5c51cfb"},
	{"rar15", WriterOptions{Format: RAR15, Comment: "a comment"}, "de6a425f30eb2629"},
	{"rar20", WriterOptions{Format: RAR20, Recovery: 10}, "df65dcd5d1ead2d7"},
	{"rar29", WriterOptions{Format: RAR29, Recovery: 10, Comment: "a comment"}, "a4fdc7976879868a"},
	{"rar29 password", WriterOptions{Format: RAR29, Password: "sesame"}, "0ec117fea9bf7946"},
	{"rar29 headers", WriterOptions{Format: RAR29, Password: "sesame", EncryptHeaders: true}, "403d4594aa717707"},
	{"rar50", WriterOptions{Format: RAR50}, "6019ba9942b99612"},
	{"rar50 all", WriterOptions{Format: RAR50, Recovery: 10, QuickOpen: true, BLAKE2sp: true, Comment: "a comment"}, "e2271dcd927605e2"},
	{"rar50 password", WriterOptions{Format: RAR50, Password: "sesame"}, "e94c2b8d1c82fad8"},
	{"rar50 headers", WriterOptions{Format: RAR50, Password: "sesame", EncryptHeaders: true, QuickOpen: true}, "027e670ec8ff8a64"},
}
