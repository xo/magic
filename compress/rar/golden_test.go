package rar

import "time"

// goldenArchives holds the start of the SHA-256 of archives. rars writes the
// same bytes for each of them.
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
	{"rar50 recovery", WriterOptions{Format: RAR50, Store: true, Recovery: 10}, false, "3284a3597734788f"},
	{"rar50 quick open", WriterOptions{Format: RAR50, Name: "first.rar", Created: time.Unix(1700000000, 0), BLAKE2sp: true, QuickOpen: true}, false, "214b36112194226a"},
	{"rar15 volumes", WriterOptions{Format: RAR15, VolumeSize: 4000}, false, "8e089dbb56484573"},
	{"rar20 volumes", WriterOptions{Format: RAR20, VolumeSize: 4000}, false, "90b8778186acb8ca"},
	{"rar29 volumes", WriterOptions{Format: RAR29, VolumeSize: 4000}, false, "7738a1d610ad34d4"},
	{"rar50 volumes", WriterOptions{Format: RAR50, VolumeSize: 4000}, false, "b0154e9ac3ab6008"},
	{"rar50 recovery volumes", WriterOptions{Format: RAR50, Password: "sesame", Recovery: 20, VolumeSize: 4000}, false, "6760d8a81c4f0744"},
	{"rar13 volumes", WriterOptions{Format: RAR13, VolumeSize: 4000}, true, "7b351c0abbaef3ca"},
}
