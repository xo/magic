# D80. lzx reads LZX DELTA, and cfb reads more code pages and arrays

Status: Decided. Amends D61. Amends D62.

D61 and D62 left out parts of the formats that ivy reads. The backlog held
them, and a maintainer asked on 2026-12-25 to clear it.

## The decision

1. `lzx.NewDeltaDecoder(windowSize int, ref []byte) (*Decoder, error)` makes
   a decoder of LZX DELTA, as [MS-PATCH] specifies it: windows up to 32 MiB,
   matches up to a whole frame, and reference data. The caller reads the size
   before each frame.
2. `CodePageString.Text` of `cfb` also decodes the code pages 874, 1250, 1251,
   1253 to 1258, and 10000, which is Mac OS Roman. The tables come from the
   Encoding Standard of WHATWG, under the BSD 3-clause license.
   `cfb/LICENSE.whatwg` holds it. D62 gave `cfb` only the MIT license.
3. A property of type VT_ARRAY holds a `cfb.Array`. An array that is damaged,
   or that holds a type that the package does not read, keeps its bytes.

`cfb` does not decode the code pages with two bytes for a character: 932, 936,
949 and 950. Their tables take about 57 KB compressed, and each program that
imports `cfb` would hold them. ivy can convert the bytes with
`golang.org/x/text`. This answers question 33.

## How the tests check them

1. The tests of `lzx` decode the two examples of [MS-PATCH], and data that the
   encoder of the tests wrote with each window size. No file that a program of
   Microsoft wrote was found.
2. The tables were compared once with the codecs of Python and with the files
   of the Unicode Consortium. They differ only in bytes that a code page does
   not use, and in the byte 0xCA of code page 1255, where the tables agree
   with Microsoft.
3. Page 10000 follows the table of Apple. The older table of Microsoft differs
   in 3 bytes.
4. A test of `cfb` reads the example of [MS-OLEPS] with an array, and checks
   each property.

[MS-PATCH]: https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-patch/
[MS-OLEPS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-oleps/
