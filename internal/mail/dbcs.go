package mail

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/binary"
	"io"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/transform"
)

// dbcs.bin.gz is Python 3.13's two-byte CJK codecs as tables (overenie's dbcs_dump.py): for each codec in dbcsNames,
// 128 lead bytes (0x80–0xFF) × 256 trail bytes, the character a strict decode of the pair gives or 0, as
// little-endian uint16; then 128 bytes, 1 where the lead byte decodes alone. Decoding with errors="replace" is then:
// ASCII as itself, a pair from the table, a byte valid alone as itself, else one byte becomes U+FFFD and the next
// byte starts afresh, as CPython's multibytecodec does. Not taken over: EUC-KR's eight-byte make-up sequences.
//
//go:embed dbcs.bin.gz
var dbcsGz []byte

var dbcsNames = []string{"gb2312", "gbk", "big5", "cp950", "euc_kr", "cp949"}

type dbcsTable struct {
	pair  [128 * 256]uint16
	alone [128]bool
}

var dbcsTables = func() map[string]*dbcsTable {
	r, err := gzip.NewReader(bytes.NewReader(dbcsGz))
	if err != nil {
		panic(err)
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		panic(err)
	}
	size := 128*256*2 + 128
	if len(raw) != size*len(dbcsNames) {
		panic("dbcs.bin.gz: wrong size")
	}
	out := map[string]*dbcsTable{}
	for i, name := range dbcsNames {
		b := raw[i*size:]
		t := &dbcsTable{}
		for j := range t.pair {
			t.pair[j] = binary.LittleEndian.Uint16(b[2*j:])
		}
		for j := range t.alone {
			t.alone[j] = b[128*256*2+j] == 1
		}
		out[name] = t
	}
	return out
}()

func dbcs(name string) encoding.Encoding { return dbcsEnc{dbcsTables[name]} }

type dbcsEnc struct{ t *dbcsTable }

func (e dbcsEnc) NewDecoder() *encoding.Decoder {
	return &encoding.Decoder{Transformer: dbcsDec{t: e.t}}
}
func (dbcsEnc) NewEncoder() *encoding.Encoder { return encoding.Nop.NewEncoder() }

type dbcsDec struct {
	transform.NopResetter
	t *dbcsTable
}

func (d dbcsDec) Transform(dst, src []byte, atEOF bool) (int, int, error) {
	nDst, nSrc := 0, 0
	for nSrc < len(src) {
		c := src[nSrc]
		r, size := rune(c), 1
		if c >= 0x80 {
			r = utf8.RuneError
			if nSrc+1 < len(src) {
				if v := d.t.pair[int(c-0x80)*256+int(src[nSrc+1])]; v != 0 {
					r, size = rune(v), 2
				}
			} else if !atEOF {
				return nDst, nSrc, transform.ErrShortSrc
			}
			if size == 1 && d.t.alone[c-0x80] {
				r = rune(c)
			}
		}
		if nDst+utf8.RuneLen(r) > len(dst) {
			return nDst, nSrc, transform.ErrShortDst
		}
		nDst += utf8.EncodeRune(dst[nDst:], r)
		nSrc += size
	}
	return nDst, nSrc, nil
}
