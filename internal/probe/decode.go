package probe

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

const maxDecoded = 8 << 20

// decodeBody reverses Content-Encoding (possibly a comma list, applied in order).
func decodeBody(raw []byte, encoding string) ([]byte, error) {
	encs := strings.Split(strings.ToLower(encoding), ",")
	out := raw
	for i := len(encs) - 1; i >= 0; i-- {
		e := strings.TrimSpace(encs[i])
		if e == "" || e == "identity" || len(out) == 0 {
			continue
		}
		var r io.Reader
		var err error
		switch e {
		case "gzip", "x-gzip":
			r, err = gzip.NewReader(bytes.NewReader(out))
		case "deflate":
			if zr, zerr := zlib.NewReader(bytes.NewReader(out)); zerr == nil {
				r = zr
			} else {
				r = flate.NewReader(bytes.NewReader(out))
			}
		case "br":
			r = brotli.NewReader(bytes.NewReader(out))
		case "zstd":
			d, derr := zstd.NewReader(bytes.NewReader(out))
			if derr != nil {
				return raw, derr
			}
			defer d.Close()
			r = d
		default:
			return raw, fmt.Errorf("unsupported encoding %q", e)
		}
		if err != nil {
			return raw, err
		}
		dec, err := io.ReadAll(io.LimitReader(r, maxDecoded))
		if err != nil && len(dec) == 0 {
			return raw, err
		}
		out = dec
	}
	return out, nil
}

func isText(contentType string, b []byte) bool {
	ct := strings.ToLower(contentType)
	for _, t := range []string{"text/", "json", "xml", "javascript", "ecmascript", "x-www-form-urlencoded", "svg", "yaml", "csv", "graphql"} {
		if strings.Contains(ct, t) {
			return true
		}
	}
	if len(b) == 0 {
		return true
	}
	sample := b[:min(len(b), 4096)]
	if bytes.IndexByte(sample, 0) >= 0 {
		return false
	}
	// tolerate a cut multi-byte rune at the end of the sample
	for i := 0; i < 4 && len(sample) > 0 && !utf8.Valid(sample); i++ {
		sample = sample[:len(sample)-1]
	}
	return utf8.Valid(sample)
}

func clipUTF8(b []byte, n int) string {
	if len(b) > n {
		b = b[:n]
		for i := 0; i < 4 && len(b) > 0 && !utf8.Valid(b); i++ {
			b = b[:len(b)-1]
		}
	}
	return strings.ToValidUTF8(string(b), "�")
}
