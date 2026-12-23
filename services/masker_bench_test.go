package services

import (
	"io"
	"strings"
	"testing"
)

// BenchmarkMaskingWriter_DefaultPresets: typical agent output (code + logs)
// through every default preset.
func BenchmarkMaskingWriter_DefaultPresets(b *testing.B) {
	cfg := NewConfigService().InitDefaultConfig().MaskStdout
	line := "2026-11-09T10:00:00Z INFO building package github.com/x/y: ok (1.2s) func main() { fmt.Println(\"hi\") }\n"
	chunk := []byte(strings.Repeat(line, 400)) // ~44 KB
	mw, err := NewMaskingWriter(io.Discard, cfg)
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(chunk)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := mw.Write(chunk); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkMaskingWriter_LongLine: 1 MB without a newline, as a pipe delivers
// it, through every default preset. "secrets" names one every few hundred bytes.
func BenchmarkMaskingWriter_LongLine(b *testing.B) {
	for name, unit := range map[string]string{
		"json":    `{"id":12345,"name":"building package github.com/x/y","ok":true,"url":"https://example.com/a?b=c"},`,
		"secrets": `{"id":12345,"token":"a1b2c3d4e5f6g7h8","password":"","url":"https://u:p4ssw0rd@example.com/a"},`,
		"names":   "token=",
		"base64":  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ",
	} {
		b.Run(name, func(b *testing.B) {
			line := []byte(strings.Repeat(unit, 1<<20/len(unit)))
			mw, err := NewMaskingWriter(io.Discard, NewConfigService().InitDefaultConfig().MaskStdout)
			if err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(len(line)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				for rest := line; len(rest) > 0; {
					n := min(32<<10, len(rest))
					if _, err := mw.Write(rest[:n]); err != nil {
						b.Fatal(err)
					}
					rest = rest[n:]
				}
				_, _ = mw.Write([]byte("\n"))
			}
		})
	}
}
