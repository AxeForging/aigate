package services

import "bytes"

// lineView is a line as a person sees it: colour codes gone, cursor moves
// turned into the space or line break they look like. Presets match on text,
// so a colour change inside a secret can't hide it, and hide edits the raw
// line, so every code survives.
type lineView struct {
	raw, text []byte
	at        []int // at[i] is where text[i] starts in raw; nil when they are the same
}

func newLineView(raw []byte) lineView {
	if bytes.IndexByte(raw, 0x1b) < 0 {
		return lineView{raw: raw, text: raw}
	}
	v := lineView{raw: raw, text: make([]byte, 0, len(raw)), at: make([]int, 0, len(raw))}
	for i := 0; i < len(raw); {
		c, n := raw[i], 1
		if c == 0x1b {
			size, looks := escapeCode(raw[i:])
			if size < 0 {
				break // a code cut short prints nothing yet
			}
			if size > 0 {
				if looks == 0 {
					i += size
					continue
				}
				c, n = looks, size
			}
		}
		v.text, v.at = append(v.text, c), append(v.at, i)
		i += n
	}
	return v
}

// rawStart is where text[i] starts in raw.
func (v lineView) rawStart(i int) int {
	if v.at == nil {
		return i
	}
	if i == len(v.at) {
		return len(v.raw)
	}
	return v.at[i]
}

// rawEnd is where text[:i] ends in raw, before any code that follows it.
func (v lineView) rawEnd(i int) int {
	if v.at == nil || i == 0 {
		return i
	}
	start := v.at[i-1]
	if size, _ := escapeCode(v.raw[start:]); size > 0 {
		return start + size
	}
	return start + 1
}

// hide returns raw with each span's secret replaced by ***, keeping the escape
// codes that were inside it.
func (v lineView) hide(spans []maskSpan) []byte {
	out := make([]byte, 0, len(v.raw))
	pos := 0
	for _, s := range spans {
		from, to := v.rawStart(s.hide), v.rawEnd(s.hideEnd)
		out = append(append(out, v.raw[pos:from]...), "***"...)
		for i := from; v.at != nil && i < to; {
			size, _ := escapeCode(v.raw[i:to])
			if size > 0 {
				out = append(out, v.raw[i:i+size]...)
			}
			i += max(size, 1)
		}
		pos = max(from, to)
	}
	return append(out, v.raw[pos:]...)
}

// escapeCode measures the terminal code b starts with: its size (0 when b
// doesn't start with a known one, -1 when it is cut short) and the character
// it looks like on screen (0 for colours and other codes that print nothing).
func escapeCode(b []byte) (size int, looks byte) {
	if len(b) == 0 || b[0] != 0x1b {
		return 0, 0
	}
	if len(b) == 1 {
		return -1, 0
	}
	switch b[1] {
	case '(': // character set, sent by `tput sgr0`
		if len(b) == 2 {
			return -1, 0
		}
		return 3, 0
	case '[':
	default:
		return 0, 0
	}
	for i := 2; i < len(b); i++ {
		switch c := b[i]; {
		case c >= 0x20 && c < 0x40: // parameters
		case c == 'm' || c == 'K' || c == 'h' || c == 'l':
			return i + 1, 0
		case c == 'C': // cursor right: TUIs send it instead of a space
			return i + 1, ' '
		case c >= 0x40 && c < 0x7f: // the cursor goes elsewhere
			return i + 1, '\n'
		default:
			return 0, 0
		}
	}
	return -1, 0
}
