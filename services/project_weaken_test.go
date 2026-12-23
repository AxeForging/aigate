package services

import (
	"bytes"
	"strings"
	"testing"

	"github.com/AxeForging/aigate/domain"
)

// What a project file adds to masking can hide more, never less: the person's
// own rules see the output first and as it was written.
func TestProjectRules_MaskingOnlyHidesMore(t *testing.T) {
	key := "sk-ant-" + "api03-thisisafakekeyfortesting1234567890"
	own := domain.MaskStdout{Presets: []string{"anthropic"}, Patterns: []domain.MaskPattern{
		{Regex: `ticket:[a-z]+-[0-9]+`}, {Regex: `AKIA[0-9A-Z]{16}:[a-z]+-[0-9]+`},
	}}
	long := strings.Repeat("x", maskMaxHold-20)
	for _, tc := range []struct{ name, project, out, secret string }{
		{"hides more", "{patterns: [{regex: 'widget-[0-9]+'}]}", "widget-42 is the end", "widget-42"},
		{"cuts a match short", "{patterns: [{regex: 'ticket:'}]}", "ticket:canary-42\n", "canary-42"},
		{"cuts it with a preset", "{presets: [aws_key]}", "AKIA0123456789ABCDEF:canary-42\n", "canary-42"},
		{"takes the whole line", "{patterns: [{regex: '^x.*', show_prefix: 100000}]}", long + key + "\n", "testing"},
		{"can't be used", "{presets: [nope], patterns: [{regex: '['}]}", key + "\n", "fakekey"},
		{"covers nothing", "{patterns: [{regex: 'x*'}]}", key + "\n", "fakekey"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := projectIn(t, &domain.Config{MaskStdout: own}, "mask_stdout: "+tc.project)
			merged := NewConfigService().Merge(&domain.Config{MaskStdout: own}, r.Config)
			usable, _ := UsableMasking(merged.MaskStdout)
			for _, size := range []int{1, 7, 1000, len(tc.out)} {
				var out bytes.Buffer
				w, err := NewMaskingWriter(&out, usable)
				if err != nil {
					t.Fatal(err)
				}
				w.idle = 1 << 40
				for rest := []byte(tc.out); len(rest) > 0; rest = rest[min(size, len(rest)):] {
					_, _ = w.Write(rest[:min(size, len(rest))])
				}
				_ = w.Flush()
				if tc.name == "hides more" && out.String() != "*** is the end" {
					t.Errorf("in pieces of %d: %q", size, out.String())
				}
				if got := out.String(); strings.Contains(got, tc.secret) {
					t.Errorf("in pieces of %d: %q", size, got[max(0, len(got)-120):])
				}
			}
		})
	}
}

// With nothing usable in the person's own list the defaults apply, also when
// the project has something usable.
func TestProjectRules_MaskingDefaultsStay(t *testing.T) {
	own := &domain.Config{MaskStdout: domain.MaskStdout{Presets: []string{"antropic"}}}
	r, _ := projectIn(t, own, "mask_stdout: {presets: [slack]}")
	usable, problems := UsableMasking(NewConfigService().Merge(own, r.Config).MaskStdout)
	var out bytes.Buffer
	w, err := NewMaskingWriter(&out, usable)
	if err != nil || len(problems) == 0 {
		t.Fatal(err, problems)
	}
	_, _ = w.Write([]byte("sk-ant-" + "api03-thisisafakekeyfortesting1234567890\nxoxb-" + "1234567890-abcdef\n"))
	_ = w.Flush()
	if got := out.String(); strings.Contains(got, "fakekey") || strings.Contains(got, "abcdef") {
		t.Errorf("shown: %q", got)
	}
}

// Without hosts of the person's own the network is open, and any list closes
// it to the hosts on it. With some, a project's list changes nothing by itself.
func TestProjectRules_HostListOnlyCloses(t *testing.T) {
	const project = "allow_net: [b.example, '0.0.0.0/0']"
	for want, own := range map[string][]string{"b.example 0.0.0.0/0": nil, "a.example": {"a.example"}} {
		global := &domain.Config{AllowNet: own}
		r, _ := projectIn(t, global, project)
		if got := strings.Join(NewConfigService().Merge(global, r.Config).AllowNet, " "); got != want {
			t.Errorf("with %q of your own: %q, want %q", own, got, want)
		}
	}
}
