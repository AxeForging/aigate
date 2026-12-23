package services

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/AxeForging/aigate/domain"
)

func defaultMask() domain.MaskStdout { return NewConfigService().InitDefaultConfig().MaskStdout }

func TestMaskingWriter_NewSecretKinds(t *testing.T) {
	for _, c := range secretCases(t) {
		t.Run(c.name, func(t *testing.T) {
			if got := maskOnce(t, defaultMask(), c.in+"\n"); got != c.want+"\n" {
				t.Errorf("in   %q\ngot  %q\nwant %q", c.in, got, c.want+"\n")
			}
		})
	}
}

// TestMaskingWriter_CatchesGeneratedKeys: keys as services hand them out are
// recognized by shape in every way of writing them. Fixed seed.
func TestMaskingWriter_CatchesGeneratedKeys(t *testing.T) {
	const hexa, base36 = "0123456789abcdef", "0123456789abcdefghijklmnopqrstuvwxyz"
	const base62 = base36 + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	rnd := rand.New(rand.NewPCG(1, 2))
	for _, kind := range []struct {
		name, alphabet string
		size           int
	}{{"hex 32", hexa, 32}, {"base36 24", base36, 24}, {"base62 20", base62, 20}, {"base62 32", base62, 32}, {"base64url 43", base62 + "-_", 43}, {"base64 40", base62 + "+/", 40}} {
		for _, form := range []string{"--token %s", "token=%s", `"token":"%s"`, "token: %s", "token = %s"} {
			const tries = 2000
			missed := 0
			for range tries {
				key := make([]byte, kind.size)
				for i := range key {
					key[i] = kind.alphabet[rnd.IntN(len(kind.alphabet))]
				}
				if strings.Contains(maskOnce(t, presets("secret_value"), fmt.Sprintf(form, key)+"\n"), string(key)) {
					missed++
				}
			}
			t.Logf("%s as %s: missed %d of %d", kind.name, form, missed, tries)
			if missed > tries*3/100 {
				t.Errorf("%s as %s: missed %d of %d, want at most 3%%", kind.name, form, missed, tries)
			}
		}
	}
}

func TestMaskingWriter_LeavesLookalikesAlone(t *testing.T) {
	for _, line := range untouchedLines(t) {
		if got := maskOnce(t, defaultMask(), line+"\n"); got != line+"\n" {
			t.Errorf("changed:\n in  %q\n got %q", line, got)
		}
	}
}

// TestMaskingWriter_EverySplitGivesTheSameOutput: however the bytes arrive,
// what comes out equals the output for the whole line, with no part of a
// secret shown on the way.
func TestMaskingWriter_EverySplitGivesTheSameOutput(t *testing.T) {
	var lines []string
	for _, c := range secretCases(t) {
		lines = append(lines, c.in, "some text before it "+c.in+" and more words after it")
	}
	lines = append(lines, untouchedLines(t)...)
	for _, line := range lines {
		want := maskOnce(t, defaultMask(), line+"\n")
		check := func(how string, chunks ...string) {
			mw, buf := newMasker(t, defaultMask())
			for _, c := range chunks {
				if _, err := mw.Write([]byte(c)); err != nil {
					t.Fatal(err)
				}
				if !strings.HasPrefix(want, buf.String()) {
					t.Fatalf("%s: shown early %q\nwant a prefix of %q", how, buf.String(), want)
				}
			}
			_ = mw.Flush()
			if got := buf.String(); got != want {
				t.Fatalf("%s:\ngot  %q\nwant %q", how, got, want)
			}
		}
		for i := 1; i < len(line); i++ {
			check(fmt.Sprintf("split at %d", i), line[:i], line[i:]+"\n")
		}
		check("byte by byte", strings.Split(line+"\n", "")...)
	}
}

// TestMaskingWriter_LongJWT: a token larger than the hold limit is masked to
// its last byte, whatever the chunk size, and the text after it is shown.
func TestMaskingWriter_LongJWT(t *testing.T) {
	long := fakeJWT[:60] + strings.Repeat("Ab3_", 5*maskMaxHold/4) + "." + strings.Repeat("s1G-", 100)
	for _, size := range []int{1, 7, 1000, 4095, 4096, 4097, 9000} {
		mw, buf := newMasker(t, defaultMask())
		in := "jwt: " + long + "\x1b[0m end of it now\n"
		for len(in) > 0 {
			n := min(size, len(in))
			_, _ = mw.Write([]byte(in[:n]))
			in = in[n:]
		}
		if got := buf.String(); got != "jwt: eyJ***\x1b[0m end of it now\n" {
			t.Errorf("chunks of %d: %.200q (%d bytes)", size, got, len(got))
		}
	}
}

// TestMaskingWriter_LongNamedValue: a value is hidden to its end however long
// it is, also when it is longer than what may be held back.
func TestMaskingWriter_LongNamedValue(t *testing.T) {
	for _, size := range []int{255, 256, 257, 3000, 3 * maskMaxHold} {
		val := strings.Repeat(fakeVal, size/len(fakeVal)+1)[:size]
		for _, form := range []string{"API_KEY=%s next", `{"token":"%s","a":1}`} {
			for _, chunk := range []int{1 << 20, 1000, 4096} {
				mw, buf := newMasker(t, defaultMask())
				for in := fmt.Sprintf(form, val) + "\n"; len(in) > 0; {
					n := min(chunk, len(in))
					_, _ = mw.Write([]byte(in[:n]))
					in = in[n:]
				}
				if got, want := buf.String(), fmt.Sprintf(form, "***")+"\n"; got != want {
					t.Errorf("%d bytes as %s in chunks of %d: %.200q", size, form, chunk, got)
				}
			}
		}
	}
}

// TestMaskingWriter_PauseInsideSecret: output that pauses inside a secret that
// is already recognizable releases the mask, then swallows the rest.
func TestMaskingWriter_PauseInsideSecret(t *testing.T) {
	cases := []struct{ name, a, b, want string }{
		{"jwt", "t " + fakeJWT[:70], fakeJWT[70:] + " ok", "t eyJ*** ok"},
		{"env", "API_KEY=" + fakeVal[:12], fakeVal[12:] + " ok", "API_KEY=*** ok"},
		{"colour code right after the pause", "API_KEY=" + fakeVal[:12], "\x1b[1m" + fakeVal[12:] + "\x1b[0m ok", "API_KEY=***\x1b[1m\x1b[0m ok"},
		{"quoted, with a space left", `--password "` + fakePW, ` more" ok`, `--password "***" ok`},
		{"nothing left to swallow", "API_KEY=" + fakeVal, "\nnext words here\n", "API_KEY=***\nnext words here\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for _, bytewise := range []bool{false, true} {
				mw, buf := newMasker(t, defaultMask())
				_, _ = mw.Write([]byte(c.a))
				_ = mw.Flush() // what the idle timer does
				if bytewise {
					for _, b := range []byte(c.b) {
						_, _ = mw.Write([]byte{b})
					}
				} else {
					_, _ = mw.Write([]byte(c.b))
				}
				_ = mw.Flush()
				if got := buf.String(); got != c.want {
					t.Errorf("bytewise=%v: got %q, want %q", bytewise, got, c.want)
				}
			}
		})
	}
}

// TestMaskingWriter_LongLineHoldsItsTail: on a long line without spaces (JSON
// from an API) a secret cut by any chunk border stays masked.
func TestMaskingWriter_LongLineHoldsItsTail(t *testing.T) {
	secret := `"access_token":"` + fakeVal + `",`
	line := "{" + strings.Repeat(`"id":12345,"name":"abc",`, 400) + secret + strings.Repeat(`"k":true,`, 900) + `"z":0}` + "\n"
	want := strings.Replace(line, fakeVal, "***", 1)
	at := strings.Index(line, secret)
	for cut := at; cut <= at+len(secret); cut++ {
		mw, buf := newMasker(t, defaultMask())
		_, _ = mw.Write([]byte(line[:cut]))
		_, _ = mw.Write([]byte(line[cut:]))
		if got := buf.String(); got != want {
			t.Fatalf("cut at %d: secret shown: %v, same length: %v", cut-at, strings.Contains(got, fakeVal), len(got) == len(want))
		}
	}
}

// TestMaskingWriter_PromptsAppearWithoutDelay: a prompt that names a secret is
// shown as soon as output pauses, well before a person would notice.
func TestMaskingWriter_PromptsAppearWithoutDelay(t *testing.T) {
	for _, prompt := range []string{"password: ", "Enter your API key: ", "\x1b[1mToken\x1b[0m = "} {
		out := &syncBuf{wrote: make(chan struct{}, 1)}
		mw, err := NewMaskingWriter(out, defaultMask())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = mw.Write([]byte(prompt))
		deadline := time.After(5 * time.Second)
		for out.String() != prompt {
			select {
			case <-out.wrote:
			case <-deadline:
				t.Fatalf("prompt %q not shown, got %q", prompt, out.String())
			}
		}
	}
	if maskIdle > 50*time.Millisecond {
		t.Errorf("a prompt waits %v, which a person can notice", maskIdle)
	}
}

// TestMaskingWriter_NewPresetsAreIndependent: each new preset masks its own
// kind only, so a config can pick them one by one.
func TestMaskingWriter_NewPresetsAreIndependent(t *testing.T) {
	line := fakeJWT + " redis://:" + fakePW + "@h API_KEY=" + fakeVal + "\n"
	for preset, want := range map[string]string{
		"jwt":          "eyJ*** redis://:" + fakePW + "@h API_KEY=" + fakeVal + "\n",
		"url_password": fakeJWT + " redis://:***@h API_KEY=" + fakeVal + "\n",
		"secret_value": fakeJWT + " redis://:" + fakePW + "@h API_KEY=***\n",
	} {
		if got := maskOnce(t, presets(preset), line); got != want {
			t.Errorf("%s:\ngot  %q\nwant %q", preset, got, want)
		}
	}
}

// TestMaskingWriter_CustomPatternsSeeRawText: a user's pattern keeps matching
// what the program wrote, escape codes included.
func TestMaskingWriter_CustomPatternsSeeRawText(t *testing.T) {
	cfg := pattern(domain.MaskPattern{Regex: `\x1b\[31m\S+`})
	if got := maskOnce(t, cfg, "a \x1b[31mred\x1b[0m b\n"); got != "a *** b\n" {
		t.Errorf("got %q", got)
	}
}

// TestJudgePayload_HidesPlainWordsAfterSecretNames: what may leave the machine
// is masked more strictly than what a person sees.
func TestJudgePayload_HidesPlainWordsAfterSecretNames(t *testing.T) {
	got := BuildJudgePayload(Call{Input: "password: correcthorse"}, 4096).Input
	if strings.Contains(got, "correcthorse") {
		t.Errorf("sent to the judge: %q", got)
	}
}

// Up to 1.3 a catch-all pattern hid every word after these names. Whatever
// real secret it hid must stay hidden now that it is gone.
func TestMaskingWriter_HidesEverySecretTheOldPatternHid(t *testing.T) {
	names := []string{
		"api_key", "apikey", "API_KEY", "secret", "password", "passwd", "token", "credential",
		"DB_PASSWORD", "client_secret", "accessToken", "mysecret", "x-token", "Password", "AWS_SECRET",
	}
	values := []string{
		"correcthorse", "admin", "abc", "my-secret", "CORRECTHORSE", "CorrectHorse", "correct-horse-battery", "correct_horse", "hunter2",
		"s3cretvalue9XkQ", "p@ssw0rd!", "4711823", "a1b2c3d4e5f60718", "Zm9vYmFyYmF6cXV4", "my.dotted.word9", "{SSHA}X5/DBrWPOQQaI", "Tr0ub4dor&3", "x/y+z==",
	}
	shapes := []string{
		"%s: %s", "%s=%s", "%s = %s", "%s:%s", "  %s: %s", "- %s: %s", "%s: %s,", "%s=%s  # note", "%s: \"%s\"", "%s='%s'", "%s = \"%s\"",
		"\"%s\": \"%s\"", "  \"%s\": \"%s\",", "{\"%s\":\"%s\",\"user\":\"bob\"}", "{\"user\": \"bob\", \"%s\": \"%s\"}", "export %s=%s", "ENV %s=%s",
		"set %s=%s", "host=db %s=%s user=bob", "https://h.example/x?%s=%s&page=2", "app.db.%s=%s", "cfg.yml:3:  %s: %s", "+%s=%s", "connect(%s=\"%s\")", "%s: %s\r", "%s=%s;",
	}
	known := map[string]string{ // shown now, with the reason
		"my.dotted.word9": "reads like code",
	}
	old := domain.MaskStdout{Patterns: []domain.MaskPattern{oldNamePattern}}
	shown := map[string]int{}
	for _, name := range names {
		for _, value := range values {
			for _, shape := range shapes {
				line := fmt.Sprintf(shape, name, value)
				if strings.Contains(maskOnce(t, old, line), value) {
					continue
				}
				if out := maskOnce(t, defaultMask(), line); strings.Contains(out, value) && known[value] == "" {
					shown[fmt.Sprintf(shape, "NAME", value)]++
					if len(shown) < 60 {
						t.Errorf("shown: %q", out)
					}
				}
			}
		}
	}
}
