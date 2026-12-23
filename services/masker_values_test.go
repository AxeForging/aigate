package services

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/AxeForging/aigate/domain"
)

// Made-up values, assembled at runtime so no literal here looks like a real
// credential.
var (
	fakeJWT = "ey" + "J" + strings.Repeat("hbGciOi1", 4) + ".ey" + "J" + strings.Repeat("zdWIiOi2", 6) + "." + strings.Repeat("s1G-n_", 7)
	fakeVal = "q7Zp" + "4Lw9" + "Tx2K" + "m8Vb" + "3Nd6"
	fakePW  = "hunt" + "er2pw"
	// 40 characters with a single digit, as AWS secrets can be
	fakeAWS = "wJalrXUtnFEMI/K7MDENG" + "/bPxRfiCYEXAMPLEKEY"
)

func defaultMask() domain.MaskStdout { return NewConfigService().InitDefaultConfig().MaskStdout }

type maskCase struct{ name, in, want string }

func secretCases() []maskCase {
	v, pw := fakeVal, fakePW
	return []maskCase{
		// 1. JWT on its own
		{"jwt alone", fakeJWT, "eyJ***"},
		{"jwt in a sentence", "got " + fakeJWT + ", ok", "got eyJ***, ok"},
		{"jwt without a signature", "x " + fakeJWT[:strings.LastIndex(fakeJWT, ".")+1] + " y", "x eyJ*** y"},
		{"jwt after bearer stays the bearer mask", "Authorization: Bearer " + fakeJWT, "Authorization: Bearer ***"},

		// 2. after a secret-looking flag or name
		{"flag, space", "tool --api-key " + v + " run", "tool --api-key *** run"},
		{"flag, =", "tool --token=" + v + " run", "tool --token=*** run"},
		{"flag, = plain word", "tool --password=correcthorse run", "tool --password=*** run"},
		{"flag, single dash", "tool -password " + pw, "tool -password ***"},
		{"flag, quoted", `tool --password "two words ` + pw + `" run`, `tool --password "***" run`},
		{"flag, single quotes", "tool --client-secret '" + v + "' run", "tool --client-secret '***' run"},
		{"env", "API_KEY=" + v, "API_KEY=***"},
		{"env, plain word", "DB_PASSWORD=correcthorse", "DB_PASSWORD=***"},
		{"env, short name", "MYSQL_PASS=" + pw + " next", "MYSQL_PASS=*** next"},
		{"env, exported and quoted", `export GITHUB_TOKEN="` + v + `"`, `export GITHUB_TOKEN="***"`},
		{"env, numbered", "API_KEY_2=" + v, "API_KEY_2=***"},
		{"env, punctuation inside", "DB_PASSWORD=ab&c;d,e)f12 next", "DB_PASSWORD=*** next"},
		{"env in a diff", "-API_KEY=" + v, "-API_KEY=***"},
		{"shell default", "${API_KEY:-" + v + "}", "${API_KEY:***}"},
		{"json", `{"password": "` + pw + `", "user": "bob"}`, `{"password": "***", "user": "bob"}`},
		{"json, minified", `{"access_token":"` + v + `","ttl":3600}`, `{"access_token":"***","ttl":3600}`},
		{"json, camelCase", `{"apiKey":"` + v + `"}`, `{"apiKey":"***"}`},
		{"json inside json", `{"body":"{\"password\":\"` + pw + `\",\"a\":1}"}`, `{"body":"{\"password\":\"***\",\"a\":1}"}`},
		{"yaml", "  password: " + pw, "  password: ***"},
		{"yaml, quoted", "client_secret: '" + v + "'", "client_secret: '***'"},
		{"header", "X-Api-Key: " + v, "X-Api-Key: ***"},
		{"ini", "aws_secret_access_key = " + fakeAWS, "aws_secret_access_key = ***"},
		{"source literal", `apiKey := "` + v + `"`, `apiKey := "***"`},
		{"hash rocket", "'password' => '" + pw + "',", "'password' => '***',"},
		{"environ index", `os.environ["API_KEY"] = "` + v + `"`, `os.environ["API_KEY"] = "***"`},
		{"query string", "GET /x?token=" + v + "&page=2", "GET /x?token=***&page=2"},
		{"connection string", "AccountName=a;AccountKey=" + v + "==;EndpointSuffix=b", "AccountName=a;AccountKey=***;EndpointSuffix=b"},
		{"several on a line", "API_KEY=" + v + " DB_PASSWORD=" + pw, "API_KEY=*** DB_PASSWORD=***"},

		// an explicit flag: whatever the value looks like
		{"flag, few digits", "run --api-key s3cretvalue9XkQ next", "run --api-key *** next"},
		{"flag, plain word", "run --password correcthorse next", "run --password *** next"},
		{"flag, short", "run --token=abc --secret xyz", "run --token=*** --secret ***"},
		{"flag, only digits", "run --password 1234", "run --password ***"},
		{"flag, weak password", "mysql --password=admin -h db", "mysql --password=*** -h db"},
		{"flag, dotted", "run --password my.pass", "run --password ***"},
		{"flag, before another flag", "run --api-key abc --token-limit 9", "run --api-key *** --token-limit 9"},
		// a line that is just the pair: a plain word too
		{"pair", "password: correcthorse", "password: ***"},
		{"pair, =", "password=correcthorse", "password=***"},
		{"pair, spaced =", "secret = correcthorse", "secret = ***"},
		{"pair, indented and quoted", `    password: "correcthorse"`, `    password: "***"`},
		{"pair, json", `  "password": "correcthorse",`, `  "password": "***",`},
		{"pair, list dash", "- password: correcthorse", "- password: ***"},
		{"pair, comma", "  password: correcthorse,", "  password: ***,"},
		{"pair, comment", "password: correcthorse   # the old one", "password: ***   # the old one"},
		{"pair, // comment", "token: correcthorse // the old one", "token: *** // the old one"},
		{"pair, export", "export db_password=correcthorse", "export db_password=***"},
		{"pair, key path", "spring.datasource.password=correcthorse", "spring.datasource.password=***"},
		{"pair, from grep", "conf/app.yml:12:  password: correcthorse", "conf/app.yml:12:  password: ***"},
		{"pair, numbered", "    12\tpassword: correcthorse", "    12\tpassword: ***"},
		{"pair, diff", "+  password: correcthorse", "+  password: ***"},
		{"pair, weak password", "password: admin", "password: ***"},
		{"pair, one word", "password: mysecretpassword", "password: ***"},
		{"pair, short", "password: abc", "password: ***"},
		{"pair, token", "Token: correcthorse", "Token: ***"},
		{"pair, api_key", "api_key: correcthorse", "api_key: ***"},
		{"pair, credential", "credential=correcthorse", "credential=***"},
		{"pair, kubernetes", "secret: my-app-secret-v2", "secret: ***"},
		{"pair, coloured", "\x1b[34mpassword\x1b[0m: \x1b[32mcorrecthorse\x1b[0m", "\x1b[34mpassword\x1b[0m: \x1b[32m***\x1b[0m"},
		{"pair, drawn on a screen", "\x1b[5;3Hpassword: correcthorse\x1b[6;3Huser: bob", "\x1b[5;3Hpassword: ***\x1b[6;3Huser: bob"},
		{"password at the end", "Generated admin password: correcthorse", "Generated admin password: ***"},
		{"password between other pairs", "host=db password=correcthorse user=bob", "host=db password=*** user=bob"},
		{"passphrase of several words", `password: "correct horse battery"`, `password: "***"`},
		{"json on one line", `{"api_key":"correcthorse","user":"bob"}`, `{"api_key":"***","user":"bob"}`},
		{"quoted argument", `connect(token="correcthorse")`, `connect(token="***")`},
		{"key=value log line", "level=info token=correcthorse user=bob", "level=info token=*** user=bob"},
		{"URL query", "GET /x?token=vykt2ROfu9&page=2", "GET /x?token=***&page=2"},
		{"URL query in brackets", "[badge](https://h.example/b.svg?token=correcthorse)", "[badge](https://h.example/b.svg?token=***)"},
		{"password hash", "userPassword: {SSHA}X5/DBrWPOQQaI", "userPassword: ***"},
		{"env, short word", "DB_PASSWORD=abc", "DB_PASSWORD=***"},

		// 3. password in an address
		{"postgres", "postgres://user:" + pw + "@host/db", "postgres://user:***@host/db"},
		{"mysql", "mysql://root:" + pw + "@127.0.0.1:3306/x", "mysql://root:***@127.0.0.1:3306/x"},
		{"redis, empty user", "redis://:" + pw + "@cache:6379/0", "redis://:***@cache:6379/0"},
		{"mongodb+srv", "mongodb+srv://u:" + pw + "@c.example.net/?w=1", "mongodb+srv://u:***@c.example.net/?w=1"},
		{"amqp", "amqp://guest:" + pw + "@mq//", "amqp://guest:***@mq//"},
		{"https", "https://bot:" + v + "@git.example.com/r.git", "https://bot:***@git.example.com/r.git"},
		{"@ in the password", "postgres://u:a@b" + pw + "@host/db", "postgres://u:***@host/db"},
		{"address in a variable", `DATABASE_URL="postgres://u:` + pw + `@h/db"`, `DATABASE_URL="postgres://u:***@h/db"`},

		// colour codes
		{"coloured value", "API_KEY=\x1b[32m" + v + "\x1b[0m done", "API_KEY=\x1b[32m***\x1b[0m done"},
		{"colour change inside a value", "API_KEY=" + v[:9] + "\x1b[1m" + v[9:] + "\x1b[0m.", "API_KEY=***\x1b[1m\x1b[0m."},
		{"colour change inside a jwt", fakeJWT[:50] + "\x1b[31m" + fakeJWT[50:] + "\x1b[0m", "eyJ***\x1b[31m\x1b[0m"},
		{"colour change inside an address", "redis://:" + pw[:3] + "\x1b[4m" + pw[3:] + "@h", "redis://:***\x1b[4m@h"},
		{"grep --color on the name", "\x1b[01;31m\x1b[KAPI_KEY\x1b[m\x1b[K=" + v, "\x1b[01;31m\x1b[KAPI_KEY\x1b[m\x1b[K=***"},
		{"cursor-forward instead of a space", "--api-key\x1b[1C" + v + "\x1b[1Cx", "--api-key\x1b[1C***\x1b[1Cx"},
		{"screen redraw", "\x1b[?2026h\x1b[5;3HAPI_KEY=" + v + "\x1b[6;1Hnext\x1b[K", "\x1b[?2026h\x1b[5;3HAPI_KEY=***\x1b[6;1Hnext\x1b[K"},
	}
}

// untouchedLines look like secrets to a careless rule and must come out byte
// for byte the same.
func untouchedLines() []string {
	hex40 := "4b7766d0a1c2e3f4a5b6" + "c7d8e9f0a1b2c3d4e5f6"
	return []string{
		"--token-limit 4096", "max_tokens: 1000", `"max_tokens": 1000,`, "--max-tokens=100000", "tokens: 123456",
		"--password-file /run/secrets/db1", "--password-file=pw123.txt", "password: ", "Password:", "Enter token: ",
		"API_KEY=$API_KEY", "API_KEY=${API_KEY}", `API_KEY="$API_KEY2"`, "TOKEN=${TOKEN:-default12}", "${TOKEN}", "TOKEN=$(cat t1.txt)",
		"API_KEY=<your-key>", "--api-key <your-key>", "API_KEY=your-api-key-here", "API_KEY=YOUR_API_KEY", "API_KEY=xxxxxxxxxxxx",
		`"password": "{{ .Values.db1.password }}"`, "token: ${{ secrets.GITHUB_TOKEN }}", "API_KEY=%API_KEY%", "$env:TOKEN = $env:TOKEN2",
		"token = getToken()", "token := parseToken2(input[3:])", "token = tokens[100]", "secret = hmac.New(sha256.New, key)",
		"password=settings.DB_PASSWORD_V2", "token=self.token2,", "apiKey: process.env.API_KEY,", `token = f"{prefix}123456"`,
		"password: string;", "token: Option<String>,", "password: str = None", "token *string `json:\"token\"`", `if token == "" {`,
		"func (t Token) Secret() string { return t.secret }", "case Token::Eof => 1,", "std::string token = next123();",
		"invalid token: unexpected end", "Error: secret: not found", "--password string   Password for the db", "  --token TOKEN  Token to use",
		"the --password flag and --token are optional", `"password": "Password is required"`, `"token": "string"`,
		"--token --verbose", "docker build --secret id=npmrc,src=.npmrc .",
		"password: str", "password: None", "password: null,", "password: true", "password: required", "password: password,", "token: accessToken,",
		"token: expired", "syntax error, unexpected token: identifier", "password: must be at least 8 characters", "The password: it must be long", "password: $DB_PASSWORD", "password: get_password()",
		"login(user, password=pw)", "password: config.db.password", "password: *default", "password: |", "token: 4096", "unexpected token: identifier in line 3",
		"  id-token: write", "passwd: compat", "passwd: files systemd", "bob ALL=(ALL) NOPASSWD: ALL", "bob ALL=(ALL) NOPASSWD:ALL", "credentials: 'include',",
		"self.token = token", "this.password = password", "SIOCGLIFTOKEN = -0x3f879678", "LastToken = -2", "tool [--hw-passphrase HW_PASSPHRASE]",
		`password: "Enter the password for this host"`, "- regex: 'MY_TOKEN=\\S+'", "setting (Pre)-Master-Secret log filename", "def login(user, password=None):",
		`  "jsonwebtoken": "^9.0.2",`, `<a accesskey="n" rel="next">`,
		"USE_TOKEN=true", "TOKEN=1", "TOKEN_COUNT=123456", "password_hash: bcrypt12",
		"PrivateKey: testRSA2048PrivateKey,", "pkcs11:serial=1;token=PIV_II%20%28PIV%20Card%29;id=%01", `similar to "--password=" except the password`,
		"--dhchap-secret=&lt;secret&gt;", `Sprintf("https://x-access-token:%[1]s@github.com/o/r", t)`,
		"readonly STENCIL_PASS_DEPTH_PASS: 0x0B96;", "a.addToken=mT2x4567,Zi(r.display.measure)&&(b=at(m,r.doc))",
		"echo ${TOKEN:-default12}", "values after `PASSWORD=`) and `--token=` (see above)",
		"https://x-access-token:%[1]s@github.com/urfave/cli.git", "[[ $TOKEN==abcd1234x ]]", "PASSWORD=/run/secrets/db_password1", "token: https://example.com/a1b2c3d4e5f6", `"next_token": "a1b2c3d4e5f6a7b8c9d0"`, "PWD=/home/me/src2",
		"commit " + hex40, hex40[:7] + " fix: thing", "id 3f2504e0-4f89-41d3-9a0c-0305e82c3301", "sha256:" + hex40 + hex40[:24],
		"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
		"//# sourceMappingURL=data:application/json;base64,ey" + "J2ZXJzaW9uIjozLCJzb3VyY2VzIjpbXX0=",
		"http://localhost:3000/@fs/a@b", "http://host:8080/@user", "https://medium.com/@me:x@y", "https://example.com:443/x?a=b@c",
		"git@github.com:org/repo", "ssh://git@github.com:22/org/repo.git", "docker://alpine:3.18@sha256:" + hex40, "me@example.com",
		"postgres://$USER:$PASS@host/db", "postgres://${U}:${P}@host/db", "postgres://user:<password>@host", `"postgres://%s:%s@%s/%s"`,
		"postgres://user:xxxxx@host/db", "postgres://user:****@host/db", `"http://localhost:80","a@b"`, `http://localhost:80\nme@example.com`,
		"sk-*** and API_KEY=sk-***", "\x1b[32mtoken\x1b[0m = \x1b[33mgetToken\x1b[0m()", "\x1b[1mPassword:\x1b[0m ",
	}
}

func TestMaskingWriter_NewSecretKinds(t *testing.T) {
	for _, c := range secretCases() {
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
	for _, line := range untouchedLines() {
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
	for _, c := range secretCases() {
		lines = append(lines, c.in, "some text before it "+c.in+" and more words after it")
	}
	lines = append(lines, untouchedLines()...)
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
	names := []string{"api_key", "apikey", "API_KEY", "secret", "password", "passwd", "token", "credential",
		"DB_PASSWORD", "client_secret", "accessToken", "mysecret", "x-token", "Password", "AWS_SECRET"}
	values := []string{"correcthorse", "admin", "abc", "my-secret", "CORRECTHORSE", "CorrectHorse", "correct-horse-battery", "correct_horse", "hunter2",
		"s3cretvalue9XkQ", "p@ssw0rd!", "4711823", "a1b2c3d4e5f60718", "Zm9vYmFyYmF6cXV4", "my.dotted.word9", "{SSHA}X5/DBrWPOQQaI", "Tr0ub4dor&3", "x/y+z=="}
	shapes := []string{"%s: %s", "%s=%s", "%s = %s", "%s:%s", "  %s: %s", "- %s: %s", "%s: %s,", "%s=%s  # note", "%s: \"%s\"", "%s='%s'", "%s = \"%s\"",
		"\"%s\": \"%s\"", "  \"%s\": \"%s\",", "{\"%s\":\"%s\",\"user\":\"bob\"}", "{\"user\": \"bob\", \"%s\": \"%s\"}", "export %s=%s", "ENV %s=%s",
		"set %s=%s", "host=db %s=%s user=bob", "https://h.example/x?%s=%s&page=2", "app.db.%s=%s", "cfg.yml:3:  %s: %s", "+%s=%s", "connect(%s=\"%s\")", "%s: %s\r", "%s=%s;"}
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
