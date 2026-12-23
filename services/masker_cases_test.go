package services

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Made-up values, assembled at runtime so no literal here looks like a real
// credential.
var (
	fakeJWT = "ey" + "J" + strings.Repeat("hbGciOi1", 4) + ".ey" + "J" + strings.Repeat("zdWIiOi2", 6) + "." + strings.Repeat("s1G-n_", 7)
	fakeVal = "q7Zp" + "4Lw9" + "Tx2K" + "m8Vb" + "3Nd6"
	fakePW  = "hunt" + "er2pw"
	fakeSHA = "4b7766d0a1c2e3f4a5b6" + "c7d8e9f0a1b2c3d4e5f6" + "4b7766d0a1c2e3f4a5b6c7d8"
)

// standIns are what the files in testdata write between « and ».
var standIns = map[string]string{
	"esc": "\x1b", "tab": "\t", "space": " ",
	"jwt": fakeJWT, "jwt-1": fakeJWT[:50], "jwt-2": fakeJWT[50:],
	"jwt-unsigned": fakeJWT[:strings.LastIndex(fakeJWT, ".")+1], "eyJ": "ey" + "J",
	"key": fakeVal, "key-1": fakeVal[:9], "key-2": fakeVal[9:],
	"pw": fakePW, "pw-1": fakePW[:3], "pw-2": fakePW[3:],
	// 40 characters with a single digit, as AWS secrets can be
	"aws":    "wJalrXUtnFEMI/K7MDENG" + "/bPxRfiCYEXAMPLEKEY",
	"commit": fakeSHA[:40], "sha256": fakeSHA,
}

var standInRe = regexp.MustCompile(`«[^«»]*»`)

func fillIn(s string) (string, error) {
	var bad error
	s = standInRe.ReplaceAllStringFunc(s, func(m string) string {
		v, ok := standIns[strings.Trim(m, "«»")]
		if !ok {
			bad = fmt.Errorf("unknown stand-in %s", m)
		}
		return v
	})
	if bad == nil && strings.ContainsAny(s, "«»") {
		bad = fmt.Errorf("« or » without its other half")
	}
	return s, bad
}

type maskCase struct{ name, in, want string }

// parseMasked reads `name | printed ==> shown`.
func parseMasked(line string) (maskCase, error) {
	name, rest, named := strings.Cut(line, " | ")
	in, want, paired := strings.Cut(rest, " ==> ")
	if !named || !paired || name == "" || in == "" || want == "" || strings.Contains(want, " ==> ") {
		return maskCase{}, fmt.Errorf("want `name | printed ==> shown`, got %q", line)
	}
	in, err := fillIn(in)
	if err != nil {
		return maskCase{}, err
	}
	if want, err = fillIn(want); err != nil {
		return maskCase{}, err
	}
	if in == want || !strings.Contains(want, "***") {
		return maskCase{}, fmt.Errorf("nothing is masked in %q", line)
	}
	return maskCase{name, in, want}, nil
}

// parseUntouched reads a line that must come out as it is.
func parseUntouched(line string) (maskCase, error) {
	in, err := fillIn(line)
	return maskCase{in, in, in}, err
}

// readCases parses each line of r that isn't empty or a comment. Errors name
// the line, so does a case that is there twice.
func readCases(r io.Reader, parse func(string) (maskCase, error)) ([]maskCase, error) {
	var cases []maskCase
	seen := map[string]int{}
	lines := bufio.NewScanner(r) // drops the \r of a Windows checkout too
	for n := 1; lines.Scan(); n++ {
		line := lines.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		if strings.TrimRight(line, " \t") != line {
			return nil, fmt.Errorf("line %d: space at the end, write «space»", n)
		}
		c, err := parse(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if first, twice := seen[c.name]; twice {
			return nil, fmt.Errorf("line %d: %q is on line %d already", n, c.name, first)
		}
		seen[c.name] = n
		cases = append(cases, c)
	}
	return cases, lines.Err()
}

// loadCases reads testdata/file. With fewer than atLeast cases something is
// wrong with the file: raise the number when adding cases.
func loadCases(t *testing.T, file string, atLeast int, parse func(string) (maskCase, error)) []maskCase {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck
	cases, err := readCases(f, parse)
	if err != nil {
		t.Fatalf("testdata/%s: %v", file, err)
	}
	if len(cases) < atLeast {
		t.Fatalf("testdata/%s has %d cases, want at least %d", file, len(cases), atLeast)
	}
	t.Logf("testdata/%s: %d cases", file, len(cases))
	return cases
}

func secretCases(t *testing.T) []maskCase {
	t.Helper()
	return loadCases(t, "masked.txt", 87, parseMasked)
}

func untouchedLines(t *testing.T) []string {
	t.Helper()
	var lines []string
	for _, c := range loadCases(t, "untouched.txt", 130, parseUntouched) {
		lines = append(lines, c.in)
	}
	return lines
}

func TestReadCases_BadLinesNameTheirNumber(t *testing.T) {
	const good = "# comment\n\na | TOKEN=«key» ==> TOKEN=***\n" // lines 1 to 3
	if cases, err := readCases(strings.NewReader(strings.ReplaceAll(good, "\n", "\r\n")), parseMasked); err != nil || len(cases) != 1 || cases[0].in != "TOKEN="+fakeVal {
		t.Fatalf("good lines: got %q, %v", cases, err)
	}
	for bad, want := range map[string]string{
		"b | TOKEN=x":                       "name | printed ==> shown",
		"TOKEN=x ==> TOKEN=***":             "name | printed ==> shown",
		"b | TOKEN=x ==> ":                  "space at the end",
		"b | TOKEN=x ==> TOKEN=*** ==> ***": "name | printed ==> shown",
		"b | TOKEN=x ==> TOKEN=x":           "nothing is masked",
		"b | TOKEN=«kee» ==> TOKEN=***":     "unknown stand-in «kee»",
		"b | TOKEN=«key ==> TOKEN=***":      "without its other half",
		"b | TOKEN=x ==> TOKEN=*** ":        "space at the end",
		"a | TOKEN=x ==> TOKEN=***":         "on line 3 already",
	} {
		_, err := readCases(strings.NewReader(good+bad+"\n"), parseMasked)
		if err == nil || !strings.Contains(err.Error(), "line 4: ") || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got error %v, want line 4 and %q", bad, err, want)
		}
	}
}
