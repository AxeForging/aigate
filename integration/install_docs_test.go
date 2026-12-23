package integration

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var releaseFile = regexp.MustCompile(`aigate-(linux|darwin|windows)-(\w+)`)

// Each install command in the docs downloads, unpacks and installs the file
// for the system it stands under, and the release has that file.
func TestInstallDocs_NameTheFileForTheirSystem(t *testing.T) {
	root := repoRoot(t)
	_, systems, _ := strings.Cut(readFile(t, filepath.Join(root, "Makefile")), "GOOS_ARCH := ")
	systems, _, _ = strings.Cut(systems, "\n")
	released := strings.Fields(systems)

	check := func(place, text, system string) {
		found := releaseFile.FindAllStringSubmatch(text, -1)
		if len(found) < 2 { // the download, and what is moved
			t.Errorf("%s: no whole install command:\n%s", place, text)
		}
		for _, f := range found {
			if got := f[1] + "/" + f[2]; got != system {
				t.Errorf("%s: has %s, want %s", place, f[0], system)
			}
		}
		if !slices.Contains(released, system) {
			t.Errorf("%s: no release for %s", place, system)
		}
	}

	_, install, _ := strings.Cut(readFile(t, filepath.Join(root, "docs/user/README.md")), "\n## Install\n")
	install, _, _ = strings.Cut(install, "\n## ")
	want := map[string]string{
		"Linux (x86-64)": "linux/amd64", "Linux (ARM64)": "linux/arm64",
		"macOS (Apple Silicon)": "darwin/arm64", "macOS (Intel)": "darwin/amd64",
	}
	for _, section := range strings.Split(install, "\n### ")[1:] {
		heading, text, _ := strings.Cut(section, "\n")
		system, ok := want[heading]
		delete(want, heading)
		if ok {
			check("user guide, "+heading, text, system)
		} else if releaseFile.MatchString(text) {
			t.Errorf("user guide, %s: which system is that for?", heading)
		}
	}
	for heading := range want {
		t.Errorf("user guide: no install command for %s", heading)
	}

	_, short, ok := strings.Cut(readFile(t, filepath.Join(root, "README.md")), "# Install (Linux amd64;")
	if !ok {
		t.Fatal("README: the install command's comment changed")
	}
	short, _, _ = strings.Cut(short, "\n\n")
	check("README", short, "linux/amd64")
}
