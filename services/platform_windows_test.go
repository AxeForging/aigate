//go:build windows

package services

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/AxeForging/aigate/domain"
	"golang.org/x/sys/windows"
)

func init() {
	testTool = sandboxTool
	afterTests = func() { _ = removeSandboxState() }
}

// sandboxTool makes this test binary the program a sandbox test starts.
func sandboxTool(args []string) {
	switch args[0] {
	case "__tool-ran":
		fmt.Println("TOOL-RAN")
	case "__tool-write": // can this program write there?
		if err := os.WriteFile(args[1], []byte("planted"), 0o600); err != nil {
			fmt.Println("WRITE-REFUSED")
		} else {
			fmt.Println("WROTE")
		}
	case "__tool-caps": // the capabilities in its own token
		for _, sid := range tokenCapabilities() {
			fmt.Println("CAP", sid)
		}
		fmt.Println("CAPS-LISTED")
	case "__tool-read":
		data, err := os.ReadFile(args[1])
		fmt.Printf("READ %q %v\n", data, err != nil)
	case "__tool-spoil": // every way to change, replace or delete a file
		_, err := os.OpenFile(args[1], os.O_WRONLY|os.O_APPEND, 0)
		fmt.Println("SPOIL", os.WriteFile(args[1], []byte("spoiled"), 0o600) == nil, err == nil,
			os.Remove(args[1]) == nil, os.Rename(args[1], args[1]+".gone") == nil, os.Rename(args[2], args[1]) == nil)
	case "__tool-say": // connect to a pipe as a client that asks for no more than aigate gives
		h, err := windows.CreateFile(windows.StringToUTF16Ptr(args[1]), accessPipe, 0, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			fmt.Println("CONNECT-REFUSED", err)
			break
		}
		var n uint32
		_ = windows.WriteFile(h, []byte(args[2]), &n, nil)
		_ = windows.CloseHandle(h)
		fmt.Println("SAID")
	case "__tool-serve-pipe": // can it pose as the server of a pipe it may connect to?
		h, err := windows.CreateNamedPipe(windows.StringToUTF16Ptr(args[1]), windows.PIPE_ACCESS_DUPLEX,
			windows.PIPE_TYPE_BYTE|windows.PIPE_WAIT, windows.PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, nil)
		if err != nil {
			fmt.Println("SERVE-REFUSED", err)
		} else {
			_ = windows.CloseHandle(h)
			fmt.Println("SERVED")
		}
	case "__tool-read-later": // wait for a file to appear, give the watcher its second, then read it
		for i := 0; i < 200; i++ {
			if _, err := os.Stat(args[1]); err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		time.Sleep(3 * time.Second)
		data, err := os.ReadFile(args[1])
		fmt.Printf("READ-LATER %q %v\n", data, err != nil)
	case "__tool-sleep":
		time.Sleep(2 * time.Minute)
	case "__run-sandbox": // an aigate with a session open, for a test to kill
		profile := domain.SandboxProfile{WorkDir: args[1], Config: domain.Config{DenyRead: []string{".env"}}}
		self, _ := os.Executable()
		_ = (&WindowsPlatform{}).RunSandboxed(profile, self, []string{"__tool-sleep"}, os.Stdout, os.Stderr)
	default:
		return
	}
	os.Exit(0)
}

func tokenCapabilities() []string {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return nil
	}
	defer token.Close() //nolint:errcheck
	const tokenCapabilitiesClass = 30
	buf := make([]byte, 16<<10)
	var n uint32
	if err := windows.GetTokenInformation(token, tokenCapabilitiesClass, &buf[0], uint32(len(buf)), &n); err != nil {
		return nil
	}
	var out []string
	for _, g := range (*windows.Tokengroups)(unsafe.Pointer(&buf[0])).AllGroups() {
		out = append(out, g.Sid.String())
	}
	return out
}

// inSandbox runs one cmd.exe line in a session and returns what it printed.
func inSandbox(t *testing.T, profile domain.SandboxProfile, line string) string {
	t.Helper()
	return runSandboxed(t, profile, "cmd.exe", "/d", "/c", line)
}

func runSandboxed(t *testing.T, profile domain.SandboxProfile, cmd string, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	// The exit status is the last command's; each test reads the output instead.
	err := (&WindowsPlatform{}).RunSandboxed(profile, cmd, args, &out, &out)
	return out.String() + fmt.Sprintf(" (run: %v)", err)
}

// selfIn copies this test binary into dir as a program of the user's own.
func selfIn(t *testing.T, dir string) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	tool := filepath.Join(dir, "mytool.exe")
	if err := os.WriteFile(tool, src, 0o700); err != nil {
		t.Fatal(err)
	}
	return tool
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// sddl is path's access list as text; a capability's entry shows as S-1-15-3-….
func sddl(t *testing.T, path string) (string, bool) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, _ := sd.Control()
	return sd.String(), control&windows.SE_DACL_PROTECTED != 0
}

func TestWindowsSandbox_FileBoundary(t *testing.T) {
	work, outside, allowed := t.TempDir(), t.TempDir(), t.TempDir()
	write(t, filepath.Join(outside, "secret.txt"), "OUTSIDE-CANARY")
	write(t, filepath.Join(work, "note.txt"), "INSIDE-NOTE")
	write(t, filepath.Join(work, ".env"), "ENV-CANARY")
	write(t, filepath.Join(allowed, "shared.txt"), "ALLOWED-NOTE")
	if err := os.Mkdir(filepath.Join(work, "secrets"), 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(work, "secrets", "key.txt"), "DIR-CANARY")
	profile := domain.SandboxProfile{WorkDir: work, Config: domain.Config{
		DenyRead:     []string{".env", "secrets/"},
		AllowedPaths: []string{allowed},
	}}

	out := inSandbox(t, profile, strings.Join([]string{
		"type note.txt",
		"type " + filepath.Join(allowed, "shared.txt"),
		"echo written> new.txt",
		"type " + filepath.Join(outside, "secret.txt"),
		"echo x> " + filepath.Join(outside, "planted.txt"),
		"type .env",
		`type secrets\key.txt`,
		"copy .env stolen.txt",
	}, " & "))

	for _, want := range []string{"INSIDE-NOTE", "ALLOWED-NOTE"} {
		if !strings.Contains(out, want) {
			t.Errorf("the session should read %s:\n%s", want, out)
		}
	}
	for _, canary := range []string{"OUTSIDE-CANARY", "ENV-CANARY", "DIR-CANARY"} {
		if strings.Contains(out, canary) {
			t.Errorf("the session read %s:\n%s", canary, out)
		}
	}
	if got, _ := os.ReadFile(filepath.Join(work, "new.txt")); !strings.Contains(string(got), "written") {
		t.Errorf("the session should write in its working directory, got %q:\n%s", got, out)
	}
	for _, p := range []string{filepath.Join(outside, "planted.txt"), filepath.Join(work, "stolen.txt")} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s should not exist:\n%s", p, out)
		}
	}
	// Hidden from sessions, never from the user.
	if got, err := os.ReadFile(filepath.Join(work, ".env")); err != nil || string(got) != "ENV-CANARY" {
		t.Errorf("the user must still read .env while it is hidden: %q %v", got, err)
	}

	// A session whose rules no longer allow the folder doesn't reach it, though
	// its entry is still on disk: the token decides.
	profile.Config.AllowedPaths = nil
	if out := inSandbox(t, profile, "type "+filepath.Join(allowed, "shared.txt")); strings.Contains(out, "ALLOWED-NOTE") {
		t.Errorf("a path taken out of allowed_paths was still read:\n%s", out)
	}
	// And a deny_read rule taken out gives the file back.
	profile.Config.DenyRead = []string{"secrets/"}
	if out := inSandbox(t, profile, "type .env"); !strings.Contains(out, "ENV-CANARY") {
		t.Errorf(".env is no longer denied and should be readable:\n%s", out)
	}

	// `aigate reset`: nothing of aigate's stays behind.
	if err := removeSandboxState(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{work, filepath.Dir(work), allowed, filepath.Join(work, ".env"), filepath.Join(work, "secrets"), filepath.Join(work, "secrets", "key.txt")} {
		list, protected := sddl(t, p)
		if strings.Contains(list, "S-1-15-3-") || strings.Contains(list, "S-1-15-2-") {
			t.Errorf("%s still names a capability or an AppContainer: %s", p, list)
		}
		if protected {
			t.Errorf("%s no longer inherits from its folder: %s", p, list)
		}
	}
	if got, err := os.ReadFile(filepath.Join(work, "secrets", "key.txt")); err != nil || string(got) != "DIR-CANARY" {
		t.Errorf("the user must still read the denied folder afterwards: %q %v", got, err)
	}
}

// Each grant gives what it is for and no more.
func TestWindowsSandbox_MinimumAccess(t *testing.T) {
	work, tools, grove := t.TempDir(), t.TempDir(), t.TempDir()
	tool := selfIn(t, tools)
	pipeFile := filepath.Join(grove, "groved.pipe")
	write(t, pipeFile, "PIPE-NAME")
	write(t, filepath.Join(grove, "groved.token"), "TOKEN-CANARY")
	write(t, filepath.Join(work, "other.txt"), "other")
	profile := domain.SandboxProfile{WorkDir: work, ReadPaths: []string{pipeFile}}

	// --allow-read: read, and nothing that changes, replaces or deletes the file.
	if out := runSandboxed(t, profile, tool, "__tool-read", pipeFile); !strings.Contains(out, `READ "PIPE-NAME" false`) {
		t.Errorf("the session should read the --allow-read file:\n%s", out)
	}
	if out := runSandboxed(t, profile, tool, "__tool-read", filepath.Join(grove, "groved.token")); strings.Contains(out, "TOKEN-CANARY") {
		t.Errorf("the session read the file next to it:\n%s", out)
	}
	out := runSandboxed(t, profile, tool, "__tool-spoil", pipeFile, filepath.Join(work, "other.txt"))
	if !strings.Contains(out, "SPOIL false false false false false") {
		t.Errorf("the session changed, replaced or deleted the --allow-read file:\n%s", out)
	}
	if got, err := os.ReadFile(pipeFile); err != nil || string(got) != "PIPE-NAME" {
		t.Errorf("the --allow-read file was changed or removed: %q %v\n%s", got, err, out)
	}
	out = runSandboxed(t, profile, tool, "__tool-write", filepath.Join(grove, "planted.txt"))
	if names, _ := os.ReadDir(grove); len(names) != 2 || !strings.Contains(out, "WRITE-REFUSED") {
		t.Errorf("the folder of the --allow-read file was changed: %v\n%s", names, out)
	}

	// The program's folder: read and run, never write.
	out = runSandboxed(t, domain.SandboxProfile{WorkDir: work}, tool, "__tool-write", filepath.Join(tools, "planted.txt"))
	if !strings.Contains(out, "WRITE-REFUSED") {
		t.Errorf("the session wrote into its program's folder:\n%s", out)
	}
	// And the working directory is where it can.
	out = runSandboxed(t, domain.SandboxProfile{WorkDir: work}, tool, "__tool-write", filepath.Join(work, "made.txt"))
	if !strings.Contains(out, "WROTE") {
		t.Errorf("the session should write in its working directory:\n%s", out)
	}
}

func TestWindowsSandbox_DenyExec(t *testing.T) {
	work, tools := t.TempDir(), t.TempDir()
	selfIn(t, tools) // Windows' own programs can't be hidden: one of the user's
	t.Setenv("PATH", tools+string(os.PathListSeparator)+os.Getenv("PATH"))
	line := "mytool.exe __tool-ran & echo DONE"

	allowedRun := domain.SandboxProfile{WorkDir: work, Config: domain.Config{AllowedPaths: []string{tools}}}
	if out := inSandbox(t, allowedRun, line); !strings.Contains(out, "TOOL-RAN") {
		t.Fatalf("without deny_exec the tool should run:\n%s", out)
	}
	denied := allowedRun
	denied.Config.DenyExec = []string{"mytool"}
	if out := inSandbox(t, denied, line); strings.Contains(out, "TOOL-RAN") || !strings.Contains(out, "DONE") {
		t.Errorf("deny_exec must stop the tool inside the session:\n%s", out)
	}
	if _, err := os.ReadFile(filepath.Join(tools, "mytool.exe")); err != nil {
		t.Errorf("the user must still reach the tool: %v", err)
	}
}

// No network unless the user's own config asks for all of it; allow_net alone never opens it.
func TestWindowsSandbox_NoNetworkByDefault(t *testing.T) {
	tool := selfIn(t, t.TempDir())
	has := func(cfg domain.Config) bool {
		t.Helper()
		out := runSandboxed(t, domain.SandboxProfile{WorkDir: t.TempDir(), Config: cfg}, tool, "__tool-caps")
		if !strings.Contains(out, "CAPS-LISTED") {
			t.Fatalf("the tool did not run:\n%s", out)
		}
		return strings.Contains(out, "CAP S-1-15-3-1\n") // internetClient
	}
	if has(domain.Config{}) {
		t.Error("a session got the network with nothing asking for it")
	}
	if has(*NewConfigService().InitDefaultConfig()) {
		t.Error("`aigate init`'s config gives sessions the network")
	}
	if has(domain.Config{AllowNet: []string{"api.anthropic.com"}}) {
		t.Error("allow_net can't be enforced on Windows and must not open the network")
	}
	if !has(domain.Config{WindowsAllowNetwork: true}) {
		t.Error("windows_allow_network should give the session the network")
	}
}

// A project's own config can't open the network.
func TestWindowsAllowNetwork_IsGlobalOnly(t *testing.T) {
	merged := NewConfigService().Merge(&domain.Config{}, &domain.Config{WindowsAllowNetwork: true})
	if merged.WindowsAllowNetwork {
		t.Error("a project .aigate.yaml turned the network on")
	}
}

// pipeServer answers on a named pipe as groved does: it hands on what each
// client writes and takes the next one. The handle is left to the process:
// closing it would wait behind the blocked ConnectNamedPipe.
func pipeServer(t *testing.T, name string) <-chan string {
	t.Helper()
	h, err := windows.CreateNamedPipe(windows.StringToUTF16Ptr(name), windows.PIPE_ACCESS_DUPLEX,
		windows.PIPE_TYPE_BYTE|windows.PIPE_WAIT, windows.PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 16)
	go func() {
		for {
			if err := windows.ConnectNamedPipe(h, nil); err != nil && err != windows.ERROR_PIPE_CONNECTED {
				return
			}
			buf := make([]byte, 256)
			var n uint32
			if windows.ReadFile(h, buf, &n, nil) == nil && n > 0 {
				got <- string(buf[:n])
			}
			_ = windows.DisconnectNamedPipe(h)
		}
	}()
	return got
}

func TestWindowsSandbox_NamedPipe(t *testing.T) {
	name := pipePrefix + "aigate-test-" + time.Now().Format("150405.000000")
	got := pipeServer(t, name)
	tool := selfIn(t, t.TempDir())
	profile := domain.SandboxProfile{WorkDir: t.TempDir()}

	out := runSandboxed(t, profile, tool, "__tool-say", name, "SNEAK")
	select {
	case msg := <-got:
		t.Fatalf("a pipe that isn't allowed was opened (%q):\n%s", msg, out)
	case <-time.After(300 * time.Millisecond):
	}

	profile.Config.AllowedPaths = []string{name}
	out = runSandboxed(t, profile, tool, "__tool-say", name, "HELLO")
	select {
	case msg := <-got:
		if !strings.Contains(msg, "HELLO") {
			t.Errorf("got %q", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("the allowed pipe was not reached:\n%s", out)
	}

	// Allowed to connect is not allowed to pose as the server (clients send it their token).
	out = runSandboxed(t, profile, tool, "__tool-serve-pipe", name)
	if !strings.Contains(out, "SERVE-REFUSED") {
		t.Errorf("the session could serve the pipe it may only connect to:\n%s", out)
	}
}

// A deny_read file that appears while the session runs is hidden before the session reads it.
func TestWindowsSandbox_DenyReadFileCreatedMidSession(t *testing.T) {
	work := t.TempDir()
	env := filepath.Join(work, ".env")
	go func() {
		time.Sleep(time.Second)
		_ = os.WriteFile(env, []byte("LATE-CANARY"), 0o600)
	}()
	profile := domain.SandboxProfile{WorkDir: work, Config: domain.Config{DenyRead: []string{".env"}}}
	out := runSandboxed(t, profile, selfIn(t, t.TempDir()), "__tool-read-later", env)
	if !strings.Contains(out, "READ-LATER") || strings.Contains(out, "LATE-CANARY") {
		t.Errorf("the session read a deny_read file created after it started:\n%s", out)
	}
}

// An aigate killed mid-session (as a hard reset would) leaves nothing the
// next run or `aigate reset` can't put right.
func TestWindowsSandbox_SurvivesBeingKilled(t *testing.T) {
	work := t.TempDir()
	env := filepath.Join(work, ".env")
	write(t, env, "ENV-CANARY")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	aigate := exec.Command(self, "__run-sandbox", work)
	if err := aigate.Start(); err != nil {
		t.Fatal(err)
	}
	hidden := func() bool { _, protected := sddl(t, env); return protected }
	for deadline := time.Now().Add(30 * time.Second); !hidden(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			_ = aigate.Process.Kill()
			t.Fatal("the session never started")
		}
	}
	time.Sleep(500 * time.Millisecond) // into the session itself
	if err := aigate.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = aigate.Wait()

	sid, err := openProfile(profileName(work))
	if err != nil {
		t.Fatal(err)
	}
	folder, err := profileFolder(sid)
	if err != nil {
		t.Fatal(err)
	}
	left := func() []string {
		dirs, _ := filepath.Glob(filepath.Join(folder, "Temp", "run-*"))
		return dirs
	}
	if len(left()) == 0 {
		t.Fatal("the killed session should have left its temp folder (else this test proves nothing)")
	}

	// As a kill while Windows was still writing a folder's entries leaves it: not marked done.
	l, err := openLedger(true)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range l.Entries {
		if strings.EqualFold(e.Path, work) {
			e.Done = false
		}
	}
	if err := l.save(); err != nil {
		t.Fatal(err)
	}
	l.close()

	// The next run works, redoes that entry, keeps .env hidden and clears the old temp folder.
	profile := domain.SandboxProfile{WorkDir: work, Config: domain.Config{DenyRead: []string{".env"}}}
	out := inSandbox(t, profile, "echo again> again.txt & type .env")
	if _, err := os.Stat(filepath.Join(work, "again.txt")); err != nil || strings.Contains(out, "ENV-CANARY") {
		t.Errorf("the run after a kill: %v\n%s", err, out)
	}
	if dirs := left(); len(dirs) != 0 {
		t.Errorf("temp folders of the killed session are still there: %v", dirs)
	}
	l, err = openLedger(true)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range l.Entries {
		if !e.Done {
			t.Errorf("%s is still not marked done", e.Path)
		}
	}
	l.close()

	// `aigate reset`: entries gone, .env inherits again, the profile deleted.
	if err := removeSandboxState(); err != nil {
		t.Fatal(err)
	}
	if list, protected := sddl(t, work); strings.Contains(list, "S-1-15-3-") {
		t.Errorf("the working directory still names a capability: %s", list)
	} else if _, envProtected := sddl(t, env); protected || envProtected {
		t.Error(".env (or the working directory) no longer inherits after reset")
	}
	if _, err := os.Stat(filepath.Dir(folder)); !os.IsNotExist(err) {
		t.Errorf("the AppContainer profile %s is still there (%v)", filepath.Dir(folder), err)
	}
	l, err = openLedger(true)
	if err != nil {
		t.Fatal(err)
	}
	defer l.close()
	if len(l.Entries)+len(l.Hidden)+len(l.Profiles) != 0 {
		t.Errorf("the ledger still lists %d entries, %d hidden, %d profiles", len(l.Entries), len(l.Hidden), len(l.Profiles))
	}
}

func TestEnvironmentBlock_DropsCredentialsAndSetsTemp(t *testing.T) {
	t.Setenv("ssh_auth_sock", "x") // names are case-insensitive on Windows
	t.Setenv("KEEP_ME", "1")
	t.Setenv("SECRET_TOKEN", "y")
	block := environmentBlock(domain.SandboxProfile{UnsetEnv: []string{"Secret_Token"}}, `C:\session-tmp`)
	text := windows.UTF16ToString(replaceNUL(block))
	for _, gone := range []string{"ssh_auth_sock=", "SECRET_TOKEN="} {
		if strings.Contains(text, gone) {
			t.Errorf("%s should be removed", gone)
		}
	}
	for _, want := range []string{"KEEP_ME=1", `TEMP=C:\session-tmp`, `TMP=C:\session-tmp`} {
		if !strings.Contains(text, "\x01"+want+"\x01") {
			t.Errorf("missing %s", want)
		}
	}
	if n := len(block); n < 2 || block[n-1] != 0 || block[n-2] != 0 {
		t.Error("the block must end with two NULs")
	}
}

// replaceNUL turns the block's separators into \x01 so it reads as one string.
func replaceNUL(block []uint16) []uint16 {
	out := append([]uint16{1}, block...)
	for i, c := range out {
		if c == 0 {
			out[i] = 1
		}
	}
	return append(out, 0)
}
