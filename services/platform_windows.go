//go:build windows

package services

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/AxeForging/aigate/domain"
	"github.com/AxeForging/aigate/helpers"
	"golang.org/x/sys/windows"
)

func newPlatform(Executor) Platform { return &WindowsPlatform{} }

// WindowsPlatform runs a session in an AppContainer inside a kill-on-close
// Job. An AppContainer reaches nothing the user owns unless an access list
// names it or a capability it holds; platform_windows_acl.go says which
// capabilities a session gets and how their entries are kept.
type WindowsPlatform struct{}

func (p *WindowsPlatform) Name() string { return "appcontainer" }

// No OS group or user on Windows. `aigate setup` (as administrator) opens the
// folders above the home folder to a stat, and `aigate reset` closes them
// again and takes out everything sessions were given.
func (p *WindowsPlatform) CreateGroup(string) error         { return setStatAbove(true) }
func (p *WindowsPlatform) CreateUser(string, string) error  { return nil }
func (p *WindowsPlatform) DeleteGroup(string) error         { return setStatAbove(false) }
func (p *WindowsPlatform) GroupExists(string) (bool, error) { return len(StatClosed()) == 0, nil }
func (p *WindowsPlatform) UserExists(string) (bool, error)  { return len(StatClosed()) == 0, nil }

// DeleteUser (`aigate reset`) undoes what the ledger lists, then deletes any
// aigate profile Windows still has (a ledger that was lost).
func (p *WindowsPlatform) DeleteUser(string) error {
	err := removeSandboxState()
	if local, pathErr := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0); pathErr == nil {
		left, _ := filepath.Glob(filepath.Join(local, "Packages", "aigate.*"))
		for _, folder := range left {
			deleteProfile(filepath.Base(folder))
		}
	}
	return err
}

// Access lists are written when a session starts (RunSandboxed), not by `aigate deny`.
func (p *WindowsPlatform) SetFileACLDeny(string, []string, string) error { return nil }
func (p *WindowsPlatform) RemoveFileACL(string, []string, string) error  { return nil }
func (p *WindowsPlatform) ListACLs(string) ([]string, error)             { return nil, nil }

// allPackages is ALL APPLICATION PACKAGES, the group every AppContainer is in.
func allPackages() *windows.SID {
	sid, _ := windows.StringToSid("S-1-15-2-1")
	return sid
}

// adminFolders are the folders only an administrator can open up: those above
// the home folder (C:\Users, C:\) and the root of the current drive. git, node
// and cmd.exe stat them on the way to a project and fail when they can't.
func adminFolders() []string {
	var out []string
	if home, err := os.UserHomeDir(); err == nil {
		for dir := filepath.Dir(home); ; dir = filepath.Dir(dir) {
			out = append(out, dir)
			if dir == filepath.Dir(dir) {
				break
			}
		}
	}
	if wd, err := os.Getwd(); err == nil {
		if root := filepath.VolumeName(wd) + `\`; !slices.Contains(out, root) {
			out = append(out, root)
		}
	}
	return out
}

func statEntry(sid *windows.SID) func(*windows.ACCESS_ALLOWED_ACE) bool {
	return func(ace *windows.ACCESS_ALLOWED_ACE) bool {
		return ace.Header.AceType == 0 && ace.Header.AceFlags&inheritedACE == 0 && ace.Mask == statOnly && sid.Equals(aceSID(ace))
	}
}

// StatClosed lists the adminFolders a session can't stat yet (see `aigate setup`).
func StatClosed() []string {
	var out []string
	for _, dir := range adminFolders() {
		sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, daclInfo)
		if err != nil {
			continue
		}
		// Counted on a copy: dropACEs is how entries are matched here.
		if dacl, _, err := sd.DACL(); err == nil {
			if n, _ := dropACEs(dacl, statEntry(allPackages())); n == 0 {
				out = append(out, dir)
			}
		}
	}
	return out
}

// setStatAbove adds (or removes) a stat-only entry for every AppContainer on
// the adminFolders, on each folder alone: nothing under it inherits it. From
// the drive root down, so without administrator rights the first one fails
// and nothing was changed.
func setStatAbove(open bool) error {
	sid := allPackages()
	folders := adminFolders()
	slices.Sort(folders) // a parent sorts before what is in it
	for _, dir := range folders {
		err := updateDACL(dir, daclInfo, true, func(old *windows.ACL) (*windows.ACL, error) {
			if _, err := dropACEs(old, statEntry(sid)); err != nil || !open {
				return old, err
			}
			return addEntry(sid, statOnly, 0)(old)
		})
		if err != nil {
			return fmt.Errorf("can't change who may stat %s: %w (run this from an administrator terminal)", dir, err)
		}
	}
	return nil
}

// securityCapabilities is Win32's SECURITY_CAPABILITIES.
type securityCapabilities struct {
	AppContainerSid *windows.SID
	Capabilities    *windows.SIDAndAttributes
	CapabilityCount uint32
	Reserved        uint32
}

const (
	procThreadAttributeSecurityCapabilities = 0x00020009
	alreadyExists                           = 0x800700B7 // HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)
)

var (
	userenv                       = windows.NewLazySystemDLL("userenv.dll")
	procCreateAppContainerProfile = userenv.NewProc("CreateAppContainerProfile")
	procDeleteAppContainerProfile = userenv.NewProc("DeleteAppContainerProfile")
	procDeriveAppContainerSid     = userenv.NewProc("DeriveAppContainerSidFromAppContainerName")
	procGetAppContainerFolderPath = userenv.NewProc("GetAppContainerFolderPath")
)

// networkCapabilities: internetClient, internetClientServer, privateNetworkClientServer.
var networkCapabilities = []string{"S-1-15-3-1", "S-1-15-3-2", "S-1-15-3-3"}

// profileName: one AppContainer per working directory, so what one project's
// sessions leave in their own folder and namespace stays theirs.
func profileName(workDir string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(CanonicalPath(workDir))))
	return "aigate." + hex.EncodeToString(sum[:16])
}

// openProfile creates the AppContainer profile, or finds the one made before.
func openProfile(name string) (*windows.SID, error) {
	n := uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(name)))
	var sid *windows.SID
	hr, _, _ := procCreateAppContainerProfile.Call(n, n, n, 0, 0, uintptr(unsafe.Pointer(&sid)))
	if uint32(hr) == alreadyExists {
		hr, _, _ = procDeriveAppContainerSid.Call(n, uintptr(unsafe.Pointer(&sid)))
	}
	if hr != 0 {
		return nil, fmt.Errorf("can't create an AppContainer profile: HRESULT 0x%x", uint32(hr))
	}
	return sid, nil
}

func deleteProfile(name string) {
	_, _, _ = procDeleteAppContainerProfile.Call(uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(name))))
}

// profileFolder is the profile's own folder (%LOCALAPPDATA%\Packages\<name>\AC),
// which Windows made writable for that AppContainer alone.
func profileFolder(sid *windows.SID) (string, error) {
	var path *uint16
	hr, _, _ := procGetAppContainerFolderPath.Call(uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(sid.String()))), uintptr(unsafe.Pointer(&path)))
	if hr != 0 {
		return "", fmt.Errorf("AppContainer folder: HRESULT 0x%x", uint32(hr))
	}
	defer windows.CoTaskMemFree(unsafe.Pointer(path))
	return windows.UTF16PtrToString(path), nil
}

// DenyExecUnenforced lists the deny_exec programs a session can still start:
// Windows' own (e.g. System32\curl.exe), which every AppContainer may run and
// whose access list only an administrator can change.
func DenyExecUnenforced(entries []string) []string {
	var out []string
	for _, path := range denyExecPaths(entries) {
		if systemReadable(path) {
			out = append(out, filepath.Base(path))
		}
	}
	return out
}

// denyExecPaths resolves whole-command deny_exec entries on PATH ("kubectl
// delete" style entries are checked before the sandbox starts).
func denyExecPaths(entries []string) []string {
	var out []string
	for _, e := range entries {
		if strings.Contains(e, " ") {
			continue
		}
		if path, err := exec.LookPath(e); err == nil {
			if abs, err := filepath.Abs(path); err == nil {
				out = append(out, abs)
			}
		}
	}
	return out
}

// programPaths is what the program needs to start: its folder and, when it is
// a link, the real file's folder (as scopeHidesCommand resolves it). Windows'
// own folders are readable in every AppContainer already; a program sitting
// right in $HOME or a drive root gets only its own file.
func programPaths(exe string) []string {
	files := []string{exe}
	if real, err := filepath.EvalSymlinks(exe); err == nil && real != exe {
		files = append(files, real)
	}
	home, _ := os.UserHomeDir()
	var out []string
	for _, f := range files {
		dir := filepath.Dir(f)
		switch {
		case systemReadable(f):
		case strings.EqualFold(dir, home) || dir == filepath.VolumeName(dir)+`\`:
			out = append(out, f)
		default:
			out = append(out, dir)
		}
	}
	return out
}

// share writes the access-list entries this session needs (most are there
// from an earlier run) and returns the capabilities that unlock them: the
// program's folder to read, the working dir and allowed_paths to write,
// --allow-read files to read, named pipes to connect to, and a stat of the
// folders above each of those. Nothing else the user owns names any of them.
func (l *ledger) share(profile domain.SandboxProfile, exe string) ([]*windows.SID, error) {
	var grants []grant
	for _, p := range programPaths(exe) {
		grants = append(grants, grant{p, accessRead, true})
	}
	files := []string{}
	for _, p := range profile.Config.AllowedPaths {
		if isPipe(p) {
			grants = append(grants, grant{p, accessPipe, true})
		} else {
			files = append(files, p)
		}
	}
	profile.Config.AllowedPaths = files // a Stat on a pipe would connect to it
	for _, p := range append([]string{profile.WorkDir}, resolveScopedPaths(profile)...) {
		grants = append(grants, grant{filepath.Clean(p), accessWrite, false})
	}
	for _, p := range profile.ReadPaths {
		grants = append(grants, grant{filepath.Clean(p), windows.FILE_GENERIC_READ, true})
	}
	// The identity's ssh key, by itself, even when ~/.ssh is hidden.
	if id := profile.Identity; id != nil && id.SSHKey != "" {
		grants = append(grants, grant{id.SSHKey, accessRead, true})
	}

	// A path that is denied too gets no entry of its own: deny wins, and a
	// session already running must not see it for the moment in between.
	denied, err := deniedPaths(profile)
	if err != nil {
		return nil, err
	}
	grants = slices.DeleteFunc(grants, func(g grant) bool {
		return g.path != profile.WorkDir && slices.Contains(denied, g.path)
	})

	var caps []*windows.SID
	hold := func(sid *windows.SID) {
		if !slices.ContainsFunc(caps, sid.Equals) {
			caps = append(caps, sid)
		}
	}
	closed := map[string]bool{} // folders above that aren't the user's to change
	for _, g := range grants {
		sid, err := l.ensure(g)
		switch {
		case err == nil:
			hold(sid)
		case !g.optional:
			return nil, fmt.Errorf("can't share %s with the sandbox: %w", g.path, err)
		case isPipe(g.path) || g.mask == windows.FILE_GENERIC_READ:
			fmt.Fprintf(os.Stderr, "[aigate] warning: %s: %v (the session can't open it)\n", g.path, err)
			continue
		default:
			helpers.Log.Debug().Err(err).Str("path", g.path).Msg("not shared with the sandbox")
			continue
		}
		if isPipe(g.path) {
			continue
		}
		// git and node stat every folder above the one they work in, and stop
		// with "permission denied" when they can't. Up to the first folder that
		// isn't the user's to change; `aigate setup` opens the rest once.
		for dir := filepath.Dir(g.path); dir != filepath.Dir(dir) && !closed[dir] && !systemReadable(dir); dir = filepath.Dir(dir) {
			sid, err := l.ensure(grant{dir, statOnly, true})
			if err != nil {
				closed[dir] = true
				break
			}
			hold(sid)
		}
	}
	return caps, nil
}

// deniedPaths: deny_read, aigate's own folder, and the deny_exec programs
// that aren't Windows' own.
func deniedPaths(profile domain.SandboxProfile) ([]string, error) {
	denied, err := resolvePatterns(profile.Config.DenyRead, profile.WorkDir)
	if err != nil {
		return nil, err
	}
	if home, err := os.UserHomeDir(); err == nil {
		denied = append(denied, filepath.Join(home, ".aigate"))
	}
	for _, p := range denyExecPaths(profile.Config.DenyExec) {
		if !systemReadable(p) {
			denied = append(denied, p)
		}
	}
	return denied, nil
}

// hideDenied takes deny_read paths, aigate's own folder and deny_exec
// programs out of what share handed down. idle (no other session running)
// also lets paths whose rule is gone inherit again.
func (l *ledger) hideDenied(profile domain.SandboxProfile, idle bool) error {
	denied, err := deniedPaths(profile)
	if err != nil {
		return err
	}
	if idle {
		l.Hidden = slices.DeleteFunc(l.Hidden, func(p string) bool {
			return !slices.Contains(denied, p) && unhide(p) == nil
		})
	}
	for _, p := range denied {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if err := l.hide(p); err != nil {
			return fmt.Errorf("can't hide %s from the sandbox: %w", p, err)
		}
	}
	return nil
}

// watchDenied hides deny_read files that appear while the session runs (the
// user's editor writing a new .env), within a second, until stop is closed.
func watchDenied(profile domain.SandboxProfile, stop <-chan struct{}, stopped chan<- struct{}) {
	defer close(stopped)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
			// Not waited for: another aigate writing a large folder's entries
			// holds it for minutes, and this session must still be able to end.
			l, err := openLedger(false)
			if err != nil {
				continue
			}
			if err := l.hideDenied(profile, false); err != nil {
				helpers.Log.Warn().Err(err).Msg("a deny_read path that appeared during the session is not hidden")
			}
			l.close()
		}
	}
}

func (p *WindowsPlatform) RunSandboxed(profile domain.SandboxProfile, cmd string, args []string, stdout, stderr io.Writer) error {
	exe, err := exec.LookPath(cmd)
	if err != nil {
		return err
	}
	if exe, err = filepath.Abs(exe); err != nil {
		return err
	}

	l, err := openLedger(true)
	if err != nil {
		return err
	}
	dir := filepath.Dir(l.file.Name())
	idle := !othersRunning(dir)
	mark, err := sessionMark(dir)
	if err != nil {
		l.close()
		return err
	}
	defer func() { _ = mark.Close(); _ = os.Remove(mark.Name()) }()

	name := profileName(profile.WorkDir)
	var sid *windows.SID
	var caps []*windows.SID
	prepare := func() error {
		defer l.close()
		l.prune()
		if sid, err = openProfile(name); err != nil {
			return err
		}
		l.Profiles[name] = profile.WorkDir
		if caps, err = l.share(profile, exe); err != nil {
			return err
		}
		if err := l.hideDenied(profile, idle); err != nil {
			return err
		}
		return l.save()
	}
	if err := prepare(); err != nil {
		return err
	}
	defer windows.FreeSid(sid) //nolint:errcheck
	if open := DenyExecUnenforced(profile.Config.DenyExec); len(open) > 0 {
		fmt.Fprintf(os.Stderr, "[aigate] warning: deny_exec can't stop programs inside the session from starting %s (Windows' own files); only `aigate run -- %s` is refused\n",
			strings.Join(open, ", "), open[0])
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go watchDenied(profile, stop, stopped)
	defer func() { close(stop); <-stopped }()

	// %TEMP% is in the user's profile, which the session can't see: it gets a
	// folder of its own inside the AppContainer's.
	folder, err := profileFolder(sid)
	if err != nil {
		return err
	}
	temps := filepath.Join(folder, "Temp")
	if idle { // what a killed run left
		old, _ := filepath.Glob(filepath.Join(temps, "run-*"))
		for _, d := range old {
			_ = os.RemoveAll(d)
		}
	}
	if err := os.MkdirAll(temps, 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(temps, "run-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	// Ctrl+C reaches the session through the console; aigate stays to clean up after it.
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt)
	defer signal.Stop(interrupts)

	// Windows can't filter by host, so allow_net is not what decides here: no
	// network at all unless the user's own config asks for all of it.
	capSids := make([]windows.SIDAndAttributes, 0, len(caps)+len(networkCapabilities))
	for _, c := range caps {
		capSids = append(capSids, windows.SIDAndAttributes{Sid: c, Attributes: windows.SE_GROUP_ENABLED})
	}
	if profile.Config.WindowsAllowNetwork {
		fmt.Fprintln(os.Stderr, "[aigate] network: all of it (windows_allow_network; Windows can't filter by host, so allow_net is not applied)")
		for _, s := range networkCapabilities {
			capSid, err := windows.StringToSid(s)
			if err != nil {
				return err
			}
			capSids = append(capSids, windows.SIDAndAttributes{Sid: capSid, Attributes: windows.SE_GROUP_ENABLED})
		}
	} else {
		fmt.Fprintln(os.Stderr, "[aigate] network: none (Windows can't filter by host; `windows_allow_network: true` in ~/.aigate/config.yaml gives sessions all of it)")
	}
	security := &securityCapabilities{AppContainerSid: sid}
	if len(capSids) > 0 {
		security.Capabilities, security.CapabilityCount = &capSids[0], uint32(len(capSids))
	}
	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return err
	}
	defer attrs.Delete()
	if err := attrs.Update(procThreadAttributeSecurityCapabilities, unsafe.Pointer(security), unsafe.Sizeof(*security)); err != nil {
		return err
	}

	si := windows.StartupInfoEx{ProcThreadAttributeList: attrs.List()}
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = windows.STARTF_USESTDHANDLES
	stdio, wait, err := childStdio(stdout, stderr)
	if err != nil {
		return err
	}
	si.StdInput, si.StdOutput, si.StdErr = stdio[0], stdio[1], stdio[2]

	argv := append([]string{exe}, args...)
	line := windows.ComposeCommandLine(argv)
	if ext := strings.ToLower(filepath.Ext(exe)); ext == ".cmd" || ext == ".bat" {
		// shortcut: cmd.exe's own quoting (%, ^, &) in arguments is not escaped; give agents an .exe if that bites.
		exe = filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
		line = windows.ComposeCommandLine([]string{exe, "/d", "/s", "/c"}) + ` "` + line + `"`
	}
	env := environmentBlock(profile, tmp)
	var pi windows.ProcessInformation
	err = windows.CreateProcess(windows.StringToUTF16Ptr(exe), windows.StringToUTF16Ptr(line), nil, nil, true,
		windows.CREATE_SUSPENDED|windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT,
		&env[0], windows.StringToUTF16Ptr(profile.WorkDir), &si.StartupInfo, &pi)
	for _, h := range stdio {
		_ = windows.CloseHandle(h)
	}
	if err != nil {
		wait()
		return fmt.Errorf("can't start %s in an AppContainer: %w", cmd, err)
	}
	defer windows.CloseHandle(pi.Process) //nolint:errcheck

	// Kill on close: when aigate goes, so does everything the session started.
	job, err := windows.CreateJobObject(nil, nil)
	if err == nil {
		defer windows.CloseHandle(job) //nolint:errcheck
		limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
		limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
		if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err == nil {
			err = windows.AssignProcessToJobObject(job, pi.Process)
		}
	}
	if err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Thread)
		wait()
		return fmt.Errorf("can't put the session in a job: %w", err)
	}
	_, _ = windows.ResumeThread(pi.Thread)
	_ = windows.CloseHandle(pi.Thread)
	_, _ = windows.WaitForSingleObject(pi.Process, windows.INFINITE)
	wait()
	var code uint32
	if err := windows.GetExitCodeProcess(pi.Process, &code); err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("exit status %d", code)
	}
	return nil
}

// childStdio returns inheritable stdin/stdout/stderr handles for the child.
// A writer that is no file (masking, audit) is fed through a pipe; wait
// returns once those pipes are drained.
func childStdio(stdout, stderr io.Writer) (handles [3]windows.Handle, wait func(), err error) {
	self := windows.CurrentProcess()
	dup := func(from windows.Handle) windows.Handle {
		var h windows.Handle
		_ = windows.DuplicateHandle(self, from, self, &h, 0, true, windows.DUPLICATE_SAME_ACCESS)
		return h
	}
	done := make(chan struct{})
	copies := 0
	through := func(w io.Writer) (windows.Handle, error) {
		if f, ok := w.(*os.File); ok {
			return dup(windows.Handle(f.Fd())), nil
		}
		r, pw, err := os.Pipe()
		if err != nil {
			return 0, err
		}
		h := dup(windows.Handle(pw.Fd()))
		_ = pw.Close()
		copies++
		go func() {
			_, _ = io.Copy(w, r)
			_ = r.Close()
			done <- struct{}{}
		}()
		return h, nil
	}
	if handles[0] = dup(windows.Handle(os.Stdin.Fd())); handles[0] == 0 {
		// No stdin here (a service, a detached parent): the child gets the null
		// device, opened out here, where that is always allowed.
		if null, err := os.Open(os.DevNull); err == nil {
			handles[0] = dup(windows.Handle(null.Fd()))
			_ = null.Close()
		}
	}
	if handles[1], err = through(stdout); err != nil {
		return handles, nil, err
	}
	if stderr == stdout { // one writer, one pipe: it need not be safe for two goroutines
		handles[2] = dup(handles[1])
	} else if handles[2], err = through(stderr); err != nil {
		return handles, nil, err
	}
	return handles, func() {
		for ; copies > 0; copies-- {
			<-done
		}
	}, nil
}

// environmentBlock is this process's environment with the session's changes,
// as CreateProcess wants it: UTF-16 "NAME=value\0" entries, then another \0.
func environmentBlock(profile domain.SandboxProfile, tmp string) []uint16 {
	set, unset := sessionEnv(profile, profile.JudgeSocket)
	set = append(set, EnvVar{"TEMP", tmp}, EnvVar{"TMP", tmp})
	// Agents holding the user's keys; every session runs without them.
	drop := map[string]bool{"SSH_AUTH_SOCK": true, "SSH_AGENT_PID": true, "GPG_AGENT_INFO": true}
	for _, name := range unset {
		drop[strings.ToUpper(name)] = true
	}
	for _, v := range set {
		drop[strings.ToUpper(v.Name)] = true
	}
	var block []uint16
	add := func(entry string) { block = append(append(block, utf16.Encode([]rune(entry))...), 0) }
	for _, entry := range os.Environ() {
		// Names are case-insensitive; "=C:=C:\dir" entries start with '='.
		if i := strings.Index(entry[1:], "="); i < 0 || !drop[strings.ToUpper(entry[:i+1])] {
			add(entry)
		}
	}
	for _, v := range set {
		add(v.Name + "=" + v.Value)
	}
	return append(block, 0)
}
