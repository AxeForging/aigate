//go:build windows

package services

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// How a session gets at files on Windows.
//
// Each path a session may use carries one access-list entry for a capability
// SID made from that path and the access ("aigate.<access>.<hash of path>").
// The entry is written once and stays: rewriting the list of every file under
// a project on each run takes minutes on a real repository. A session reaches
// a path only when its token holds that path's capability, and only aigate
// (outside the sandbox) decides which ones a token gets. So a rule taken out
// of the config takes effect on the next run although the entry is still on
// disk, and `aigate reset` removes them all.
//
// The ledger (~/.aigate/appcontainer.json) lists every entry written, so
// reset finds them, and marks one as done only once Windows finished writing
// it under a folder: an aigate killed half way redoes it on the next run.

const (
	pipePrefix = `\\.\pipe\`

	daclInfo     = windows.DACL_SECURITY_INFORMATION
	inheritedACE = 0x10 // INHERITED_ACE

	accessRead = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE
	// No FILE_DELETE_CHILD: a deny_read file can't be deleted through its folder.
	accessWrite = accessRead | windows.FILE_GENERIC_WRITE | windows.DELETE
	// Connect and talk, without a pipe's "append" right: there it means "serve
	// another instance", which would let a session pose as the server to the
	// next client. GENERIC_WRITE asks for it too, so a client inside has to
	// open the pipe with exactly these rights.
	accessPipe = (windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE) &^ windows.FILE_APPEND_DATA
	// statOnly lets a program stat a folder: not list it, not read anything in it.
	statOnly = windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL | windows.SYNCHRONIZE
)

// grant is one path a session may use.
type grant struct {
	path     string
	mask     windows.ACCESS_MASK
	optional bool // the session starts without it (a program folder that is Windows' own, a folder above)
}

func isPipe(path string) bool { return strings.HasPrefix(path, pipePrefix) }

// capabilityName is the same for every session that may use path this way.
// Every stat-only entry shares one: a folder's dates are no secret.
func (g grant) capabilityName() string {
	if g.mask == statOnly {
		return "aigate.stat"
	}
	sum := sha256.Sum256([]byte(strings.ToLower(g.path)))
	return fmt.Sprintf("aigate.%x.%s", uint32(g.mask), hex.EncodeToString(sum[:16]))
}

var (
	procDeriveCapabilitySids = windows.NewLazySystemDLL("kernelbase.dll").NewProc("DeriveCapabilitySidsFromName")
	procDeleteAce            = windows.NewLazySystemDLL("advapi32.dll").NewProc("DeleteAce")
)

// capabilitySID is Windows' own mapping from a capability's name to its SID.
func capabilitySID(name string) (*windows.SID, error) {
	var groups, caps *[1 << 16]*windows.SID
	var groupCount, capCount uint32
	ok, _, err := procDeriveCapabilitySids.Call(uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(name))),
		uintptr(unsafe.Pointer(&groups)), uintptr(unsafe.Pointer(&groupCount)),
		uintptr(unsafe.Pointer(&caps)), uintptr(unsafe.Pointer(&capCount)))
	if ok == 0 || capCount == 0 {
		return nil, fmt.Errorf("capability SID for %s: %w", name, err)
	}
	sid, copyErr := caps[0].Copy()
	for _, list := range []struct {
		sids *[1 << 16]*windows.SID
		n    uint32
	}{{groups, groupCount}, {caps, capCount}} {
		for i := uint32(0); i < list.n; i++ {
			_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(list.sids[i])))
		}
		_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(list.sids)))
	}
	return sid, copyErr
}

// ledgerEntry is one access-list entry aigate wrote.
type ledgerEntry struct {
	Path    string `json:"path"`
	SID     string `json:"sid"`
	Shallow bool   `json:"shallow,omitempty"` // on the folder alone, nothing under it
	Done    bool   `json:"done"`
}

// ledger is ~/.aigate/appcontainer.json, held locked while open: one aigate
// changes access lists at a time, and Windows drops the lock if it dies.
type ledger struct {
	file     *os.File
	Entries  map[string]*ledgerEntry `json:"entries"`  // by capability name + path
	Hidden   []string                `json:"hidden"`   // deny_read / deny_exec paths that stopped inheriting
	Profiles map[string]string       `json:"profiles"` // AppContainer name → its working directory
}

func ledgerDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".aigate")
	return dir, os.MkdirAll(dir, 0o700)
}

// openLedger waits for another aigate to be done with it, unless wait is
// false: then a ledger in use is an error.
func openLedger(wait bool) (*ledger, error) {
	dir, err := ledgerDir()
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "appcontainer.json"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	flags := uint32(windows.LOCKFILE_EXCLUSIVE_LOCK)
	if !wait {
		flags |= windows.LOCKFILE_FAIL_IMMEDIATELY
	}
	if err := windows.LockFileEx(windows.Handle(f.Fd()), flags, 0, 1, 0, &windows.Overlapped{}); err != nil {
		_ = f.Close()
		return nil, err
	}
	l := &ledger{file: f}
	data, err := io.ReadAll(f)
	if err == nil && len(data) > 0 {
		err = json.Unmarshal(data, l)
	}
	if err != nil {
		l.close()
		return nil, fmt.Errorf("%s: %w (fix or delete it; `aigate reset --force` then finds nothing to undo)", f.Name(), err)
	}
	if l.Entries == nil {
		l.Entries = map[string]*ledgerEntry{}
	}
	if l.Profiles == nil {
		l.Profiles = map[string]string{}
	}
	return l, nil
}

func (l *ledger) save() error {
	data, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	if err := l.file.Truncate(0); err != nil {
		return err
	}
	if _, err := l.file.WriteAt(data, 0); err != nil {
		return err
	}
	return l.file.Sync()
}

func (l *ledger) close() {
	_ = windows.UnlockFileEx(windows.Handle(l.file.Fd()), 0, 1, 0, &windows.Overlapped{})
	_ = l.file.Close()
}

// ours: the SIDs of every entry aigate wrote, as text.
func (l *ledger) ours() map[string]bool {
	out := map[string]bool{}
	for _, e := range l.Entries {
		out[e.SID] = true
	}
	return out
}

// ensure writes g's entry unless it is there already, and returns the
// capability a session needs to use it.
func (l *ledger) ensure(g grant) (*windows.SID, error) {
	sid, err := capabilitySID(g.capabilityName())
	if err != nil {
		return nil, err
	}
	if isPipe(g.path) {
		// Not kept in the ledger: the entry goes when the pipe does.
		return sid, updateDACL(g.path, daclInfo, false, addEntry(sid, g.mask, 0))
	}
	info, err := os.Stat(g.path)
	if err != nil {
		return nil, err
	}
	key := g.capabilityName() + "|" + strings.ToLower(g.path)
	if e := l.Entries[key]; e != nil && e.Done && hasEntry(g.path, sid) {
		return sid, nil
	}
	shallow := g.mask == statOnly
	var inherit uint32
	if info.IsDir() && !shallow {
		inherit = windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT
		fmt.Fprintf(os.Stderr, "[aigate] sharing %s with the sandbox (once; a large folder takes a while)\n", TildePath(g.path))
	}
	// Written down first: a run killed while Windows works through the folder
	// is redone. A shallow entry is one quick call, tried on folders that often
	// refuse it (C:\Users): that one is written down right after.
	l.Entries[key] = &ledgerEntry{Path: g.path, SID: sid.String(), Shallow: shallow}
	if !shallow {
		if err := l.save(); err != nil {
			return nil, err
		}
	}
	if err := updateDACL(g.path, daclInfo, shallow, addEntry(sid, g.mask, inherit)); err != nil {
		delete(l.Entries, key)
		return nil, err
	}
	l.Entries[key].Done = true
	return sid, l.save()
}

// hasEntry: path's own (not inherited) allow entry for sid is still there.
func hasEntry(path string, sid *windows.SID) bool {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, daclInfo)
	if err != nil {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return false
	}
	// Counted on this copy: dropACEs is how entries are matched here.
	n, _ := dropACEs(dacl, func(ace *windows.ACCESS_ALLOWED_ACE) bool {
		return ace.Header.AceType == 0 && ace.Header.AceFlags&inheritedACE == 0 && sid.Equals(aceSID(ace))
	})
	return n > 0
}

func aceSID(ace *windows.ACCESS_ALLOWED_ACE) *windows.SID {
	return (*windows.SID)(unsafe.Pointer(&ace.SidStart))
}

// hide takes path (deny_read, deny_exec) out of what the folders above it
// share. A deny entry would not do: Windows skips those for an AppContainer.
// So the path stops inheriting and keeps a copy of every entry but aigate's;
// unhide turns inheriting back on. A path no session reaches is left alone.
func (l *ledger) hide(path string) error {
	ours := l.ours()
	mine := func(ace *windows.ACCESS_ALLOWED_ACE) bool { return ours[aceSID(ace).String()] }
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, daclInfo)
	if err != nil {
		return err
	}
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	if control&windows.SE_DACL_PROTECTED != 0 {
		// Hidden before, or never inheriting: only an entry written on it since has to go.
		return updateDACL(path, daclInfo, false, func(acl *windows.ACL) (*windows.ACL, error) {
			if n, err := dropACEs(acl, mine); n == 0 || err != nil {
				return nil, err
			}
			return acl, nil
		})
	}
	// Most deny_read paths (~/.ssh) are under nothing a session was given:
	// looked at on this copy first, so they cost one read and no write.
	if dacl, _, err := sd.DACL(); err != nil {
		return err
	} else if n, _ := dropACEs(dacl, mine); n == 0 {
		return nil
	}
	reached := false
	change := func(acl *windows.ACL) (*windows.ACL, error) {
		n, err := dropACEs(acl, mine)
		if n == 0 || err != nil {
			return nil, err
		}
		reached = true
		// Kept as the path's own: Windows drops entries marked inherited from a list that no longer inherits.
		_, err = dropACEs(acl, func(ace *windows.ACCESS_ALLOWED_ACE) bool {
			ace.Header.AceFlags &^= inheritedACE
			return false
		})
		return acl, err
	}
	// Written down first, so a run killed right after still knows to undo it.
	if !slices.Contains(l.Hidden, path) {
		l.Hidden = append(l.Hidden, path)
		if err := l.save(); err != nil {
			return err
		}
	}
	err = updateDACL(path, daclInfo|windows.PROTECTED_DACL_SECURITY_INFORMATION, false, change)
	if err != nil || !reached {
		l.Hidden = slices.DeleteFunc(l.Hidden, func(p string) bool { return p == path })
		if saveErr := l.save(); err == nil {
			err = saveErr
		}
	}
	return err
}

// unhide lets path inherit again, then removes the copies hide left: its own
// entries that the folder above now hands down anyway.
func unhide(path string) error {
	same := func(acl *windows.ACL) (*windows.ACL, error) { return acl, nil }
	if err := updateDACL(path, daclInfo|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, false, same); err != nil {
		return err
	}
	return updateDACL(path, daclInfo, false, func(acl *windows.ACL) (*windows.ACL, error) {
		id := func(ace *windows.ACCESS_ALLOWED_ACE) string {
			return fmt.Sprintf("%d %x %s", ace.Header.AceType, uint32(ace.Mask), aceSID(ace))
		}
		handedDown := map[string]bool{}
		_, _ = dropACEs(acl, func(ace *windows.ACCESS_ALLOWED_ACE) bool {
			if ace.Header.AceType <= 1 && ace.Header.AceFlags&inheritedACE != 0 {
				handedDown[id(ace)] = true
			}
			return false
		})
		n, err := dropACEs(acl, func(ace *windows.ACCESS_ALLOWED_ACE) bool {
			return ace.Header.AceType <= 1 && ace.Header.AceFlags&inheritedACE == 0 && handedDown[id(ace)]
		})
		if n == 0 || err != nil {
			return nil, err
		}
		return acl, nil
	})
}

// dropACEs deletes the entries drop picks from acl, in place. Only allow (0)
// and deny (1) entries have the layout drop is handed; others are kept.
func dropACEs(acl *windows.ACL, drop func(*windows.ACCESS_ALLOWED_ACE) bool) (dropped int, err error) {
	if acl == nil {
		return 0, nil
	}
	for i := int(acl.AceCount) - 1; i >= 0; i-- {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, uint32(i), &ace); err != nil {
			return dropped, err
		}
		if ace.Header.AceType > 1 || !drop(ace) {
			continue
		}
		if ok, _, err := procDeleteAce.Call(uintptr(unsafe.Pointer(acl)), uintptr(i)); ok == 0 {
			return dropped, err
		}
		dropped++
	}
	return dropped, nil
}

func addEntry(sid *windows.SID, mask windows.ACCESS_MASK, inherit uint32) func(*windows.ACL) (*windows.ACL, error) {
	entry := windows.EXPLICIT_ACCESS{AccessPermissions: mask, AccessMode: windows.GRANT_ACCESS, Inheritance: inherit,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeValue: windows.TrusteeValueFromSID(sid)}}
	return func(old *windows.ACL) (*windows.ACL, error) {
		return windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{entry}, old)
	}
}

// updateDACL rewrites the access list of a file, folder or named pipe; change
// returns nil to leave it as it is. A pipe has no name the security API
// takes: it is opened like a client would (which its server sees as a client
// that left at once), retried while every instance is busy. shallow is for an
// entry nothing inherits: it skips Windows' walk through everything under
// the folder (minutes for a home folder).
func updateDACL(path string, info windows.SECURITY_INFORMATION, shallow bool, change func(*windows.ACL) (*windows.ACL, error)) error {
	get := func() (*windows.SECURITY_DESCRIPTOR, error) {
		return windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, daclInfo)
	}
	put := func(acl *windows.ACL) error {
		return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info, nil, nil, acl, nil)
	}
	switch {
	case isPipe(path):
		var h windows.Handle
		var err error
		for try := 0; ; try++ {
			h, err = windows.CreateFile(windows.StringToUTF16Ptr(path), windows.READ_CONTROL|windows.WRITE_DAC, 0, nil, windows.OPEN_EXISTING, 0, 0)
			if err != windows.ERROR_PIPE_BUSY || try == 200 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err != nil {
			return err
		}
		defer windows.CloseHandle(h) //nolint:errcheck
		get = func() (*windows.SECURITY_DESCRIPTOR, error) {
			return windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, daclInfo)
		}
		put = func(acl *windows.ACL) error {
			return windows.SetSecurityInfo(h, windows.SE_KERNEL_OBJECT, info, nil, nil, acl, nil)
		}
	case shallow:
		h, err := windows.CreateFile(windows.StringToUTF16Ptr(path), windows.READ_CONTROL|windows.WRITE_DAC,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err != nil {
			return err
		}
		defer windows.CloseHandle(h) //nolint:errcheck
		var control windows.SECURITY_DESCRIPTOR_CONTROL
		get = func() (*windows.SECURITY_DESCRIPTOR, error) {
			sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, daclInfo)
			if err == nil {
				control, _, err = sd.Control()
			}
			return sd, err
		}
		put = func(acl *windows.ACL) error {
			sd, err := windows.NewSecurityDescriptor()
			if err != nil {
				return err
			}
			// This call replaces these flags too: keep them as they were.
			const keep = windows.SE_DACL_PROTECTED | windows.SE_DACL_AUTO_INHERITED
			if err := sd.SetControl(keep, control&keep); err != nil {
				return err
			}
			if err := sd.SetDACL(acl, true, false); err != nil {
				return err
			}
			return windows.SetKernelObjectSecurity(h, daclInfo, sd)
		}
	}
	sd, err := get()
	if err != nil {
		return err
	}
	old, _, err := sd.DACL()
	if err != nil {
		return err
	}
	acl, err := change(old)
	if err != nil || acl == nil {
		return err
	}
	return put(acl)
}

// session marks a running aigate: its file can't be deleted while it lives,
// and Windows closes it when it dies.
func sessionMark(dir string) (*os.File, error) {
	return os.Create(filepath.Join(dir, fmt.Sprintf("session.%d.run", os.Getpid())))
}

// othersRunning removes the marks of sessions that are gone and reports
// whether one is still running.
func othersRunning(dir string) bool {
	marks, _ := filepath.Glob(filepath.Join(dir, "session.*.run"))
	running := false
	for _, mark := range marks {
		if os.Remove(mark) != nil {
			running = true
		}
	}
	return running
}

// prune forgets what is gone from disk: entries of deleted paths (their
// access lists went with them) and the profiles of deleted working dirs.
func (l *ledger) prune() {
	for key, e := range l.Entries {
		if _, err := os.Stat(e.Path); os.IsNotExist(err) {
			delete(l.Entries, key)
		}
	}
	l.Hidden = slices.DeleteFunc(l.Hidden, func(p string) bool {
		_, err := os.Stat(p)
		return os.IsNotExist(err)
	})
	for name, workDir := range l.Profiles {
		if _, err := os.Stat(workDir); os.IsNotExist(err) {
			deleteProfile(name)
			delete(l.Profiles, name)
		}
	}
}

// PruneSandboxState forgets the profiles and entries of folders that are
// gone (doctor's own test folder, a deleted worktree).
func PruneSandboxState() {
	l, err := openLedger(true)
	if err != nil {
		return
	}
	defer l.close()
	l.prune()
	_ = l.save()
}

// removeSandboxState undoes everything in the ledger: hidden paths inherit
// again, every entry aigate wrote is taken out, every profile deleted.
func removeSandboxState() error {
	l, err := openLedger(true)
	if err != nil {
		return err
	}
	defer l.close()
	var failed []string
	for key, e := range l.Entries {
		sid, err := windows.StringToSid(e.SID)
		if err == nil {
			err = updateDACL(e.Path, daclInfo, e.Shallow, func(acl *windows.ACL) (*windows.ACL, error) {
				n, err := dropACEs(acl, func(ace *windows.ACCESS_ALLOWED_ACE) bool {
					return ace.Header.AceFlags&inheritedACE == 0 && sid.Equals(aceSID(ace))
				})
				if n == 0 || err != nil {
					return nil, err
				}
				return acl, nil
			})
		}
		if err != nil && !os.IsNotExist(err) {
			failed = append(failed, e.Path)
			continue
		}
		delete(l.Entries, key)
	}
	// After the entries: a path that inherits again must find nothing of aigate's above it.
	l.Hidden = slices.DeleteFunc(l.Hidden, func(path string) bool {
		if err := unhide(path); err != nil && !os.IsNotExist(err) {
			failed = append(failed, path)
			return false
		}
		return true
	})
	for name := range l.Profiles {
		deleteProfile(name)
		delete(l.Profiles, name)
	}
	if err := l.save(); err != nil {
		return err
	}
	if len(failed) > 0 {
		return fmt.Errorf("could not restore the access list of %s", strings.Join(failed, ", "))
	}
	return nil
}
