package store

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"testing"
)

func TestRuntimeLayoutGroupsAndModes(t *testing.T) {
	// L169: the directory group decides traversal/admin.sock.
	if RuntimeDirGroup != "xbits-probe-admin" {
		t.Fatalf("RuntimeDirGroup = %q", RuntimeDirGroup)
	}
	if RuntimeAdminGroup != RuntimeDirGroup {
		t.Fatalf("RuntimeAdminGroup = %q, want the directory group", RuntimeAdminGroup)
	}
	if RuntimeDir != "/run/xbits-probe-control" || RuntimeDirMode != 0o750 {
		t.Fatalf("runtime dir = %q/%#o", RuntimeDir, RuntimeDirMode)
	}
	// L807: only the socket/verified-state file groups are fixed there.
	if RuntimeGatewayGroup != "xbits-capture-gateway" {
		t.Fatalf("RuntimeGatewayGroup = %q", RuntimeGatewayGroup)
	}
	if RuntimeGatewayDirACL != "g:xbits-capture-gateway:--x" {
		t.Fatalf("RuntimeGatewayDirACL = %q", RuntimeGatewayDirACL)
	}

	want := []RuntimeFileSpec{
		{Name: "admin.sock", Group: "xbits-probe-admin", Mode: 0o660},
		{Name: "gateway.sock", Group: "xbits-capture-gateway", Mode: 0o660},
		{Name: "verified-state.json", Group: "xbits-capture-gateway", Mode: 0o640},
	}
	got := RuntimeFileLayout()
	if len(got) != len(want) {
		t.Fatalf("RuntimeFileLayout() = %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("RuntimeFileLayout()[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestRuntimeDirACLDataSetAndRead(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	const gatewayGID = testRuntimeGatewayGID
	applied, err := ApplyRuntimeDirACL(dir, gatewayGID)
	if err != nil {
		t.Fatalf("ApplyRuntimeDirACL: %v", err)
	}
	if !applied {
		t.Skip("filesystem does not support POSIX ACLs")
	}
	ok, err := VerifyRuntimeDirACL(dir, gatewayGID)
	if err != nil || !ok {
		t.Fatalf("VerifyRuntimeDirACL = %v,%v", ok, err)
	}
	entries, err := readRuntimeACL(dir)
	if err != nil {
		t.Fatalf("readRuntimeACL: %v", err)
	}
	got := make(map[uint16]RuntimeACLEntry, len(entries))
	for _, entry := range entries {
		got[entry.Tag] = entry
	}
	if e := got[posixACLUserObj]; e.Perm != 0o7 {
		t.Fatalf("user_obj perm = %#o, want 7", e.Perm)
	}
	if e := got[posixACLGroupObj]; e.Perm != 0o5 {
		t.Fatalf("group_obj perm = %#o, want 5", e.Perm)
	}
	if e := got[posixACLGroup]; e.Perm != 0o1 || e.ID != gatewayGID {
		t.Fatalf("gateway group entry = %+v, want perm 1 id %d", e, gatewayGID)
	}
	if e := got[posixACLMask]; e.Perm != 0o5 {
		t.Fatalf("mask = %#o, want 5", e.Perm)
	}
	if e := got[posixACLOther]; e.Perm != 0o0 {
		t.Fatalf("other = %#o, want 0", e.Perm)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatalf("lstat: %v", err)
	}
	if info.Mode().Perm() != 0o750 {
		t.Fatalf("dir mode = %#o, want 0750", info.Mode().Perm())
	}

	if err := RemoveRuntimeDirACL(dir); err != nil {
		t.Fatalf("RemoveRuntimeDirACL: %v", err)
	}
	entries, err = readRuntimeACL(dir)
	if err != nil {
		t.Fatalf("readRuntimeACL after remove: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("ACL still present after remove: %+v", entries)
	}
}

const testRuntimeGatewayGID = 424242

// setupRuntimeDirWithACL creates a 0750 directory with the minimal gateway ACL
// and returns the canonical entries for tampering tests.
func setupRuntimeDirWithACL(t *testing.T) (string, []RuntimeACLEntry) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	applied, err := ApplyRuntimeDirACL(dir, testRuntimeGatewayGID)
	if err != nil {
		t.Fatalf("ApplyRuntimeDirACL: %v", err)
	}
	if !applied {
		t.Skip("filesystem does not support POSIX ACLs")
	}
	entries, err := readRuntimeACL(dir)
	if err != nil {
		t.Fatalf("readRuntimeACL: %v", err)
	}
	return dir, entries
}

func withACLPerm(entries []RuntimeACLEntry, tag, perm uint16) []RuntimeACLEntry {
	out := append([]RuntimeACLEntry(nil), entries...)
	for i := range out {
		if out[i].Tag == tag {
			out[i].Perm = perm
		}
	}
	return out
}

func aclTagOrder(tag uint16) int {
	switch tag {
	case posixACLUserObj:
		return 0
	case 0x02: // named user
		return 1
	case posixACLGroupObj:
		return 2
	case posixACLGroup:
		return 3
	case posixACLMask:
		return 4
	case posixACLOther:
		return 5
	default:
		return 6
	}
}

// setRuntimeACL writes a raw POSIX ACL access xattr in canonical tag order.
func setRuntimeACL(t *testing.T, dir string, entries []RuntimeACLEntry) {
	t.Helper()
	sorted := append([]RuntimeACLEntry(nil), entries...)
	sort.SliceStable(sorted, func(i, j int) bool {
		oi, oj := aclTagOrder(sorted[i].Tag), aclTagOrder(sorted[j].Tag)
		if oi != oj {
			return oi < oj
		}
		return sorted[i].ID < sorted[j].ID
	})
	buf := make([]byte, 4+8*len(sorted))
	binary.LittleEndian.PutUint32(buf[0:], posixACLVersion)
	for i, entry := range sorted {
		off := 4 + i*8
		binary.LittleEndian.PutUint16(buf[off:], entry.Tag)
		binary.LittleEndian.PutUint16(buf[off+2:], entry.Perm)
		binary.LittleEndian.PutUint32(buf[off+4:], entry.ID)
	}
	if err := syscall.Setxattr(dir, posixACLAccessXattr, buf, 0); err != nil {
		t.Fatalf("setxattr: %v", err)
	}
}

func TestVerifyRuntimeDirACLRejectsMaskTampering(t *testing.T) {
	dir, entries := setupRuntimeDirWithACL(t)
	if ok, err := VerifyRuntimeDirACL(dir, testRuntimeGatewayGID); err != nil || !ok {
		t.Fatalf("baseline verify = %v,%v", ok, err)
	}
	// mask=0: the named group entry still says --x but no permission survives
	// the mask, so the gateway cannot traverse.
	setRuntimeACL(t, dir, withACLPerm(entries, posixACLMask, 0))
	if ok, err := VerifyRuntimeDirACL(dir, testRuntimeGatewayGID); err != nil || ok {
		t.Fatalf("mask=0 verify = %v,%v, want false", ok, err)
	}
}

func TestVerifyRuntimeDirACLRejectsGroupWritable(t *testing.T) {
	dir, entries := setupRuntimeDirWithACL(t)
	tampered := withACLPerm(entries, posixACLGroupObj, 0o7)
	tampered = withACLPerm(tampered, posixACLMask, 0o7)
	if err := os.Chmod(dir, 0o770); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	setRuntimeACL(t, dir, tampered)
	if ok, err := VerifyRuntimeDirACL(dir, testRuntimeGatewayGID); err != nil || ok {
		t.Fatalf("0770 verify = %v,%v, want false", ok, err)
	}
}

func TestVerifyRuntimeDirACLRejectsExtraEntries(t *testing.T) {
	dir, entries := setupRuntimeDirWithACL(t)
	extra := append(append([]RuntimeACLEntry(nil), entries...),
		RuntimeACLEntry{Tag: 0x02, Perm: 0o7, ID: 12345}) // named user rwx
	setRuntimeACL(t, dir, extra)
	if ok, err := VerifyRuntimeDirACL(dir, testRuntimeGatewayGID); err != nil || ok {
		t.Fatalf("extra entry verify = %v,%v, want false", ok, err)
	}
}

func TestVerifyRuntimeDirACLRejectsMissingGatewayEntry(t *testing.T) {
	dir, entries := setupRuntimeDirWithACL(t)
	var without []RuntimeACLEntry
	for _, entry := range entries {
		if entry.Tag == posixACLGroup {
			continue
		}
		without = append(without, entry)
	}
	setRuntimeACL(t, dir, without)
	if ok, err := VerifyRuntimeDirACL(dir, testRuntimeGatewayGID); err != nil || ok {
		t.Fatalf("missing gateway entry verify = %v,%v, want false", ok, err)
	}
}

func TestVerifyRuntimeDirACLRejectsWrongGatewayID(t *testing.T) {
	dir, _ := setupRuntimeDirWithACL(t)
	if ok, err := VerifyRuntimeDirACL(dir, testRuntimeGatewayGID+1); err != nil || ok {
		t.Fatalf("wrong gateway id verify = %v,%v, want false", ok, err)
	}
}

func TestVerifyRuntimeDirACLRejectsNonDirectoryAndSymlink(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if ok, err := VerifyRuntimeDirACL(file, testRuntimeGatewayGID); !errors.Is(err, ErrUnexpectedType) || ok {
		t.Fatalf("non-dir verify = %v,%v, want ErrUnexpectedType", ok, err)
	}
	link := filepath.Join(dir, "linked")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if ok, err := VerifyRuntimeDirACL(link, testRuntimeGatewayGID); !errors.Is(err, ErrSymlink) || ok {
		t.Fatalf("symlink verify = %v,%v, want ErrSymlink", ok, err)
	}
}

func TestRuntimeDirACLRequiresGroupExecute(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := ApplyRuntimeDirACL(dir, 424242); !errors.Is(err, ErrPermission) {
		t.Fatalf("0700 dir error = %v, want ErrPermission", err)
	}
}

func TestPrepareRuntimeDir(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "run")
	// Use the current gid so the test stays hermetic without privileges; the
	// production ids come from the frozen group names at deploy time.
	gid := os.Getgid()
	plan, err := PrepareRuntimeDir(dir, gid, gid)
	if err != nil {
		t.Fatalf("PrepareRuntimeDir: %v", err)
	}
	if plan.DirGroup != RuntimeDirGroup || plan.GatewayACL != RuntimeGatewayDirACL {
		t.Fatalf("plan = %+v", plan)
	}
	if plan.ACLApplied {
		if plan.GatewayAccess != RuntimeGatewayAccessACL {
			t.Fatalf("GatewayAccess = %q", plan.GatewayAccess)
		}
	} else if plan.GatewayAccess != RuntimeGatewayAccessGroup {
		t.Fatalf("fallback GatewayAccess = %q", plan.GatewayAccess)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatalf("lstat: %v", err)
	}
	if info.Mode().Perm() != 0o750 {
		t.Fatalf("dir mode = %#o, want 0750", info.Mode().Perm())
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Gid) != gid {
		t.Fatalf("dir gid = %d, want %d", st.Gid, gid)
	}
}

func TestProtectRuntimePath(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, RuntimeGatewaySocket)
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	if err := ProtectRuntimePath(sock, os.Getgid(), 0o660); err != nil {
		t.Fatalf("ProtectRuntimePath: %v", err)
	}
	info, err := os.Lstat(sock)
	if err != nil {
		t.Fatalf("lstat: %v", err)
	}
	if info.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode = %#o, want 0660", info.Mode().Perm())
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Gid) != os.Getgid() {
		t.Fatalf("socket gid = %d, want %d", st.Gid, os.Getgid())
	}

	// Symlinked runtime paths are rejected instead of followed.
	link := filepath.Join(dir, "linked.sock")
	if err := os.Symlink(sock, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := ProtectRuntimePath(link, os.Getgid(), 0o660); !errors.Is(err, ErrSymlink) {
		t.Fatalf("symlink error = %v, want ErrSymlink", err)
	}
	// Directories are not runtime files.
	if err := ProtectRuntimePath(dir, os.Getgid(), 0o660); !errors.Is(err, ErrUnexpectedType) {
		t.Fatalf("directory error = %v, want ErrUnexpectedType", err)
	}
}

// Environment contract for the privileged helper process.
const (
	runtimeConnectHelperEnv  = "XBITS_STORE_RUNTIME_CONNECT_HELPER"
	runtimeConnectDirEnv     = "XBITS_STORE_RUNTIME_CONNECT_DIR"
	runtimeConnectGatewayEnv = "XBITS_STORE_RUNTIME_CONNECT_GATEWAY"
	runtimeConnectAdminEnv   = "XBITS_STORE_RUNTIME_CONNECT_ADMIN"
)

// TestRuntimeConnectHelperProcess is re-executed by the parent test through
// SysProcAttr.Credential, so it runs with the synthetic gateway uid/gid.
func TestRuntimeConnectHelperProcess(t *testing.T) {
	if os.Getenv(runtimeConnectHelperEnv) != "1" {
		t.Skip("helper process only; set by TestRuntimeGatewayConnectRequiresTraverseACL")
	}
	dir := os.Getenv(runtimeConnectDirEnv)
	for _, spec := range []struct {
		name string
		path string
	}{
		{"gateway", os.Getenv(runtimeConnectGatewayEnv)},
		{"admin", os.Getenv(runtimeConnectAdminEnv)},
	} {
		result := "denied"
		conn, err := net.Dial("unix", spec.path)
		if err == nil {
			result = "ok"
			_ = conn.Close()
		}
		fmt.Printf("RESULT %s=%s\n", spec.name, result)
	}
	dirRead := "ok"
	if _, err := os.ReadDir(dir); err != nil {
		dirRead = "denied"
	}
	fmt.Printf("RESULT dirread=%s\n", dirRead)
}

// TestRuntimeGatewayConnectRequiresTraverseACL proves with a real connect(2) as
// the gateway identity that:
//   - the gateway can traverse the 0750 admin-group directory only through the
//     g:xbits-capture-gateway:--x ACL and can connect to gateway.sock;
//   - it cannot read the directory or connect to admin.sock;
//   - without the ACL it cannot even reach gateway.sock (why chgrp alone is
//     insufficient).
func TestRuntimeGatewayConnectRequiresTraverseACL(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("POSIX ACL/credential exec test is Linux only")
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root to exec the helper with the synthetic gateway identity")
	}
	const (
		adminGID   = 61001
		gatewayGID = 61002
		gatewayUID = 61000
	)
	// MkdirTemp directly under /tmp: t.TempDir() nests under a 0700 parent that
	// the synthetic gateway uid could not traverse.
	base, err := os.MkdirTemp("", "xbits-runtime-")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatalf("chmod base: %v", err)
	}
	dir := filepath.Join(base, "run")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatalf("mkdir run: %v", err)
	}
	if err := os.Chown(dir, 0, adminGID); err != nil {
		t.Fatalf("chown dir: %v", err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatalf("chmod dir: %v", err)
	}
	applied, err := ApplyRuntimeDirACL(dir, gatewayGID)
	if err != nil {
		t.Fatalf("ApplyRuntimeDirACL: %v", err)
	}
	if !applied {
		t.Skip("filesystem does not support POSIX ACLs")
	}

	gatewayPath := filepath.Join(dir, RuntimeGatewaySocket)
	adminPath := filepath.Join(dir, RuntimeAdminSocket)
	gatewayListener, err := net.Listen("unix", gatewayPath)
	if err != nil {
		t.Fatalf("listen gateway: %v", err)
	}
	defer gatewayListener.Close()
	adminListener, err := net.Listen("unix", adminPath)
	if err != nil {
		t.Fatalf("listen admin: %v", err)
	}
	defer adminListener.Close()
	if err := ProtectRuntimePath(gatewayPath, gatewayGID, 0o660); err != nil {
		t.Fatalf("protect gateway: %v", err)
	}
	if err := ProtectRuntimePath(adminPath, adminGID, 0o660); err != nil {
		t.Fatalf("protect admin: %v", err)
	}

	helper := filepath.Join(base, "runtime-helper")
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("executable: %v", err)
	}
	binary, err := os.ReadFile(self)
	if err != nil {
		t.Fatalf("read test binary: %v", err)
	}
	if err := os.WriteFile(helper, binary, 0o755); err != nil {
		t.Fatalf("write helper: %v", err)
	}

	runHelper := func() string {
		t.Helper()
		cmd := exec.Command(helper, "-test.run=^TestRuntimeConnectHelperProcess$")
		cmd.Dir = base
		cmd.Env = append(os.Environ(),
			runtimeConnectHelperEnv+"=1",
			runtimeConnectDirEnv+"="+dir,
			runtimeConnectGatewayEnv+"="+gatewayPath,
			runtimeConnectAdminEnv+"="+adminPath,
		)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{
				Uid:    uint32(gatewayUID),
				Gid:    uint32(gatewayGID),
				Groups: []uint32{uint32(gatewayGID)},
			},
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("helper failed: %v\n%s", err, out)
		}
		return string(out)
	}

	out := runHelper()
	for _, want := range []string{"RESULT gateway=ok", "RESULT admin=denied", "RESULT dirread=denied"} {
		if !linePresent(out, want) {
			t.Fatalf("with ACL: missing %q in helper output:\n%s", want, out)
		}
	}

	// Without the traverse ACL the gateway group has no execute bit on the
	// 0750 admin-group directory: even its own socket is unreachable.
	if err := RemoveRuntimeDirACL(dir); err != nil {
		t.Fatalf("RemoveRuntimeDirACL: %v", err)
	}
	out = runHelper()
	for _, want := range []string{"RESULT gateway=denied", "RESULT admin=denied"} {
		if !linePresent(out, want) {
			t.Fatalf("without ACL: missing %q in helper output:\n%s", want, out)
		}
	}
}

func linePresent(output, want string) bool {
	for _, line := range strings.Split(output, "\n") {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}
