package store

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"syscall"

	"github.com/Cxiyuan/xbits-NTM/poc/probe-control/internal/contract"
)

// This file implements the frozen /run/xbits-probe-control layout decision:
//
//   - L169 fixes the directory group: owner xbits-probe-control, group
//     xbits-probe-admin, mode 0750. The directory group controls admin.sock and
//     traversal.
//   - L807 only fixes the gateway file groups: gateway.sock is group
//     xbits-capture-gateway 0660, verified-state.json is the same group 0640.
//   - admin.sock stays in xbits-probe-admin 0660.
//
// Because the gateway account is not in xbits-probe-admin, the 0750 directory
// would deny it traversal and therefore deny connect(2) to its own socket even
// with the correct file group. The minimal-privilege fix is a POSIX ACL entry
// granting the gateway group execute/traverse only:
//
//	g:xbits-capture-gateway:--x
//
// That grants no read, no write and no access to admin.sock (which remains
// 0660 group xbits-probe-admin). If POSIX ACLs are unacceptable/unavailable,
// the documented fallback is to add the gateway service account to
// xbits-probe-admin, which is wider (it also grants access to admin.sock).
//
// Frozen bytes are unchanged: this is an errata/implementation note.

const (
	// RuntimeDirGroup is the /run directory group (frozen L169).
	RuntimeDirGroup = contract.RuntimeDirGroup
	// RuntimeGatewayGroup owns gateway.sock and verified-state.json (L807).
	RuntimeGatewayGroup = contract.RuntimeGatewaySocketGroup
	// RuntimeAdminGroup owns admin.sock and is the same group as the directory.
	RuntimeAdminGroup = contract.RuntimeAdminSocketGroup

	// RuntimeGatewayDirACL is the minimal POSIX ACL entry for the runtime
	// directory: traverse only, no read/write.
	RuntimeGatewayDirACL = contract.RuntimeGatewayTraverseACL
)

const (
	// RuntimeGatewayAccessACL is the minimal-privilege mode: the directory
	// grants the gateway group execute-only through a POSIX ACL.
	RuntimeGatewayAccessACL = "ACL"
	// RuntimeGatewayAccessGroup is the wider fallback: the gateway service
	// account is added to RuntimeDirGroup.
	RuntimeGatewayAccessGroup = "GROUP_MEMBERSHIP"
)

// RuntimeFileSpec is one protected /run entry.
type RuntimeFileSpec struct {
	Name  string
	Group string
	Mode  os.FileMode
}

// RuntimeFileLayout returns the frozen group/mode of every protected /run file.
func RuntimeFileLayout() []RuntimeFileSpec {
	return []RuntimeFileSpec{
		{Name: RuntimeAdminSocket, Group: RuntimeAdminGroup, Mode: RuntimeSocketMode},
		{Name: RuntimeGatewaySocket, Group: RuntimeGatewayGroup, Mode: RuntimeSocketMode},
		{Name: RuntimeVerifiedState, Group: RuntimeGatewayGroup, Mode: RuntimeVerifiedStateMode},
	}
}

// RuntimeDirPlan reports the protections applied to the runtime directory.
type RuntimeDirPlan struct {
	Dir        string
	DirGroup   string
	DirMode    os.FileMode
	GatewayACL string
	// ACLApplied is false when the filesystem does not support POSIX ACLs.
	ACLApplied bool
	// GatewayAccess is RuntimeGatewayAccessACL or RuntimeGatewayAccessGroup.
	GatewayAccess string
}

// PrepareRuntimeDir creates (or validates) the runtime directory, sets the
// frozen group/mode and applies the gateway traverse ACL when possible.
//
// adminGID/gatewayGID are the numeric ids resolved by the deployer from
// RuntimeDirGroup/RuntimeGatewayGroup. When ACLs are unavailable the returned
// plan reports GatewayAccess=GROUP_MEMBERSHIP so deployment must add the
// gateway account to the directory group (wider fallback).
func PrepareRuntimeDir(dir string, adminGID, gatewayGID int) (RuntimeDirPlan, error) {
	plan := RuntimeDirPlan{
		Dir:           dir,
		DirGroup:      RuntimeDirGroup,
		DirMode:       RuntimeDirMode,
		GatewayACL:    RuntimeGatewayDirACL,
		GatewayAccess: RuntimeGatewayAccessGroup,
	}
	if err := os.MkdirAll(dir, os.FileMode(RuntimeDirMode)); err != nil {
		return plan, &OpError{Op: "mkdir-runtime", Path: dir, Err: err}
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return plan, &OpError{Op: "lstat-runtime", Path: dir, Err: err}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return plan, &OpError{Op: "verify-runtime", Path: dir, Err: ErrSymlink}
	}
	if !info.IsDir() {
		return plan, &OpError{Op: "verify-runtime", Path: dir, Err: ErrUnexpectedType}
	}
	if err := os.Chmod(dir, os.FileMode(RuntimeDirMode)); err != nil {
		return plan, &OpError{Op: "chmod-runtime", Path: dir, Err: err}
	}
	if err := os.Chown(dir, -1, adminGID); err != nil {
		return plan, &OpError{Op: "chown-runtime", Path: dir, Err: err}
	}
	applied, err := ApplyRuntimeDirACL(dir, gatewayGID)
	if err != nil {
		return plan, err
	}
	plan.ACLApplied = applied
	if applied {
		plan.GatewayAccess = RuntimeGatewayAccessACL
	}
	return plan, nil
}

// posixACLAccessXattr is the Linux POSIX ACL access xattr name.
const posixACLAccessXattr = "system.posix_acl_access"

// POSIX ACL tags and the version used by the Linux xattr encoding.
const (
	posixACLVersion  = 2
	posixACLUserObj  = 0x01
	posixACLGroupObj = 0x04
	posixACLGroup    = 0x08
	posixACLMask     = 0x10
	posixACLOther    = 0x20
	posixACLUndefID  = 0xFFFFFFFF
)

// RuntimeACLEntry is one decoded POSIX ACL entry.
type RuntimeACLEntry struct {
	Tag  uint16
	Perm uint16
	ID   uint32
}

// ApplyRuntimeDirACL writes the minimal gateway traversal ACL entry onto the
// runtime directory. It returns (false, nil) when the filesystem does not
// support POSIX ACLs so the caller can use the documented group fallback.
func ApplyRuntimeDirACL(dir string, gatewayGID int) (bool, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return false, &OpError{Op: "lstat-runtime", Path: dir, Err: err}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, &OpError{Op: "verify-runtime", Path: dir, Err: ErrSymlink}
	}
	if !info.IsDir() {
		return false, &OpError{Op: "verify-runtime", Path: dir, Err: ErrUnexpectedType}
	}
	// The frozen directory mode is 0750; without group execute in the mask the
	// gateway traverse entry would be ineffective, so fail instead of silently
	// granting nothing.
	if info.Mode().Perm()&0o010 == 0 {
		return false, &OpError{Op: "verify-runtime", Path: dir, Err: ErrPermission}
	}
	data := runtimeDirACLData(info.Mode(), uint32(gatewayGID))
	if err := syscall.Setxattr(dir, posixACLAccessXattr, data, 0); err != nil {
		if isACLUnsupported(err) {
			return false, nil
		}
		return false, &OpError{Op: "setxattr-runtime", Path: dir, Err: err}
	}
	ok, verr := VerifyRuntimeDirACL(dir, uint32(gatewayGID))
	if verr != nil {
		return false, verr
	}
	if !ok {
		return false, &OpError{Op: "verify-runtime", Path: dir, Err: ErrPermission}
	}
	return true, nil
}

// RemoveRuntimeDirACL removes the named ACL so the directory falls back to its
// 0750 mode bits. A missing ACL is a no-op.
func RemoveRuntimeDirACL(dir string) error {
	err := syscall.Removexattr(dir, posixACLAccessXattr)
	if err == nil || errors.Is(err, syscall.ENODATA) {
		return nil
	}
	return &OpError{Op: "removexattr-runtime", Path: dir, Err: err}
}

// VerifyRuntimeDirACL verifies the complete minimal-privilege shape of the
// runtime directory, not merely the presence of a named gateway entry:
//
//   - the path itself is a real 0750 directory (not a symlink);
//   - the access ACL has exactly the five canonical entries
//     user_obj=rwx, group_obj=r-x, group:<gateway>=x, mask=r-x, other=0,
//     with no extra named user/group entry and no duplicate tag;
//   - the effective gateway permission (perm & mask) keeps execute.
//
// Checking only the named group entry is a false proof: a caller could set the
// mask to 0 (gateway cannot traverse), or make the group class writable
// (group_obj/mask = 7 on a 0770 directory), and still pass.
func VerifyRuntimeDirACL(dir string, gatewayGID uint32) (bool, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return false, &OpError{Op: "lstat-runtime", Path: dir, Err: err}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, &OpError{Op: "verify-runtime", Path: dir, Err: ErrSymlink}
	}
	if !info.IsDir() {
		return false, &OpError{Op: "verify-runtime", Path: dir, Err: ErrUnexpectedType}
	}
	if info.Mode().Perm() != 0o750 {
		return false, nil
	}
	entries, err := readRuntimeACL(dir)
	if err != nil {
		return false, err
	}
	if len(entries) != 5 {
		// Any extra named user/group entry, duplicate tag or missing entry is a
		// different (wider or broken) ACL than the frozen minimal shape.
		return false, nil
	}
	var (
		userObj, groupObj, mask, other, gatewayPerm uint16
		haveUserObj, haveGroupObj, haveMask         bool
		haveOther, haveGateway                      bool
	)
	for _, entry := range entries {
		switch entry.Tag {
		case posixACLUserObj:
			userObj, haveUserObj = entry.Perm, true
		case posixACLGroupObj:
			groupObj, haveGroupObj = entry.Perm, true
		case posixACLGroup:
			if entry.ID != gatewayGID || haveGateway {
				return false, nil
			}
			gatewayPerm, haveGateway = entry.Perm, true
		case posixACLMask:
			mask, haveMask = entry.Perm, true
		case posixACLOther:
			other, haveOther = entry.Perm, true
		default:
			return false, nil
		}
	}
	if !haveUserObj || !haveGroupObj || !haveMask || !haveOther || !haveGateway {
		return false, nil
	}
	if userObj != 0o7 || groupObj != 0o5 || mask != 0o5 || other != 0o0 {
		return false, nil
	}
	if gatewayPerm != 0o1 {
		return false, nil
	}
	// Effective permission is the entry intersected with the mask; it must keep
	// the execute bit that the kernel uses for directory traversal.
	if gatewayPerm&mask&0o1 == 0 {
		return false, nil
	}
	return true, nil
}

// readRuntimeACL decodes the directory's access ACL.
func readRuntimeACL(dir string) ([]RuntimeACLEntry, error) {
	buf := make([]byte, 4+8*32)
	n, err := syscall.Getxattr(dir, posixACLAccessXattr, buf)
	if err != nil {
		if errors.Is(err, syscall.ENODATA) {
			return nil, nil
		}
		return nil, &OpError{Op: "getxattr-runtime", Path: dir, Err: err}
	}
	if n < 4 || binary.LittleEndian.Uint32(buf[:4]) != posixACLVersion {
		return nil, fmt.Errorf("store: unexpected POSIX ACL encoding for %s", dir)
	}
	entries := make([]RuntimeACLEntry, 0, (n-4)/8)
	for off := 4; off+8 <= n; off += 8 {
		entries = append(entries, RuntimeACLEntry{
			Tag:  binary.LittleEndian.Uint16(buf[off:]),
			Perm: binary.LittleEndian.Uint16(buf[off+2:]),
			ID:   binary.LittleEndian.Uint32(buf[off+4:]),
		})
	}
	return entries, nil
}

// runtimeDirACLData builds the access ACL for a 0750-style directory: owner and
// group-object bits come from the mode, the gateway group gets execute only,
// and the mask keeps the group class readable/executable but never writable.
func runtimeDirACLData(mode os.FileMode, gatewayGID uint32) []byte {
	owner := permBits(mode.Perm() >> 6)
	groupObj := permBits((mode.Perm() >> 3) & 0o7)
	other := permBits(mode.Perm() & 0o7)
	mask := groupObj
	// The gateway entry must survive the mask; with 0750 the mask is r-x and
	// only the execute bit is requested.
	gatewayPerm := uint16(0o1) & mask

	buf := make([]byte, 4+8*5)
	binary.LittleEndian.PutUint32(buf[0:], posixACLVersion)
	put := func(i int, tag, perm uint16, id uint32) {
		off := 4 + i*8
		binary.LittleEndian.PutUint16(buf[off:], tag)
		binary.LittleEndian.PutUint16(buf[off+2:], perm)
		binary.LittleEndian.PutUint32(buf[off+4:], id)
	}
	put(0, posixACLUserObj, owner, posixACLUndefID)
	put(1, posixACLGroupObj, groupObj, posixACLUndefID)
	put(2, posixACLGroup, gatewayPerm, gatewayGID)
	put(3, posixACLMask, mask, posixACLUndefID)
	put(4, posixACLOther, other, posixACLUndefID)
	return buf
}

func permBits(bits os.FileMode) uint16 {
	var perm uint16
	if bits&0o4 != 0 {
		perm |= 0o4
	}
	if bits&0o2 != 0 {
		perm |= 0o2
	}
	if bits&0o1 != 0 {
		perm |= 0o1
	}
	return perm
}

func isACLUnsupported(err error) bool {
	return errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.ENOSYS)
}

// ProtectRuntimePath applies the frozen group and mode to an existing runtime
// file (socket or verified-state mirror) and verifies it is not a symlink.
func ProtectRuntimePath(path string, gid int, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return &OpError{Op: "lstat-runtime", Path: path, Err: err}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return &OpError{Op: "verify-runtime", Path: path, Err: ErrSymlink}
	}
	if !info.Mode().IsRegular() && info.Mode()&os.ModeSocket == 0 {
		return &OpError{Op: "verify-runtime", Path: path, Err: ErrUnexpectedType}
	}
	if err := os.Chmod(path, mode); err != nil {
		return &OpError{Op: "chmod-runtime", Path: path, Err: err}
	}
	if err := os.Chown(path, -1, gid); err != nil {
		return &OpError{Op: "chown-runtime", Path: path, Err: err}
	}
	after, err := os.Lstat(path)
	if err != nil {
		return &OpError{Op: "lstat-runtime", Path: path, Err: err}
	}
	if after.Mode().Perm() != mode.Perm() {
		return &OpError{
			Op:   "verify-runtime",
			Path: path,
			Err:  fmt.Errorf("%w: mode %04o, want %04o", ErrPermission, after.Mode().Perm(), mode.Perm()),
		}
	}
	if st, ok := after.Sys().(*syscall.Stat_t); ok && int(st.Gid) != gid {
		return &OpError{
			Op:   "verify-runtime",
			Path: path,
			Err:  fmt.Errorf("%w: gid %d, want %d", ErrPermission, st.Gid, gid),
		}
	}
	return nil
}
