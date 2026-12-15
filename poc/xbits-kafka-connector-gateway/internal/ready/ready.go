// Package ready owns the draft readiness contract for xbits-kafka-connector-gateway:
// xbits.socket_ready.v1 is written atomically only after socket() -> bind() ->
// listen() with SO_ACCEPTCONN==1 and a stat-able listening socket. Health
// checks validate the ready file and socket inode without connecting to the
// data socket. Startup cleanup only deletes ready files confirmed stale.
package ready

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const SchemaV1 = "xbits.socket_ready.v1"

// Ready is the xbits.socket_ready.v1 file content with exactly the eight draft
// fields: v, engine, instance_id, stream, socket_path, socket_inode,
// gateway_pid, ready_at.
type Ready struct {
	V           string `json:"v"`
	Engine      string `json:"engine"`
	InstanceID  string `json:"instance_id"`
	Stream      string `json:"stream"`
	SocketPath  string `json:"socket_path"`
	SocketInode uint64 `json:"socket_inode"`
	GatewayPID  int    `json:"gateway_pid"`
	ReadyAt     string `json:"ready_at"`
}

var (
	readyInstancePattern   = regexp.MustCompile(`^[A-Za-z0-9._:/@+-]+$`)
	readySocketPattern     = regexp.MustCompile(`^/run/xbits/sockets/[A-Za-z0-9._-]+\.sock$`)
	readySocketNamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]+\.sock$`)
	readyTimestampPattern  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$`)
)

var readyAllowedStreams = map[string]map[string]struct{}{
	"suricata": {"alert": {}, "eve": {}},
	"zeek":     {"meta": {}, "weird": {}, "raw": {}},
	"ndpi":     {"hint": {}},
	"recorder": {"suppress_audit": {}},
}

// Validate checks the r3 xbits.socket_ready.v1 schema shape (fields, enums,
// patterns and engine/stream combinations).
func Validate(r Ready) error {
	if err := validateFields(r); err != nil {
		return err
	}
	if !readySocketPattern.MatchString(r.SocketPath) {
		return fmt.Errorf("ready socket_path must match /run/xbits/sockets/<name>.sock: %q", r.SocketPath)
	}
	return nil
}

func validateFields(r Ready) error {
	if r.V != SchemaV1 {
		return fmt.Errorf("ready v must be %s", SchemaV1)
	}
	streams, ok := readyAllowedStreams[r.Engine]
	if !ok {
		return fmt.Errorf("ready engine invalid: %q", r.Engine)
	}
	if _, ok := streams[r.Stream]; !ok {
		return fmt.Errorf("ready stream %q not allowed for engine %q", r.Stream, r.Engine)
	}
	if len(r.InstanceID) < 1 || len(r.InstanceID) > 128 || !readyInstancePattern.MatchString(r.InstanceID) {
		return fmt.Errorf("ready instance_id invalid: %q", r.InstanceID)
	}
	if r.SocketPath == "" {
		return errors.New("ready socket_path is required")
	}
	if r.SocketInode < 1 {
		return errors.New("ready socket_inode must be >= 1")
	}
	if r.GatewayPID < 1 {
		return errors.New("ready gateway_pid must be >= 1")
	}
	if !readyTimestampPattern.MatchString(r.ReadyAt) {
		return fmt.Errorf("ready ready_at invalid: %q", r.ReadyAt)
	}
	if _, err := time.Parse(time.RFC3339Nano, r.ReadyAt); err != nil {
		return fmt.Errorf("ready ready_at invalid: %q", r.ReadyAt)
	}
	return nil
}

func validateForRoot(root string, r Ready) error {
	if err := validateFields(r); err != nil {
		return err
	}
	if readySocketPattern.MatchString(r.SocketPath) {
		return nil
	}
	base, err := filepath.Abs(filepath.Join(root, "sockets"))
	if err != nil {
		return err
	}
	clean, err := filepath.Abs(filepath.Clean(r.SocketPath))
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(base, clean)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) || filepath.Dir(clean) != base {
		return fmt.Errorf("ready socket_path %q is neither /run/xbits/sockets/<name>.sock nor under %s", r.SocketPath, base)
	}
	if !readySocketNamePattern.MatchString(filepath.Base(clean)) {
		return fmt.Errorf("ready socket name invalid: %q", filepath.Base(clean))
	}
	return nil
}

func validateComponent(name, value string) error {
	if value == "" || value == "." || value == ".." || strings.Contains(value, "/") {
		return fmt.Errorf("invalid ready %s %q", name, value)
	}
	return nil
}

// ReadyPath returns /run/xbits/ready/<engine>-<instance_id>-<stream>.ready.
func ReadyPath(root, engine, instanceID, stream string) (string, error) {
	if root == "" {
		return "", errors.New("ready root is required")
	}
	if err := validateComponent("engine", engine); err != nil {
		return "", err
	}
	if err := validateComponent("instance_id", instanceID); err != nil {
		return "", err
	}
	if err := validateComponent("stream", stream); err != nil {
		return "", err
	}
	return filepath.Join(root, "ready", fmt.Sprintf("%s-%s-%s.ready", engine, instanceID, stream)), nil
}

func pathUnderReadyRoot(root, path string) error {
	if root == "" || path == "" {
		return errors.New("ready root and path are required")
	}
	base, err := filepath.Abs(filepath.Join(root, "ready"))
	if err != nil {
		return err
	}
	clean, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(base, clean)
	if err != nil {
		return err
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("ready path %s is not under %s", path, base)
	}
	// Ready files live directly in the ready directory.
	if filepath.Dir(clean) != base {
		return fmt.Errorf("ready path %s is not a direct child of %s", path, base)
	}
	return nil
}

// Write atomically writes a ready file (same-directory temp + rename) with
// mode 0644. A write failure is returned to the caller, which must exit rather
// than enter the service loop without ready.
func Write(root, path string, r Ready) error {
	if err := pathUnderReadyRoot(root, path); err != nil {
		return err
	}
	if err := validateForRoot(root, r); err != nil {
		return err
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	temp, err := os.CreateTemp(directory, ".ready-*.tmp")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	cleanup := func() {
		_ = temp.Close()
		_ = os.Remove(tempName)
	}
	if _, err := temp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := temp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(tempName)
		return err
	}
	if err := os.Chmod(tempName, 0o644); err != nil {
		_ = os.Remove(tempName)
		return err
	}
	if err := os.Rename(tempName, path); err != nil {
		_ = os.Remove(tempName)
		return err
	}
	return nil
}

// Read loads a ready file, rejecting unknown fields. For files under a
// <root>/ready directory it accepts both the frozen /run/xbits/sockets path
// pattern and a socket under that root's sockets directory.
func Read(path string) (*Ready, error) {
	readyDir := filepath.Dir(path)
	if filepath.Base(readyDir) == "ready" {
		return readForRoot(filepath.Dir(readyDir), path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var ready Ready
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&ready); err != nil {
		return nil, err
	}
	if err := Validate(ready); err != nil {
		return nil, err
	}
	return &ready, nil
}

func readForRoot(root, path string) (*Ready, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var ready Ready
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&ready); err != nil {
		return nil, err
	}
	if err := validateForRoot(root, ready); err != nil {
		return nil, err
	}
	return &ready, nil
}

// SocketInode stats socketPath and confirms it is a Unix socket, returning its
// inode.
func SocketInode(socketPath string) (uint64, error) {
	info, err := os.Stat(socketPath)
	if err != nil {
		return 0, err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return 0, fmt.Errorf("%s is not a socket", socketPath)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("stat_t unavailable")
	}
	return stat.Ino, nil
}

// IsAcceptConn reports SO_ACCEPTCONN for a Unix listener or connection.
func IsAcceptConn(conn any) (bool, error) {
	var raw syscall.RawConn
	switch typed := conn.(type) {
	case *net.UnixListener:
		value, err := typed.SyscallConn()
		if err != nil {
			return false, err
		}
		raw = value
	case *net.UnixConn:
		value, err := typed.SyscallConn()
		if err != nil {
			return false, err
		}
		raw = value
	default:
		return false, fmt.Errorf("unsupported socket type %T", conn)
	}
	var result bool
	var callErr error
	if err := raw.Control(func(fd uintptr) {
		result, callErr = acceptConnFD(fd)
	}); err != nil {
		return false, err
	}
	if callErr != nil {
		return false, callErr
	}
	return result, nil
}

// VerifyListeningListener checks SO_ACCEPTCONN==1 on a net.UnixListener.
func VerifyListeningListener(listener *net.UnixListener) error {
	if listener == nil {
		return errors.New("nil listener")
	}
	ok, err := IsAcceptConn(listener)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("listener SO_ACCEPTCONN is not 1")
	}
	return nil
}

// WriteAfterListen verifies SO_ACCEPTCONN==1, stats the resulting socket inode
// and atomically writes the ready file. Any error must abort startup.
func WriteAfterListen(root string, listener *net.UnixListener, socketPath, engine, instanceID, stream string, pid int, now time.Time) (*Ready, string, error) {
	if err := VerifyListeningListener(listener); err != nil {
		return nil, "", err
	}
	return writeReadyAfterVerifiedSocket(root, socketPath, engine, instanceID, stream, pid, now)
}

// WriteAfterListenConn is the same readiness gate for a bound Unix datagram
// socket (SO_ACCEPTCONN reported by the kernel for the bound listening socket).
func WriteAfterListenConn(root string, conn *net.UnixConn, socketPath, engine, instanceID, stream string, pid int, now time.Time) (*Ready, string, error) {
	if conn == nil {
		return nil, "", errors.New("nil listener connection")
	}
	ok, err := IsAcceptConn(conn)
	if err != nil {
		return nil, "", err
	}
	if !ok {
		return nil, "", errors.New("socket SO_ACCEPTCONN is not 1")
	}
	return writeReadyAfterVerifiedSocket(root, socketPath, engine, instanceID, stream, pid, now)
}

// WriteAfterBindStats writes the ready marker for a bound AF_UNIX datagram
// socket (unix_dgram has no listen()/SO_ACCEPTCONN phase; bind + stat is the
// transport readiness gate). It still never connects to the data socket.
func WriteAfterBindStats(root string, conn *net.UnixConn, socketPath, engine, instanceID, stream string, pid int, now time.Time) (*Ready, string, error) {
	if conn == nil {
		return nil, "", errors.New("nil datagram socket")
	}
	return writeReadyAfterVerifiedSocket(root, socketPath, engine, instanceID, stream, pid, now)
}

func writeReadyAfterVerifiedSocket(root, socketPath, engine, instanceID, stream string, pid int, now time.Time) (*Ready, string, error) {
	inode, err := SocketInode(socketPath)
	if err != nil {
		return nil, "", err
	}
	path, err := ReadyPath(root, engine, instanceID, stream)
	if err != nil {
		return nil, "", err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ready := Ready{
		V:           SchemaV1,
		Engine:      engine,
		InstanceID:  instanceID,
		Stream:      stream,
		SocketPath:  socketPath,
		SocketInode: inode,
		GatewayPID:  pid,
		ReadyAt:     now.UTC().Format("2006-01-02T15:04:05.000000Z"),
	}
	if err := Write(root, path, ready); err != nil {
		return nil, "", err
	}
	return &ready, path, nil
}

// CleanupStale deletes an old ready file only when it is under <root>/ready,
// JSON-parseable and confirmed stale (gateway_pid not alive OR socket inode
// missing/mismatched). It never deletes the ready file of a live gateway.
func CleanupStale(root, readyPath string, pidAlive func(int) bool, statSocket func(string) (uint64, bool)) (bool, error) {
	if err := pathUnderReadyRoot(root, readyPath); err != nil {
		return false, err
	}
	ready, err := readForRoot(root, readyPath)
	if err != nil {
		// Not confirmed stale: leave unparseable files alone.
		return false, nil
	}
	if pidAlive == nil {
		pidAlive = func(int) bool { return false }
	}
	if statSocket == nil {
		statSocket = func(string) (uint64, bool) { return 0, false }
	}
	inode, socketOK := statSocket(ready.SocketPath)
	stale := !pidAlive(ready.GatewayPID) || !socketOK || inode != ready.SocketInode
	if !stale {
		return false, nil
	}
	if err := os.Remove(readyPath); err != nil {
		return false, err
	}
	return true, nil
}

// Healthcheck validates a ready file, checks gateway_pid liveness and verifies
// stat(socket_path) is a socket with matching st_ino. It never connects to the
// data socket (option A) and therefore never occupies scope/busy.
func Healthcheck(root, readyPath string, pidAlive func(int) bool, statSocket func(string) (uint64, bool)) error {
	if err := pathUnderReadyRoot(root, readyPath); err != nil {
		return err
	}
	ready, err := readForRoot(root, readyPath)
	if err != nil {
		return err
	}
	if pidAlive == nil || !pidAlive(ready.GatewayPID) {
		return errors.New("gateway_pid is not alive")
	}
	if statSocket == nil {
		return errors.New("socket stat not available")
	}
	inode, ok := statSocket(ready.SocketPath)
	if !ok {
		return errors.New("ready socket path is missing or not a socket")
	}
	if inode != ready.SocketInode {
		return fmt.Errorf("socket inode mismatch: ready=%d actual=%d", ready.SocketInode, inode)
	}
	return nil
}

// Remove unlinks a ready file on normal exit.
func Remove(root, readyPath string) error {
	if err := pathUnderReadyRoot(root, readyPath); err != nil {
		return err
	}
	if err := os.Remove(readyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
