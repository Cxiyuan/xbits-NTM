package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/consoleauth"
)

// runConsoleHelper is the root-owned console helper entry point. It is the same
// binary as the gateway, dispatched before any gateway flag parsing. It runs
// either as a systemd socket-activated oneshot (--socket), as a dev listener
// (--listen) or as a one-shot offline action (--offline).
func runConsoleHelper(args []string) error {
	flags := flag.NewFlagSet("console-helper", flag.ContinueOnError)
	socketMode := flags.Bool("socket", false, "serve the systemd socket-activated connection from fd 3")
	listenPath := flags.String("listen", "", "serve a development AF_UNIX listener at this path")
	offline := flags.String("offline", "", "run an offline action: auth-seed, auth-reset, ssh-reconcile (--expire), ssh-boot-guard, rotate-root-password")
	privateSocket := flags.String("socket-path", "", "console helper socket path (state for diagnostics only)")
	stateDir := flags.String("state-dir", "", "console state directory (default /var/lib/xbits-ntm/console)")
	gatewayUID := flags.Int("gateway-uid", 1000, "gateway service UID allowed to use the socket verbs")
	principal := flags.String("principal", consoleauth.PrincipalAdminID, "managed principal for offline seed/reset")
	source := flags.String("source", "offline", "seed provenance label")
	expire := flags.Bool("expire", false, "alias for --offline ssh-reconcile")
	status := flags.Bool("status", false, "print the persisted status as JSON and exit")
	printJSON := flags.Bool("json", false, "print the helper result as JSON")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %s", strings.Join(flags.Args(), " "))
	}
	if os.Geteuid() != 0 {
		return errors.New("the console helper must run as root")
	}

	resolvedStateDir := strings.TrimSpace(*stateDir)
	if resolvedStateDir == "" {
		resolvedStateDir = strings.TrimSpace(os.Getenv("XBITS_CONSOLE_STATE_DIR"))
	}
	if resolvedStateDir == "" {
		resolvedStateDir = consoleauth.DefaultStateDir
	}
	// The console helper is the only writer of the account store and the SSH
	// state; the audit ledger is root-owned and fail-closed.
	ledger, err := consoleauth.NewLedger(resolvedStateDir + "/" + consoleauth.RootAuditFileName)
	if err != nil {
		// The boot guard is the pre-sshd safety net: even when the ledger cannot
		// be opened it must still force the closed baseline (best effort, both
		// steps are attempted), never open sshd, never write state and exit
		// non-zero so ssh.service does not start.
		forceClosedBaselineWithoutLedger(*offline)
		return fmt.Errorf("open root console audit ledger: %w", err)
	}
	defer func() { _ = ledger.Close() }()

	vault := consoleauth.NewVault(consoleauth.NewStateStore(resolvedStateDir))
	host := consoleauth.NewSystemHost()
	if path := strings.TrimSpace(os.Getenv("XBITS_SSHD_DROPIN")); path != "" {
		host.DropInPath = path
	}
	server := consoleauth.NewHelperServer(vault, host, ledger)
	server.GatewayUIDs = map[uint32]bool{uint32(*gatewayUID): true}

	ctx, cancel := signalContext()
	defer cancel()

	switch {
	case *status:
		result := server.RunOffline(ctx, consoleauth.OfflineRequest{Verb: consoleauth.VerbStatus}, nil)
		return printResult(result, *printJSON)
	case *expire:
		result := server.RunOffline(ctx, consoleauth.OfflineRequest{Verb: consoleauth.VerbOfflineReconcile}, nil)
		return printResult(result, *printJSON)
	case strings.TrimSpace(*offline) != "":
		verb, ok := consoleauth.ParseOfflineVerb(*offline)
		if !ok {
			return fmt.Errorf("unknown offline action %q", *offline)
		}
		result := server.RunOffline(ctx, consoleauth.OfflineRequest{Verb: verb, Principal: *principal, Source: *source}, os.Stdin)
		return printResult(result, *printJSON || verb != consoleauth.VerbStatus)
	case *socketMode:
		conn, err := systemdConnection()
		if err != nil {
			return err
		}
		return consoleauth.ServeSystemdConnection(ctx, server, conn)
	case strings.TrimSpace(*listenPath) != "":
		return serveConsoleHelperSocket(ctx, server, strings.TrimSpace(*listenPath))
	default:
		_ = privateSocket
		return errors.New("console-helper requires --socket, --listen, --offline or --status")
	}
}

// bootGuardHost builds the host used by the ledger-failure safety path; a test
// can replace it with an injected runner.
var bootGuardHost = func() *consoleauth.SystemHost {
	host := consoleauth.NewSystemHost()
	if path := strings.TrimSpace(os.Getenv("XBITS_SSHD_DROPIN")); path != "" {
		host.DropInPath = path
	}
	return host
}

// forceClosedBaselineWithoutLedger is the ledger-failure fallback for
// `--offline ssh-boot-guard`. The audit ledger is unavailable, so the guard
// cannot run normally; it still forces the closed baseline (both steps are
// attempted even when the first fails), never opens sshd, never writes state and
// the caller exits non-zero so ssh.service does not start.
func forceClosedBaselineWithoutLedger(offline string) {
	verb, ok := consoleauth.ParseOfflineVerb(offline)
	if !ok || verb != consoleauth.VerbSSHBootGuard {
		return
	}
	host := bootGuardHost()
	ctx := context.Background()
	_ = host.ApplySSHD(ctx, false)
	_ = host.LockRootPassword(ctx)
}

func printResult(result consoleauth.Response, asJSON bool) error {
	if result.OK {
		if asJSON {
			payload, err := json.Marshal(result)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintln(os.Stdout, string(payload))
			return nil
		}
		if len(result.Data) > 0 {
			_, _ = fmt.Fprintln(os.Stdout, string(result.Data))
		}
		return nil
	}
	payload, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintln(os.Stdout, string(payload))
	return fmt.Errorf("console helper %s failed: %s", result.Code, result.Message)
}

func serveConsoleHelperSocket(ctx context.Context, server *consoleauth.HelperServer, path string) error {
	_ = os.Remove(path)
	listener, err := net.Listen("unix", path)
	if err != nil {
		return fmt.Errorf("listen console helper socket: %w", err)
	}
	// 0660 root:xbits-admin is the first gate; SO_PEERCRED is the second.
	if err := os.Chmod(path, 0o660); err != nil {
		_ = listener.Close()
		return err
	}
	defer func() { _ = listener.Close() }()
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		go func() { _ = consoleauth.ServeSystemdConnection(ctx, server, conn) }()
	}
}

func systemdConnection() (net.Conn, error) {
	// Accept=yes normally passes the accepted connection as fd 3, but with an
	// explicit StandardInput=socket/StandardOutput=socket some systemd versions
	// hand it over only as stdin/stdout. Try both so the shipped unit works on
	// either layout (the container gate hit the stdin-only one).
	candidates := []*os.File{os.NewFile(3, "systemd-console-helper"), os.Stdin}
	var lastErr error
	for _, candidate := range candidates {
		if candidate == nil {
			continue
		}
		conn, err := net.FileConn(candidate)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("adopt systemd console helper connection: %w", lastErr)
}

func signalContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 30*time.Second)
}
