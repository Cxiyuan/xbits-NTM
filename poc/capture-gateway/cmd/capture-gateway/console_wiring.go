package main

import (
	"context"
	"log/slog"
	"os"
	"strings"

	"github.com/Cxiyuan/xbits-NTM/poc/capture-gateway/internal/consoleauth"
)

// buildConsoleService wires the ISO Phase 1 console account/session/SSH control
// facade. Credential checks and privileged host actions always go to the root
// helper over its AF_UNIX socket; the gateway never reads the password hash.
func buildConsoleService(ctx context.Context, logger *slog.Logger) *consoleauth.Service {
	stateDir := strings.TrimSpace(os.Getenv("XBITS_CONSOLE_STATE_DIR"))
	if stateDir == "" {
		stateDir = consoleauth.DefaultStateDir
	}
	socketPath := strings.TrimSpace(os.Getenv("XBITS_CONSOLE_HELPER_SOCKET"))
	if socketPath == "" {
		socketPath = consoleauth.DefaultSocketPath
	}
	auditPath := strings.TrimSpace(os.Getenv("XBITS_CONSOLE_AUDIT_LEDGER"))
	if auditPath == "" {
		auditPath = consoleauth.DefaultGatewayAudit
	}
	audit := consoleauth.NewNopLedger()
	if ledger, err := consoleauth.NewLedger(auditPath); err == nil {
		audit = ledger
	} else {
		logger.Warn("console audit ledger unavailable; console events will only reach journald", "path", auditPath, "error", err)
	}
	service := consoleauth.NewService(consoleauth.Options{
		Backend:  consoleauth.NewHelperClient(socketPath),
		Sessions: consoleauth.NewSessionStore(),
		Audit:    audit,
	})
	if consoleErr := service.Refresh(ctx); consoleErr != nil {
		// An unseeded or unreachable console must not stop the gateway: the API
		// answers 503 console_uninitialized / console_auth_unavailable instead of
		// falling back to a bootstrap credential.
		logger.Warn("console account is not ready", "code", consoleErr.Code)
	}
	service.Start(ctx)
	return service
}
