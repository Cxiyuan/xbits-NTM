package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecorderInstanceIDUnifiedRec01(t *testing.T) {
	if got := Default().Suppression.RecorderInstanceID; got != "rec-01" {
		t.Fatalf("default suppression.recorder_instance_id=%q want rec-01", got)
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", "config.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Suppression struct {
			RecorderInstanceID string `json:"recorder_instance_id"`
			GatewaySocket      string `json:"gateway_socket"`
		} `json:"suppression"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if raw.Suppression.RecorderInstanceID != "rec-01" {
		t.Fatalf("config.example.json recorder_instance_id=%q want rec-01", raw.Suppression.RecorderInstanceID)
	}
	// gateway_socket middle segment must equal recorder_instance_id and the
	// gateway side binding instance_id (recorder-rec-01-suppress_audit.sock).
	wantSocket := "/run/xbits/sockets/recorder-" + raw.Suppression.RecorderInstanceID + "-suppress_audit.sock"
	if raw.Suppression.GatewaySocket != wantSocket {
		t.Fatalf("gateway_socket=%q want %q", raw.Suppression.GatewaySocket, wantSocket)
	}
	if !strings.Contains(filepath.Base(raw.Suppression.GatewaySocket), "-"+raw.Suppression.RecorderInstanceID+"-") {
		t.Fatalf("gateway_socket filename does not embed recorder instance id: %q", raw.Suppression.GatewaySocket)
	}
}
