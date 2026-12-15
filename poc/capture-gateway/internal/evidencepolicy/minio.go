// Package evidencepolicy encodes the r3 minio-upload-policy-v0.7.json and
// pcap single-source boundaries for recorder-side evidence uploads.
package evidencepolicy

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

const (
	PolicySchema                = "xbits.minio-upload-policy/v0.7"
	PolicyVersion               = "0.7.0-batch1-review-r3"
	SingleEvidenceAuthority     = "recorder/capture-gateway"
	AlertEvidencePcapProducer   = "recorder/capture-gateway"
	TemporaryRecordingProducer  = "recorder/capture-gateway"
	TemporaryRecordingFormat    = "pcapng"
	MaxExtractedFileContentByte = int64(104857600) // 100 MiB explicit truncation cap
)

// AllowedObjectClasses are the r3 MinIO upload object ids.
var AllowedObjectClasses = []string{
	"alert_evidence_pcap",
	"temporary_recording",
	"zeek_http_body",
	"extracted_file_content",
}

// ExcludedObjectClasses mirrors r3 minio excluded_objects (never uploaded).
var ExcludedObjectClasses = []string{
	"http_headers",
	"authentication_headers_and_credentials",
	"cookie_and_set_cookie_plaintext",
	"raw_logs",
	"protocol_metadata_and_log_events",
	"ndpi_hints_risk_bits_and_db_tls_metadata",
	"duplicate_pcap_copies",
}

// UploadObject is the recorder-side upload candidate metadata.
type UploadObject struct {
	Producer            string
	ObjectClass         string
	Format              string
	Encoding            string
	SizeBytes           int64
	Truncated           bool
	OriginalSizeBytes   int64
	StoredSizeBytes     int64
	MIMEType            string
	Extension           string
	ContainsHTTPHeaders bool
	ContainsRawLogs     bool
	ContainsNDPIHints   bool
	DuplicatePcap       bool
}

// ValidateUploadObject enforces the r3 MinIO allowlist/exclusion/truncation rules.
func ValidateUploadObject(obj UploadObject) error {
	switch obj.Producer {
	case SingleEvidenceAuthority:
	case "suricata", "ndpi", "zeek":
		return fmt.Errorf("producer %q is forbidden as direct MinIO uploader (recorder/capture-gateway only)", obj.Producer)
	default:
		return fmt.Errorf("unknown upload producer %q", obj.Producer)
	}
	if obj.ContainsHTTPHeaders || obj.ContainsRawLogs || obj.ContainsNDPIHints {
		return errors.New("object contains excluded HTTP headers/raw logs/nDPI hints")
	}
	if obj.DuplicatePcap {
		return errors.New("duplicate pcap copies are forbidden")
	}
	allowed := false
	for _, class := range AllowedObjectClasses {
		if obj.ObjectClass == class {
			allowed = true
			break
		}
	}
	if !allowed {
		return fmt.Errorf("object class %q not in r3 MinIO allowlist", obj.ObjectClass)
	}
	switch obj.ObjectClass {
	case "alert_evidence_pcap", "temporary_recording":
		if obj.Format != TemporaryRecordingFormat {
			return fmt.Errorf("%s format must be pcapng for recorder evidence/temporary recording", obj.ObjectClass)
		}
	case "zeek_http_body":
		if obj.Encoding != "plaintext wire bytes" && obj.Encoding != "decoded plaintext" {
			return fmt.Errorf("zeek_http_body encoding %q not allowed", obj.Encoding)
		}
	case "extracted_file_content":
		// All MIME types/extensions including unknown are extracted (no whitelist).
		_ = obj.MIMEType
		_ = obj.Extension
		if obj.SizeBytes > MaxExtractedFileContentByte {
			if !obj.Truncated || obj.OriginalSizeBytes <= MaxExtractedFileContentByte || obj.StoredSizeBytes <= 0 || obj.StoredSizeBytes > MaxExtractedFileContentByte {
				return errors.New("extracted_file_content over 100MiB requires explicit truncation flag with original/stored sizes <= cap")
			}
		} else if obj.Truncated {
			return errors.New("extracted_file_content below cap must not be marked truncated")
		}
	}
	return nil
}

// ValidateTemporaryUploadCacheConfig enforces the r3 local temporary upload
// cache hard caps: byte and object caps must both be positive (no disable/0).
func ValidateTemporaryUploadCacheConfig(maxBytes, maxObjects int64) error {
	if maxBytes <= 0 || maxObjects <= 0 {
		return errors.New("temporary upload cache hard caps must be positive (bytes and objects)")
	}
	return nil
}

// ValidateUploadCachePath ensures the local temporary upload cache path stays
// inside its declared bounded directory and does not become a log spool.
func ValidateUploadCachePath(root, target string) error {
	if root == "" || target == "" {
		return errors.New("upload cache root and target are required")
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	targetAbs, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(rootAbs, targetAbs)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errors.New("upload cache path escapes bounded root")
	}
	return nil
}
