package evidencepolicy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

func r3Dir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("XBITS_R3_PACKAGE")
	if dir == "" {
		dir = "/root/xbits-NTM/local-docs/research/item105-v0.7-dataplane-batch1-review-r3"
	}
	if _, err := os.Stat(filepath.Join(dir, "minio-upload-policy-v0.3.json")); err == nil {
		return dir
	}
	if _, err := os.Stat(filepath.Join(dir, "minio-upload-policy-v0.7.json")); err != nil {
		t.Skipf("r3 package not available at %s: %v", dir, err)
	}
	return dir
}

func TestR3MinioUploadPolicyConstantsAndValidation(t *testing.T) {
	r3 := r3Dir(t)
	var policy struct {
		Schema                  string `json:"schema"`
		Version                 string `json:"version"`
		SingleEvidenceAuthority struct {
			Authority string `json:"authority"`
		} `json:"single_evidence_authority"`
		UploadProducers map[string]struct {
			UploadsToMinio bool `json:"uploads_to_minio"`
		} `json:"upload_producers"`
		AllowedObjects []struct {
			ID string `json:"id"`
		} `json:"allowed_objects"`
		ExcludedObjects           []string `json:"excluded_objects"`
		LocalTemporaryUploadCache struct {
			HardCapRequired   bool `json:"hard_cap_required"`
			StoresOnlyPending bool `json:"stores_only_pending_upload_objects"`
			NotKafkaLogSpool  bool `json:"not_a_kafka_log_spool"`
		} `json:"local_temporary_upload_cache"`
	}
	data, err := os.ReadFile(filepath.Join(r3, "minio-upload-policy-v0.7.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &policy); err != nil {
		t.Fatal(err)
	}
	if policy.Schema != PolicySchema || policy.Version != PolicyVersion {
		t.Fatalf("policy schema/version drift: %q %q", policy.Schema, policy.Version)
	}
	if policy.SingleEvidenceAuthority.Authority != SingleEvidenceAuthority {
		t.Fatalf("single evidence authority drift: %q", policy.SingleEvidenceAuthority.Authority)
	}
	if policy.UploadProducers["recorder/capture-gateway"].UploadsToMinio != true ||
		policy.UploadProducers["suricata"].UploadsToMinio != false ||
		policy.UploadProducers["ndpi"].UploadsToMinio != false {
		t.Fatalf("upload producers drift: %+v", policy.UploadProducers)
	}
	var ids []string
	for _, obj := range policy.AllowedObjects {
		ids = append(ids, obj.ID)
	}
	localIDs := append([]string(nil), AllowedObjectClasses...)
	sort.Strings(ids)
	sort.Strings(localIDs)
	if len(ids) != len(localIDs) {
		t.Fatalf("allowed classes count drift: %v vs %v", ids, localIDs)
	}
	for i := range ids {
		if ids[i] != localIDs[i] {
			t.Fatalf("allowed class drift: %v vs %v", ids, localIDs)
		}
	}
	if !policy.LocalTemporaryUploadCache.HardCapRequired || !policy.LocalTemporaryUploadCache.StoresOnlyPending || !policy.LocalTemporaryUploadCache.NotKafkaLogSpool {
		t.Fatalf("local cache policy drift: %+v", policy.LocalTemporaryUploadCache)
	}

	valid := []UploadObject{
		{Producer: SingleEvidenceAuthority, ObjectClass: "alert_evidence_pcap", Format: "pcapng", SizeBytes: 100},
		{Producer: SingleEvidenceAuthority, ObjectClass: "temporary_recording", Format: "pcapng", SizeBytes: 100},
		{Producer: SingleEvidenceAuthority, ObjectClass: "zeek_http_body", Encoding: "plaintext wire bytes", SizeBytes: 100},
		{Producer: SingleEvidenceAuthority, ObjectClass: "zeek_http_body", Encoding: "decoded plaintext", SizeBytes: 100},
		{Producer: SingleEvidenceAuthority, ObjectClass: "extracted_file_content", MIMEType: "application/x-unknown", Extension: ".bin", SizeBytes: 100},
		{Producer: SingleEvidenceAuthority, ObjectClass: "extracted_file_content", SizeBytes: MaxExtractedFileContentByte + 1, Truncated: true, OriginalSizeBytes: MaxExtractedFileContentByte + 10, StoredSizeBytes: MaxExtractedFileContentByte},
	}
	for _, obj := range valid {
		if err := ValidateUploadObject(obj); err != nil {
			t.Fatalf("valid upload rejected %+v: %v", obj, err)
		}
	}
	invalid := []UploadObject{
		{Producer: "suricata", ObjectClass: "alert_evidence_pcap", Format: "pcapng"},
		{Producer: "ndpi", ObjectClass: "zeek_http_body", Encoding: "decoded plaintext"},
		{Producer: SingleEvidenceAuthority, ObjectClass: "http_headers"},
		{Producer: SingleEvidenceAuthority, ObjectClass: "raw_logs"},
		{Producer: SingleEvidenceAuthority, ObjectClass: "ndpi_hints_risk_bits_and_db_tls_metadata"},
		{Producer: SingleEvidenceAuthority, ObjectClass: "alert_evidence_pcap", Format: "pcap"},
		{Producer: SingleEvidenceAuthority, ObjectClass: "zeek_http_body", Encoding: "raw_logs"},
		{Producer: SingleEvidenceAuthority, ObjectClass: "extracted_file_content", SizeBytes: MaxExtractedFileContentByte + 1},
		{Producer: SingleEvidenceAuthority, ObjectClass: "extracted_file_content", SizeBytes: 10, Truncated: true, OriginalSizeBytes: 20, StoredSizeBytes: 10},
		{Producer: SingleEvidenceAuthority, ObjectClass: "alert_evidence_pcap", Format: "pcapng", ContainsHTTPHeaders: true},
		{Producer: SingleEvidenceAuthority, ObjectClass: "alert_evidence_pcap", Format: "pcapng", DuplicatePcap: true},
	}
	for _, obj := range invalid {
		if err := ValidateUploadObject(obj); err == nil {
			t.Fatalf("invalid upload accepted: %+v", obj)
		}
	}
	if err := ValidateTemporaryUploadCacheConfig(0, 1); err == nil {
		t.Fatal("zero byte cache cap must reject")
	}
	if err := ValidateTemporaryUploadCacheConfig(1, 0); err == nil {
		t.Fatal("zero object cache cap must reject")
	}
	if err := ValidateTemporaryUploadCacheConfig(1048576, 100); err != nil {
		t.Fatalf("positive cache caps rejected: %v", err)
	}
	if err := ValidateUploadCachePath("/var/cache/xbits", "/var/cache/xbits/obj1"); err != nil {
		t.Fatalf("valid cache path rejected: %v", err)
	}
	if err := ValidateUploadCachePath("/var/cache/xbits", "/var/log/xbits/escape"); err == nil {
		t.Fatal("cache path escape must reject")
	}
}
