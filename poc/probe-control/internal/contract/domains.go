package contract

// Frozen v1.5 domain separators. Every value includes its trailing LF.
const (
	DOMAIN_COMMAND_SIGN             = "xbits.probe-control.v1\n"
	DOMAIN_CONTENT_SHA256           = "xbits.probe-control.content-sha256.v1\n"
	DOMAIN_CONTENT_MD5              = "xbits.probe-control.content-md5.v1\n"
	DOMAIN_ENVELOPE_SIGN            = "xbits.probe-control.desired-state.v1\n"
	DOMAIN_SUMMARY_SIGN             = "xbits.probe-control.summary.v1\n"
	DOMAIN_RECORDS_DIGEST           = "xbits.probe-control.records-digest.v1\n"
	DOMAIN_RECORDS_CHANGE_MD5       = "xbits.probe-control.records-change-md5.v1\n"
	DOMAIN_AUDIT_EVENT              = "xbits.probe-control.audit-event.v1\n"
	DOMAIN_AUDIT_EVENT_MAC          = "xbits.probe-control.audit-event-mac.v1\n"
	DOMAIN_AUDIT_BATCH              = "xbits.probe-control.audit-batch.v1\n"
	DOMAIN_AUDIT_ACK                = "xbits.probe-control.audit-ack.v1\n"
	DOMAIN_REGISTRATION_STATUS_SIGN = "xbits.probe-control.registration-status.v1\n"
	DOMAIN_PROGRESS_MAC             = "xbits.probe-control.progress.v1\n"
	DOMAIN_IDENTITY_MAC             = "xbits.probe-control.identity.v1\n"
	DOMAIN_LOCAL_FILE_MAC           = "xbits.probe-control.local-file.v1\n"
	DOMAIN_ADMIN_CHALLENGE          = "xbits.probe-control.admin-challenge.v1\n"
)

// Domain returns the frozen separator for an externally named domain.
func Domain(name string) (string, bool) {
	switch name {
	case "command_sign":
		return DOMAIN_COMMAND_SIGN, true
	case "content_sha256":
		return DOMAIN_CONTENT_SHA256, true
	case "content_md5":
		return DOMAIN_CONTENT_MD5, true
	case "envelope_sign":
		return DOMAIN_ENVELOPE_SIGN, true
	case "summary_sign":
		return DOMAIN_SUMMARY_SIGN, true
	case "records_digest":
		return DOMAIN_RECORDS_DIGEST, true
	case "records_change_md5":
		return DOMAIN_RECORDS_CHANGE_MD5, true
	case "audit_event":
		return DOMAIN_AUDIT_EVENT, true
	case "audit_event_mac":
		return DOMAIN_AUDIT_EVENT_MAC, true
	case "audit_batch":
		return DOMAIN_AUDIT_BATCH, true
	case "audit_ack":
		return DOMAIN_AUDIT_ACK, true
	case "registration_status_sign":
		return DOMAIN_REGISTRATION_STATUS_SIGN, true
	case "progress_mac":
		return DOMAIN_PROGRESS_MAC, true
	case "identity_mac":
		return DOMAIN_IDENTITY_MAC, true
	case "local_file_mac":
		return DOMAIN_LOCAL_FILE_MAC, true
	case "admin_challenge":
		return DOMAIN_ADMIN_CHALLENGE, true
	default:
		return "", false
	}
}
