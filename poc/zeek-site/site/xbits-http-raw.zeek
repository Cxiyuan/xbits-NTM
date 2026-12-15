##! xbits Batch 1 raw HTTP header block policy for Zeek 9.0.2.
##! Stream path "xbits_http_raw" is mapped to raw stream=raw by the plugin.
##! The raw bytes are captured by the Xbits::LogWriter plugin's TCP tap at the
##! packet/reassembly layer (request/status line, original header casing and
##! whitespace, obsolete folded CRLF continuations, Authorization/Cookie/
##! Set-Cookie values and terminating blank line). The plugin emits the exact
##! header block bytes on stream=raw; the gateway carries them as raw_base64 in
##! xbits.event.v1. No Zeek script reconstructs headers from parsed MIME metadata,
##! and no raw header bytes are written to probe disk or MinIO.
module XbitsHttpRaw;

export {
	const raw_enabled: bool = T &redef;
	const raw_payload_encoding: string = "raw_base64" &redef;
	const raw_capture_layer: string = "plugin_tcp_reassembly" &redef;
}
