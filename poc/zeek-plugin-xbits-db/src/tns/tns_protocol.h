#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace xbits::db::tns {

// Oracle TNS packet types (wire values from Oracle Net / real Oracle 21c
// captures; probe-prep synthetic simplified headers are intentionally not
// accepted as real DATA framing).
enum TnsPacketType : std::uint8_t {
    kTnsConnect = 1,
    kTnsAccept = 2,
    kTnsRefuse = 4,
    kTnsRedirect = 5,
    kTnsData = 6,
    kTnsNull = 7,
    kTnsAbort = 9,
    kTnsResend = 11,
    kTnsMarker = 12,
    kTnsAttention = 13,
    kTnsControl = 15,
};

enum class TnsFramerError {
    kNone,
    kMalformedHeader,
    kMalformedLength,
    kUnsupportedPacketType,
    kMalformedPayload,
};

struct TnsPacket {
    std::uint8_t type = 0;
    std::uint16_t data_flags = 0;
    std::uint8_t data_id = 0;
    bool has_data_id = false;
    bool is_sns = false;
    std::uint16_t sns_data_len = 0;
    // body excludes the 8-byte TNS packet header.  For DATA it includes the
    // 2-byte data flag + data id area (call UpiBody() for upper payload).
    const std::uint8_t* raw_packet = nullptr;
    std::size_t raw_size = 0;
    const std::uint8_t* payload = nullptr;
    std::size_t payload_size = 0;
};

struct ConnectDescriptorInfo {
    std::string service_name;
    bool has_service_name = false;
    std::string sid;
    bool has_sid = false;
    std::string program;
    bool has_program = false;
    std::string terminal;
    bool has_terminal = false;
    std::string direct_user;
    bool has_direct_user = false;
    std::string client_machine;
    bool has_client_machine = false;
    std::string os_user;
    bool has_os_user = false;
    std::string address_host;
    bool has_address_host = false;
    std::uint16_t address_port = 0;
    bool has_address_port = false;
    std::string encryption_level;
    bool has_encryption_level = false;
    std::string err_code;
    bool has_descriptor = false;
};

struct ConnectPayloadInfo {
    std::uint16_t version = 0;
    std::uint16_t compatible_version = 0;
    std::uint16_t service_options = 0;
    std::uint16_t sdu = 0;
    std::uint16_t mtu = 0;
    bool descriptor_parsed = false;
    ConnectDescriptorInfo descriptor;
};

struct AcceptPayloadInfo {
    std::uint16_t version = 0;
    std::uint16_t service_options = 0;
    bool parsed = false;
};

struct OracleError {
    std::string code;                 // e.g. ORA-01017
    std::vector<std::uint8_t> message_bytes; // text bytes, without ORA code prefix
    std::string raw_text;             // transient only; never stored in Observation
    // Multiple valid error blocks are accepted when their message bytes agree
    // (deterministic hash); differing messages fail closed at field level.
    // Differing ORA codes likewise fail closed for oracle.error_code.
    bool error_message_conflict = false;
    bool error_code_conflict = false;
};

struct OpiParamView {
    std::string_view name;
    const std::uint8_t* value = nullptr;
    std::size_t value_len = 0;
};

struct TtcAuthMessage {
    bool is_auth_call = false;
    bool username_ok = false;
    std::string username;
    std::string terminal;
    bool has_terminal = false;
    std::string program;
    bool has_program = false;
    std::string machine;
    bool has_machine = false;
    bool saw_password_material = false;
    bool saw_o5logon_material = false;
    bool saw_unknown_auth_material = false;
    bool parse_ok = false;
};

struct TtcExecuteMessage {
    enum class Kind { kUnsupported, kSql, kPlsql };
    Kind kind = Kind::kUnsupported;
    bool parsed = false;
    bool malformed = false;
    std::string sql_text; // transient only, normalized before any state retention
    std::uint8_t call_seq = 0;
};

// Extract RST-free TNS packet from a complete buffer; returns error code and
// sets packet views into `data`.  `data` must remain alive while packet used.
TnsFramerError ParseTnsPacket(const std::uint8_t* data, std::size_t size,
                              TnsPacket& out, std::string* detail = nullptr);

bool IsKnownTnsType(std::uint8_t type) noexcept;

// Parses TNS CONNECT / ACCEPT payloads.  Returns false when the fixed fields
// are malformed; descriptor parse failures leave descriptor_parsed=false.
bool ParseConnectPacket(const TnsPacket& pkt, ConnectPayloadInfo& out);
bool ParseAcceptPacket(const TnsPacket& pkt, AcceptPayloadInfo& out);
bool ParseConnectDescriptor(std::string_view text, ConnectDescriptorInfo& out);

// Strict protocol error block parser: requires a length-prefixed "ORA-ddddd:"
// text block terminated by the TTC status terminator byte 0x1d.  The returned
// message_bytes exclude the ORA-xxxxx code prefix per v0.3.1.
bool ExtractOracleError(const std::uint8_t* data, std::size_t size, OracleError& out);

// TTC OPI parameter list parsing.  Values are returned as borrowed views so
// callers can classify/drop them synchronously; they must never be retained.
bool ParseOpiParams(const std::uint8_t* body, std::size_t body_size,
                    std::size_t offset, std::size_t count,
                    std::vector<OpiParamView>& out);
bool ParseClientOpiParamsUntilEnd(const std::uint8_t* body, std::size_t body_size,
                                  std::size_t offset, std::vector<OpiParamView>& out);

// TTC auth call 0x76/0x73 (logon / auth phase) for the 21c TTC v6 profile.
// Auth material values are inspected by type only and discarded.
bool ParseTtcAuthMessage(const std::uint8_t* body, std::size_t size, TtcAuthMessage& out);

// TTC bundled execute call (0x5e) for TTC v6 profile.  `body` starts at the
// call-id byte (data-id already stripped).
bool ParseTtcExecuteMessage(const std::uint8_t* body, std::size_t size,
                            TtcExecuteMessage& out);

// OPI banner packet (Data ID 0x08) parser: returns banner string when layout
// matches the Oracle 21c banner response.
bool ParseOpiBanner(const std::uint8_t* body, std::size_t size, std::string& banner);

// SNS (Secure Network Services) encryption negotiation parser.
// Validates the real Oracle 21c SNS service-parameter record layout and
// reports whether the encryption parameter (service type 0x0001 with a
// selected non-zero algorithm) is present.  Shape-only payloads fail closed.
struct SnsNegotiationInfo {
    bool valid_layout = false;
    bool has_encryption_params = false;
    bool is_client_offer = false;
    bool is_server_response = false;
    bool has_server_key_exchange = false;
};

bool ParseSnsNegotiation(const std::uint8_t* sns_body, std::size_t size,
                         SnsNegotiationInfo& out);

// Validates the real Oracle 21c services=1 SNS key-exchange body shape.
bool ValidateSnsKeyExchange(const std::uint8_t* sns_body, std::size_t size);

// Backward-compatible convenience wrapper around ParseSnsNegotiation.
bool SnsHasEncryptionNegotiation(const std::uint8_t* sns_body, std::size_t size);

// Lightweight TLS record/handshake classifier for TCPS/TCPS-only flows.
struct TlsObservation {
    bool looks_like_tls = false;
    bool saw_client_hello = false;
    bool saw_server_hello = false;
    bool saw_encrypted_records = false;
    bool malformed = false;
    bool incomplete = false;
    bool saw_change_cipher_spec = false;
    bool saw_finished = false;
    bool saw_finished_after_ccs = false;
    bool saw_application_data = false;
    bool saw_application_data_after_finished = false;
    bool order_invalid = false;
    bool tls13 = false;
    std::uint16_t selected_cipher = 0;
    bool saw_plaintext_finished = false;
    bool saw_encrypted_finished = false;
    std::size_t finished_plaintext_len = 0;
};

// Processes one complete TLS record (5-byte header + declared payload) into an
// incremental per-direction state machine.  Records must be supplied in wire
// order.
void AdvanceTlsRecord(const std::uint8_t* record, std::size_t size,
                      TlsObservation& state);

TlsObservation InspectTlsBytes(const std::uint8_t* data, std::size_t size);

// SQL class classifier placeholder.  v0.3.4 requires a complete SQL/PLSQL
// parser; until one is integrated this never infers a class from keywords and
// always returns nullopt (callers emit not_observed+R_FIELD_DECODE_UNSUPPORTED).
std::optional<std::string> ClassifySqlClass(std::string_view normalized_template,
                                            TtcExecuteMessage::Kind kind);

} // namespace xbits::db::tns
