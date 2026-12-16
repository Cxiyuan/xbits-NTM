#include "tds_decoder.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "analyzer/registry.h"
#include "common/algorithms.h"
#include "common/field_catalog.h"
#include "common/tls_state_machine.h"
#include "common/unicode.h"

namespace xbits::db::tds {
namespace {

// ---------------------------------------------------------------------------
// Protocol constants
// ---------------------------------------------------------------------------

constexpr uint8_t kTdsSqlBatch = 0x01;
constexpr uint8_t kTdsPreTds7Login = 0x02;
constexpr uint8_t kTdsRpc = 0x03;
constexpr uint8_t kTdsResponse = 0x04;
constexpr uint8_t kTdsAttention = 0x06;
constexpr uint8_t kTdsBulkLoad = 0x07;
constexpr uint8_t kTdsTransactionManager = 0x0E;
constexpr uint8_t kTdsFederatedAuthOrRpcBatch = 0x0F;
constexpr uint8_t kTdsLogin7 = 0x10;
constexpr uint8_t kTdsSspi = 0x11;
constexpr uint8_t kTdsPrelogin = 0x12;
constexpr uint8_t kTdsTlsHandshakeFirstByte = 0x16;

constexpr uint8_t kTokenReturnStatus = 0x79;
constexpr uint8_t kTokenColMetadata = 0x81;
constexpr uint8_t kTokenError = 0xAA;
constexpr uint8_t kTokenInfo = 0xAB;
constexpr uint8_t kTokenLoginAck = 0xAD;
constexpr uint8_t kTokenRow = 0xD1;
constexpr uint8_t kTokenNbcRow = 0xD2;
constexpr uint8_t kTokenEnvChange = 0xE3;
constexpr uint8_t kTokenDone = 0xFD;
constexpr uint8_t kTokenDoneProc = 0xFE;
constexpr uint8_t kTokenDoneInProc = 0xFF;

constexpr uint16_t kDoneMore = 0x0001;
constexpr uint16_t kDoneError = 0x0002;
constexpr uint64_t kInvalidRowCount = 0xFFFFFFFFFFFFFFFFULL;

constexpr size_t kMaxTdsMessageBytes = 16 * 1024 * 1024;
constexpr size_t kMaxTdsPacketLength = 65535;

using xbits::db::FieldCell;
using xbits::db::FieldState;
using xbits::db::Observation;
using xbits::db::ObservationBatch;
using xbits::db::ReasonCode;
using xbits::db::RecordKind;
using xbits::db::Visibility;
using xbits::db::WitnessType;

// ---------------------------------------------------------------------------
// Endian / byte helpers
// ---------------------------------------------------------------------------

uint16_t ReadBe16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}
uint32_t ReadBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}
uint16_t ReadLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}
uint32_t ReadLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t ReadLe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

bool HasBytes(size_t pos, size_t need, size_t total) {
    return pos <= total && need <= total - pos;
}

std::string TdsVersionString(uint32_t v) {
    switch (v) {
        case 0x70000000U: return "7.0";
        case 0x71000001U: return "7.1";
        case 0x72090002U: return "7.2";
        case 0x730A0003U: return "7.3A";
        case 0x730B0003U: return "7.3B";
        case 0x74000004U: return "7.4";
        default: return {};
    }
}

std::optional<std::string> PreloginEncryptionString(uint8_t code) {
    switch (code) {
        case 0x00: return std::string("ENCRYPT_OFF");
        case 0x01: return std::string("ENCRYPT_ON");
        case 0x02: return std::string("ENCRYPT_NOT_SUP");
        case 0x03: return std::string("ENCRYPT_REQ");
        default: return std::nullopt;
    }
}

std::optional<std::string> PacketTypeString(uint8_t type) {
    switch (type) {
        case kTdsSqlBatch: return std::string("sql_batch");
        case kTdsPreTds7Login: return std::string("pre_tds7_login");
        case kTdsRpc: return std::string("rpc");
        case kTdsResponse: return std::string("response");
        case kTdsAttention: return std::string("attention");
        case kTdsBulkLoad: return std::string("bulk_load");
        case kTdsTransactionManager: return std::string("transaction_manager");
        case kTdsLogin7: return std::string("login7");
        case kTdsSspi: return std::string("sspi");
        case kTdsPrelogin: return std::string("prelogin");
        default: return std::nullopt;
    }
}

// Candidate frozen ProcID map (pending M0 freeze; see m0-open-items.json).
// Only IDs with a documented public mapping belong here.  Unknown ProcIDs
// remain not_observed + R_FIELD_DECODE_UNSUPPORTED rather than guessed.
const std::map<uint16_t, std::string>& ProcIdMap() {
    static const std::map<uint16_t, std::string> kMap = {
        {10, "sp_executesql"},
    };
    return kMap;
}

std::string U32ToUtf8(const std::u32string& text) {
    std::string out;
    (void)xbits::db::EncodeUtf8(text, &out);
    return out;
}

std::string TruncateUtf8Codepoints(const std::u32string& text, size_t max_cp) {
    return U32ToUtf8(xbits::db::TruncateCodepoints(text, max_cp));
}

// ---------------------------------------------------------------------------
// Decoder state
// ---------------------------------------------------------------------------

struct PendingPacket {
    bool active = false;
    uint8_t type = 0;
    std::vector<uint8_t> payload;
};

enum class SqlTextState {
    NotApplicable,
    Present,
    Malformed,
    Unsupported,
    Incomplete,
};

struct ErrorRecord {
    bool present = false;
    bool malformed = false;
    bool line_unsupported = false;
    xbits::db::MultiObservation<uint32_t> number;
    xbits::db::MultiObservation<uint32_t> state;
    xbits::db::MultiObservation<uint32_t> severity;
    xbits::db::MultiObservation<uint32_t> line;
    xbits::db::MultiObservation<std::string> message;
};

struct ColumnDef {
    uint8_t type = 0;
    uint32_t fixed_len = 0;
    uint32_t var_prefix = 0;  // 0 = fixed/unsupported, 1 or 2 byte length prefix
    uint32_t max_len = 0;
    bool plp = false;
    bool nchar = false;
};

struct ResultSetState {
    uint32_t resultset_index = 0;
    uint64_t capture_ts_ns = 0;
    bool has_metadata = false;
    uint32_t column_count = 0;
    uint64_t rows_seen = 0;
    bool has_done = false;
    bool has_doneinproc = false;
    uint64_t done_rowcount = 0;
    uint32_t done_status_flags = 0;
    bool done_malformed = false;
    bool truncated = false;
    bool malformed = false;
    bool protocol_error = false;
    bool decode_unsupported = false;
    ErrorRecord error;
};

struct StatementState {
    uint32_t index = 0;
    uint64_t capture_ts_ns = 0;
    bool emitted = false;
    uint8_t packet_type = 0;
    bool packet_type_known = false;
    bool is_sql_batch = false;
    bool is_rpc = false;
    bool is_tx = false;
    bool truncated = false;
    bool packet_type_decode_unsupported = false;
    bool malformed = false;
    bool protocol_error = false;
    bool response_decode_unsupported = false;

    SqlTextState sql_state = SqlTextState::NotApplicable;
    std::string sql_template;
    std::string sql_sha256;
    std::string sql_class;
    ReasonCode sql_reason = ReasonCode::kAnalyzerRecordMissing;

    SqlTextState rpc_state = SqlTextState::NotApplicable;
    std::string rpc_proc_name;
    std::string rpc_proc_name_sha256;
    ReasonCode rpc_reason = ReasonCode::kAnalyzerRecordMissing;

    bool tx_not_applicable = true;
    bool tx_present = false;
    std::string tx_type;

    std::vector<ResultSetState> resultsets;
    int current_rs = -1;
    bool response_started = false;
    bool response_complete = false;
    bool response_truncated = false;

    bool done_present = false;
    bool done_malformed = false;
    uint64_t done_rowcount = 0;
    uint32_t done_status_flags = 0;

    ErrorRecord statement_error;
};

struct Impl {
    // Framing buffers per direction index (0 client->server, 1 server->client).
    std::vector<uint8_t> rx[2];
    PendingPacket pending[2];
    xbits::db::TlsStateMachine tls;
    bool raw_tls_active[2] = {false, false};
    bool tls_entered = false;

    uint64_t session_start_ts_ns = 0;
    uint64_t last_ts_ns = 0;
    bool saw_any_tds = false;
    bool finished = false;

    // PreLogin / TLS / encryption state.
    bool prelogin_seen = false;
    bool prelogin_client_seen = false;
    bool prelogin_server_seen = false;
    std::optional<uint8_t> prelogin_client_code;
    std::optional<uint8_t> prelogin_server_code;
    bool prelogin_client_unknown = false;
    bool prelogin_server_unknown = false;
    bool prelogin_malformed = false;
    bool prelogin_incomplete = false;

    bool post_tls_plaintext_seen = false;

    // Login7 / authentication state.
    bool login_seen = false;
    bool login7_malformed = false;
    bool unmatched_server_response = false;
    bool login_response_pending = false;
    bool login_complete = false;
    bool loginack_seen = false;
    bool login_error_present = false;
    bool auth_success_known = false;
    bool auth_success = false;
    bool tds_version_known = false;
    std::string tds_version;
    bool tds_version_unsupported = false;
    std::string auth_mechanism;
    bool auth_mechanism_known = false;
    bool username_seen = false;
    std::string username;
    bool username_not_decodable = false;
    bool database_seen = false;
    bool database_from_login7 = false;
    bool database_from_envchange = false;
    std::string database;
    bool hostname_seen = false;
    std::string hostname;
    bool program_name_seen = false;
    std::string program_name;
    ErrorRecord auth_error;

    // Protocol state.
    bool malformed = false;
    bool truncated = false;
    bool object_truncated = false;
    bool capture_loss = false;
    bool protocol_decode_fault = false;
    bool session_protocol_error = false;
    uint64_t capture_loss_ts_ns = 0;
    uint64_t malformed_ts_ns = 0;

    uint32_t next_statement_index = 0;
    std::vector<StatementState> statements;
    std::deque<size_t> response_queue;
    std::vector<Observation> emitted_statements;
    std::vector<ReasonCode> child_extra_reasons;

    uint64_t packet_count = 0;
};

const xbits::db::CatalogField* CatalogFor(std::string_view name) {
    return xbits::db::FindCatalogField(xbits::db::Protocol::kMssql, name);
}

WitnessType WitnessFor(std::string_view name) {
    const auto* field = CatalogFor(name);
    return field != nullptr ? field->witness : WitnessType::kWireField;
}

std::optional<std::string> NormVersionFor(std::string_view name) {
    const auto* field = CatalogFor(name);
    if (field != nullptr && field->has_normalization_version) {
        return std::string(field->normalization_version);
    }
    return std::nullopt;
}

void AddField(Observation& obs, std::string_view name, FieldCell cell) {
    cell.canonical_name = std::string(name);
    if (cell.value.has_value() && cell.normalization_version.has_value() == false) {
        cell.normalization_version = NormVersionFor(name);
    }
    cell.witness_type = WitnessFor(name);
    for (auto& existing : obs.fields) {
        if (existing.canonical_name == name) {
            existing = std::move(cell);
            return;
        }
    }
    obs.fields.push_back(std::move(cell));
}

FieldCell PresentString(std::string_view name, std::string value) {
    return FieldCell::PresentString(std::string(name), std::move(value),
                                    WitnessFor(name), std::nullopt,
                                    NormVersionFor(name));
}

FieldCell PresentBool(std::string_view name, bool value) {
    return FieldCell::PresentBool(std::string(name), value, WitnessFor(name));
}

FieldCell PresentUint(std::string_view name, uint64_t value) {
    return FieldCell::PresentUint(std::string(name), value, WitnessFor(name));
}

FieldCell MissingField(std::string_view name, ReasonCode reason) {
    return FieldCell::NotObserved(std::string(name), reason, WitnessFor(name));
}

FieldCell AbsentField(std::string_view name) {
    return FieldCell::Absent(std::string(name), WitnessFor(name));
}

FieldCell NotApplicableField(std::string_view name) {
    return FieldCell::NotApplicable(std::string(name), WitnessFor(name));
}

bool IsTds72Plus(const Impl& d) {
    if (!d.tds_version_known) return false;
    return d.tds_version == "7.2" || d.tds_version == "7.3A" ||
           d.tds_version == "7.3B" || d.tds_version == "7.4";
}

bool IsFullEncryption(const Impl& d);
std::optional<ReasonCode> BestFaultReason(const Impl& d);
ReasonCode IncompleteReasonOr(const Impl& d, ReasonCode fallback);

// ---------------------------------------------------------------------------
// State helpers
// ---------------------------------------------------------------------------

void Finalize(Observation& obs) {
    xbits::db::FinalizeObservation(obs);
}

// ---------------------------------------------------------------------------
// Decoder implementation
// ---------------------------------------------------------------------------

void ParsePrelogin(Impl& d, int dir_idx, const std::vector<uint8_t>& payload,
                   uint64_t /*ts*/) {
    d.prelogin_seen = true;
    if (dir_idx == 0)
        d.prelogin_client_seen = true;
    else
        d.prelogin_server_seen = true;

    std::optional<uint8_t> enc_code;
    bool unknown_enc = false;
    bool malformed = false;
    size_t pos = 0;
    bool terminated = false;
    while (pos < payload.size()) {
        const uint8_t token = payload[pos];
        if (token == 0xFF) {
            ++pos;
            terminated = true;
            break;
        }
        if (!HasBytes(pos, 5, payload.size())) {
            malformed = true;
            break;
        }
        const uint16_t off = ReadBe16(&payload[pos + 1]);
        const uint16_t len = ReadBe16(&payload[pos + 3]);
        pos += 5;
        if (off > payload.size() || len > payload.size() - off) {
            malformed = true;
            break;
        }
        if (token == 0x01) {
            if (len == 1) {
                enc_code = payload[off];
            } else {
                malformed = true;
            }
        }
    }
    if (!terminated) malformed = true;

    if (malformed) {
        d.prelogin_malformed = true;
        d.malformed = true;
        d.session_protocol_error = true;
    }
    if (enc_code) {
        if (!PreloginEncryptionString(*enc_code)) {
            unknown_enc = true;
            d.protocol_decode_fault = true;
            d.session_protocol_error = true;
        }
        if (dir_idx == 0) {
            d.prelogin_client_code = enc_code;
            d.prelogin_client_unknown = unknown_enc;
        } else {
            d.prelogin_server_code = enc_code;
            d.prelogin_server_unknown = unknown_enc;
        }
    } else if (!malformed) {
        // A well-formed prelogin table without encryption option is not
        // sufficient evidence; mark the negotiation incomplete.
        d.prelogin_incomplete = true;
    }
}

void ParseLogin7(Impl& d, const std::vector<uint8_t>& payload, uint64_t /*ts*/) {
    d.login_seen = true;
    if (payload.size() < 36) {
        d.login7_malformed = true;
        d.malformed = true;
        d.session_protocol_error = true;
        return;
    }
    const uint32_t declared_total = ReadLe32(&payload[0]);
    size_t total = payload.size();
    if (declared_total < 36) {
        d.login7_malformed = true;
        d.malformed = true;
        d.session_protocol_error = true;
        return;
    }
    if (declared_total < total) total = declared_total;
    if (declared_total > payload.size()) {
        // Complete TDS frame whose inner Login7 length object exceeds the
        // frame payload: object truncation, not stream reassembly.
        d.login7_malformed = true;
        d.object_truncated = true;
        return;
    }

    const uint32_t raw_tds_version = ReadLe32(&payload[4]);
    const uint8_t option_flags2 = payload[25];

    // 9 offset/length pairs for TDS 7.0+ (HostName, UserName, Password,
    // AppName, ServerName, Extension, CltIntName, Language, Database).
    std::array<std::pair<uint16_t, uint16_t>, 9> fields{};
    const size_t pairs_off = 36;
    if (total < pairs_off + fields.size() * 4) {
        d.login7_malformed = true;
        d.malformed = true;
        d.session_protocol_error = true;
        return;
    }
    for (size_t i = 0; i < fields.size(); ++i) {
        fields[i].first = ReadLe16(&payload[pairs_off + i * 4]);
        fields[i].second = ReadLe16(&payload[pairs_off + i * 4 + 2]);
    }
    // Login7 string offset/length pairs are in UTF-16 code units (characters),
    // so the wire byte length is 2 * length.  Real SQL Server 2022 captures
    // confirmed this layout.
    auto field_bytes = [&](size_t idx, const uint8_t** ptr, size_t* len) -> bool {
        const uint16_t off = fields[idx].first;
        const uint16_t chars = fields[idx].second;
        const size_t bytes = static_cast<size_t>(chars) * 2;
        if (bytes == 0) {
            *ptr = nullptr;
            *len = 0;
            return true;
        }
        if (off > total || bytes > total - off) return false;
        *ptr = &payload[off];
        *len = bytes;
        return true;
    };

    const uint8_t* p_host = nullptr;
    size_t l_host = 0;
    const uint8_t* p_user = nullptr;
    size_t l_user = 0;
    const uint8_t* p_pass = nullptr;
    size_t l_pass = 0;
    const uint8_t* p_app = nullptr;
    size_t l_app = 0;
    const uint8_t* p_server = nullptr;
    size_t l_server = 0;
    const uint8_t* p_ext = nullptr;
    size_t l_ext = 0;
    const uint8_t* p_clt = nullptr;
    size_t l_clt = 0;
    const uint8_t* p_lang = nullptr;
    size_t l_lang = 0;
    const uint8_t* p_db = nullptr;
    size_t l_db = 0;
    const bool ok =
        field_bytes(0, &p_host, &l_host) && field_bytes(1, &p_user, &l_user) &&
        field_bytes(2, &p_pass, &l_pass) && field_bytes(3, &p_app, &l_app) &&
        field_bytes(4, &p_server, &l_server) && field_bytes(5, &p_ext, &l_ext) &&
        field_bytes(6, &p_clt, &l_clt) && field_bytes(7, &p_lang, &l_lang) &&
        field_bytes(8, &p_db, &l_db);
    if (!ok) {
        d.login7_malformed = true;
        d.malformed = true;
        d.session_protocol_error = true;
        return;
    }
    // TDS 7.2+ layout after the 9 string pairs: ClientID (6 bytes) at 72..77,
    // then SSPI offset/length pair (byte length, not character count) at
    // 78..81.  Real SQL Server 2022 integrated-auth captures place the SSPI /
    // NTLM / Kerberos blob here (pair 9), not in Extension (pair 5).
    const uint8_t* p_sspi = nullptr;
    size_t l_sspi = 0;
    if (total >= 82) {
        const uint16_t sspi_off = ReadLe16(&payload[78]);
        const uint16_t sspi_len = ReadLe16(&payload[80]);
        if (sspi_len > 0) {
            if (sspi_off > total || sspi_len > total - sspi_off) {
                d.login7_malformed = true;
                d.malformed = true;
                return;
            }
            p_sspi = &payload[sspi_off];
            l_sspi = sspi_len;
        }
    }
    // Password bytes are intentionally never decoded or copied.
    (void)p_pass;
    (void)l_pass;

    const std::string tds_ver = TdsVersionString(raw_tds_version);
    if (!tds_ver.empty()) {
        d.tds_version_known = true;
        d.tds_version = tds_ver;
    } else {
        d.tds_version_unsupported = true;
    }

    auto decode_optional = [](const uint8_t* p, size_t l, std::u32string* out) -> bool {
        if (l == 0) {
            out->clear();
            return true;
        }
        return xbits::db::DecodeUtf16Le(
            std::span<const std::uint8_t>(p, l), out);
    };

    std::u32string u_host, u_user, u_app, u_clt, u_lang, u_db;
    bool decode_ok = true;
    decode_ok &= decode_optional(p_host, l_host, &u_host);
    decode_ok &= decode_optional(p_user, l_user, &u_user);
    decode_ok &= decode_optional(p_app, l_app, &u_app);
    decode_ok &= decode_optional(p_clt, l_clt, &u_clt);
    decode_ok &= decode_optional(p_lang, l_lang, &u_lang);
    decode_ok &= decode_optional(p_db, l_db, &u_db);
    if (!decode_ok) {
        d.login7_malformed = true;
        d.malformed = true;
        d.session_protocol_error = true;
        return;
    }

    // Determine auth mechanism without retaining token bytes.
    // MS-TDS Login7 fIntSecurity is OptionFlags2 bit 0x80; TypeFlags bit 0x80
    // is not integrated security (read-only intent is 0x20).
    bool integrated = (option_flags2 & 0x80) != 0;
    bool saw_ntlm_magic = false;
    bool saw_kerberos_oid = false;
    auto inspect_token = [&](const uint8_t* tok, size_t len) {
        if (tok == nullptr || len == 0) return;
        static const char kMagic[] = "NTLMSSP";
        if (!saw_ntlm_magic) {
            if (len >= sizeof(kMagic) - 1 &&
                std::memcmp(tok, kMagic, sizeof(kMagic) - 1) == 0) {
                saw_ntlm_magic = true;
            } else {
                for (size_t i = 0; i + 7 <= len; ++i) {
                    if (std::memcmp(tok + i, kMagic, 7) == 0) {
                        saw_ntlm_magic = true;
                        break;
                    }
                }
            }
        }
        if (!saw_ntlm_magic && !saw_kerberos_oid && len >= 2 && tok[0] == 0x60) {
            saw_kerberos_oid = true;
        }
        static const uint8_t kKrbOid[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02};
        if (!saw_ntlm_magic && !saw_kerberos_oid) {
            for (size_t i = 0; i + sizeof(kKrbOid) <= len; ++i) {
                if (std::memcmp(tok + i, kKrbOid, sizeof(kKrbOid)) == 0) {
                    saw_kerberos_oid = true;
                    break;
                }
            }
        }
    };
    inspect_token(p_sspi, l_sspi);
    inspect_token(p_ext, l_ext);
    if (saw_ntlm_magic) {
        d.auth_mechanism = "ntlm";
        d.auth_mechanism_known = true;
    } else if (saw_kerberos_oid) {
        d.auth_mechanism = "kerberos";
        d.auth_mechanism_known = true;
    } else if (integrated) {
        d.auth_mechanism = "other";
        d.auth_mechanism_known = true;
    } else if (!u_user.empty() || l_pass > 0) {
        d.auth_mechanism = "sql";
        d.auth_mechanism_known = true;
    } else {
        d.auth_mechanism = "other";
        d.auth_mechanism_known = true;
    }

    d.hostname_seen = !u_host.empty();
    if (d.hostname_seen) d.hostname = TruncateUtf8Codepoints(u_host, 256);
    d.program_name_seen = !u_app.empty();
    if (d.program_name_seen) d.program_name = TruncateUtf8Codepoints(u_app, 256);
    d.database_seen = !u_db.empty();
    d.database_from_login7 = d.database_seen;
    if (d.database_seen) d.database = U32ToUtf8(xbits::db::TruncateCodepoints(u_db, 128));

    if (d.auth_mechanism == "sql") {
        d.username_seen = !u_user.empty();
        if (d.username_seen) d.username = U32ToUtf8(xbits::db::TruncateCodepoints(u_user, 128));
    } else {
        // NTLM/Kerberos/other integrated tokens are opaque; never guess a
        // username from the binary token.
        d.username_not_decodable = true;
    }

    d.login_response_pending = true;
    d.login_complete = false;
    d.loginack_seen = false;
    d.auth_success_known = false;
}

// Parse token stream in a server response / login response message.
bool ParseTokens(Impl& d, int dir_idx, const std::vector<uint8_t>& payload,
                 uint64_t ts, bool login_phase, StatementState* stmt);

struct ErrorParseResult {
    bool ok = false;
    bool object_truncated = false;
    ErrorRecord rec;
};

ErrorParseResult ParseErrorOrInfo(const std::vector<uint8_t>& payload, size_t* pos,
                                  uint8_t token, bool is_error,
                                  bool line_profile_supported) {
    ErrorParseResult res;
    const size_t n = payload.size();
    size_t p = *pos;
    // TDS 7.2+ ERROR/INFO token starts with Length (USHORT LE) = byte count of
    // the remainder of this token; real SQL Server 2022 captures confirmed it.
    if (!HasBytes(p, 2, n)) return res;
    const uint16_t token_len = ReadLe16(&payload[p]);
    p += 2;
    const size_t token_end = p + token_len;
    if (token_end > n) {
        res.object_truncated = true;
        return res;
    }
    if (token_len < 12) return res;
    const uint32_t number = ReadLe32(&payload[p]);
    const uint32_t state = payload[p + 4];
    const uint32_t severity = payload[p + 5];
    const uint16_t msg_chars = ReadLe16(&payload[p + 6]);
    p += 8;
    const size_t msg_bytes = static_cast<size_t>(msg_chars) * 2;
    if (!HasBytes(p, msg_bytes, token_end)) return res;
    const uint8_t* msg_ptr = payload.data() + p;
    p += msg_bytes;
    // error-message-v1: hash exact raw UTF-16LE message payload bytes (no
    // decode/normalize/trim, empty allowed; isolated surrogates allowed).
    const std::string msg_sha = xbits::db::HashErrorMessage(
        std::span<const std::uint8_t>(msg_ptr, msg_bytes));
    if (!HasBytes(p, 1, token_end)) return res;
    const uint8_t server_chars = payload[p++];
    const size_t server_bytes = static_cast<size_t>(server_chars) * 2;
    if (!HasBytes(p, server_bytes, token_end)) return res;
    p += server_bytes;
    if (!HasBytes(p, 1, token_end)) return res;
    const uint8_t proc_chars = payload[p++];
    const size_t proc_bytes = static_cast<size_t>(proc_chars) * 2;
    if (!HasBytes(p, proc_bytes, token_end)) return res;
    p += proc_bytes;
    uint32_t line = 0;
    bool line_unsupported = !line_profile_supported;
    if (line_profile_supported) {
        if (!HasBytes(p, 4, token_end)) return res;
        line = ReadLe32(&payload[p]);
        p += 4;
    } else {
        // Non-7.2+ / non-4-byte LineNumber profile: do not guess width.  Skip
        // remainder of this token within its declared length boundary.
        p = token_end;
    }
    (void)token;
    (void)token_len;
    *pos = token_end;
    res.ok = true;
    if (is_error) {
        res.rec.present = true;
        res.rec.number.Observe(number);
        res.rec.state.Observe(state);
        res.rec.severity.Observe(severity);
        if (!line_unsupported) {
            res.rec.line.Observe(line);
        }
        res.rec.line_unsupported = line_unsupported;
        res.rec.message.Observe(msg_sha);
        if (severity > 25) {
            // Protocol violation: never clamp/drop silently.  All error fields
            // become not_observed+R_MALFORMED_RECORD and error_phase=protocol.
            res.rec.malformed = true;
        }
    }
    return res;
}

void RecordError(ErrorRecord& dst, const ErrorRecord& src) {
    if (!src.present && !src.malformed) return;
    if (src.malformed) {
        dst.malformed = true;
        return;
    }
    if (src.line_unsupported) dst.line_unsupported = true;
    if (!dst.present) {
        dst.present = true;
        dst.malformed = dst.malformed || src.malformed;
        dst.line_unsupported = dst.line_unsupported || src.line_unsupported;
        dst.number = src.number;
        dst.state = src.state;
        dst.severity = src.severity;
        dst.line = src.line;
        dst.message = src.message;
        return;
    }
    if (dst.malformed) return;
    // Per-field independent comparison (PM decision): identical fields stay
    // present/idempotent; only conflicting fields fail closed.
    if (src.number.seen()) dst.number.Observe(*src.number.value());
    if (src.state.seen()) dst.state.Observe(*src.state.value());
    if (src.severity.seen()) dst.severity.Observe(*src.severity.value());
    if (src.message.seen()) dst.message.Observe(*src.message.value());
    if (!src.line_unsupported && src.line.seen() && !dst.line_unsupported) {
        dst.line.Observe(*src.line.value());
    }
}

struct ColumnMetaResult {
    bool ok = false;
    bool unsupported = false;
    ColumnDef col;
    size_t next_pos = 0;
};

bool IsFixedLenType(uint8_t type, uint32_t* len) {
    switch (type) {
        case 0x30: *len = 1; return true;  // TINYINT
        case 0x32: *len = 1; return true;  // BIT
        case 0x34: *len = 2; return true;  // SMALLINT
        case 0x38: *len = 4; return true;  // INT4
        case 0x3A: *len = 4; return true;  // DATETIME4 / SMALLDATETIME
        case 0x3B: *len = 4; return true;  // FLT4
        case 0x3C: *len = 8; return true;  // MONEY
        case 0x3D: *len = 8; return true;  // DATETIME
        case 0x3E: *len = 8; return true;  // FLT8
        case 0x7A: *len = 4; return true;  // MONEY4
        case 0x7F: *len = 8; return true;  // INT8
        default: return false;
    }
}

ColumnMetaResult ParseColumnMeta(const std::vector<uint8_t>& payload, size_t pos) {
    ColumnMetaResult out;
    const size_t n = payload.size();
    // TDS 7.2+ column metadata: UserType(4), Flags(2), Type(1)...
    if (!HasBytes(pos, 4 + 2 + 1, n)) return out;
    pos += 4;  // UserType
    pos += 2;  // Flags
    const uint8_t type = payload[pos++];
    out.col.type = type;
    uint32_t fixed_len = 0;
    if (IsFixedLenType(type, &fixed_len)) {
        out.col.fixed_len = fixed_len;
        out.next_pos = pos;
        out.ok = true;
        return out;
    }
    switch (type) {
        case 0x24: {  // GUID
            if (!HasBytes(pos, 1, n)) return out;
            const uint8_t len = payload[pos++];
            out.col.var_prefix = 1;
            out.col.max_len = len;
            out.next_pos = pos;
            out.ok = true;
            return out;
        }
        case 0x26:    // INTN
        case 0x68:    // BITN
        case 0x6D:    // FLTN
        case 0x6E:    // MONEYN
        case 0x6F: {  // DATETIMEN
            if (!HasBytes(pos, 1, n)) return out;
            const uint8_t len = payload[pos++];
            out.col.var_prefix = 1;
            out.col.max_len = len;
            out.next_pos = pos;
            out.ok = true;
            return out;
        }
        case 0x6A:    // DECIMAL
        case 0x6C: {  // NUMERIC
            if (!HasBytes(pos, 3, n)) return out;
            // precision, scale, max length
            const uint8_t len = payload[pos + 2];
            pos += 3;
            out.col.var_prefix = 1;
            out.col.max_len = len;
            out.next_pos = pos;
            out.ok = true;
            return out;
        }
        case 0xAD:  // BINARY
        case 0xA5:  // VARBINARY
        case 0xAF:  // CHAR
        case 0xA7:  // VARCHAR
        case 0xEF:  // NCHAR
        case 0xE7: {  // NVARCHAR
            if (!HasBytes(pos, 2, n)) return out;
            const uint16_t max_len = ReadLe16(&payload[pos]);
            pos += 2;
            bool needs_collation = (type == 0xAF || type == 0xA7 || type == 0xEF || type == 0xE7);
            if (needs_collation) {
                if (!HasBytes(pos, 5, n)) return out;
                pos += 5;
            }
            if (max_len == 0xFFFF) {
                out.col.plp = true;
            } else {
                out.col.max_len = max_len;
                out.col.var_prefix = max_len <= 255 ? 1 : 2;
            }
            out.col.nchar = (type == 0xEF || type == 0xE7);
            out.next_pos = pos;
            out.ok = true;
            return out;
        }
        default:
            out.unsupported = true;
            return out;
    }
}

bool SkipRowValue(const ColumnDef& col, const std::vector<uint8_t>& payload,
                  size_t* pos, bool is_nbc_row_null) {
    if (is_nbc_row_null) return true;
    const size_t n = payload.size();
    size_t p = *pos;
    if (col.plp) {
        if (!HasBytes(p, 8, n)) return false;
        p += 8;  // total length (may be unknown marker)
        while (true) {
            if (!HasBytes(p, 4, n)) return false;
            const uint32_t chunk = ReadLe32(&payload[p]);
            p += 4;
            if (chunk == 0) break;
            if (!HasBytes(p, chunk, n)) return false;
            p += chunk;
        }
        *pos = p;
        return true;
    }
    if (col.var_prefix == 0) {
        if (col.fixed_len == 0) return false;
        if (!HasBytes(p, col.fixed_len, n)) return false;
        *pos = p + col.fixed_len;
        return true;
    }
    if (!HasBytes(p, col.var_prefix, n)) return false;
    uint32_t value_len = col.var_prefix == 1 ? payload[p] : ReadLe16(&payload[p]);
    p += col.var_prefix;
    if (col.var_prefix == 1 && value_len == 0xFF) {
        *pos = p;
        return true;
    }
    if (col.var_prefix == 2 && value_len == 0xFFFF) {
        *pos = p;
        return true;
    }
    if (col.nchar) value_len *= 2;
    if (!HasBytes(p, value_len, n)) return false;
    *pos = p + value_len;
    return true;
}

bool DecodeEnvChangeDatabaseForWitness(const std::vector<uint8_t>& payload, size_t start,
                                       size_t len, std::string* db_out) {
    // ENVCHANGE: type byte; for database type 1 the new value is B_VARCHAR
    // (1-byte character length + UTF-16LE characters) followed by old value.
    const size_t end = start + len;
    if (start >= end) return false;
    const uint8_t change_type = payload[start];
    if (change_type != 1) return true;
    size_t p = start + 1;
    if (p >= end) return false;
    const uint8_t chars = payload[p++];
    const size_t bytes = static_cast<size_t>(chars) * 2;
    if (p + bytes > end) return false;
    std::u32string u32;
    if (!xbits::db::DecodeUtf16Le(
            std::span<const std::uint8_t>(payload.data() + p, bytes), &u32))
        return false;
    *db_out = U32ToUtf8(xbits::db::TruncateCodepoints(u32, 128));
    return true;
}

bool ParseTokens(Impl& d, int /*dir_idx*/, const std::vector<uint8_t>& payload,
                 uint64_t ts, bool login_phase, StatementState* stmt) {
    size_t pos = 0;
    const size_t n = payload.size();
    std::vector<ColumnDef> columns;
    bool unsupported_token = false;

    while (pos < n) {
        const uint8_t token = payload[pos++];
        if (token == kTokenError || token == kTokenInfo) {
            const bool is_error = token == kTokenError;
            ErrorParseResult er = ParseErrorOrInfo(payload, &pos, token, is_error,
                                                    IsTds72Plus(d));
            if (!er.ok) {
                if (er.object_truncated) {
                    d.object_truncated = true;
                } else {
                    d.malformed = true;
                }
                if (login_phase && !d.login_complete) {
                    d.session_protocol_error = true;
                    d.auth_error.malformed = true;
                } else if (stmt) {
                    stmt->malformed = true;
                    stmt->protocol_error = true;
                    if (stmt->current_rs >= 0 &&
                        stmt->current_rs < static_cast<int>(stmt->resultsets.size())) {
                        auto& rs = stmt->resultsets[stmt->current_rs];
                        rs.malformed = true;
                        rs.protocol_error = true;
                        rs.error.malformed = true;
                    } else {
                        stmt->statement_error.malformed = true;
                    }
                } else {
                    d.session_protocol_error = true;
                }
                return false;
            }
            if (!is_error) {
                if (er.rec.malformed) {
                    d.malformed = true;
                    if (stmt) {
                        stmt->malformed = true;
                        stmt->protocol_error = true;
                    } else {
                        d.session_protocol_error = true;
                    }
                }
                continue;
            }
            if (er.rec.malformed) {
                d.malformed = true;
                if (login_phase && !d.login_complete) {
                    d.session_protocol_error = true;
                    RecordError(d.auth_error, er.rec);
                } else if (stmt) {
                    stmt->malformed = true;
                    stmt->protocol_error = true;
                    if (stmt->current_rs >= 0 &&
                        stmt->current_rs < static_cast<int>(stmt->resultsets.size())) {
                        auto& rs = stmt->resultsets[stmt->current_rs];
                        rs.malformed = true;
                        rs.protocol_error = true;
                        RecordError(rs.error, er.rec);
                    } else {
                        RecordError(stmt->statement_error, er.rec);
                    }
                } else {
                    d.session_protocol_error = true;
                    RecordError(d.auth_error, er.rec);
                }
                continue;
            }
            if (login_phase && !d.login_complete) {
                // ERROR during login response.
                RecordError(d.auth_error, er.rec);
                d.login_error_present = true;
                d.auth_success = false;
                d.auth_success_known = true;
            } else if (stmt) {
                if (stmt->current_rs >= 0 &&
                    stmt->current_rs < static_cast<int>(stmt->resultsets.size())) {
                    RecordError(stmt->resultsets[stmt->current_rs].error, er.rec);
                } else {
                    RecordError(stmt->statement_error, er.rec);
                }
            }
            continue;
        }
        if (token == kTokenLoginAck) {
            if (!HasBytes(pos, 2, n)) {
                d.malformed = true;
                return false;
            }
            const uint16_t ack_len = ReadLe16(&payload[pos]);
            pos += 2;
            if (!HasBytes(pos, ack_len, n)) {
                d.malformed = true;
                return false;
            }
            // interface byte + TDSVersion DWORD big-endian + ProgName
            if (ack_len >= 5) {
                const uint32_t ver_be = ReadBe32(&payload[pos + 1]);
                if (!d.tds_version_known) {
                    const std::string v = TdsVersionString(ver_be);
                    if (!v.empty()) {
                        d.tds_version_known = true;
                        d.tds_version = v;
                    } else {
                        d.tds_version_unsupported = true;
                    }
                }
            }
            pos += ack_len;
            d.loginack_seen = true;
            continue;
        }
        if (token == kTokenColMetadata) {
            if (!HasBytes(pos, 2, n)) {
                d.malformed = true;
                return false;
            }
            const uint16_t count = ReadLe16(&payload[pos]);
            pos += 2;
            columns.clear();
            if (count != 0xFFFF) {
                columns.reserve(count);
                for (uint16_t i = 0; i < count; ++i) {
                    ColumnMetaResult cm = ParseColumnMeta(payload, pos);
                    if (!cm.ok) {
                        if (cm.unsupported) {
                            unsupported_token = true;
                            if (stmt) {
                                stmt->response_decode_unsupported = true;
                                stmt->protocol_error = true;
                                if (stmt->current_rs >= 0 &&
                                    stmt->current_rs <
                                        static_cast<int>(stmt->resultsets.size())) {
                                    auto& rs = stmt->resultsets[stmt->current_rs];
                                    rs.decode_unsupported = true;
                                    rs.protocol_error = true;
                                }
                            }
                            break;
                        }
                        d.malformed = true;
                        if (stmt) {
                            stmt->malformed = true;
                            if (stmt->current_rs >= 0 &&
                                stmt->current_rs <
                                    static_cast<int>(stmt->resultsets.size())) {
                                auto& rs = stmt->resultsets[stmt->current_rs];
                                rs.malformed = true;
                            }
                        }
                        return false;
                    }
                    columns.push_back(cm.col);
                    pos = cm.next_pos;
                    // Column metadata ends with ColName B_VARCHAR (1-byte
                    // character count + UTF-16LE bytes).
                    if (!HasBytes(pos, 1, n)) {
                        d.malformed = true;
                        return false;
                    }
                    const uint8_t colname_chars = payload[pos++];
                    const size_t colname_bytes = static_cast<size_t>(colname_chars) * 2;
                    if (!HasBytes(pos, colname_bytes, n)) {
                        d.malformed = true;
                        return false;
                    }
                    pos += colname_bytes;
                }
                if (unsupported_token) break;
            }
            if (stmt) {
                // A COLMETADATA token starts a new result set.
                ResultSetState rs;
                rs.resultset_index = static_cast<uint32_t>(stmt->resultsets.size() + 1);
                rs.capture_ts_ns = ts;
                rs.has_metadata = true;
                rs.column_count = count == 0xFFFF ? 0 : count;
                stmt->resultsets.push_back(rs);
                stmt->current_rs = static_cast<int>(stmt->resultsets.size()) - 1;
                stmt->response_started = true;
            }
            continue;
        }
        if (token == kTokenRow || token == kTokenNbcRow) {
            if (stmt && stmt->current_rs < 0) {
                // ROW without prior COLMETADATA is malformed.
                d.malformed = true;
                stmt->malformed = true;
                return false;
            }
            size_t null_bitmap_bytes = 0;
            std::vector<uint8_t> null_bitmap;
            if (token == kTokenNbcRow) {
                null_bitmap_bytes = (columns.size() + 7) / 8;
                if (!HasBytes(pos, null_bitmap_bytes, n)) {
                    d.malformed = true;
                    return false;
                }
                null_bitmap.assign(payload.begin() + pos, payload.begin() + pos + null_bitmap_bytes);
                pos += null_bitmap_bytes;
            }
            for (size_t i = 0; i < columns.size(); ++i) {
                bool is_null = false;
                if (token == kTokenNbcRow) {
                    is_null = (null_bitmap[i / 8] & (1U << (i % 8))) != 0;
                }
                if (!SkipRowValue(columns[i], payload, &pos, is_null)) {
                    // Unsupported row encoding/type is a protocol decode gap.
                    d.protocol_decode_fault = true;
                    if (stmt) {
                        stmt->response_decode_unsupported = true;
                        stmt->protocol_error = true;
                        stmt->response_complete = true;
                        if (stmt->current_rs >= 0 &&
                            stmt->current_rs < static_cast<int>(stmt->resultsets.size())) {
                            auto& rs = stmt->resultsets[stmt->current_rs];
                            rs.decode_unsupported = true;
                            rs.protocol_error = true;
                        }
                    }
                    return false;
                }
            }
            if (stmt && stmt->current_rs >= 0) {
                stmt->resultsets[stmt->current_rs].rows_seen++;
            }
            continue;
        }
        if (token == kTokenDone || token == kTokenDoneProc || token == kTokenDoneInProc) {
            const bool tds72plus = d.tds_version_known ? IsTds72Plus(d) : true;
            const size_t need = 2 + 2 + (tds72plus ? 8 : 4);
            if (!HasBytes(pos, need, n)) {
                d.malformed = true;
                if (stmt) {
                    stmt->malformed = true;
                    if (stmt->current_rs >= 0 &&
                        stmt->current_rs < static_cast<int>(stmt->resultsets.size())) {
                        stmt->resultsets[stmt->current_rs].malformed = true;
                    }
                } else if (login_phase && !d.login_complete) {
                    d.session_protocol_error = true;
                }
                return false;
            }
            const uint16_t status = ReadLe16(&payload[pos]);
            pos += 4;  // status + curcmd
            uint64_t rowcount = 0;
            if (tds72plus) {
                rowcount = ReadLe64(&payload[pos]);
                pos += 8;
            } else {
                rowcount = ReadLe32(&payload[pos]);
                pos += 4;
            }
            if (login_phase && !d.login_complete) {
                if ((status & kDoneError) != 0 && !d.login_error_present) {
                    d.auth_success = false;
                    d.auth_success_known = true;
                }
                d.login_complete = true;
                d.login_response_pending = false;
                if (d.login_error_present) {
                    if (!d.auth_error.malformed) {
                        d.auth_success = false;
                        d.auth_success_known = true;
                    }
                } else if (d.loginack_seen) {
                    d.auth_success = true;
                    d.auth_success_known = true;
                }
                continue;
            }
            if (stmt) {
                const bool has_rs = stmt->current_rs >= 0 &&
                                    stmt->current_rs <
                                        static_cast<int>(stmt->resultsets.size());
                if (has_rs) {
                    auto& rs = stmt->resultsets[stmt->current_rs];
                    if (token == kTokenDoneInProc) {
                        rs.has_done = true;
                        rs.has_doneinproc = true;
                        rs.done_status_flags = status;
                        rs.done_rowcount = rowcount;
                    } else if (token == kTokenDone) {
                        if (!rs.has_done && !rs.has_doneinproc) {
                            rs.has_done = true;
                            rs.done_status_flags = status;
                            rs.done_rowcount = rowcount;
                        }
                    } else {
                        // DONEPROC (0xFE) must not overwrite a result set's
                        // DONEINPROC/DONE rowcount/status (typically 0/0).
                        if (!rs.has_done) {
                            rs.has_done = true;
                            rs.done_status_flags = status;
                            rs.done_rowcount = rowcount;
                        }
                    }
                } else {
                    if (token == kTokenDoneInProc) {
                        stmt->done_present = true;
                        stmt->done_status_flags = status;
                        stmt->done_rowcount = rowcount;
                    } else if (token == kTokenDone) {
                        if (!stmt->done_present) {
                            stmt->done_present = true;
                            stmt->done_status_flags = status;
                            stmt->done_rowcount = rowcount;
                        }
                    } else {
                        // DONEPROC at end: do not overwrite earlier DONE count.
                        if (!stmt->done_present) {
                            stmt->done_present = true;
                            stmt->done_status_flags = status;
                            stmt->done_rowcount = rowcount;
                        }
                    }
                }
                if ((status & kDoneMore) == 0) {
                    stmt->response_complete = true;
                }
            }
            continue;
        }
        if (token == kTokenEnvChange) {
            if (!HasBytes(pos, 2, n)) {
                d.malformed = true;
                return false;
            }
            const uint16_t len = ReadLe16(&payload[pos]);
            pos += 2;
            if (!HasBytes(pos, len, n)) {
                d.malformed = true;
                return false;
            }
            std::string env_db;
            if (!DecodeEnvChangeDatabaseForWitness(payload, pos, len, &env_db)) {
                d.malformed = true;
                return false;
            }
            if (!env_db.empty() && (d.login_complete || d.post_tls_plaintext_seen)) {
                d.database_seen = true;
                d.database_from_envchange = true;
                d.database = env_db;
            }
            pos += len;
            continue;
        }
        if (token == kTokenReturnStatus) {
            if (!HasBytes(pos, 4, n)) {
                d.malformed = true;
                return false;
            }
            pos += 4;
            continue;
        }
        if (token == 0xE4) {  // SESSIONSTATE
            if (!HasBytes(pos, 4, n)) {
                d.malformed = true;
                return false;
            }
            const uint32_t slen = ReadLe32(&payload[pos]);
            pos += 4;
            if (!HasBytes(pos, slen, n)) {
                d.malformed = true;
                return false;
            }
            pos += slen;
            continue;
        }
        if (token == 0xAE) {  // FEATUREEXTACK: bounded skip, no content retained
            bool feature_terminated = false;
            bool feature_malformed = false;
            while (pos < n) {
                const uint8_t feature_id = payload[pos++];
                if (feature_id == 0xFF) {
                    feature_terminated = true;
                    break;
                }
                if (!HasBytes(pos, 4, n)) {
                    feature_malformed = true;
                    break;
                }
                const uint32_t feature_len = ReadLe32(&payload[pos]);
                pos += 4;
                if (feature_len > n - pos) {
                    feature_malformed = true;
                    break;
                }
                pos += feature_len;
            }
            if (!feature_terminated || feature_malformed) {
                d.malformed = true;
                if (login_phase && !d.login_complete) {
                    d.session_protocol_error = true;
                    d.auth_error.malformed = true;
                } else if (stmt) {
                    stmt->malformed = true;
                    stmt->protocol_error = true;
                    if (stmt->current_rs >= 0 &&
                        stmt->current_rs < static_cast<int>(stmt->resultsets.size())) {
                        auto& rs = stmt->resultsets[stmt->current_rs];
                        rs.malformed = true;
                        rs.protocol_error = true;
                    }
                } else {
                    d.session_protocol_error = true;
                }
                return false;
            }
            continue;
        }
        // Unsupported/unknown token: healthy parser, unsupported opcode.
        unsupported_token = true;
        break;
    }
    if (unsupported_token) {
        d.protocol_decode_fault = true;
        if (stmt) {
            stmt->response_decode_unsupported = true;
            stmt->protocol_error = true;
            if (stmt->current_rs >= 0 &&
                stmt->current_rs < static_cast<int>(stmt->resultsets.size())) {
                auto& rs = stmt->resultsets[stmt->current_rs];
                rs.decode_unsupported = true;
                rs.protocol_error = true;
            }
            stmt->response_complete = true;
            stmt->response_truncated = false;
        } else {
            d.session_protocol_error = true;
        }
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Request parsers
// ---------------------------------------------------------------------------

bool AllHeadersTruncated(const std::vector<uint8_t>& payload) {
    if (payload.size() < 4) return false;
    const uint32_t hdr_len = ReadLe32(payload.data());
    return hdr_len >= 4 && hdr_len <= 256 && hdr_len > payload.size();
}

bool SkipAllHeaders(const std::vector<uint8_t>& payload, size_t* pos, bool /*required*/) {
    const size_t n = payload.size();
    size_t p = *pos;
    if (!HasBytes(p, 4, n)) return false;
    const uint32_t hdr_len = ReadLe32(&payload[p]);
    if (hdr_len < 4 || hdr_len > 256 || !HasBytes(p, hdr_len, n)) return false;
    *pos = p + hdr_len;
    return true;
}

void ParseSqlBatch(Impl& d, const std::vector<uint8_t>& payload, uint64_t ts) {
    StatementState st;
    st.index = ++d.next_statement_index;
    st.capture_ts_ns = ts;
    st.packet_type = kTdsSqlBatch;
    st.packet_type_known = true;
    st.is_sql_batch = true;
    st.tx_not_applicable = true;

    size_t pos = 0;
    // TDS 7.2+ SQLBatch starts with ALL_HEADERS (u32 total length, usually 22).
    if (AllHeadersTruncated(payload)) {
        d.object_truncated = true;
        st.sql_state = SqlTextState::Malformed;
        st.sql_reason = ReasonCode::kObjectTruncated;
        st.malformed = true;
    } else if (!SkipAllHeaders(payload, &pos, true)) {
        st.sql_state = SqlTextState::Malformed;
        st.sql_reason = ReasonCode::kMalformedRecord;
        st.malformed = true;
        st.protocol_error = true;
        d.malformed = true;
    } else {
        const uint8_t* sql_ptr = pos < payload.size() ? payload.data() + pos : nullptr;
        const size_t sql_len = pos < payload.size() ? payload.size() - pos : 0;
        if (sql_len == 0) {
            st.sql_state = SqlTextState::Malformed;
            st.sql_reason = ReasonCode::kMalformedRecord;
            st.malformed = true;
        } else {
            xbits::db::SqlTemplateResult tr =
                xbits::db::NormalizeSqlTemplateUtf16Le(
                    std::span<const std::uint8_t>(sql_ptr, sql_len));
            if (tr.status == xbits::db::AlgorithmStatus::kOk) {
                if (tr.sql_template.find(';') != std::string::npos) {
                    // Multi-statement SQLBatch splitting is not implemented:
                    // fail-closed template/sha/class rather than concatenate.
                    st.sql_state = SqlTextState::Unsupported;
                    st.sql_reason = ReasonCode::kFieldDecodeUnsupported;
                } else {
                    st.sql_state = SqlTextState::Present;
                    st.sql_template = tr.sql_template;
                    st.sql_sha256 = tr.sha256;
                    // sql_class requires a complete SQL parser; prototype has
                    // none, so it stays not_observed+R_FIELD_DECODE_UNSUPPORTED.
                    st.sql_class.clear();
                }
            } else if (tr.status == xbits::db::AlgorithmStatus::kMalformedRecord) {
                st.sql_state = SqlTextState::Malformed;
                st.sql_reason = ReasonCode::kMalformedRecord;
                st.malformed = true;
            } else {
                st.sql_state = SqlTextState::Unsupported;
                st.sql_reason = ReasonCode::kFieldDecodeUnsupported;
            }
        }
    }
    st.rpc_state = SqlTextState::NotApplicable;
    d.statements.push_back(std::move(st));
    d.response_queue.push_back(d.statements.size() - 1);
}

void ParseTxManager(Impl& d, const std::vector<uint8_t>& payload, uint64_t ts) {
    StatementState st;
    st.index = ++d.next_statement_index;
    st.capture_ts_ns = ts;
    st.packet_type = kTdsTransactionManager;
    st.packet_type_known = true;
    st.is_tx = true;
    st.sql_state = SqlTextState::NotApplicable;
    st.rpc_state = SqlTextState::NotApplicable;
    st.tx_not_applicable = false;

    size_t pos = 0;
    if (AllHeadersTruncated(payload)) {
        d.object_truncated = true;
        st.malformed = true;
    }
    const bool hdr_ok = SkipAllHeaders(payload, &pos, true);
    if (!hdr_ok && !d.object_truncated) {
        st.malformed = true;
        st.protocol_error = true;
        d.malformed = true;
    } else if (!HasBytes(pos, 2, payload.size())) {
        st.tx_type = "other";
        st.malformed = true;
        d.malformed = true;
    } else {
        const uint16_t req_type = ReadLe16(&payload[pos]);
        switch (req_type) {
            case 1: st.tx_type = "begin"; break;
            case 2: st.tx_type = "commit"; break;
            case 3: st.tx_type = "rollback"; break;
            case 4: st.tx_type = "save"; break;
            default: st.tx_type = "other"; break;
        }
    }
    st.tx_present = !st.tx_type.empty();
    d.statements.push_back(std::move(st));
    d.response_queue.push_back(d.statements.size() - 1);
}

// Try to parse RPC payload.  Real TDS 7.2+ layout (confirmed by SQL Server
// 2022 captures): ALL_HEADERS first (u32 total length, usually 22), then either
//   USHORT 0xFFFF + USHORT internal ProcID, or
//   USHORT name_len_chars + UTF-16LE ProcName string (no padding)
// followed by OptionFlags (u16) and parameter metadata/values (values dropped).
void ParseRpc(Impl& d, const std::vector<uint8_t>& payload, uint64_t ts) {
    StatementState st;
    st.index = ++d.next_statement_index;
    st.capture_ts_ns = ts;
    st.packet_type = kTdsRpc;
    st.packet_type_known = true;
    st.is_rpc = true;
    st.sql_state = SqlTextState::NotApplicable;
    st.tx_not_applicable = true;
    st.rpc_state = SqlTextState::Unsupported;
    st.rpc_reason = ReasonCode::kFieldDecodeUnsupported;

    const size_t n = payload.size();
    size_t pos = 0;
    // TDS 7.2+ RPC Request requires ALL_HEADERS prefix; invalid/zero header
    // length is malformed and must not be silently treated as parameters.
    if (AllHeadersTruncated(payload)) {
        d.object_truncated = true;
        st.rpc_state = SqlTextState::Malformed;
        st.rpc_reason = ReasonCode::kObjectTruncated;
        st.malformed = true;
    } else if (!SkipAllHeaders(payload, &pos, true)) {
        st.rpc_state = SqlTextState::Malformed;
        st.rpc_reason = ReasonCode::kMalformedRecord;
        st.malformed = true;
        st.protocol_error = true;
        d.malformed = true;
    }
    if (st.malformed) {
        // Already marked malformed above.
    } else if (!HasBytes(pos, 2, n)) {
        st.rpc_state = SqlTextState::Malformed;
        st.rpc_reason = ReasonCode::kMalformedRecord;
        d.malformed = true;
    } else {
        const uint16_t first = ReadLe16(&payload[pos]);
        pos += 2;
        bool have_name = false;
        std::u32string proc_name_u32;
        if (first == 0xFFFF) {
            if (!HasBytes(pos, 2, n)) {
                st.rpc_state = SqlTextState::Malformed;
                st.rpc_reason = ReasonCode::kMalformedRecord;
                d.malformed = true;
            } else {
                const uint16_t proc_id = ReadLe16(&payload[pos]);
                pos += 2;
                auto it = ProcIdMap().find(proc_id);
                if (it != ProcIdMap().end()) {
                    const std::string& s = it->second;
                    for (unsigned char c : s) proc_name_u32.push_back(static_cast<char32_t>(c));
                    have_name = true;
                }
            }
        } else {
            if (first == 0) {
                // Empty procedure name violates catalog min_chars=1; reject
                // before normalization/hash (never present empty/sha256(empty)).
                st.rpc_state = SqlTextState::Malformed;
                st.rpc_reason = ReasonCode::kMalformedRecord;
                st.malformed = true;
                d.malformed = true;
            } else {
                const size_t name_bytes = static_cast<size_t>(first) * 2;
                if (HasBytes(pos, name_bytes, n)) {
                    if (!xbits::db::DecodeUtf16Le(
                            std::span<const std::uint8_t>(payload.data() + pos, name_bytes),
                            &proc_name_u32)) {
                        st.rpc_state = SqlTextState::Malformed;
                        st.rpc_reason = ReasonCode::kMalformedRecord;
                        st.malformed = true;
                        d.malformed = true;
                    } else {
                        have_name = true;
                    }
                    pos += name_bytes;
                } else {
                    st.rpc_state = SqlTextState::Malformed;
                    st.rpc_reason = ReasonCode::kMalformedRecord;
                    st.malformed = true;
                    d.malformed = true;
                }
            }
        }
        if (st.rpc_state == SqlTextState::Unsupported) {
            if (have_name) {
                xbits::db::ProcNameResult pr =
                    xbits::db::NormalizeRpcProcNameUnicode(proc_name_u32);
                if (pr.status == xbits::db::AlgorithmStatus::kOk) {
                    st.rpc_state = SqlTextState::Present;
                    st.rpc_proc_name = pr.proc_name;
                    st.rpc_proc_name_sha256 = pr.sha256;
                } else {
                    st.rpc_state = SqlTextState::Malformed;
                    st.rpc_reason = ReasonCode::kMalformedRecord;
                    st.malformed = true;
                    d.malformed = true;
                }
            } else if (!d.malformed) {
                st.rpc_state = SqlTextState::Unsupported;
                st.rpc_reason = ReasonCode::kFieldDecodeUnsupported;
            }
        }
    }
    d.statements.push_back(std::move(st));
    d.response_queue.push_back(d.statements.size() - 1);
}

bool IsPreloginPayload(const std::vector<uint8_t>& payload) {
    if (payload.size() < 6) return false;
    size_t pos = 0;
    bool terminated = false;
    size_t options = 0;
    while (pos < payload.size()) {
        const uint8_t token = payload[pos];
        if (token == 0xFF) {
            terminated = true;
            break;
        }
        if (!HasBytes(pos, 5, payload.size())) return false;
        const uint16_t off = ReadBe16(&payload[pos + 1]);
        const uint16_t len = ReadBe16(&payload[pos + 3]);
        if (off > payload.size() || len > payload.size() - off) return false;
        pos += 5;
        ++options;
    }
    return terminated && options > 0;
}

bool LooksLikeTlsRecordPrefix(const uint8_t* data, size_t len) {
    if (data == nullptr || len < 2) return false;
    const uint8_t type = data[0];
    if (type < 0x14 || type > 0x17) return false;
    // Route every 0x03xx record version (including invalid minors) to the
    // shared TLS state machine so bad versions fail closed there.
    return data[1] == 0x03;
}

std::optional<ReasonCode> BestFaultReason(const Impl& d) {
    std::vector<ReasonCode> reasons;
    if (d.object_truncated) reasons.push_back(ReasonCode::kObjectTruncated);
    if (d.capture_loss) reasons.push_back(ReasonCode::kCaptureLoss);
    if (d.truncated) reasons.push_back(ReasonCode::kReassemblyIncomplete);
    if (d.malformed) reasons.push_back(ReasonCode::kMalformedRecord);
    const auto snap = d.tls.Snapshot();
    if (d.tls_entered || snap.looks_like_tls) {
        for (const auto fault : snap.faults) {
            reasons.push_back(xbits::db::ToReasonCode(fault));
        }
    }
    if (reasons.empty()) return std::nullopt;
    std::sort(reasons.begin(), reasons.end(),
              [](ReasonCode a, ReasonCode b) {
                  return xbits::db::ReasonPrecedence(a) <
                         xbits::db::ReasonPrecedence(b);
              });
    return reasons.front();
}

ReasonCode IncompleteReasonOr(const Impl& d, ReasonCode fallback) {
    if (const auto reason = BestFaultReason(d); reason.has_value()) {
        return *reason;
    }
    if (d.protocol_decode_fault) return ReasonCode::kFieldDecodeUnsupported;
    return fallback;
}

bool HasAnyFault(const Impl& d) {
    return BestFaultReason(d).has_value();
}

bool IsLoginOnlyEncryption(const Impl& d) {
    const auto snap = d.tls.Snapshot();
    if (!snap.tls_negotiated) return false;
    const auto code = d.prelogin_server_code ? d.prelogin_server_code
                                             : d.prelogin_client_code;
    return code && *code == 0x00;
}

bool IsFullEncryption(const Impl& d) {
    const auto snap = d.tls.Snapshot();
    if (!snap.tls_negotiated) return false;
    const auto code = d.prelogin_server_code ? d.prelogin_server_code
                                             : d.prelogin_client_code;
    if (code && *code == 0x00) return false;
    return true;
}

bool TlsHasMalformedFault(const Impl& d) {
    const auto snap = d.tls.Snapshot();
    if (!snap.looks_like_tls && !d.tls_entered) return false;
    return std::find(snap.faults.begin(), snap.faults.end(),
                     xbits::db::TlsFault::kMalformed) != snap.faults.end();
}

void HandleMessage(Impl& d, int dir_idx, uint8_t type, const std::vector<uint8_t>& payload,
                   uint64_t ts) {
    // TDS 7.x carries the TLS handshake records wrapped inside TDS PRELOGIN
    // packets (type 0x12) until the handshake completes; subsequent encrypted
    // records are raw TLS application-data records (0x17 ...).  Real SQL
    // Server 2022 captures confirmed this framing.
    if (type == kTdsPrelogin && !payload.empty() &&
        (LooksLikeTlsRecordPrefix(payload.data(), payload.size()) ||
         d.tls_entered)) {
        // TDS 7.x wraps the TLS handshake records inside PRELOGIN (0x12)
        // packets.  Strip that TDS wrapper and feed the raw TLS bytes to the
        // shared state machine; no record/handshake/version/Finished checks
        // are reimplemented here.
        d.tls_entered = true;
        const auto direction = dir_idx == 0
                                   ? xbits::db::Direction::kClientToServer
                                   : xbits::db::Direction::kServerToClient;
        d.tls.Feed(direction, payload, ts);
        return;
    }
    // In login_only mode, after TLS handshake/application-data records,
    // plaintext TDS resumes (observed both client SQLBatch and plaintext
    // server responses).
    if (IsLoginOnlyEncryption(d)) {
        d.post_tls_plaintext_seen = true;
    }
    d.saw_any_tds = true;
    if (dir_idx == 0) {
        if (type == kTdsPrelogin) {
            ParsePrelogin(d, dir_idx, payload, ts);
        } else if (type == kTdsLogin7) {
            ParseLogin7(d, payload, ts);
        } else if (type == kTdsSqlBatch) {
            ParseSqlBatch(d, payload, ts);
        } else if (type == kTdsRpc) {
            ParseRpc(d, payload, ts);
        } else if (type == kTdsFederatedAuthOrRpcBatch) {
            // PM decision: byte 0x0F cannot be distinguished between RPC Batch
            // and Federated Authentication Token.  Never guess either enum;
            // do not parse payload as RPC; affected fields fail closed.
            StatementState st;
            st.index = ++d.next_statement_index;
            st.capture_ts_ns = ts;
            st.packet_type = type;
            st.packet_type_known = false;
            st.packet_type_decode_unsupported = true;
            st.sql_state = SqlTextState::Unsupported;
            st.rpc_state = SqlTextState::Unsupported;
            st.tx_not_applicable = false;
            st.response_decode_unsupported = true;
            st.protocol_error = true;
            d.protocol_decode_fault = true;
            d.session_protocol_error = true;
            d.statements.push_back(std::move(st));
            d.response_queue.push_back(d.statements.size() - 1);
        } else if (type == kTdsTransactionManager) {
            ParseTxManager(d, payload, ts);
        } else if (!PacketTypeString(type).has_value()) {
            StatementState st;
            st.index = ++d.next_statement_index;
            st.capture_ts_ns = ts;
            st.packet_type = type;
            st.packet_type_known = false;
            st.sql_state = SqlTextState::Unsupported;
            st.rpc_state = SqlTextState::Unsupported;
            st.tx_not_applicable = false;
            st.response_decode_unsupported = true;
            st.protocol_error = true;
            st.response_complete = true;
            d.protocol_decode_fault = true;
            d.session_protocol_error = true;
            d.statements.push_back(std::move(st));
        }
        return;
    }
    // Server-to-client.
    if (type == kTdsPrelogin) {
        ParsePrelogin(d, dir_idx, payload, ts);
        return;
    }
    // Real SQL Server sends the PreLogin response as a TDS tabular-result
    // packet (0x04), not type 0x12.  Recognize its option-table payload only
    // before a server PreLogin response has been seen.
    if (type == kTdsResponse && d.prelogin_client_seen && !d.prelogin_server_seen &&
        IsPreloginPayload(payload)) {
        ParsePrelogin(d, dir_idx, payload, ts);
        return;
    }
    const bool login_phase =
        (d.login_seen && d.login_response_pending && d.response_queue.empty()) ||
        (!d.login_seen && d.prelogin_seen && d.response_queue.empty() &&
         d.statements.empty() && d.login_complete == false);
    StatementState* stmt = nullptr;
    if (!login_phase && !d.response_queue.empty()) {
        const size_t idx = d.response_queue.front();
        if (idx < d.statements.size()) {
            stmt = &d.statements[idx];
            stmt->response_started = true;
        }
    }
    if (!login_phase && stmt == nullptr) d.unmatched_server_response = true;
    const size_t before_rs = stmt ? stmt->resultsets.size() : 0;
    ParseTokens(d, dir_idx, payload, ts, login_phase, stmt);
    if (stmt && stmt->response_complete) {
        // Pop one statement from response queue (keep any pipelined queue).
        if (!d.response_queue.empty()) d.response_queue.pop_front();
    }
    (void)before_rs;
}

// ---------------------------------------------------------------------------
// Field builders
// ---------------------------------------------------------------------------

std::vector<ReasonCode> GlobalFaultReasons(const Impl& d) {
    std::vector<ReasonCode> reasons;
    if (d.object_truncated) reasons.push_back(ReasonCode::kObjectTruncated);
    if (d.capture_loss) reasons.push_back(ReasonCode::kCaptureLoss);
    if (d.truncated) reasons.push_back(ReasonCode::kReassemblyIncomplete);
    if (d.malformed) reasons.push_back(ReasonCode::kMalformedRecord);
    const auto snap = d.tls.Snapshot();
    if (d.tls_entered || snap.looks_like_tls) {
        for (const auto fault : snap.faults) {
            reasons.push_back(xbits::db::ToReasonCode(fault));
        }
    }
    std::sort(reasons.begin(), reasons.end(), [](ReasonCode a, ReasonCode b) {
        return xbits::db::ReasonPrecedence(a) < xbits::db::ReasonPrecedence(b);
    });
    reasons.erase(std::unique(reasons.begin(), reasons.end()), reasons.end());
    return reasons;
}

bool IsObservationFaultReason(ReasonCode reason) noexcept {
    return reason == ReasonCode::kObjectTruncated ||
           reason == ReasonCode::kCaptureLoss ||
           reason == ReasonCode::kReassemblyIncomplete ||
           reason == ReasonCode::kMalformedRecord;
}

bool ObservationHasProtocolDecodeFault(const Observation& obs) {
    if (std::find(obs.record_reason_codes.begin(), obs.record_reason_codes.end(),
                  ReasonCode::kFieldDecodeUnsupported) !=
        obs.record_reason_codes.end()) {
        return true;
    }
    for (const auto& cell : obs.fields) {
        if (cell.canonical_name == "mssql.tds_packet_type" &&
            cell.state == FieldState::kNotObserved &&
            cell.reason_code == ReasonCode::kFieldDecodeUnsupported) {
            return true;
        }
    }
    return false;
}

void CompleteObservation(Observation& obs, bool encrypted_complete) {
    Finalize(obs);
    for (const auto reason : obs.health.reason_codes) {
        if (!IsObservationFaultReason(reason)) continue;
        switch (reason) {
            case ReasonCode::kObjectTruncated:
            case ReasonCode::kReassemblyIncomplete:
                obs.visibility = Visibility::kTruncated;
                return;
            case ReasonCode::kCaptureLoss:
                obs.visibility = Visibility::kCaptureLoss;
                return;
            case ReasonCode::kMalformedRecord:
                obs.visibility = Visibility::kMalformed;
                return;
            default:
                break;
        }
    }
    if (ObservationHasProtocolDecodeFault(obs)) {
        obs.visibility = Visibility::kMalformed;
        return;
    }
    obs.visibility = encrypted_complete ? Visibility::kEncrypted
                                        : Visibility::kClear;
}

bool SessionHasChildFault(const Impl& d) {
    for (const auto& st : d.statements) {
        if (st.malformed || st.truncated || st.response_truncated ||
            st.protocol_error || st.response_decode_unsupported) {
            return true;
        }
        for (const auto& rs : st.resultsets) {
            if (rs.malformed || rs.truncated || rs.protocol_error ||
                rs.decode_unsupported) {
                return true;
            }
        }
    }
    return false;
}

bool SessionHasFault(const Impl& d) {
    return HasAnyFault(d) || d.protocol_decode_fault ||
           d.session_protocol_error || SessionHasChildFault(d);
}

void AddErrorFields(Observation& obs, const ErrorRecord& err,
                    const char* phase, bool protocol_error,
                    std::optional<ReasonCode> fallback_reason, const Impl& d,
                    bool inherent_unsupported = false) {
    static constexpr const char* kNumber = "mssql.error_number";
    static constexpr const char* kMessage = "mssql.error_message_sha256";
    static constexpr const char* kPhase = "mssql.error_phase";
    static constexpr const char* kSeverity = "mssql.error_severity";
    static constexpr const char* kState = "mssql.error_state";
    static constexpr const char* kLine = "mssql.error_line";
    if (IsFullEncryption(d)) {
        for (const auto* name : {kNumber, kMessage, kPhase, kSeverity, kState,
                                 kLine}) {
            AddField(obs, name, MissingField(name, ReasonCode::kEncryptedContent));
        }
        return;
    }
    auto fault_or = [&](ReasonCode fallback) -> ReasonCode {
        if (const auto best = BestFaultReason(d); best.has_value()) {
            return *best;
        }
        return fallback;
    };
    if (err.malformed) {
        const ReasonCode reason = fault_or(ReasonCode::kMalformedRecord);
        for (const auto* name : {kNumber, kMessage, kSeverity, kState, kLine}) {
            AddField(obs, name, MissingField(name, reason));
        }
        AddField(obs, kPhase, PresentString(kPhase, "protocol"));
        return;
    }
    if (err.present) {
        if (err.number.conflict() || !err.number.seen()) {
            AddField(obs, kNumber, MissingField(kNumber, ReasonCode::kFieldDecodeUnsupported));
        } else {
            AddField(obs, kNumber, PresentUint(kNumber, *err.number.value()));
        }
        if (err.message.conflict() || !err.message.seen()) {
            AddField(obs, kMessage, MissingField(kMessage, ReasonCode::kFieldDecodeUnsupported));
        } else {
            AddField(obs, kMessage, PresentString(kMessage, *err.message.value()));
        }
        if (protocol_error) {
            AddField(obs, kPhase, MissingField(kPhase, ReasonCode::kFieldDecodeUnsupported));
        } else {
            AddField(obs, kPhase, PresentString(kPhase, phase));
        }
        if (err.severity.conflict() || !err.severity.seen()) {
            AddField(obs, kSeverity, MissingField(kSeverity, ReasonCode::kFieldDecodeUnsupported));
        } else {
            AddField(obs, kSeverity, PresentUint(kSeverity, *err.severity.value()));
        }
        if (err.state.conflict() || !err.state.seen()) {
            AddField(obs, kState, MissingField(kState, ReasonCode::kFieldDecodeUnsupported));
        } else {
            AddField(obs, kState, PresentUint(kState, *err.state.value()));
        }
        if (err.line_unsupported || err.line.conflict() || !err.line.seen()) {
            AddField(obs, kLine, MissingField(kLine, ReasonCode::kFieldDecodeUnsupported));
        } else {
            AddField(obs, kLine, PresentUint(kLine, *err.line.value()));
        }
        return;
    }
    if (protocol_error) {
        const ReasonCode reason =
            inherent_unsupported
                ? ReasonCode::kFieldDecodeUnsupported
                : fault_or(ReasonCode::kFieldDecodeUnsupported);
        for (const auto* name : {kNumber, kMessage, kSeverity, kState, kLine}) {
            AddField(obs, name, MissingField(name, reason));
        }
        AddField(obs, kPhase, PresentString(kPhase, "protocol"));
        return;
    }
    if (fallback_reason.has_value()) {
        ReasonCode reason = *fallback_reason;
        if (reason != ReasonCode::kEncryptedContent) {
            reason = fault_or(reason);
        }
        for (const auto* name : {kNumber, kMessage, kPhase, kSeverity, kState,
                                 kLine}) {
            AddField(obs, name, MissingField(name, reason));
        }
        return;
    }
    for (const auto* name : {kNumber, kMessage, kPhase, kSeverity, kState,
                             kLine}) {
        AddField(obs, name, AbsentField(name));
    }
}

Observation BuildSessionObservation(const Impl& d, uint64_t ts,
                                  const std::vector<ReasonCode>& extra_reasons = {}) {
    Observation obs;
    obs.protocol = xbits::db::Protocol::kMssql;
    obs.record_kind = RecordKind::kSession;
    obs.capture_ts_ns = ts ? ts : 1;
    obs.analyzer_component = "xbits/db/mssql";
    obs.analyzer_version = "0.2.0-tds-shared";

    const auto snap = d.tls.Snapshot();
    const bool full_enc = IsFullEncryption(d);
    const bool login_only = IsLoginOnlyEncryption(d);
    const bool login_hidden = full_enc || login_only;
    const bool session_fault = SessionHasFault(d);

    auto missing = [&](const char* name, ReasonCode fallback) {
        return MissingField(name, IncompleteReasonOr(d, fallback));
    };
    auto encrypted = [&](const char* name) {
        return MissingField(name, ReasonCode::kEncryptedContent);
    };

    if (d.tds_version_known) {
        AddField(obs, "mssql.tds_version", PresentString("mssql.tds_version", d.tds_version));
    } else if (full_enc || login_only) {
        AddField(obs, "mssql.tds_version", encrypted("mssql.tds_version"));
    } else if (d.tds_version_unsupported) {
        AddField(obs, "mssql.tds_version",
                 MissingField("mssql.tds_version",
                              IncompleteReasonOr(d, ReasonCode::kFieldDecodeUnsupported)));
    } else {
        AddField(obs, "mssql.tds_version",
                 missing("mssql.tds_version",
                         d.login7_malformed ? ReasonCode::kMalformedRecord
                                            : ReasonCode::kAnalyzerRecordMissing));
    }

    {
        const auto code = d.prelogin_server_code ? d.prelogin_server_code
                                                 : d.prelogin_client_code;
        const bool unknown = d.prelogin_server_code ? d.prelogin_server_unknown
                                                    : d.prelogin_client_unknown;
        if (code) {
            const auto enc = PreloginEncryptionString(*code);
            if (unknown || !enc) {
                AddField(obs, "mssql.prelogin_encryption",
                         MissingField("mssql.prelogin_encryption",
                                      ReasonCode::kFieldEnumUnknown));
            } else {
                AddField(obs, "mssql.prelogin_encryption",
                         PresentString("mssql.prelogin_encryption", *enc));
            }
        } else if (d.prelogin_malformed) {
            AddField(obs, "mssql.prelogin_encryption",
                     missing("mssql.prelogin_encryption",
                             ReasonCode::kMalformedRecord));
        } else if (d.prelogin_incomplete) {
            AddField(obs, "mssql.prelogin_encryption",
                     missing("mssql.prelogin_encryption",
                             ReasonCode::kReassemblyIncomplete));
        } else if (snap.tls_negotiated && !d.prelogin_seen) {
            AddField(obs, "mssql.prelogin_encryption",
                     encrypted("mssql.prelogin_encryption"));
        } else {
            AddField(obs, "mssql.prelogin_encryption",
                     missing("mssql.prelogin_encryption",
                             ReasonCode::kAnalyzerRecordMissing));
        }
    }

    if (login_hidden) {
        AddField(obs, "mssql.auth_mechanism", encrypted("mssql.auth_mechanism"));
    } else if (d.auth_mechanism_known) {
        AddField(obs, "mssql.auth_mechanism",
                 PresentString("mssql.auth_mechanism", d.auth_mechanism));
    } else {
        AddField(obs, "mssql.auth_mechanism",
                 missing("mssql.auth_mechanism",
                         d.login7_malformed ? ReasonCode::kMalformedRecord
                                            : ReasonCode::kAnalyzerRecordMissing));
    }

    if (login_hidden) {
        AddField(obs, "mssql.username", encrypted("mssql.username"));
    } else if (d.username_not_decodable) {
        AddField(obs, "mssql.username",
                 MissingField("mssql.username", ReasonCode::kFieldDecodeUnsupported));
    } else if (d.username_seen) {
        AddField(obs, "mssql.username", PresentString("mssql.username", d.username));
    } else if (d.auth_mechanism_known && d.auth_mechanism == "sql") {
        AddField(obs, "mssql.username", AbsentField("mssql.username"));
    } else {
        AddField(obs, "mssql.username",
                 missing("mssql.username",
                         d.login7_malformed ? ReasonCode::kMalformedRecord
                                            : ReasonCode::kAnalyzerRecordMissing));
    }

    if (full_enc) {
        AddField(obs, "mssql.database", encrypted("mssql.database"));
    } else if (d.database_from_envchange && d.database_seen) {
        AddField(obs, "mssql.database", PresentString("mssql.database", d.database));
    } else if (login_only) {
        AddField(obs, "mssql.database", encrypted("mssql.database"));
    } else if (d.database_from_login7 && d.database_seen) {
        AddField(obs, "mssql.database", PresentString("mssql.database", d.database));
    } else if (d.login_seen && !d.login7_malformed) {
        AddField(obs, "mssql.database", AbsentField("mssql.database"));
    } else {
        AddField(obs, "mssql.database",
                 missing("mssql.database",
                         d.login7_malformed ? ReasonCode::kMalformedRecord
                                            : ReasonCode::kAnalyzerRecordMissing));
    }

    if (login_hidden) {
        AddField(obs, "mssql.client_hostname", encrypted("mssql.client_hostname"));
    } else if (d.hostname_seen) {
        AddField(obs, "mssql.client_hostname",
                 PresentString("mssql.client_hostname", d.hostname));
    } else if (d.login_seen && !d.login7_malformed) {
        AddField(obs, "mssql.client_hostname", AbsentField("mssql.client_hostname"));
    } else {
        AddField(obs, "mssql.client_hostname",
                 missing("mssql.client_hostname",
                         d.login7_malformed ? ReasonCode::kMalformedRecord
                                            : ReasonCode::kAnalyzerRecordMissing));
    }

    if (login_hidden) {
        AddField(obs, "mssql.program_name", encrypted("mssql.program_name"));
    } else if (d.program_name_seen) {
        AddField(obs, "mssql.program_name",
                 PresentString("mssql.program_name", d.program_name));
    } else if (d.login_seen && !d.login7_malformed) {
        AddField(obs, "mssql.program_name", AbsentField("mssql.program_name"));
    } else {
        AddField(obs, "mssql.program_name",
                 missing("mssql.program_name",
                         d.login7_malformed ? ReasonCode::kMalformedRecord
                                            : ReasonCode::kAnalyzerRecordMissing));
    }

    if (full_enc) {
        AddField(obs, "mssql.auth_success", encrypted("mssql.auth_success"));
    } else if (d.auth_success_known) {
        AddField(obs, "mssql.auth_success", PresentBool("mssql.auth_success", d.auth_success));
    } else if (login_only) {
        AddField(obs, "mssql.auth_success", encrypted("mssql.auth_success"));
    } else if (d.login_seen && d.login_response_pending) {
        AddField(obs, "mssql.auth_success",
                 missing("mssql.auth_success", ReasonCode::kReassemblyIncomplete));
    } else if (d.login_seen && d.login_complete && !d.login_error_present &&
               !d.loginack_seen) {
        AddField(obs, "mssql.auth_success",
                 MissingField("mssql.auth_success", ReasonCode::kAnalyzerRecordMissing));
    } else {
        AddField(obs, "mssql.auth_success",
                 missing("mssql.auth_success", ReasonCode::kAnalyzerRecordMissing));
    }

    if (snap.tls_negotiated) {
        AddField(obs, "mssql.tls_negotiated", PresentBool("mssql.tls_negotiated", true));
    } else if (d.tls_entered || snap.looks_like_tls) {
        AddField(obs, "mssql.tls_negotiated",
                 missing("mssql.tls_negotiated", ReasonCode::kReassemblyIncomplete));
    } else if (d.saw_any_tds && d.prelogin_seen && !session_fault) {
        const auto code = d.prelogin_server_code ? d.prelogin_server_code
                                                 : d.prelogin_client_code;
        if (code && (*code == 0x00 || *code == 0x02)) {
            AddField(obs, "mssql.tls_negotiated",
                     PresentBool("mssql.tls_negotiated", false));
        } else {
            AddField(obs, "mssql.tls_negotiated",
                     MissingField("mssql.tls_negotiated",
                                  ReasonCode::kReassemblyIncomplete));
        }
    } else if (d.saw_any_tds && !d.tls_entered && !session_fault) {
        AddField(obs, "mssql.tls_negotiated",
                 PresentBool("mssql.tls_negotiated", false));
    } else {
        AddField(obs, "mssql.tls_negotiated",
                 missing("mssql.tls_negotiated",
                         session_fault ? ReasonCode::kFieldDecodeUnsupported
                                       : ReasonCode::kAnalyzerRecordMissing));
    }

    if (full_enc) {
        AddField(obs, "mssql.session_encryption",
                 PresentString("mssql.session_encryption", "full"));
    } else if (login_only) {
        AddField(obs, "mssql.session_encryption",
                 PresentString("mssql.session_encryption", "login_only"));
    } else if ((d.tls_entered || snap.looks_like_tls) && !snap.tls_negotiated) {
        AddField(obs, "mssql.session_encryption",
                 missing("mssql.session_encryption",
                         ReasonCode::kReassemblyIncomplete));
    } else if (d.saw_any_tds && d.prelogin_seen && !session_fault) {
        const auto code = d.prelogin_server_code ? d.prelogin_server_code
                                                 : d.prelogin_client_code;
        if (code && (*code == 0x00 || *code == 0x02)) {
            AddField(obs, "mssql.session_encryption",
                     PresentString("mssql.session_encryption", "none"));
        } else {
            AddField(obs, "mssql.session_encryption",
                     MissingField("mssql.session_encryption",
                                  ReasonCode::kReassemblyIncomplete));
        }
    } else if (d.saw_any_tds && !d.tls_entered && !session_fault) {
        AddField(obs, "mssql.session_encryption",
                 PresentString("mssql.session_encryption", "none"));
    } else {
        AddField(obs, "mssql.session_encryption",
                 missing("mssql.session_encryption",
                         session_fault ? ReasonCode::kFieldDecodeUnsupported
                                       : ReasonCode::kAnalyzerRecordMissing));
    }

    {
        bool any_error = d.login_error_present || d.auth_error.present;
        for (const auto& st : d.statements) {
            if (st.statement_error.present) any_error = true;
            for (const auto& rs : st.resultsets) {
                if (rs.error.present) any_error = true;
            }
        }
        if (session_fault) {
            AddField(obs, "mssql.connection_outcome",
                     PresentString("mssql.connection_outcome", "incomplete"));
        } else if (full_enc && snap.encrypted) {
            AddField(obs, "mssql.connection_outcome",
                     PresentString("mssql.connection_outcome", "encrypted"));
        } else if (d.auth_error.present ||
                   (d.auth_success_known && !d.auth_success)) {
            AddField(obs, "mssql.connection_outcome",
                     PresentString("mssql.connection_outcome", "auth_failed"));
        } else if (any_error) {
            AddField(obs, "mssql.connection_outcome",
                     PresentString("mssql.connection_outcome", "error"));
        } else if (d.auth_success_known && d.auth_success) {
            AddField(obs, "mssql.connection_outcome",
                     PresentString("mssql.connection_outcome", "ok"));
        } else if (login_only && d.post_tls_plaintext_seen) {
            bool any_completed = false;
            bool any_incomplete = false;
            for (const auto& st : d.statements) {
                if (st.response_complete) any_completed = true;
                else any_incomplete = true;
            }
            AddField(obs, "mssql.connection_outcome",
                     PresentString("mssql.connection_outcome",
                                   (any_completed && !any_incomplete) ? "ok"
                                                                      : "incomplete"));
        } else {
            AddField(obs, "mssql.connection_outcome",
                     missing("mssql.connection_outcome",
                             ReasonCode::kAnalyzerRecordMissing));
        }
    }

    std::optional<ReasonCode> auth_fallback;
    if (!d.login_complete) {
        if (login_hidden) {
            auth_fallback = ReasonCode::kEncryptedContent;
        } else if (d.login_seen) {
            auth_fallback = ReasonCode::kReassemblyIncomplete;
        } else {
            auth_fallback = ReasonCode::kAnalyzerRecordMissing;
        }
    }
    const bool protocol_error = d.session_protocol_error || d.malformed ||
                                TlsHasMalformedFault(d) ||
                                d.protocol_decode_fault;
    AddErrorFields(obs, d.auth_error, "auth", protocol_error, auth_fallback, d);

    obs.record_reason_codes = GlobalFaultReasons(d);
    if (d.protocol_decode_fault) {
        obs.record_reason_codes.push_back(ReasonCode::kFieldDecodeUnsupported);
    }
    for (const auto reason : extra_reasons) {
        obs.record_reason_codes.push_back(reason);
    }
    const bool encrypted_complete =
        full_enc && snap.encrypted && !HasAnyFault(d) && !d.protocol_decode_fault;
    CompleteObservation(obs, encrypted_complete);
    return obs;
}

Observation BuildStatementObservation(const Impl& d, const StatementState& st) {
    Observation obs;
    obs.protocol = xbits::db::Protocol::kMssql;
    obs.record_kind = RecordKind::kStatement;
    obs.capture_ts_ns = st.capture_ts_ns ? st.capture_ts_ns : 1;
    obs.statement_index = st.index;
    obs.analyzer_component = "xbits/db/mssql";
    obs.analyzer_version = "0.2.0-tds-shared";

    auto stmt_reason = [&](ReasonCode fallback) -> ReasonCode {
        if (st.packet_type_decode_unsupported) {
            return ReasonCode::kFieldDecodeUnsupported;
        }
        return IncompleteReasonOr(d, fallback);
    };
    auto missing = [&](const char* name, ReasonCode fallback) {
        return MissingField(name, stmt_reason(fallback));
    };

    if (st.packet_type_known) {
        const auto pt = PacketTypeString(st.packet_type);
        if (pt) {
            AddField(obs, "mssql.tds_packet_type",
                     PresentString("mssql.tds_packet_type", *pt));
        } else {
            AddField(obs, "mssql.tds_packet_type",
                     missing("mssql.tds_packet_type", ReasonCode::kFieldEnumUnknown));
        }
    } else if (st.packet_type_decode_unsupported) {
        AddField(obs, "mssql.tds_packet_type",
                 MissingField("mssql.tds_packet_type",
                              ReasonCode::kFieldDecodeUnsupported));
    } else {
        AddField(obs, "mssql.tds_packet_type",
                 MissingField("mssql.tds_packet_type",
                              ReasonCode::kFieldEnumUnknown));
    }

    AddField(obs, "mssql.statement_index",
             PresentUint("mssql.statement_index", st.index));

    const bool packet_known = st.packet_type_known;
    const bool sql_predicate_true = packet_known && st.is_sql_batch;
    const bool rpc_predicate_true = packet_known && st.is_rpc;
    const bool predicate_unknown =
        !packet_known && !st.packet_type_decode_unsupported;

    if (st.is_rpc || st.is_tx) {
        AddField(obs, "mssql.sql_template", NotApplicableField("mssql.sql_template"));
        AddField(obs, "mssql.sql_sha256", NotApplicableField("mssql.sql_sha256"));
    } else if (predicate_unknown) {
        const ReasonCode reason = stmt_reason(ReasonCode::kFieldDecodeUnsupported);
        AddField(obs, "mssql.sql_template",
                 MissingField("mssql.sql_template", reason));
        AddField(obs, "mssql.sql_sha256",
                 MissingField("mssql.sql_sha256", reason));
    } else if (sql_predicate_true) {
        if (st.truncated) {
            const ReasonCode reason = stmt_reason(ReasonCode::kReassemblyIncomplete);
            AddField(obs, "mssql.sql_template",
                     MissingField("mssql.sql_template", reason));
            AddField(obs, "mssql.sql_sha256",
                     MissingField("mssql.sql_sha256", reason));
        } else if (st.sql_state == SqlTextState::Present) {
            AddField(obs, "mssql.sql_template",
                     PresentString("mssql.sql_template", st.sql_template));
            AddField(obs, "mssql.sql_sha256",
                     PresentString("mssql.sql_sha256", st.sql_sha256));
        } else if (st.sql_state == SqlTextState::Malformed) {
            const ReasonCode reason =
                IncompleteReasonOr(d, ReasonCode::kMalformedRecord);
            AddField(obs, "mssql.sql_template",
                     MissingField("mssql.sql_template", reason));
            AddField(obs, "mssql.sql_sha256",
                     MissingField("mssql.sql_sha256", reason));
        } else if (st.sql_state == SqlTextState::Unsupported) {
            const ReasonCode reason = stmt_reason(ReasonCode::kFieldDecodeUnsupported);
            AddField(obs, "mssql.sql_template",
                     MissingField("mssql.sql_template", reason));
            AddField(obs, "mssql.sql_sha256",
                     MissingField("mssql.sql_sha256", reason));
        } else if (st.sql_state == SqlTextState::Incomplete) {
            const ReasonCode reason =
                IncompleteReasonOr(d, ReasonCode::kReassemblyIncomplete);
            AddField(obs, "mssql.sql_template",
                     MissingField("mssql.sql_template", reason));
            AddField(obs, "mssql.sql_sha256",
                     MissingField("mssql.sql_sha256", reason));
        } else {
            AddField(obs, "mssql.sql_template",
                     NotApplicableField("mssql.sql_template"));
            AddField(obs, "mssql.sql_sha256", NotApplicableField("mssql.sql_sha256"));
        }
    } else if (st.packet_type_decode_unsupported) {
        const ReasonCode reason = ReasonCode::kFieldDecodeUnsupported;
        AddField(obs, "mssql.sql_template",
                 MissingField("mssql.sql_template", reason));
        AddField(obs, "mssql.sql_sha256",
                 MissingField("mssql.sql_sha256", reason));
    } else {
        const ReasonCode reason = stmt_reason(ReasonCode::kFieldDecodeUnsupported);
        AddField(obs, "mssql.sql_template",
                 MissingField("mssql.sql_template", reason));
        AddField(obs, "mssql.sql_sha256",
                 MissingField("mssql.sql_sha256", reason));
    }

    AddField(obs, "mssql.raw_sql_ref", NotApplicableField("mssql.raw_sql_ref"));

    if (st.is_rpc || st.is_tx) {
        AddField(obs, "mssql.sql_class", NotApplicableField("mssql.sql_class"));
    } else if (predicate_unknown) {
        AddField(obs, "mssql.sql_class",
                 MissingField("mssql.sql_class",
                              stmt_reason(ReasonCode::kFieldDecodeUnsupported)));
    } else if (st.packet_type_decode_unsupported) {
        AddField(obs, "mssql.sql_class",
                 MissingField("mssql.sql_class", ReasonCode::kFieldDecodeUnsupported));
    } else if (st.truncated) {
        AddField(obs, "mssql.sql_class",
                 MissingField("mssql.sql_class",
                              stmt_reason(ReasonCode::kReassemblyIncomplete)));
    } else if (st.sql_state == SqlTextState::Malformed) {
        AddField(obs, "mssql.sql_class",
                 MissingField("mssql.sql_class",
                              IncompleteReasonOr(d, ReasonCode::kMalformedRecord)));
    } else if (st.sql_state == SqlTextState::Unsupported) {
        AddField(obs, "mssql.sql_class",
                 MissingField("mssql.sql_class",
                              stmt_reason(ReasonCode::kFieldDecodeUnsupported)));
    } else if (st.sql_state == SqlTextState::Present) {
        AddField(obs, "mssql.sql_class",
                 MissingField("mssql.sql_class", ReasonCode::kFieldDecodeUnsupported));
    } else {
        AddField(obs, "mssql.sql_class", NotApplicableField("mssql.sql_class"));
    }

    auto set_rpc_missing = [&](ReasonCode reason) {
        AddField(obs, "mssql.rpc_proc_name",
                 MissingField("mssql.rpc_proc_name", reason));
        AddField(obs, "mssql.rpc_proc_name_sha256",
                 MissingField("mssql.rpc_proc_name_sha256", reason));
    };
    if (st.is_sql_batch || st.is_tx) {
        AddField(obs, "mssql.rpc_proc_name",
                 NotApplicableField("mssql.rpc_proc_name"));
        AddField(obs, "mssql.rpc_proc_name_sha256",
                 NotApplicableField("mssql.rpc_proc_name_sha256"));
    } else if (st.packet_type_decode_unsupported) {
        set_rpc_missing(ReasonCode::kFieldDecodeUnsupported);
    } else if (predicate_unknown) {
        set_rpc_missing(stmt_reason(ReasonCode::kFieldDecodeUnsupported));
    } else if (rpc_predicate_true || st.is_rpc) {
        if (st.truncated) {
            set_rpc_missing(stmt_reason(ReasonCode::kReassemblyIncomplete));
        } else if (st.rpc_state == SqlTextState::Present) {
            AddField(obs, "mssql.rpc_proc_name",
                     PresentString("mssql.rpc_proc_name", st.rpc_proc_name));
            AddField(obs, "mssql.rpc_proc_name_sha256",
                     PresentString("mssql.rpc_proc_name_sha256",
                                   st.rpc_proc_name_sha256));
        } else if (st.rpc_state == SqlTextState::Malformed) {
            set_rpc_missing(IncompleteReasonOr(d, ReasonCode::kMalformedRecord));
        } else if (st.rpc_state == SqlTextState::Unsupported) {
            set_rpc_missing(stmt_reason(ReasonCode::kFieldDecodeUnsupported));
        } else if (st.rpc_state == SqlTextState::Incomplete) {
            set_rpc_missing(IncompleteReasonOr(d, ReasonCode::kReassemblyIncomplete));
        } else {
            AddField(obs, "mssql.rpc_proc_name",
                     NotApplicableField("mssql.rpc_proc_name"));
            AddField(obs, "mssql.rpc_proc_name_sha256",
                     NotApplicableField("mssql.rpc_proc_name_sha256"));
        }
    } else {
        set_rpc_missing(stmt_reason(ReasonCode::kFieldDecodeUnsupported));
    }

    if (st.tx_not_applicable) {
        AddField(obs, "mssql.tx_request_type",
                 NotApplicableField("mssql.tx_request_type"));
    } else if (st.tx_present) {
        AddField(obs, "mssql.tx_request_type",
                 PresentString("mssql.tx_request_type", st.tx_type));
    } else {
        AddField(obs, "mssql.tx_request_type",
                 MissingField("mssql.tx_request_type",
                              stmt_reason(ReasonCode::kFieldDecodeUnsupported)));
    }

    if (st.resultsets.empty()) {
        std::optional<ReasonCode> err_fallback;
        if (!(st.response_complete && !st.malformed && !st.protocol_error &&
              !st.response_decode_unsupported)) {
            err_fallback = st.malformed
                               ? ReasonCode::kMalformedRecord
                               : IncompleteReasonOr(d, ReasonCode::kReassemblyIncomplete);
        }
        AddErrorFields(obs, st.statement_error, "statement", st.protocol_error,
                       err_fallback, d, st.packet_type_decode_unsupported);
    } else {
        if (st.statement_error.present || st.protocol_error ||
            st.response_decode_unsupported) {
            std::optional<ReasonCode> err_fallback;
            if (!(st.response_complete && !st.malformed && !st.protocol_error &&
                  !st.response_decode_unsupported)) {
                err_fallback =
                    st.malformed
                        ? ReasonCode::kMalformedRecord
                        : IncompleteReasonOr(d, ReasonCode::kReassemblyIncomplete);
            }
            AddErrorFields(obs, st.statement_error, "statement", st.protocol_error,
                           err_fallback, d, st.packet_type_decode_unsupported);
        }
    }

    obs.record_reason_codes = GlobalFaultReasons(d);
    if (d.protocol_decode_fault || st.packet_type_decode_unsupported ||
        st.response_decode_unsupported) {
        obs.record_reason_codes.push_back(ReasonCode::kFieldDecodeUnsupported);
    }
    CompleteObservation(obs, false);
    return obs;
}

Observation BuildResultSetObservation(const Impl& d, const StatementState& st,
                                      const ResultSetState& rs) {
    Observation obs;
    obs.protocol = xbits::db::Protocol::kMssql;
    obs.record_kind = RecordKind::kResultSet;
    obs.capture_ts_ns = rs.capture_ts_ns ? rs.capture_ts_ns : st.capture_ts_ns;
    obs.statement_index = st.index;
    obs.resultset_index = rs.resultset_index;
    obs.analyzer_component = "xbits/db/mssql";
    obs.analyzer_version = "0.2.0-tds-shared";

    AddField(obs, "mssql.statement_index",
             PresentUint("mssql.statement_index", st.index));
    AddField(obs, "mssql.resultset_index",
             PresentUint("mssql.resultset_index", rs.resultset_index));

    const bool decode_unsupported =
        rs.decode_unsupported || st.response_decode_unsupported;
    const bool incomplete = rs.truncated || st.truncated ||
                            st.response_truncated || d.object_truncated ||
                            d.truncated || d.capture_loss || HasAnyFault(d);

    if (rs.has_metadata) {
        AddField(obs, "mssql.result_column_count",
                 PresentUint("mssql.result_column_count", rs.column_count));
    } else if (decode_unsupported) {
        AddField(obs, "mssql.result_column_count",
                 MissingField("mssql.result_column_count",
                              IncompleteReasonOr(d, ReasonCode::kFieldDecodeUnsupported)));
    } else if (incomplete) {
        AddField(obs, "mssql.result_column_count",
                 MissingField("mssql.result_column_count",
                              IncompleteReasonOr(d, ReasonCode::kReassemblyIncomplete)));
    } else {
        AddField(obs, "mssql.result_column_count",
                 MissingField("mssql.result_column_count",
                              ReasonCode::kFieldDecodeUnsupported));
    }

    if (rs.has_done) {
        AddField(obs, "mssql.done_rowcount",
                 PresentUint("mssql.done_rowcount", rs.done_rowcount));
        AddField(obs, "mssql.done_status_flags",
                 PresentUint("mssql.done_status_flags", rs.done_status_flags));
    } else if (decode_unsupported) {
        const ReasonCode reason =
            IncompleteReasonOr(d, ReasonCode::kFieldDecodeUnsupported);
        AddField(obs, "mssql.done_rowcount",
                 MissingField("mssql.done_rowcount", reason));
        AddField(obs, "mssql.done_status_flags",
                 MissingField("mssql.done_status_flags", reason));
    } else {
        const ReasonCode reason =
            IncompleteReasonOr(d, ReasonCode::kReassemblyIncomplete);
        AddField(obs, "mssql.done_rowcount",
                 MissingField("mssql.done_rowcount", reason));
        AddField(obs, "mssql.done_status_flags",
                 MissingField("mssql.done_status_flags", reason));
    }

    std::optional<ReasonCode> err_fallback;
    if (!((rs.has_done || st.response_complete) && !decode_unsupported &&
          !rs.malformed && !st.malformed && !rs.protocol_error &&
          !st.protocol_error)) {
        err_fallback = IncompleteReasonOr(d, ReasonCode::kReassemblyIncomplete);
    }
    AddErrorFields(obs, rs.error, "statement",
                   rs.protocol_error || st.protocol_error, err_fallback, d,
                   st.packet_type_decode_unsupported);

    obs.record_reason_codes = GlobalFaultReasons(d);
    if (d.protocol_decode_fault || st.packet_type_decode_unsupported ||
        rs.decode_unsupported || st.response_decode_unsupported) {
        obs.record_reason_codes.push_back(ReasonCode::kFieldDecodeUnsupported);
    }
    CompleteObservation(obs, false);
    return obs;
}

void CollectObservedReasons(Impl& d, const Observation& obs) {
    for (const auto& cell : obs.fields) {
        if (cell.state == FieldState::kNotObserved &&
            cell.reason_code.has_value() &&
            *cell.reason_code != ReasonCode::kFieldDecodeUnsupported &&
            *cell.reason_code != ReasonCode::kEncryptedContent) {
            d.child_extra_reasons.push_back(*cell.reason_code);
        }
    }
}

void EmitStatementAndResults(Impl& d, StatementState& st) {
    if (st.emitted) return;
    st.emitted = true;
    d.emitted_statements.push_back(BuildStatementObservation(d, st));
    CollectObservedReasons(d, d.emitted_statements.back());
    for (const auto& rs : st.resultsets) {
        d.emitted_statements.push_back(BuildResultSetObservation(d, st, rs));
        CollectObservedReasons(d, d.emitted_statements.back());
    }
}

void DrainingStatements(Impl& d) {
    for (auto& st : d.statements) {
        if (!st.emitted && st.response_complete) EmitStatementAndResults(d, st);
    }
}

bool LooksLikeTdsHeader(const uint8_t* data, size_t len) {
    if (data == nullptr || len == 0) return false;
    const uint8_t t = data[0];
    const bool known = (t == kTdsSqlBatch || t == kTdsPreTds7Login || t == kTdsRpc ||
                        t == kTdsResponse || t == kTdsAttention || t == kTdsBulkLoad ||
                        t == kTdsTransactionManager || t == kTdsFederatedAuthOrRpcBatch ||
                        t == kTdsLogin7 || t == kTdsSspi || t == kTdsPrelogin);
    if (!known) return false;
    if (len >= 8) {
        const uint16_t plen = ReadBe16(data + 2);
        return plen >= 8;
    }
    return true;
}

void ProcessDirection(Impl& d, int dir_idx, uint64_t ts) {
    auto& buf = d.rx[dir_idx];
    size_t offset = 0;
    bool progressed = true;
    const auto direction = dir_idx == 0
                               ? xbits::db::Direction::kClientToServer
                               : xbits::db::Direction::kServerToClient;
    while (progressed && offset < buf.size()) {
        progressed = false;
        const uint8_t* data = buf.data() + offset;
        const size_t avail = buf.size() - offset;

        if (d.raw_tls_active[dir_idx]) {
            const auto snap = d.tls.Snapshot();
            const bool login_only_possible =
                IsLoginOnlyEncryption(d) && snap.tls_negotiated;
            if (LooksLikeTdsHeader(data, avail) &&
                (login_only_possible || data[0] == kTdsPrelogin)) {
                d.raw_tls_active[dir_idx] = false;
                if (login_only_possible) d.post_tls_plaintext_seen = true;
                progressed = true;
                continue;
            }
            if (avail < 5) break;
            const uint8_t rtype = data[0];
            const uint16_t rlen = ReadBe16(data + 3);
            const size_t need = 5 + static_cast<size_t>(rlen);
            if (rlen == 0) {
                d.packet_count++;
                d.tls.Feed(direction,
                           std::span<const std::uint8_t>(data, 5), ts);
                offset += 5;
                progressed = true;
                continue;
            }
            if (avail < need) break;
            if (rtype >= 0x14 && rtype <= 0x17) {
                d.packet_count++;
            }
            d.tls.Feed(direction,
                       std::span<const std::uint8_t>(data, need), ts);
            offset += need;
            progressed = true;
            continue;
        }

        const auto snap = d.tls.Snapshot();
        bool looks_tls = LooksLikeTlsRecordPrefix(data, avail);
        if (!looks_tls && snap.tls_negotiated && avail >= 1 &&
            data[0] >= 0x14 && data[0] <= 0x1F) {
            looks_tls = true;
        }
        if (looks_tls) {
            d.raw_tls_active[dir_idx] = true;
            d.tls_entered = true;
            progressed = true;
            continue;
        }

        if (avail < 8) break;
        const uint8_t* h = data;
        const uint8_t type = h[0];
        const uint8_t status = h[1];
        const uint16_t length = ReadBe16(h + 2);
        if (length < 8 || length > kMaxTdsPacketLength) {
            d.malformed = true;
            d.session_protocol_error = true;
            offset = buf.size();
            break;
        }
        if (avail < length) break;
        d.packet_count++;
        const uint8_t* payload_ptr = h + 8;
        const size_t payload_len = length - 8;
        offset += length;

        auto& pend = d.pending[dir_idx];
        if (!pend.active) {
            pend.type = type;
            pend.payload.assign(payload_ptr, payload_ptr + payload_len);
            pend.active = true;
        } else {
            if (pend.type != type) {
                d.malformed = true;
                d.session_protocol_error = true;
                pend = PendingPacket{};
                continue;
            }
            if (pend.payload.size() + payload_len > kMaxTdsMessageBytes) {
                d.malformed = true;
                d.session_protocol_error = true;
                pend = PendingPacket{};
                continue;
            }
            pend.payload.insert(pend.payload.end(), payload_ptr,
                                payload_ptr + payload_len);
        }
        if ((status & 0x01) != 0) {
            const std::vector<uint8_t> msg = std::move(pend.payload);
            const uint8_t msg_type = pend.type;
            pend = PendingPacket{};
            HandleMessage(d, dir_idx, msg_type, msg, ts);
        }
        progressed = true;
    }
    if (offset > 0) buf.erase(buf.begin(), buf.begin() + offset);
}

// ---------------------------------------------------------------------------
// Public Decoder implementation
// ---------------------------------------------------------------------------

}  // namespace
}  // namespace xbits::db::tds

struct xbits::db::tds::Decoder::Impl : xbits::db::tds::Impl {};

namespace xbits::db::tds {

Decoder::Decoder() : impl_(std::make_unique<Impl>()) {}
Decoder::~Decoder() = default;

xbits::db::ObservationBatch Decoder::Feed(xbits::db::Direction direction,
                                          std::span<const std::uint8_t> bytes,
                                          std::uint64_t capture_ts_ns) {
    auto& d = *impl_;
    if (d.finished) return {};
    if (d.session_start_ts_ns == 0) d.session_start_ts_ns = capture_ts_ns;
    d.last_ts_ns = capture_ts_ns;
    const int idx = direction == xbits::db::Direction::kClientToServer ? 0 : 1;
    if (!bytes.empty()) {
        d.rx[idx].insert(d.rx[idx].end(), bytes.begin(), bytes.end());
    }
    ProcessDirection(d, 0, capture_ts_ns);
    ProcessDirection(d, 1, capture_ts_ns);
    DrainingStatements(d);
    std::vector<Observation> raw;
    raw.swap(d.emitted_statements);
    ObservationBatch batch;
    batch.observations = std::move(raw);
    return batch;
}

void Decoder::NotifyCaptureLoss(std::uint64_t capture_ts_ns) {
    auto& d = *impl_;
    if (d.finished) return;
    if (d.session_start_ts_ns == 0) d.session_start_ts_ns = capture_ts_ns;
    d.last_ts_ns = capture_ts_ns;
    if (d.capture_loss_ts_ns == 0) {
        d.capture_loss_ts_ns = capture_ts_ns;
    }
    if (!d.capture_loss) {
        d.capture_loss = true;
        d.tls.NotifyCaptureLoss(capture_ts_ns);
    }
}

void Decoder::NotifyMalformed(std::uint64_t capture_ts_ns) {
    auto& d = *impl_;
    if (d.finished) return;
    if (d.session_start_ts_ns == 0) d.session_start_ts_ns = capture_ts_ns;
    d.last_ts_ns = capture_ts_ns;
    if (d.malformed_ts_ns == 0) {
        d.malformed_ts_ns = capture_ts_ns;
    }
    if (!d.malformed || d.malformed_ts_ns == capture_ts_ns) {
        d.malformed = true;
        d.session_protocol_error = true;
        d.tls.NotifyMalformed(capture_ts_ns);
    }
}

namespace {

void EmitTruncatedRequest(Impl& d, uint8_t type, uint64_t ts) {
    if (!(type == kTdsSqlBatch || type == kTdsRpc ||
          type == kTdsTransactionManager || type == kTdsFederatedAuthOrRpcBatch)) {
        return;
    }
    StatementState st;
    st.index = ++d.next_statement_index;
    st.capture_ts_ns = ts;
    st.packet_type = type;
    st.packet_type_known = PacketTypeString(type).has_value();
    st.truncated = true;
    st.is_sql_batch = (type == kTdsSqlBatch);
    st.is_rpc = (type == kTdsRpc);
    st.is_tx = (type == kTdsTransactionManager);
    if (type == kTdsFederatedAuthOrRpcBatch) {
        st.packet_type_known = false;
        st.packet_type_decode_unsupported = true;
        st.sql_state = SqlTextState::Unsupported;
        st.rpc_state = SqlTextState::Unsupported;
        st.tx_not_applicable = false;
        st.response_decode_unsupported = true;
        st.protocol_error = true;
        d.protocol_decode_fault = true;
        d.session_protocol_error = true;
    } else if (st.is_sql_batch) {
        st.sql_state = SqlTextState::Incomplete;
        st.rpc_state = SqlTextState::NotApplicable;
    } else if (st.is_rpc) {
        st.sql_state = SqlTextState::NotApplicable;
        st.rpc_state = SqlTextState::Incomplete;
    } else {
        st.sql_state = SqlTextState::NotApplicable;
        st.rpc_state = SqlTextState::NotApplicable;
        st.tx_not_applicable = false;
    }
    d.statements.push_back(std::move(st));
}

}  // namespace

xbits::db::ObservationBatch Decoder::Finish(std::uint64_t capture_ts_ns) {
    auto& d = *impl_;
    if (d.finished) return {};
    d.finished = true;
    if (d.session_start_ts_ns == 0) d.session_start_ts_ns = capture_ts_ns;
    d.last_ts_ns = capture_ts_ns;

    for (int dir = 0; dir < 2; ++dir) {
        const auto direction = dir == 0
                                   ? xbits::db::Direction::kClientToServer
                                   : xbits::db::Direction::kServerToClient;
        if (d.pending[dir].active) {
            d.truncated = true;
            if (dir == 0) {
                EmitTruncatedRequest(d, d.pending[dir].type, capture_ts_ns);
            }
            d.pending[dir] = PendingPacket{};
        }
        if (!d.rx[dir].empty()) {
            if (d.raw_tls_active[dir]) {
                d.tls_entered = true;
                d.truncated = true;
                d.tls.Feed(direction, d.rx[dir], capture_ts_ns);
            } else {
                d.truncated = true;
                const auto& buf = d.rx[dir];
                if (dir == 0 && !buf.empty()) {
                    EmitTruncatedRequest(d, buf[0], capture_ts_ns);
                }
            }
            d.rx[dir].clear();
        }
    }

    {
        const auto snap = d.tls.Snapshot();
        const bool already_malformed =
            std::find(snap.faults.begin(), snap.faults.end(),
                      xbits::db::TlsFault::kMalformed) != snap.faults.end();
        if (!already_malformed) d.tls.Finish(capture_ts_ns);
    }

    for (auto& st : d.statements) {
        const bool waiting_response = !st.response_complete && !st.truncated;
        if (waiting_response) st.response_truncated = true;
        if (st.response_truncated) d.truncated = true;
        if (!st.emitted) EmitStatementAndResults(d, st);
    }

    Observation session =
        BuildSessionObservation(d, capture_ts_ns, d.child_extra_reasons);

    ObservationBatch batch;
    batch.observations = std::move(d.emitted_statements);
    batch.observations.push_back(std::move(session));
    return batch;
}

std::unique_ptr<xbits::db::Decoder> CreateTdsDecoder() {
    return std::make_unique<Decoder>();
}

bool RegisterTdsDecoder() {
    return xbits::db::DecoderRegistry::Instance().Register(
        xbits::db::Protocol::kMssql,
        std::string(xbits::db::AnalyzerComponent(xbits::db::Protocol::kMssql)),
        [] { return std::unique_ptr<xbits::db::Decoder>(std::make_unique<Decoder>()); });
}

namespace {
const bool kTdsDecoderRegistered = RegisterTdsDecoder();
}  // namespace

}  // namespace xbits::db::tds
