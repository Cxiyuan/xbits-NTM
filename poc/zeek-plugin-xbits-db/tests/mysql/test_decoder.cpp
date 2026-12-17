// Parser unit tests for the MySQL wire decoder.
//
// These frames are constructed MySQL protocol wire packets for decoder unit
// tests, NOT real-engine capture acceptance evidence.
#include <algorithm>
#include <cstdint>
#include <functional>
#include <iostream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "Decoder.h"
#include "analyzer/registry.h"

#include "common/algorithms.h"
#include "common/session.h"
#include "common/sha256.h"
#include "common/unicode.h"
#include "log/emitter.h"

using xbits::db::Direction;
using xbits::db::FieldState;
using xbits::db::Observation;
using xbits::db::RecordKind;
using xbits::db::mysql::Decoder;

namespace {

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            std::ostringstream oss;                                            \
            oss << __FILE__ << ":" << __LINE__ << ": CHECK failed: " #cond;     \
            throw std::runtime_error(oss.str());                               \
        }                                                                      \
    } while (0)

std::string le16(std::uint16_t v) {
    std::string s;
    s.push_back(static_cast<char>(v & 0xff));
    s.push_back(static_cast<char>((v >> 8) & 0xff));
    return s;
}

std::string le32(std::uint32_t v) {
    std::string s;
    s.push_back(static_cast<char>(v & 0xff));
    s.push_back(static_cast<char>((v >> 8) & 0xff));
    s.push_back(static_cast<char>((v >> 16) & 0xff));
    s.push_back(static_cast<char>((v >> 24) & 0xff));
    return s;
}

std::string cstr(const std::string& s) { return s + std::string(1, '\0'); }

std::string lenenc_str(const std::string& s) {
    CHECK(s.size() < 0x80);
    std::string out;
    out.push_back(static_cast<char>(s.size()));
    out += s;
    return out;
}

std::string packet(const std::string& payload, std::uint8_t seq = 0) {
    std::string out;
    const std::size_t n = payload.size();
    out.push_back(static_cast<char>(n & 0xff));
    out.push_back(static_cast<char>((n >> 8) & 0xff));
    out.push_back(static_cast<char>((n >> 16) & 0xff));
    out.push_back(static_cast<char>(seq));
    out += payload;
    return out;
}

std::string tls_record(std::uint8_t type, const std::string& payload,
                       std::uint8_t minor = 0x03) {
    std::string b;
    b.push_back(static_cast<char>(type));
    b.push_back(static_cast<char>(0x03));
    b.push_back(static_cast<char>(minor));
    const std::size_t n = payload.size();
    b.push_back(static_cast<char>((n >> 8) & 0xff));
    b.push_back(static_cast<char>(n & 0xff));
    b += payload;
    return b;
}

std::string tls_handshake(std::uint8_t type, const std::string& body) {
    std::string b;
    b.push_back(static_cast<char>(type));
    const std::size_t n = body.size();
    b.push_back(static_cast<char>((n >> 16) & 0xff));
    b.push_back(static_cast<char>((n >> 8) & 0xff));
    b.push_back(static_cast<char>(n & 0xff));
    b += body;
    return b;
}

constexpr std::uint32_t kCaps =
    0x00000200u | // CLIENT_PROTOCOL_41
    0x00002000u | // CLIENT_TRANSACTIONS
    0x00008000u | // CLIENT_SECURE_CONNECTION
    0x00080000u | // CLIENT_PLUGIN_AUTH
    0x00000008u;  // CLIENT_CONNECT_WITH_DB

std::string greeting(const std::string& version, std::uint32_t conn_id,
                     std::uint32_t caps,
                     const std::string& plugin = "caching_sha2_password",
                     std::uint8_t charset = 0x21) {
    std::string payload;
    payload.push_back(0x0a);
    payload += cstr(version);
    payload += le32(conn_id);
    payload += std::string(8, '\x31'); // auth-plugin-data-part-1 (discard)
    payload.push_back('\0');
    payload += le16(static_cast<std::uint16_t>(caps & 0xffffu));
    payload.push_back(static_cast<char>(charset));
    payload += le16(0x0002); // status
    payload += le16(static_cast<std::uint16_t>((caps >> 16) & 0xffffu));
    payload.push_back(21); // auth plugin data len
    payload += std::string(10, '\0');
    payload += std::string(13, '\x32'); // auth-plugin-data-part-2 (discard)
    payload += cstr(plugin);
    return packet(payload, 0);
}

std::string handshake_response(const std::string& user,
                               const std::string& schema,
                               const std::string& plugin,
                               const std::string& auth_sentinel,
                               std::uint32_t caps = kCaps,
                               std::uint8_t charset = 0x21) {
    std::string payload;
    payload += le32(caps);
    payload += le32(0x01000000u); // max packet
    payload.push_back(static_cast<char>(charset));
    payload += std::string(23, '\0');
    payload += cstr(user);
    payload.push_back(static_cast<char>(auth_sentinel.size()));
    payload += auth_sentinel;
    if ((caps & 0x00000008u) != 0) {
        payload += cstr(schema);
    }
    if ((caps & 0x00080000u) != 0) {
        payload += cstr(plugin);
    }
    return packet(payload, 1);
}

std::string ssl_request_packet() {
    std::string payload;
    payload += le32(0x00000800u | 0x00000200u); // CLIENT_SSL | PROTOCOL_41
    payload += le32(0x01000000u);
    payload.push_back(0x21);
    payload += std::string(23, '\0');
    CHECK(payload.size() == 32);
    return packet(payload, 1);
}

std::string ok_packet(std::uint64_t affected_rows, std::uint16_t status = 0x0002,
                      std::uint8_t seq = 2) {
    std::string payload;
    payload.push_back(0x00);
    payload.push_back(static_cast<char>(affected_rows));
    payload.push_back(0x00);
    payload += le16(status);
    payload += le16(0x0000);
    return packet(payload, seq);
}

std::string err_packet(std::uint16_t errno_value, const std::string& sqlstate,
                       const std::string& message, std::uint8_t seq = 2) {
    std::string payload;
    payload.push_back(static_cast<char>(0xff));
    payload += le16(errno_value);
    payload.push_back('#');
    payload += sqlstate;
    payload += message;
    return packet(payload, seq);
}

std::string eof_packet(std::uint16_t status, std::uint8_t seq = 0) {
    std::string payload;
    payload.push_back(static_cast<char>(0xfe));
    payload += le16(0);
    payload += le16(status);
    return packet(payload, seq);
}

std::string column_def(const std::string& name, std::uint8_t seq = 0) {
    std::string payload;
    payload += lenenc_str("def");
    payload += lenenc_str("appdb");
    payload += lenenc_str("users");
    payload += lenenc_str("users");
    payload += lenenc_str(name);
    payload += lenenc_str(name);
    payload.push_back(0x0c);
    payload += le16(33);
    payload += le32(11);
    payload.push_back(0x03);
    payload += le16(0);
    payload.push_back(0x00);
    payload += std::string(2, '\0');
    return packet(payload, seq);
}

std::string resultset(std::uint16_t status,
                      const std::vector<std::string>& rows,
                      std::uint8_t seq_base = 1) {
    std::string out;
    out += packet(std::string(1, '\x01'), seq_base); // column count 1
    out += column_def("id", seq_base + 1);
    out += eof_packet(status, seq_base + 2);
    std::uint8_t seq = seq_base + 3;
    for (const auto& row : rows) {
        out += packet(lenenc_str(row), seq++);
    }
    out += eof_packet(status, seq);
    return out;
}

std::string command_packet(std::uint8_t cmd, const std::string& args = {},
                           std::uint8_t seq = 0) {
    std::string payload;
    payload.push_back(static_cast<char>(cmd));
    payload += args;
    return packet(payload, seq);
}

struct Harness {
    Decoder decoder;
    std::vector<Observation> observations;
    std::int64_t ts = 2000000000;

    void feed(Direction dir, const std::string& bytes) {
        auto out = decoder.Feed(dir, bytes, ts);
        observations.insert(observations.end(), out.observations.begin(),
                            out.observations.end());
        ts += 1000;
    }
    void finish() {
        auto out = decoder.Finish(ts);
        observations.insert(observations.end(), out.observations.begin(),
                            out.observations.end());
        for (const auto& o : observations) {
            auto issues = xbits::db::ValidateObservation(o);
            if (!issues.empty()) {
                throw std::runtime_error("ValidateObservation failed: " +
                                         issues.front().path + ": " +
                                         issues.front().message);
            }
        }
    }
};

const Observation* find_obs(const std::vector<Observation>& obs,
                            RecordKind kind, std::uint32_t statement_index = 0,
                            std::uint32_t resultset_index = 0) {
    for (const auto& o : obs) {
        if (o.record_kind != kind) {
            continue;
        }
        if (statement_index != 0 && o.statement_index != statement_index) {
            continue;
        }
        if (resultset_index != 0 && o.resultset_index != resultset_index) {
            continue;
        }
        return &o;
    }
    return nullptr;
}

const xbits::db::FieldCell* field(const Observation& o,
                                   const std::string& name) {
    for (const auto& cell : o.fields) {
        if (cell.canonical_name == name) {
            return &cell;
        }
    }
    return nullptr;
}

bool is_reason(const Observation& o, const std::string& name,
               const std::string& code) {
    const auto* f = field(o, name);
    if (f == nullptr || f->state == FieldState::kPresent ||
        !f->reason_code.has_value()) {
        return false;
    }
    return std::string(xbits::db::ToString(*f->reason_code)) == code;
}

bool is_state(const Observation& o, const std::string& name, FieldState state) {
    const auto* f = field(o, name);
    return f != nullptr && f->state == state;
}

bool get_bool(const Observation& o, const std::string& name, bool& out) {
    const auto* f = field(o, name);
    if (f == nullptr || f->state != FieldState::kPresent ||
        !f->value.has_value()) {
        return false;
    }
    const auto* v = std::get_if<bool>(&*f->value);
    if (v == nullptr) {
        return false;
    }
    out = *v;
    return true;
}

bool get_uint(const Observation& o, const std::string& name,
              std::uint64_t& out) {
    const auto* f = field(o, name);
    if (f == nullptr || f->state != FieldState::kPresent ||
        !f->value.has_value()) {
        return false;
    }
    const auto* v = std::get_if<std::uint64_t>(&*f->value);
    if (v == nullptr) {
        return false;
    }
    out = *v;
    return true;
}

bool get_str(const Observation& o, const std::string& name, std::string& out) {
    const auto* f = field(o, name);
    if (f == nullptr || f->state != FieldState::kPresent ||
        !f->value.has_value()) {
        return false;
    }
    const auto* v = std::get_if<std::string>(&*f->value);
    if (v == nullptr) {
        return false;
    }
    out = *v;
    return true;
}

bool all_observation_text_valid(const std::vector<Observation>& obs) {
    for (const auto& o : obs) {
        for (const auto& cell : o.fields) {
            if (cell.state != FieldState::kPresent || !cell.value.has_value()) {
                continue;
            }
            const auto* text = std::get_if<std::string>(&*cell.value);
            if (text != nullptr && !xbits::db::IsValidUtf8(*text)) {
                return false;
            }
        }
    }
    return true;
}

std::string dump_observations(const std::vector<Observation>& obs) {
    std::string out;
    for (const auto& o : obs) {
        out += std::string(xbits::db::ToString(o.protocol)) + "|" +
               o.analyzer_component + "|" + o.analyzer_version + "|" +
               std::string(xbits::db::ToString(o.record_kind)) + "\n";
        for (const auto& cell : o.fields) {
            out += cell.canonical_name + "=";
            if (cell.value.has_value()) {
                if (const auto* b = std::get_if<bool>(&*cell.value)) {
                    out += *b ? "true" : "false";
                } else if (const auto* i =
                               std::get_if<std::int64_t>(&*cell.value)) {
                    out += std::to_string(*i);
                } else if (const auto* u =
                               std::get_if<std::uint64_t>(&*cell.value)) {
                    out += std::to_string(*u);
                } else if (const auto* str =
                               std::get_if<std::string>(&*cell.value)) {
                    out += *str;
                }
            }
            if (cell.reason_code.has_value()) {
                out += std::string("[") +
                       std::string(xbits::db::ToString(*cell.reason_code)) + "]";
            }
            out += "\n";
        }
    }
    return out;
}

void feed_handshake_ok(Harness& h, const std::string& user = "alice",
                       const std::string& db = "appdb") {
    h.feed(Direction::kServerToClient,
           greeting("8.0.36", 42, kCaps, "caching_sha2_password"));
    h.feed(Direction::kClientToServer,
           handshake_response(user, db, "caching_sha2_password",
                              "S3CR3T_MYSQL_AUTH_PASSWORD_AND_HASH"));
    h.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 2));
}

std::string minimal_client_hello_body() {
    std::string b;
    b += std::string("\x03\x03", 2);
    b += std::string(32, 'R');
    b.push_back('\0');
    b += std::string("\x00\x04\xc0\x30\x00\x2f", 6);
    b += std::string("\x01\x00", 2);
    return b;
}

std::string minimal_server_hello_body() {
    std::string b;
    b += std::string("\x03\x03", 2);
    b += std::string(32, 'S');
    b.push_back('\0');
    b += std::string("\xc0\x30", 2);
    b.push_back('\0');
    return b;
}

void feed_mysql_tls_full(Harness& h,
                         const std::string& server_version = "8.0.36") {
    h.feed(Direction::kServerToClient,
           greeting(server_version, 42, kCaps | 0x00000800u,
                    "caching_sha2_password"));
    h.feed(Direction::kClientToServer, ssl_request_packet());
    h.feed(Direction::kClientToServer,
           tls_record(0x16, tls_handshake(1, minimal_client_hello_body()), 0x01));
    h.feed(Direction::kServerToClient,
           tls_record(0x16, tls_handshake(2, minimal_server_hello_body()), 0x03));
    h.feed(Direction::kClientToServer,
           tls_record(0x14, std::string(1, '\x01'), 0x03));
    h.feed(Direction::kClientToServer,
           tls_record(0x16, std::string(40, 'F'), 0x03));
    h.feed(Direction::kServerToClient,
           tls_record(0x14, std::string(1, '\x01'), 0x03));
    h.feed(Direction::kServerToClient,
           tls_record(0x16, std::string(40, 'S'), 0x03));
    h.feed(Direction::kClientToServer,
           tls_record(0x17, "S3CR3T_MYSQL_ENCRYPTED_APP", 0x03));
}

void test_sql_template_golden_vectors_mysql() {
    const auto normalized = xbits::db::NormalizeSqlTemplate(
        "SELECT * FROM users WHERE id = 42 AND name = 'alice' AND flag = x'deadbeef'");
    CHECK(normalized.status == xbits::db::AlgorithmStatus::kOk);
    CHECK(normalized.sql_template ==
          "SELECT * FROM users WHERE id = ? AND name = ? AND flag = ?");
    CHECK(normalized.sha256 ==
          "4441a08254cfa81cb8c9cd38aac02ca3e7d33f2b8348b04c41b832ae861c9895");
    CHECK(xbits::db::NormalizeSqlTemplate("SELECT 'unterminated").status ==
          xbits::db::AlgorithmStatus::kMalformedRecord);
}

void test_mysql_cleartext_positive() {
    Harness h;
    feed_handshake_ok(h);
    h.feed(Direction::kClientToServer,
           command_packet(3, "SELECT * FROM users WHERE phone='+8613800000000'"));
    h.feed(Direction::kServerToClient,
           resultset(0x0002,
                     {std::string("S3CR3T_MYSQL_ROW_VALUE_1"),
                      std::string("S3CR3T_MYSQL_ROW_VALUE_2")}));
    h.feed(Direction::kClientToServer,
           command_packet(3, "UPDATE t SET name='S3CR3T_MYSQL_SQL' WHERE id=7"));
    h.feed(Direction::kServerToClient, ok_packet(1, 0x0002));
    h.finish();

    const auto* s = find_obs(h.observations, RecordKind::kSession);
    CHECK(s != nullptr);
    std::string str;
    bool b = false;
    std::uint64_t u = 0;
    CHECK(get_str(*s, "mysql.server_version", str) && str == "8.0.36");
    CHECK(get_str(*s, "mysql.capability_flags", str) && str == "0x8a208");
    CHECK(get_bool(*s, "mysql.ssl_requested", b) && b == false);
    CHECK(get_bool(*s, "mysql.ssl_negotiated", b) && b == false);
    CHECK(get_str(*s, "mysql.auth_plugin", str) && str == "caching_sha2_password");
    CHECK(get_str(*s, "mysql.username", str) && str == "alice");
    CHECK(get_str(*s, "mysql.schema", str) && str == "appdb");
    CHECK(get_bool(*s, "mysql.auth_success", b) && b == true);
    CHECK(get_str(*s, "mysql.connection_outcome", str) && str == "ok");
    CHECK(get_uint(*s, "mysql.connection_id", u) && u == 42);
    CHECK(get_bool(*s, "mysql.in_transaction", b) && b == false);
    CHECK(is_state(*s, "mysql.errno", FieldState::kAbsent));

    const auto* st1 = find_obs(h.observations, RecordKind::kStatement, 1);
    CHECK(st1 != nullptr);
    CHECK(get_str(*st1, "mysql.command", str) && str == "COM_QUERY");
    CHECK(get_str(*st1, "mysql.sql_template", str) &&
          str == "SELECT * FROM users WHERE phone=?");
    const std::string tmpl = str;
    CHECK(get_str(*st1, "mysql.sql_sha256", str) &&
          str == xbits::db::Sha256Hex(tmpl));
    CHECK(is_reason(*st1, "mysql.sql_class", "R_FIELD_DECODE_UNSUPPORTED"));
    CHECK(field(*st1, "mysql.schema") == nullptr);
    CHECK(is_state(*st1, "mysql.raw_sql_ref", FieldState::kNotApplicable));
    CHECK(is_reason(*st1, "mysql.local_infile_requested",
                    "R_FIELD_STRUCTURALLY_ABSENT"));
    CHECK(is_state(*st1, "mysql.errno", FieldState::kAbsent));
    CHECK(field(*st1, "mysql.in_transaction") == nullptr);

    const auto* rs1 = find_obs(h.observations, RecordKind::kResultSet, 1, 1);
    CHECK(rs1 != nullptr);
    CHECK(get_uint(*rs1, "mysql.returned_rows", u) && u == 2);
    CHECK(get_uint(*rs1, "mysql.result_bytes", u) && u > 0);

    const auto* st2 = find_obs(h.observations, RecordKind::kStatement, 2);
    CHECK(st2 != nullptr);
    CHECK(get_str(*st2, "mysql.sql_template", str) &&
          str == "UPDATE t SET name=? WHERE id=?");
    CHECK(is_reason(*st2, "mysql.sql_class", "R_FIELD_DECODE_UNSUPPORTED"));
    CHECK(field(*st2, "mysql.affected_rows") == nullptr);
    const auto* rs2 = find_obs(h.observations, RecordKind::kResultSet, 2, 1);
    CHECK(rs2 != nullptr);
    CHECK(get_uint(*rs2, "mysql.affected_rows", u) && u == 1);
    CHECK(is_state(*rs2, "mysql.returned_rows", FieldState::kAbsent));
    CHECK(is_state(*rs2, "mysql.result_bytes", FieldState::kAbsent));

    const std::string dump = dump_observations(h.observations);
    for (const char* forbidden :
         {"S3CR3T_MYSQL_AUTH_PASSWORD_AND_HASH", "S3CR3T_MYSQL_ROW_VALUE",
          "S3CR3T_MYSQL_SQL", "+8613800000000"}) {
        CHECK(dump.find(forbidden) == std::string::npos);
    }
}

void test_mysql_no_response_ordering() {
    Harness h;
    feed_handshake_ok(h);

    // COM_QUIT has no server response. It must remain queued behind the
    // preceding query so neither statements nor result-set children overtake
    // an earlier statement index.
    h.feed(Direction::kClientToServer,
           command_packet(3, "SELECT 1") + command_packet(1));
    h.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 1));
    h.finish();

    CHECK(h.observations.size() == 4);
    CHECK(h.observations[0].record_kind == RecordKind::kStatement);
    CHECK(h.observations[0].statement_index == 1);
    std::string str;
    CHECK(get_str(h.observations[0], "mysql.command", str) &&
          str == "COM_QUERY");
    CHECK(get_str(h.observations[0], "mysql.sql_template", str) &&
          str == "SELECT ?");
    CHECK(h.observations[1].record_kind == RecordKind::kResultSet);
    CHECK(h.observations[1].statement_index == 1);
    CHECK(h.observations[1].resultset_index == 1);
    CHECK(h.observations[2].record_kind == RecordKind::kStatement);
    CHECK(h.observations[2].statement_index == 2);
    CHECK(get_str(h.observations[2], "mysql.command", str) &&
          str == "COM_QUIT");
    CHECK(h.observations[3].record_kind == RecordKind::kSession);
    CHECK(get_str(h.observations[3], "mysql.connection_outcome", str) &&
          str == "ok");
    CHECK(find_obs(h.observations, RecordKind::kResultSet, 2, 1) == nullptr);

    // A no-response command also must not steal the second error packet from
    // a deferred multi-error statement.
    Harness errors;
    feed_handshake_ok(errors);
    errors.feed(Direction::kClientToServer,
                command_packet(3, "SELECT * FROM missing") + command_packet(1));
    errors.feed(Direction::kServerToClient,
                err_packet(1146, "42S02", "missing one", 1));
    errors.feed(Direction::kServerToClient,
                err_packet(1147, "42S02", "missing two", 2));
    errors.finish();
    CHECK(errors.observations.size() == 3);
    CHECK(errors.observations[0].record_kind == RecordKind::kStatement);
    CHECK(errors.observations[0].statement_index == 1);
    CHECK(is_reason(errors.observations[0], "mysql.errno",
                    "R_FIELD_DECODE_UNSUPPORTED"));
    CHECK(errors.observations[1].record_kind == RecordKind::kStatement);
    CHECK(errors.observations[1].statement_index == 2);
    CHECK(get_str(errors.observations[1], "mysql.command", str) &&
          str == "COM_QUIT");
    CHECK(errors.observations[2].record_kind == RecordKind::kSession);
}

void test_mysql_multi_statement_and_multi_resultset() {
    Harness h;
    feed_handshake_ok(h);
    h.feed(Direction::kClientToServer,
           command_packet(3, "SELECT 1; SELECT 2"));
    h.feed(Direction::kServerToClient,
           resultset(0x000a, {std::string("S3CR3T_MS1")}, 1));
    h.feed(Direction::kServerToClient,
           resultset(0x0002, {std::string("S3CR3T_MS2_1"),
                              std::string("S3CR3T_MS2_2")},
                     1));
    h.finish();
    const auto* st1 = find_obs(h.observations, RecordKind::kStatement, 1);
    const auto* st2 = find_obs(h.observations, RecordKind::kStatement, 2);
    CHECK(st1 != nullptr && st2 != nullptr);
    std::string str;
    CHECK(get_str(*st1, "mysql.sql_template", str) && str == "SELECT ?");
    CHECK(get_str(*st2, "mysql.sql_template", str) && str == "SELECT ?");
    const auto* rs1 = find_obs(h.observations, RecordKind::kResultSet, 1, 1);
    const auto* rs2 = find_obs(h.observations, RecordKind::kResultSet, 2, 1);
    CHECK(rs1 != nullptr && rs2 != nullptr);
    std::uint64_t u = 0;
    CHECK(get_uint(*rs1, "mysql.returned_rows", u) && u == 1);
    CHECK(get_uint(*rs2, "mysql.returned_rows", u) && u == 2);
    CHECK(dump_observations(h.observations).find("S3CR3T_MS") ==
          std::string::npos);

    // One statement with two result sets (e.g. CALL): result_set child events
    // carry distinct resultset_index values and no aggregation occurs.
    Harness m;
    feed_handshake_ok(m);
    m.feed(Direction::kClientToServer, command_packet(3, "CALL p()"));
    m.feed(Direction::kServerToClient,
           resultset(0x000a, {std::string("S3CR3T_CALL_1")}, 1));
    m.feed(Direction::kServerToClient,
           resultset(0x0002,
                     {std::string("S3CR3T_CALL_2A"),
                      std::string("S3CR3T_CALL_2B")},
                     1));
    m.finish();
    const auto* ms = find_obs(m.observations, RecordKind::kStatement, 1);
    CHECK(ms != nullptr);
    CHECK(field(*ms, "mysql.returned_rows") == nullptr);
    CHECK(field(*ms, "mysql.resultset_index") == nullptr);
    const auto* mrs1 = find_obs(m.observations, RecordKind::kResultSet, 1, 1);
    const auto* mrs2 = find_obs(m.observations, RecordKind::kResultSet, 1, 2);
    CHECK(mrs1 != nullptr && mrs2 != nullptr);
    CHECK(get_uint(*mrs1, "mysql.returned_rows", u) && u == 1);
    CHECK(get_uint(*mrs2, "mysql.returned_rows", u) && u == 2);
    CHECK(dump_observations(m.observations).find("S3CR3T_CALL") ==
          std::string::npos);
}

void test_mysql_prepared_statements() {
    Harness h;
    feed_handshake_ok(h);
    h.feed(Direction::kClientToServer,
           command_packet(22, "SELECT * FROM t WHERE id=?"));
    std::string prep_ok;
    prep_ok.push_back(0x00);
    prep_ok += le32(7); // stmt_id
    prep_ok += le16(1); // num columns
    prep_ok += le16(1); // num params
    prep_ok.push_back(0x00);
    prep_ok += le16(0); // warnings
    h.feed(Direction::kServerToClient, packet(prep_ok, 1));
    const std::string param_def = column_def("?", 2);
    h.feed(Direction::kServerToClient, param_def);
    h.feed(Direction::kServerToClient, eof_packet(0x0002, 3));
    h.feed(Direction::kServerToClient, column_def("id", 4));
    h.feed(Direction::kServerToClient, eof_packet(0x0002, 5));

    // COM_STMT_EXECUTE with binary parameter material sentinel.
    std::string exec_args;
    exec_args += le32(7);
    exec_args.push_back(0x00); // flags
    exec_args += le32(1);      // iteration count
    exec_args += "S3CR3T_MYSQL_BINARY_PARAM";
    h.feed(Direction::kClientToServer, command_packet(23, exec_args));
    h.feed(Direction::kServerToClient,
           resultset(0x0002, {std::string("S3CR3T_STMT_ROW")}, 1));
    // COM_STMT_CLOSE has no server response.
    h.feed(Direction::kClientToServer, command_packet(25, le32(7)));
    h.finish();

    std::string str;
    std::uint64_t u = 0;
    const auto* st1 = find_obs(h.observations, RecordKind::kStatement, 1);
    const auto* st2 = find_obs(h.observations, RecordKind::kStatement, 2);
    const auto* st3 = find_obs(h.observations, RecordKind::kStatement, 3);
    CHECK(st1 != nullptr && st2 != nullptr && st3 != nullptr);
    CHECK(get_str(*st1, "mysql.command", str) && str == "COM_STMT_PREPARE");
    CHECK(get_uint(*st1, "mysql.stmt_id", u) && u == 7);
    CHECK(get_str(*st1, "mysql.sql_template", str) &&
          str == "SELECT * FROM t WHERE id=?");
    CHECK(is_reason(*st1, "mysql.sql_class", "R_FIELD_DECODE_UNSUPPORTED"));
    CHECK(get_str(*st2, "mysql.command", str) && str == "COM_STMT_EXECUTE");
    CHECK(get_uint(*st2, "mysql.stmt_id", u) && u == 7);
    CHECK(get_str(*st2, "mysql.sql_template", str) &&
          str == "SELECT * FROM t WHERE id=?");
    const auto* rs = find_obs(h.observations, RecordKind::kResultSet, 2, 1);
    CHECK(rs != nullptr);
    CHECK(get_uint(*rs, "mysql.returned_rows", u) && u == 1);
    CHECK(get_str(*st3, "mysql.command", str) && str == "COM_STMT_CLOSE");
    CHECK(get_uint(*st3, "mysql.stmt_id", u) && u == 7);
    CHECK(dump_observations(h.observations).find("S3CR3T_MYSQL_BINARY_PARAM") ==
          std::string::npos);
    CHECK(dump_observations(h.observations).find("S3CR3T_STMT_ROW") ==
          std::string::npos);
}

void test_mysql_change_user() {
    Harness h;
    feed_handshake_ok(h, "alice", "appdb");
    h.feed(Direction::kClientToServer,
           command_packet(3, "SELECT COUNT(*) FROM t"));
    h.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 1));
    std::string args;
    args += cstr("bob");
    const std::string change_auth = "S3CR3T_CHANGE_USER_AUTH_";
    args.push_back(static_cast<char>(change_auth.size()));
    args += change_auth;
    args += cstr("newdb");
    args += le16(0x0021);
    args += cstr("mysql_native_password");
    h.feed(Direction::kClientToServer, command_packet(17, args));
    h.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 2));
    h.feed(Direction::kClientToServer, command_packet(3, "SELECT 2"));
    h.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 1));
    h.finish();

    std::string str;
    const auto* s = find_obs(h.observations, RecordKind::kSession);
    CHECK(s != nullptr);
    CHECK(get_str(*s, "mysql.username", str) && str == "bob");
    CHECK(get_str(*s, "mysql.schema", str) && str == "newdb");
    CHECK(get_str(*s, "mysql.auth_plugin", str) &&
          str == "mysql_native_password");
    const auto* st1 = find_obs(h.observations, RecordKind::kStatement, 1);
    const auto* st2 = find_obs(h.observations, RecordKind::kStatement, 2);
    const auto* st3 = find_obs(h.observations, RecordKind::kStatement, 3);
    CHECK(st1 != nullptr && st2 != nullptr && st3 != nullptr);
    CHECK(get_str(*st2, "mysql.command", str) && str == "COM_CHANGE_USER");
    CHECK(get_str(*st3, "mysql.sql_template", str) && str == "SELECT ?");
    CHECK(field(*st2, "mysql.username") == nullptr);
    CHECK(field(*st3, "mysql.schema") == nullptr);
    CHECK(dump_observations(h.observations).find("S3CR3T_CHANGE_USER_AUTH") ==
          std::string::npos);
}

void test_mysql_wire_attrs_auth_switch_and_capture_loss() {
    // HandshakeResponse41 with lenenc auth length, CONNECT_ATTRS length 0x94
    // (>=0x80 direct lenenc), CLIENT_QUERY_ATTRIBUTES, plus auth switch
    // continuation packets that must never be parsed as commands.
    const std::uint32_t caps =
        kCaps | 0x00100000u /* CONNECT_ATTRS */ |
        0x00200000u /* PLUGIN_AUTH_LENENC_CLIENT_DATA */ |
        0x08000000u /* QUERY_ATTRIBUTES */;
    Harness h;
    h.feed(Direction::kServerToClient,
           greeting("8.4.13", 10, caps, "caching_sha2_password"));
    std::string resp;
    resp += le32(caps);
    resp += le32(0x01000000u);
    resp.push_back(0x21);
    resp += std::string(23, '\0');
    resp += cstr("wireuser");
    const std::string auth_material(32, 'S');
    resp.push_back(static_cast<char>(auth_material.size()));
    resp += auth_material;
    resp += cstr("appdb");
    resp += cstr("caching_sha2_password");
    std::string attrs;
    attrs.push_back(static_cast<char>(0x94)); // lenenc direct value 148
    attrs += std::string(148, 'A');
    resp += attrs;
    h.feed(Direction::kClientToServer, packet(resp, 1));
    // AuthSwitchRequest then client continuation (previously misread as COM_*).
    std::string sw;
    sw.push_back(static_cast<char>(0xfe));
    sw += cstr("mysql_native_password");
    sw += std::string(20, 'Q');
    h.feed(Direction::kServerToClient, packet(sw, 2));
    h.feed(Direction::kClientToServer,
           packet("S3CR3T_AUTH_SWITCH_RESPONSE", 3));
    h.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 4));
    // COM_QUERY with CLIENT_QUERY_ATTRIBUTES prefix: cmd, param_count=0,
    // param_set_count=1, then SQL text.
    std::string qpayload;
    qpayload.push_back(static_cast<char>(0x03));
    qpayload.push_back('\0');
    qpayload.push_back('\x01');
    qpayload += "SELECT * FROM t WHERE id=7";
    h.feed(Direction::kClientToServer, packet(qpayload, 0));
    h.feed(Direction::kServerToClient, ok_packet(1, 0x0002, 1));
    h.finish();

    std::string str;
    const auto* s = find_obs(h.observations, RecordKind::kSession);
    CHECK(s != nullptr);
    CHECK(get_str(*s, "mysql.username", str) && str == "wireuser");
    CHECK(get_str(*s, "mysql.schema", str) && str == "appdb");
    CHECK(get_str(*s, "mysql.auth_plugin", str) &&
          str == "mysql_native_password");
    bool b = false;
    CHECK(get_bool(*s, "mysql.auth_success", b) && b == true);
    CHECK(get_str(*s, "mysql.connection_outcome", str) && str == "ok");
    const auto* st = find_obs(h.observations, RecordKind::kStatement, 1);
    CHECK(st != nullptr);
    CHECK(get_str(*st, "mysql.command", str) && str == "COM_QUERY");
    CHECK(get_str(*st, "mysql.sql_template", str) &&
          str == "SELECT * FROM t WHERE id=?");
    const auto* bogus = find_obs(h.observations, RecordKind::kStatement, 2);
    CHECK(bogus == nullptr);

    // Prepared statement with params-only metadata + trailing EOF must finish.
    Harness prep;
    feed_handshake_ok(prep);
    prep.feed(Direction::kClientToServer,
              command_packet(22, "INSERT INTO t(id) VALUES (?)"));
    std::string prep_ok;
    prep_ok.push_back(0x00);
    prep_ok += le32(9);
    prep_ok += le16(0); // columns
    prep_ok += le16(1); // params
    prep_ok += std::string(3, '\0');
    prep.feed(Direction::kServerToClient, packet(prep_ok, 1));
    prep.feed(Direction::kServerToClient, column_def("?", 2));
    prep.feed(Direction::kServerToClient, eof_packet(0x0002, 3));
    prep.feed(Direction::kClientToServer, command_packet(25, le32(9)));
    prep.finish();
    const auto* ps = find_obs(prep.observations, RecordKind::kSession);
    CHECK(ps != nullptr);
    CHECK(get_str(*ps, "mysql.connection_outcome", str) && str == "ok");
    const auto* pst = find_obs(prep.observations, RecordKind::kStatement, 1);
    CHECK(pst != nullptr);
    std::uint64_t u = 0;
    CHECK(get_uint(*pst, "mysql.stmt_id", u) && u == 9);
    CHECK(get_str(*pst, "mysql.sql_template", str) &&
          str == "INSERT INTO t(id) VALUES (?)");
    CHECK(field(*pst, "mysql.username") == nullptr);

    // Capture-loss notification (B7) produces incomplete + R_CAPTURE_LOSS.
    Harness loss;
    feed_handshake_ok(loss);
    loss.decoder.NotifyCaptureLoss(loss.ts);
    loss.finish();
    const auto* ls = find_obs(loss.observations, RecordKind::kSession);
    CHECK(ls != nullptr);
    CHECK(get_str(*ls, "mysql.connection_outcome", str) &&
          str == "incomplete");
    CHECK(get_str(*ls, "mysql.username", str) && str == "alice");
    CHECK(is_reason(*ls, "mysql.error_phase", "R_CAPTURE_LOSS"));
    CHECK(find_obs(loss.observations, RecordKind::kStatement, 1) == nullptr);
    CHECK(std::find(ls->record_reason_codes.begin(),
                    ls->record_reason_codes.end(),
                    xbits::db::ReasonCode::kCaptureLoss) !=
          ls->record_reason_codes.end());
    CHECK(dump_observations(h.observations).find("S3CR3T_AUTH_SWITCH") ==
          std::string::npos);
}

void test_mysql_auth_failure_and_statement_error() {
    Harness af;
    af.feed(Direction::kServerToClient,
            greeting("8.0.36", 42, kCaps, "mysql_native_password"));
    af.feed(Direction::kClientToServer,
            handshake_response("alice", "appdb", "mysql_native_password",
                               "S3CR3T_MYSQL_WRONG_PASSWORD"));
    af.feed(Direction::kServerToClient,
            err_packet(1045, "28000",
                       "Access denied S3CR3T_MYSQL_ERROR_TEXT for user 'alice'",
                       2));
    af.finish();
    const auto* s = find_obs(af.observations, RecordKind::kSession);
    CHECK(s != nullptr);
    std::string str;
    bool b = false;
    std::uint64_t u = 0;
    CHECK(get_bool(*s, "mysql.auth_success", b) && b == false);
    CHECK(get_uint(*s, "mysql.errno", u) && u == 1045);
    CHECK(get_str(*s, "mysql.sqlstate", str) && str == "28000");
    CHECK(get_str(*s, "mysql.error_phase", str) && str == "auth");
    CHECK(get_str(*s, "mysql.connection_outcome", str) && str == "auth_failed");
    CHECK(is_state(*s, "mysql.username", FieldState::kPresent));
    const std::string dump = dump_observations(af.observations);
    CHECK(dump.find("S3CR3T_MYSQL_WRONG_PASSWORD") == std::string::npos);
    CHECK(dump.find("S3CR3T_MYSQL_ERROR_TEXT") == std::string::npos);

    Harness se;
    feed_handshake_ok(se);
    se.feed(Direction::kClientToServer, command_packet(3, "SELECT * FROM missing"));
    se.feed(Direction::kServerToClient,
            err_packet(1146, "42S02", "Table S3CR3T_TABLE missing", 1));
    se.finish();
    const auto* st = find_obs(se.observations, RecordKind::kStatement, 1);
    CHECK(st != nullptr);
    CHECK(get_uint(*st, "mysql.errno", u) && u == 1146);
    CHECK(get_str(*st, "mysql.sqlstate", str) && str == "42S02");
    CHECK(get_str(*st, "mysql.error_phase", str) && str == "statement");
    const auto* ses = find_obs(se.observations, RecordKind::kSession);
    CHECK(ses != nullptr);
    CHECK(get_str(*ses, "mysql.connection_outcome", str) && str == "error");
    CHECK(dump_observations(se.observations).find("S3CR3T_TABLE") ==
          std::string::npos);
}

void test_mysql_latin1_charset_and_caching_sha2_auth_failure() {
    // Real 8.4 handshakes negotiate server charset 0xff and client charset
    // 0x08 (latin1_swedish_ci).  The full caching_sha2 flow includes
    // AuthMoreData, client continuation, an RSA-key AuthMoreData packet, and
    // the encrypted client response before the final authentication error.
    Harness h;
    h.feed(Direction::kServerToClient,
           greeting("8.4.13", 11, kCaps, "caching_sha2_password", 0xff));
    h.feed(Direction::kClientToServer,
           handshake_response("jos\xe9", "caf\xe9", "caching_sha2_password",
                              "S3CR3T_LATIN1_AUTH", kCaps, 0x08));
    h.feed(Direction::kServerToClient,
           packet(std::string("\x01\x04", 2), 2));
    h.feed(Direction::kClientToServer, packet(std::string("\x02", 1), 3));
    h.feed(Direction::kServerToClient,
           packet(std::string("\x01--BEGIN PUBLIC KEY--S3CR3T_RSA", 31), 4));
    h.feed(Direction::kClientToServer,
           packet("S3CR3T_LATIN1_ENCRYPTED_AUTH", 5));
    h.feed(Direction::kServerToClient,
           err_packet(1045, "28000", "Access denied S3CR3T_LATIN1_ERROR",
                      6));
    h.finish();

    std::string str;
    bool b = false;
    std::uint64_t u = 0;
    const auto* s = find_obs(h.observations, RecordKind::kSession);
    CHECK(s != nullptr);
    CHECK(get_str(*s, "mysql.server_version", str) && str == "8.4.13");
    CHECK(get_str(*s, "mysql.auth_plugin", str) &&
          str == "caching_sha2_password");
    CHECK(get_str(*s, "mysql.username", str) && str == "jos\xc3\xa9");
    CHECK(get_str(*s, "mysql.schema", str) && str == "caf\xc3\xa9");
    CHECK(get_bool(*s, "mysql.auth_success", b) && b == false);
    CHECK(get_uint(*s, "mysql.errno", u) && u == 1045);
    CHECK(get_str(*s, "mysql.sqlstate", str) && str == "28000");
    CHECK(get_str(*s, "mysql.error_phase", str) && str == "auth");
    CHECK(get_str(*s, "mysql.connection_outcome", str) &&
          str == "auth_failed");
    CHECK(all_observation_text_valid(h.observations));
    for (const auto& o : h.observations) {
        CHECK(xbits::db::ValidateObservation(o).empty());
    }
    const std::string dump = dump_observations(h.observations);
    for (const char* forbidden : {"S3CR3T_LATIN1_AUTH",
                                  "S3CR3T_LATIN1_ENCRYPTED_AUTH",
                                  "S3CR3T_LATIN1_ERROR",
                                  "S3CR3T_RSA"}) {
        CHECK(dump.find(forbidden) == std::string::npos);
    }

    // Latin1 free text, including SQL, is converted to UTF-8 before
    // normalization and hashing rather than rejected.
    Harness q;
    q.feed(Direction::kServerToClient,
           greeting("8.4.13", 12, kCaps, "caching_sha2_password", 0xff));
    q.feed(Direction::kClientToServer,
           handshake_response("appuser", "caf\xe9", "caching_sha2_password",
                              "secret", kCaps, 0x08));
    q.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 2));
    q.feed(Direction::kClientToServer,
           command_packet(3, "SELECT * FROM caf\xe9 WHERE name='Jos\xe9'"));
    q.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 1));
    q.finish();

    const auto* qs = find_obs(q.observations, RecordKind::kSession);
    const auto* st = find_obs(q.observations, RecordKind::kStatement, 1);
    CHECK(qs != nullptr && st != nullptr);
    CHECK(get_str(*qs, "mysql.schema", str) && str == "caf\xc3\xa9");
    const std::string expected_template =
        "SELECT * FROM caf\xc3\xa9 WHERE name=?";
    CHECK(get_str(*st, "mysql.command", str) && str == "COM_QUERY");
    CHECK(get_str(*st, "mysql.sql_template", str) &&
          str == expected_template);
    CHECK(get_str(*st, "mysql.sql_sha256", str) &&
          str == xbits::db::Sha256Hex(expected_template));
    CHECK(all_observation_text_valid(q.observations));
    for (const auto& o : q.observations) {
        CHECK(xbits::db::ValidateObservation(o).empty());
    }
}

void test_mysql_cp1252_latin1_mapping() {
    const std::vector<std::pair<std::string, std::string>> mappings = {
        {std::string(1, '\x80'), "\xe2\x82\xac"},
        {std::string(1, '\x82'), "\xe2\x80\x9a"},
        {std::string(1, '\x8a'), "\xc5\xa0"},
        {std::string(1, '\x9f'), "\xc5\xb8"},
    };
    for (const auto& [byte, utf8] : mappings) {
        Harness h;
        h.feed(Direction::kServerToClient,
               greeting("8.4.13", 42, kCaps, "caching_sha2_password", 0xff));
        h.feed(Direction::kClientToServer,
               handshake_response("u" + byte, "s" + byte,
                                  "caching_sha2_password", "secret", kCaps,
                                  0x08));
        h.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 2));
        h.finish();
        const auto* sess = find_obs(h.observations, RecordKind::kSession);
        CHECK(sess != nullptr);
        std::string str;
        CHECK(get_str(*sess, "mysql.username", str) && str == "u" + utf8);
        CHECK(get_str(*sess, "mysql.schema", str) && str == "s" + utf8);
        CHECK(all_observation_text_valid(h.observations));
        for (const auto& o : h.observations) {
            CHECK(xbits::db::ValidateObservation(o).empty());
        }
    }
}

void test_mysql_change_user_charset_atomic() {
    auto change_args = [](const std::string& user, const std::string& schema,
                          std::uint16_t charset) {
        std::string args = cstr(user);
        const std::string auth = "S3CR3T_CHANGE_CHARSET_AUTH";
        args.push_back(static_cast<char>(auth.size()));
        args += auth;
        args += cstr(schema);
        args += le16(charset);
        args += cstr("caching_sha2_password");
        return args;
    };

    // UTF-8 session switches to latin1 after COM_CHANGE_USER OK; the new
    // username/schema and subsequent SQL must use the new charset.
    Harness ok;
    feed_handshake_ok(ok, "alice", "appdb");
    ok.feed(Direction::kClientToServer,
            command_packet(17, change_args("jos\xe9", "caf\xe9", 0x0008)));
    ok.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 2));
    ok.feed(Direction::kClientToServer,
            command_packet(3, "SELECT * FROM caf\xe9 WHERE name='Jos\xe9'"));
    ok.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 1));
    ok.finish();

    std::string str;
    const auto* s = find_obs(ok.observations, RecordKind::kSession);
    CHECK(s != nullptr);
    CHECK(get_str(*s, "mysql.username", str) && str == "jos\xc3\xa9");
    CHECK(get_str(*s, "mysql.schema", str) && str == "caf\xc3\xa9");
    const auto* q = find_obs(ok.observations, RecordKind::kStatement, 2);
    CHECK(q != nullptr);
    CHECK(get_str(*q, "mysql.sql_template", str) &&
          str == "SELECT * FROM caf\xc3\xa9 WHERE name=?");
    CHECK(all_observation_text_valid(ok.observations));

    // A failed change must not mutate the old session charset or identity.
    Harness failed;
    feed_handshake_ok(failed, "alice", "appdb");
    failed.feed(Direction::kClientToServer,
                command_packet(17, change_args("jos\xe9", "caf\xe9", 0x0008)));
    failed.feed(Direction::kServerToClient,
                err_packet(1045, "28000", "Access denied S3CR3T_CHANGE_FAIL",
                           2));
    failed.feed(Direction::kClientToServer,
                command_packet(3, "SELECT * FROM caf\xc3\xa9 WHERE name='Jos\xc3\xa9'"));
    failed.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 1));
    failed.finish();

    const auto* fs = find_obs(failed.observations, RecordKind::kSession);
    CHECK(fs != nullptr);
    CHECK(get_str(*fs, "mysql.username", str) && str == "alice");
    CHECK(get_str(*fs, "mysql.schema", str) && str == "appdb");
    const auto* fq = find_obs(failed.observations, RecordKind::kStatement, 2);
    CHECK(fq != nullptr);
    CHECK(get_str(*fq, "mysql.sql_template", str) &&
          str == "SELECT * FROM caf\xc3\xa9 WHERE name=?");
    CHECK(get_str(*fs, "mysql.connection_outcome", str) &&
          str == "auth_failed");
    CHECK(dump_observations(failed.observations).find("S3CR3T_CHANGE_FAIL") ==
          std::string::npos);
}

void test_mysql_invalid_auth_plugin_still_emits() {
    Harness h;
    h.feed(Direction::kServerToClient,
           greeting("8.4.13", 42, kCaps, "caching_sha2_password"));
    h.feed(Direction::kClientToServer,
           handshake_response("alice", "appdb", std::string("\xff\xfe", 2),
                              "secret"));
    h.feed(Direction::kServerToClient,
           err_packet(1045, "28000", "Access denied S3CR3T_PLUGIN_PROBE", 2));
    h.finish();

    const auto* s = find_obs(h.observations, RecordKind::kSession);
    CHECK(s != nullptr);
    CHECK(is_reason(*s, "mysql.auth_plugin", "R_MALFORMED_RECORD"));
    CHECK(all_observation_text_valid(h.observations));
    for (const auto& o : h.observations) {
        CHECK(xbits::db::ValidateObservation(o).empty());
    }
    CHECK(dump_observations(h.observations).find("S3CR3T_PLUGIN_PROBE") ==
          std::string::npos);

    const auto built = xbits::db::BuildUidSession(
        "engine-1", "scope-1",
        std::string(xbits::db::AnalyzerComponent(xbits::db::Protocol::kMysql)),
        "0.1.0", "C1234567890abcdef", h.ts);
    std::size_t emitted = 0;
    xbits::db::ValidatingJsonEmitter emitter(
        [&](xbits::db::Protocol, std::string_view) {
            ++emitted;
            return true;
        });
    const auto result = emitter.Emit(built.binding, h.observations);
    CHECK(result.status == xbits::db::EmitStatus::kEmitted);
    CHECK(result.emitted_count == h.observations.size());
    CHECK(emitted == result.emitted_count);
}

void test_mysql_empty_identity_fields_still_emit() {
    // B1b: an empty user name and an empty database name are legal on the
    // wire (anonymous login, no default schema).  They must map to absent so
    // the batch still emits; a present empty cell would be rejected by the
    // catalog validator and hide the whole authentication evidence.
    auto emit_obs = [](const std::vector<Observation>& observations,
                       std::int64_t ts) {
        const auto built = xbits::db::BuildUidSession(
            "engine-1", "scope-1",
            std::string(
                xbits::db::AnalyzerComponent(xbits::db::Protocol::kMysql)),
            "0.1.0", "C1234567890abcdef", ts);
        std::size_t emitted = 0;
        xbits::db::ValidatingJsonEmitter emitter(
            [&](xbits::db::Protocol, std::string_view) {
                ++emitted;
                return true;
            });
        const auto result = emitter.Emit(built.binding, observations);
        CHECK(result.status == xbits::db::EmitStatus::kEmitted);
        CHECK(result.emitted_count == observations.size());
        CHECK(emitted == result.emitted_count);
        for (const auto& o : observations) {
            CHECK(xbits::db::ValidateObservation(o).empty());
        }
    };

    // Empty user name plus a failed authentication: the 1045 evidence must
    // stay visible instead of the session being rejected.
    {
        Harness h;
        h.feed(Direction::kServerToClient,
               greeting("8.4.13", 42, kCaps, "caching_sha2_password"));
        h.feed(Direction::kClientToServer,
               handshake_response("", "appdb", "caching_sha2_password",
                                  "S3CR3T_MYSQL_EMPTY_USER", kCaps));
        h.feed(Direction::kServerToClient,
               err_packet(1045, "28000",
                          "Access denied for user ''@'localhost'", 2));
        h.finish();
        const auto* s = find_obs(h.observations, RecordKind::kSession);
        CHECK(s != nullptr);
        CHECK(is_state(*s, "mysql.username", FieldState::kAbsent));
        std::string str;
        std::uint64_t u = 0;
        CHECK(get_uint(*s, "mysql.errno", u) && u == 1045);
        CHECK(get_str(*s, "mysql.sqlstate", str) && str == "28000");
        CHECK(get_str(*s, "mysql.error_phase", str) && str == "auth");
        CHECK(get_str(*s, "mysql.connection_outcome", str) &&
              str == "auth_failed");
        CHECK(dump_observations(h.observations).find(
                  "S3CR3T_MYSQL_EMPTY_USER") == std::string::npos);
        emit_obs(h.observations, h.ts);
    }

    // Empty user name plus a successful authentication: every record of the
    // session still emits and the session stays complete evidence.
    {
        Harness h;
        h.feed(Direction::kServerToClient,
               greeting("8.4.13", 42, kCaps, "caching_sha2_password"));
        h.feed(Direction::kClientToServer,
               handshake_response("", "appdb", "caching_sha2_password",
                                  "S3CR3T_MYSQL_EMPTY_USER", kCaps));
        h.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 2));
        h.feed(Direction::kClientToServer, command_packet(0x03, "SELECT 1"));
        h.feed(Direction::kServerToClient, resultset(0x0002, {"1"}));
        h.finish();
        CHECK(h.observations.size() >= 3);
        const auto* s = find_obs(h.observations, RecordKind::kSession);
        CHECK(s != nullptr);
        CHECK(is_state(*s, "mysql.username", FieldState::kAbsent));
        bool ok = false;
        CHECK(get_bool(*s, "mysql.auth_success", ok) && ok == true);
        std::string str;
        CHECK(get_str(*s, "mysql.schema", str) && str == "appdb");
        emit_obs(h.observations, h.ts);
    }

    // Empty database name with CLIENT_CONNECT_WITH_DB: no default schema is
    // absent, not a present empty string.
    {
        Harness h;
        h.feed(Direction::kServerToClient,
               greeting("8.4.13", 42, kCaps, "caching_sha2_password"));
        h.feed(Direction::kClientToServer,
               handshake_response("alice", "", "caching_sha2_password",
                                  "S3CR3T_MYSQL_EMPTY_SCHEMA", kCaps));
        h.feed(Direction::kServerToClient,
               err_packet(1045, "28000", "Access denied", 2));
        h.finish();
        const auto* s = find_obs(h.observations, RecordKind::kSession);
        CHECK(s != nullptr);
        CHECK(is_state(*s, "mysql.schema", FieldState::kAbsent));
        std::string str;
        CHECK(get_str(*s, "mysql.username", str) && str == "alice");
        CHECK(get_str(*s, "mysql.sqlstate", str) && str == "28000");
        emit_obs(h.observations, h.ts);
    }

    // Both empty at once with a successful authentication.
    {
        Harness h;
        h.feed(Direction::kServerToClient,
               greeting("8.4.13", 42, kCaps, "caching_sha2_password"));
        h.feed(Direction::kClientToServer,
               handshake_response("", "", "caching_sha2_password",
                                  "S3CR3T_MYSQL_EMPTY_BOTH", kCaps));
        h.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 2));
        h.finish();
        const auto* s = find_obs(h.observations, RecordKind::kSession);
        CHECK(s != nullptr);
        CHECK(is_state(*s, "mysql.username", FieldState::kAbsent));
        CHECK(is_state(*s, "mysql.schema", FieldState::kAbsent));
        emit_obs(h.observations, h.ts);
    }

    // N1: free text under an unsupported charset (0x3f) is always
    // decode-unsupported, even when its bytes are invalid UTF-8, so an
    // attacker cannot steer the reported reason code by choosing bytes.
    {
        Harness h;
        h.feed(Direction::kServerToClient,
               greeting("8.4.13", 42, kCaps, "caching_sha2_password"));
        h.feed(Direction::kClientToServer,
               handshake_response("al\xff" "ice", "appdb",
                                  "caching_sha2_password", "S3CR3T_N1",
                                  kCaps, 0x3f));
        h.feed(Direction::kServerToClient,
               err_packet(1045, "28000", "Access denied", 2));
        h.finish();
        const auto* s = find_obs(h.observations, RecordKind::kSession);
        CHECK(s != nullptr);
        CHECK(is_reason(*s, "mysql.username", "R_FIELD_DECODE_UNSUPPORTED"));
        CHECK(!is_reason(*s, "mysql.username", "R_MALFORMED_RECORD"));
        CHECK(is_reason(*s, "mysql.schema", "R_FIELD_DECODE_UNSUPPORTED"));
        std::string str;
        CHECK(get_str(*s, "mysql.sqlstate", str) && str == "28000");
        emit_obs(h.observations, h.ts);
    }
}

std::string change_user_args(const std::string& user, const std::string& db,
                             bool has_db,
                             const std::string& auth =
                                 "S3CR3T_CHANGE_USER_AUTH") {
    std::string args;
    args += cstr(user);
    args.push_back(static_cast<char>(auth.size()));
    args += auth;
    if (has_db) args += cstr(db);
    args += le16(0x0021);
    args += cstr("mysql_native_password");
    return args;
}

void assert_all_emitted(const std::vector<Observation>& observations,
                        std::int64_t ts) {
    const auto built = xbits::db::BuildUidSession(
        "engine-1", "scope-1",
        std::string(xbits::db::AnalyzerComponent(xbits::db::Protocol::kMysql)),
        "0.1.0", "C1234567890abcdef", ts);
    std::size_t emitted = 0;
    xbits::db::ValidatingJsonEmitter emitter(
        [&](xbits::db::Protocol, std::string_view) {
            ++emitted;
            return true;
        });
    const auto result = emitter.Emit(built.binding, observations);
    CHECK(result.status == xbits::db::EmitStatus::kEmitted);
    CHECK(result.emitted_count == observations.size());
    CHECK(emitted == result.emitted_count);
    for (const auto& o : observations) {
        CHECK(xbits::db::ValidateObservation(o).empty());
    }
}

void test_mysql_empty_identity_transitions() {
    // An empty greeting server_version is a field the server sent with an
    // empty value: absent, not an analyzer record that never arrived.
    {
        Harness h;
        h.feed(Direction::kServerToClient,
               greeting("", 42, kCaps, "caching_sha2_password"));
        h.feed(Direction::kClientToServer,
               handshake_response("alice", "appdb", "caching_sha2_password",
                                  "S3CR3T_EMPTY_GREETING_VERSION"));
        h.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 2));
        h.finish();
        const auto* s = find_obs(h.observations, RecordKind::kSession);
        CHECK(s != nullptr);
        CHECK(is_state(*s, "mysql.server_version", FieldState::kAbsent));
        CHECK(!is_reason(*s, "mysql.server_version",
                         "R_ANALYZER_RECORD_MISSING"));
        std::string str;
        CHECK(get_str(*s, "mysql.username", str) && str == "alice");
        CHECK(get_str(*s, "mysql.schema", str) && str == "appdb");
        assert_all_emitted(h.observations, h.ts);
    }

    // COM_CHANGE_USER with an empty user name and an empty database name is an
    // identity reset: both must become absent instead of keeping the previous
    // login's user/schema, which would misattribute later statements.
    {
        Harness h;
        feed_handshake_ok(h, "alice", "appdb");
        h.feed(Direction::kClientToServer,
               command_packet(17, change_user_args("", "", true)));
        h.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 2));
        h.feed(Direction::kClientToServer, command_packet(3, "SELECT 1"));
        h.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 1));
        h.finish();
        const auto* s = find_obs(h.observations, RecordKind::kSession);
        CHECK(s != nullptr);
        CHECK(is_state(*s, "mysql.username", FieldState::kAbsent));
        CHECK(is_state(*s, "mysql.schema", FieldState::kAbsent));
        std::string str;
        CHECK(!get_str(*s, "mysql.username", str));
        CHECK(!get_str(*s, "mysql.schema", str));
        const auto* st1 = find_obs(h.observations, RecordKind::kStatement, 1);
        CHECK(st1 != nullptr);
        CHECK(get_str(*st1, "mysql.command", str) && str == "COM_CHANGE_USER");
        assert_all_emitted(h.observations, h.ts);
    }

    // Empty user name but a real database: the user becomes anonymous while the
    // named schema is adopted.
    {
        Harness h;
        feed_handshake_ok(h, "alice", "appdb");
        h.feed(Direction::kClientToServer,
               command_packet(17, change_user_args("", "newdb", true)));
        h.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 2));
        h.finish();
        const auto* s = find_obs(h.observations, RecordKind::kSession);
        CHECK(s != nullptr);
        CHECK(is_state(*s, "mysql.username", FieldState::kAbsent));
        std::string str;
        CHECK(get_str(*s, "mysql.schema", str) && str == "newdb");
        assert_all_emitted(h.observations, h.ts);
    }

    // Empty COM_INIT_DB (the server accepts it) clears the default schema
    // instead of leaving the previously selected database in place.
    {
        Harness h;
        feed_handshake_ok(h, "alice", "appdb");
        h.feed(Direction::kClientToServer, command_packet(2));
        h.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 1));
        h.finish();
        const auto* s = find_obs(h.observations, RecordKind::kSession);
        CHECK(s != nullptr);
        CHECK(is_state(*s, "mysql.schema", FieldState::kAbsent));
        std::string str;
        CHECK(get_str(*s, "mysql.username", str) && str == "alice");
        assert_all_emitted(h.observations, h.ts);
    }
}

void test_mysql_fault_preservation_and_multi_error() {
    // B3: malformed packet after completed statement preserves early fields.
    Harness h;
    feed_handshake_ok(h, "alice", "appdb");
    h.feed(Direction::kClientToServer, command_packet(3, "SELECT 1"));
    h.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 1));
    h.feed(Direction::kClientToServer, std::string("\0\0\0\0", 4));
    h.finish();
    std::string str;
    bool b = false;
    const auto* st = find_obs(h.observations, RecordKind::kStatement, 1);
    CHECK(st != nullptr);
    CHECK(get_str(*st, "mysql.sql_template", str) && str == "SELECT ?");
    const auto* sess = find_obs(h.observations, RecordKind::kSession);
    CHECK(sess != nullptr);
    CHECK(get_str(*sess, "mysql.connection_outcome", str) &&
          str == "incomplete");
    CHECK(get_str(*sess, "mysql.server_version", str) && str == "8.0.36");
    CHECK(get_str(*sess, "mysql.username", str) && str == "alice");
    CHECK(get_str(*sess, "mysql.schema", str) && str == "appdb");
    CHECK(get_bool(*sess, "mysql.auth_success", b) && b == true);
    CHECK(is_reason(*sess, "mysql.error_phase", "R_MALFORMED_RECORD"));
    CHECK(find_obs(h.observations, RecordKind::kStatement, 2) == nullptr);

    // B4: auth ERROR repeats are per-field idempotent.
    {
        Harness d;
        d.feed(Direction::kServerToClient,
               greeting("8.0.36", 42, kCaps, "mysql_native_password"));
        d.feed(Direction::kClientToServer,
               handshake_response("alice", "appdb", "mysql_native_password",
                                  "S3CR3T_AUTH_MULTI"));
        d.feed(Direction::kServerToClient,
               err_packet(1045, "28000", "access denied one", 2));
        d.feed(Direction::kServerToClient,
               err_packet(1045, "28000", "access denied two", 3));
        d.finish();
        const auto* s = find_obs(d.observations, RecordKind::kSession);
        CHECK(s != nullptr);
        std::uint64_t u = 0;
        CHECK(get_uint(*s, "mysql.errno", u) && u == 1045);
        CHECK(get_str(*s, "mysql.sqlstate", str) && str == "28000");
        CHECK(get_str(*s, "mysql.error_phase", str) && str == "auth");
        CHECK(get_str(*s, "mysql.connection_outcome", str) &&
              str == "auth_failed");
    }
    // B4: auth ERROR differing only errno -> errno unsupported, sqlstate/phase
    // independent and present; A-B-A sticky.
    {
        Harness d;
        d.feed(Direction::kServerToClient,
               greeting("8.0.36", 42, kCaps, "mysql_native_password"));
        d.feed(Direction::kClientToServer,
               handshake_response("alice", "appdb", "mysql_native_password",
                                  "S3CR3T_AUTH_MULTI2"));
        d.feed(Direction::kServerToClient,
               err_packet(1045, "28000", "denied one", 2));
        d.feed(Direction::kServerToClient,
               err_packet(1044, "28000", "denied two", 3));
        d.feed(Direction::kServerToClient,
               err_packet(1045, "28000", "denied three", 4));
        d.finish();
        const auto* s = find_obs(d.observations, RecordKind::kSession);
        CHECK(s != nullptr);
        CHECK(is_reason(*s, "mysql.errno", "R_FIELD_DECODE_UNSUPPORTED"));
        CHECK(get_str(*s, "mysql.sqlstate", str) && str == "28000");
        CHECK(get_str(*s, "mysql.error_phase", str) && str == "auth");
    }
    // B4: statement-level repeated/differing/ A-B-A errors via deferred error
    // owning event.
    {
        Harness d;
        feed_handshake_ok(d);
        d.feed(Direction::kClientToServer,
               command_packet(3, "SELECT * FROM missing"));
        d.feed(Direction::kServerToClient,
               err_packet(1146, "42S02", "missing one", 1));
        d.feed(Direction::kServerToClient,
               err_packet(1146, "42S02", "missing two", 2));
        d.finish();
        const auto* st1 = find_obs(d.observations, RecordKind::kStatement, 1);
        CHECK(st1 != nullptr);
        std::uint64_t u = 0;
        CHECK(get_uint(*st1, "mysql.errno", u) && u == 1146);
        CHECK(get_str(*st1, "mysql.sqlstate", str) && str == "42S02");
        CHECK(get_str(*st1, "mysql.error_phase", str) && str == "statement");
    }
    {
        Harness d;
        feed_handshake_ok(d);
        d.feed(Direction::kClientToServer,
               command_packet(3, "SELECT * FROM missing"));
        d.feed(Direction::kServerToClient,
               err_packet(1146, "42S02", "m1", 1));
        d.feed(Direction::kServerToClient,
               err_packet(1147, "42S02", "m2", 2));
        d.feed(Direction::kServerToClient,
               err_packet(1146, "42S02", "m3", 3));
        d.finish();
        const auto* st1 = find_obs(d.observations, RecordKind::kStatement, 1);
        CHECK(st1 != nullptr);
        CHECK(is_reason(*st1, "mysql.errno", "R_FIELD_DECODE_UNSUPPORTED"));
        CHECK(get_str(*st1, "mysql.sqlstate", str) && str == "42S02");
        CHECK(get_str(*st1, "mysql.error_phase", str) && str == "statement");
    }
    {
        Harness d;
        feed_handshake_ok(d);
        d.feed(Direction::kClientToServer,
               command_packet(3, "SELECT * FROM missing"));
        d.feed(Direction::kServerToClient,
               err_packet(1146, "42S02", "m1", 1));
        d.feed(Direction::kServerToClient,
               err_packet(1146, "42S00", "m2", 2));
        d.finish();
        const auto* st1 = find_obs(d.observations, RecordKind::kStatement, 1);
        CHECK(st1 != nullptr);
        std::uint64_t u = 0;
        CHECK(get_uint(*st1, "mysql.errno", u) && u == 1146);
        CHECK(is_reason(*st1, "mysql.sqlstate", "R_FIELD_DECODE_UNSUPPORTED"));
        CHECK(get_str(*st1, "mysql.error_phase", str) && str == "statement");
    }
}

void test_mysql_ssl_request_and_tls_blind() {
    // SSLRequest + fake/CH-only TLS prefix must not be treated as encrypted.
    Harness tls;
    tls.feed(Direction::kServerToClient,
             greeting("8.0.36", 42, kCaps, "caching_sha2_password"));
    tls.feed(Direction::kClientToServer, ssl_request_packet());
    tls.feed(Direction::kClientToServer,
             std::string("\x16\x03\x01\x00\x10S3CR3T_MYSQL_TLS_CLIENT_HELLO",
                         4 + 25));
    tls.finish();
    const auto* s = find_obs(tls.observations, RecordKind::kSession);
    CHECK(s != nullptr);
    std::string str;
    bool b = false;
    CHECK(get_str(*s, "mysql.server_version", str) && str == "8.0.36");
    CHECK(get_str(*s, "mysql.capability_flags", str) && str == "0x8a208");
    CHECK(get_bool(*s, "mysql.ssl_requested", b) && b == true);
    CHECK(is_reason(*s, "mysql.ssl_negotiated", "R_REASSEMBLY_INCOMPLETE"));
    CHECK(get_str(*s, "mysql.connection_outcome", str) && str != "encrypted");
    CHECK(str == "incomplete");
    CHECK(is_reason(*s, "mysql.username", "R_REASSEMBLY_INCOMPLETE"));
    CHECK(std::find(s->record_reason_codes.begin(),
                    s->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          s->record_reason_codes.end());
    CHECK(!is_reason(*s, "mysql.username", "R_ENCRYPTED_CONTENT"));
    CHECK(dump_observations(tls.observations).find("S3CR3T_MYSQL_TLS") ==
          std::string::npos);

    // Valid ClientHello-only (no ServerHello/CCS/Finished) -> incomplete fault.
    Harness chonly;
    chonly.feed(Direction::kServerToClient,
                greeting("8.0.36", 42, kCaps, "caching_sha2_password"));
    chonly.feed(Direction::kClientToServer, ssl_request_packet());
    chonly.feed(Direction::kClientToServer,
                tls_record(0x16, tls_handshake(1, minimal_client_hello_body()), 0x01));
    chonly.finish();
    const auto* cs = find_obs(chonly.observations, RecordKind::kSession);
    CHECK(cs != nullptr);
    CHECK(get_str(*cs, "mysql.connection_outcome", str) &&
          str == "incomplete");
    CHECK(is_reason(*cs, "mysql.ssl_negotiated", "R_REASSEMBLY_INCOMPLETE"));
    CHECK(is_reason(*cs, "mysql.username", "R_REASSEMBLY_INCOMPLETE"));
    CHECK(!is_reason(*cs, "mysql.username", "R_ENCRYPTED_CONTENT"));

    // Zero-body ClientHello/ServerHello -> malformed fault, no crypto.
    Harness zerobody;
    zerobody.feed(Direction::kServerToClient,
                  greeting("8.0.36", 42, kCaps, "caching_sha2_password"));
    zerobody.feed(Direction::kClientToServer, ssl_request_packet());
    zerobody.feed(Direction::kClientToServer,
                  tls_record(0x16, tls_handshake(1, std::string()), 0x01));
    zerobody.feed(Direction::kServerToClient,
                  tls_record(0x16, tls_handshake(2, std::string()), 0x03));
    zerobody.finish();
    const auto* zbs = find_obs(zerobody.observations, RecordKind::kSession);
    CHECK(zbs != nullptr);
    CHECK(get_str(*zbs, "mysql.connection_outcome", str) &&
          str == "incomplete");
    CHECK(!is_reason(*zbs, "mysql.username", "R_ENCRYPTED_CONTENT"));
    CHECK(is_reason(*zbs, "mysql.ssl_negotiated", "R_REASSEMBLY_INCOMPLETE"));
    CHECK(std::find(zbs->record_reason_codes.begin(),
                    zbs->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          zbs->record_reason_codes.end());

    // Single-direction CCS + protected record must not establish encryption.
    Harness single_ccs;
    single_ccs.feed(Direction::kServerToClient,
                    greeting("8.0.36", 42, kCaps, "caching_sha2_password"));
    single_ccs.feed(Direction::kClientToServer, ssl_request_packet());
    single_ccs.feed(Direction::kClientToServer,
                    tls_record(0x16,
                               tls_handshake(1, minimal_client_hello_body()),
                               0x01));
    single_ccs.feed(Direction::kServerToClient,
                    tls_record(0x16,
                               tls_handshake(2, minimal_server_hello_body()),
                               0x03));
    single_ccs.feed(Direction::kClientToServer,
                    tls_record(0x14, std::string(1, '\x01'), 0x03));
    single_ccs.feed(Direction::kClientToServer,
                    tls_record(0x17, "S3CR3T_MYSQL_SINGLE_CCS", 0x03));
    single_ccs.finish();
    const auto* sccs =
        find_obs(single_ccs.observations, RecordKind::kSession);
    CHECK(sccs != nullptr);
    CHECK(get_str(*sccs, "mysql.connection_outcome", str) &&
          str == "incomplete");
    CHECK(!is_reason(*sccs, "mysql.username", "R_ENCRYPTED_CONTENT"));
    CHECK(is_reason(*sccs, "mysql.ssl_negotiated",
                    "R_REASSEMBLY_INCOMPLETE"));

    // Zero-length application data is rejected, never protected_data.
    Harness zero_app;
    zero_app.feed(Direction::kServerToClient,
                  greeting("8.0.36", 42, kCaps, "caching_sha2_password"));
    zero_app.feed(Direction::kClientToServer, ssl_request_packet());
    zero_app.feed(Direction::kClientToServer,
                  tls_record(0x16,
                             tls_handshake(1, minimal_client_hello_body()),
                             0x01));
    zero_app.feed(Direction::kServerToClient,
                  tls_record(0x16,
                             tls_handshake(2, minimal_server_hello_body()),
                             0x03));
    zero_app.feed(Direction::kClientToServer,
                  tls_record(0x14, std::string(1, '\x01'), 0x03));
    zero_app.feed(Direction::kServerToClient,
                  tls_record(0x14, std::string(1, '\x01'), 0x03));
    zero_app.feed(Direction::kServerToClient, tls_record(0x17, ""));
    zero_app.finish();
    const auto* zas = find_obs(zero_app.observations, RecordKind::kSession);
    CHECK(zas != nullptr);
    CHECK(get_str(*zas, "mysql.connection_outcome", str) &&
          str == "incomplete");
    CHECK(!is_reason(*zas, "mysql.username", "R_ENCRYPTED_CONTENT"));
    CHECK(is_reason(*zas, "mysql.ssl_negotiated", "R_REASSEMBLY_INCOMPLETE"));
    CHECK(std::find(zas->record_reason_codes.begin(),
                    zas->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          zas->record_reason_codes.end());

    // Truncated handshake record -> reassembly fault, no encrypted.
    Harness trunc_hs;
    trunc_hs.feed(Direction::kServerToClient,
                  greeting("8.0.36", 42, kCaps, "caching_sha2_password"));
    trunc_hs.feed(Direction::kClientToServer, ssl_request_packet());
    trunc_hs.feed(Direction::kClientToServer,
                  tls_record(0x16,
                             tls_handshake(1, minimal_client_hello_body()),
                             0x01));
    trunc_hs.feed(Direction::kServerToClient,
                  tls_record(0x16,
                             tls_handshake(2, minimal_server_hello_body()),
                             0x03));
    trunc_hs.feed(Direction::kServerToClient,
                  std::string("\x17\x03\x03\x00\x10" "abc"));
    trunc_hs.finish();
    const auto* ths = find_obs(trunc_hs.observations, RecordKind::kSession);
    CHECK(ths != nullptr);
    CHECK(get_str(*ths, "mysql.connection_outcome", str) &&
          str == "incomplete");
    CHECK(!is_reason(*ths, "mysql.username", "R_ENCRYPTED_CONTENT"));

    // SSLRequest short packet alone is only a request, not negotiated TLS.
    Harness half;
    half.feed(Direction::kServerToClient,
              greeting("8.0.36", 42, kCaps, "caching_sha2_password"));
    half.feed(Direction::kClientToServer, ssl_request_packet());
    half.finish();
    const auto* hs = find_obs(half.observations, RecordKind::kSession);
    CHECK(hs != nullptr);
    CHECK(get_bool(*hs, "mysql.ssl_requested", b) && b == true);
    CHECK(is_reason(*hs, "mysql.ssl_negotiated", "R_REASSEMBLY_INCOMPLETE"));
    CHECK(get_str(*hs, "mysql.connection_outcome", str) && str == "incomplete");

    // Full TLS handshake evidence -> encrypted complete session.
    Harness full;
    feed_mysql_tls_full(full);
    full.finish();
    const auto* fs = find_obs(full.observations, RecordKind::kSession);
    CHECK(fs != nullptr);
    CHECK(get_bool(*fs, "mysql.ssl_requested", b) && b == true);
    CHECK(get_bool(*fs, "mysql.ssl_negotiated", b) && b == true);
    CHECK(get_str(*fs, "mysql.connection_outcome", str) && str == "encrypted");
    CHECK(is_reason(*fs, "mysql.username", "R_ENCRYPTED_CONTENT"));
    CHECK(is_reason(*fs, "mysql.auth_plugin", "R_ENCRYPTED_CONTENT"));
    CHECK(is_reason(*fs, "mysql.schema", "R_ENCRYPTED_CONTENT"));
    CHECK(dump_observations(full.observations).find("S3CR3T_MYSQL_ENCRYPTED") ==
          std::string::npos);

    // Composite ordering: empty greeting server_version (as witnessed by the
    // full pre-TLS greeting) followed by SSLRequest and a complete TLS
    // handshake.  The empty version is a fact learned before encryption, so it
    // stays structurally absent instead of being erased as encrypted content.
    {
        Harness full_empty_version;
        feed_mysql_tls_full(full_empty_version, "");
        full_empty_version.finish();
        const auto* fev =
            find_obs(full_empty_version.observations, RecordKind::kSession);
        CHECK(fev != nullptr);
        CHECK(get_str(*fev, "mysql.connection_outcome", str) &&
              str == "encrypted");
        CHECK(is_state(*fev, "mysql.server_version", FieldState::kAbsent));
        CHECK(is_reason(*fev, "mysql.server_version",
                        "R_FIELD_STRUCTURALLY_ABSENT"));
        CHECK(!is_reason(*fev, "mysql.server_version",
                         "R_ENCRYPTED_CONTENT"));
        CHECK(get_bool(*fev, "mysql.ssl_requested", b) && b == true);
        CHECK(get_bool(*fev, "mysql.ssl_negotiated", b) && b == true);
        CHECK(is_reason(*fev, "mysql.username", "R_ENCRYPTED_CONTENT"));
        CHECK(is_reason(*fev, "mysql.schema", "R_ENCRYPTED_CONTENT"));
        CHECK(dump_observations(full_empty_version.observations)
                  .find("S3CR3T_MYSQL_ENCRYPTED") == std::string::npos);
        assert_all_emitted(full_empty_version.observations,
                           full_empty_version.ts);
    }

    // B-R1: 0x0300/0x0304/0x0305 record versions rejected; established TLS
    // fields preserved, outcome incomplete malformed, sorted reasons.
    auto check_mysql_bad_tail = [&](std::uint8_t minor, const char* sentinel) {
        Harness bad;
        feed_mysql_tls_full(bad);
        bad.feed(Direction::kServerToClient,
                 tls_record(0x17, sentinel, minor));
        bad.finish();
        const auto* bs = find_obs(bad.observations, RecordKind::kSession);
        CHECK(bs != nullptr);
        CHECK(get_str(*bs, "mysql.connection_outcome", str) &&
              str == "incomplete");
        CHECK(get_bool(*bs, "mysql.ssl_negotiated", b) && b == true);
        CHECK(is_reason(*bs, "mysql.username", "R_ENCRYPTED_CONTENT"));
        CHECK(bs->record_reason_codes.size() == 3);
        CHECK(bs->record_reason_codes[0] ==
              xbits::db::ReasonCode::kEncryptedContent);
        CHECK(bs->record_reason_codes[1] ==
              xbits::db::ReasonCode::kReassemblyIncomplete);
        CHECK(bs->record_reason_codes[2] ==
              xbits::db::ReasonCode::kMalformedRecord);
        CHECK(dump_observations(bad.observations).find(sentinel) ==
              std::string::npos);
    };
    check_mysql_bad_tail(0x00, "S3CR3T_MYSQL_BAD_VER00");
    check_mysql_bad_tail(0x04, "S3CR3T_MYSQL_BAD_VER04");
    check_mysql_bad_tail(0x05, "S3CR3T_MYSQL_BAD_VER05");

    Harness chain04;
    chain04.feed(Direction::kServerToClient,
                 greeting("8.0.36", 42, kCaps, "caching_sha2_password"));
    chain04.feed(Direction::kClientToServer, ssl_request_packet());
    chain04.feed(Direction::kClientToServer,
                 tls_record(0x16,
                            tls_handshake(1, minimal_client_hello_body()),
                            0x04));
    chain04.finish();
    const auto* c04s = find_obs(chain04.observations, RecordKind::kSession);
    CHECK(c04s != nullptr);
    CHECK(get_str(*c04s, "mysql.connection_outcome", str) &&
          str == "incomplete");
    CHECK(!is_reason(*c04s, "mysql.username", "R_ENCRYPTED_CONTENT"));
    CHECK(is_reason(*c04s, "mysql.ssl_negotiated", "R_REASSEMBLY_INCOMPLETE"));
    CHECK(std::find(c04s->record_reason_codes.begin(),
                    c04s->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          c04s->record_reason_codes.end());

    Harness body04;
    std::string ch04 = minimal_client_hello_body();
    ch04[0] = static_cast<char>(0x03);
    ch04[1] = static_cast<char>(0x04);
    body04.feed(Direction::kServerToClient,
                greeting("8.0.36", 42, kCaps, "caching_sha2_password"));
    body04.feed(Direction::kClientToServer, ssl_request_packet());
    body04.feed(Direction::kClientToServer,
                tls_record(0x16, tls_handshake(1, ch04), 0x01));
    body04.finish();
    const auto* b04s = find_obs(body04.observations, RecordKind::kSession);
    CHECK(b04s != nullptr);
    CHECK(get_str(*b04s, "mysql.connection_outcome", str) &&
          str == "incomplete");
    CHECK(!is_reason(*b04s, "mysql.username", "R_ENCRYPTED_CONTENT"));

    // B1: encrypted + capture loss -> fault outcome/visibility, inner fields
    // keep rank-4 R_ENCRYPTED_CONTENT, record reasons include both sorted.
    Harness loss;
    feed_mysql_tls_full(loss);
    loss.decoder.NotifyCaptureLoss(loss.ts);
    loss.finish();
    const auto* ls = find_obs(loss.observations, RecordKind::kSession);
    CHECK(ls != nullptr);
    CHECK(get_str(*ls, "mysql.connection_outcome", str) && str == "incomplete");
    CHECK(get_bool(*ls, "mysql.ssl_negotiated", b) && b == true);
    CHECK(is_reason(*ls, "mysql.username", "R_ENCRYPTED_CONTENT"));
    CHECK(std::find(ls->record_reason_codes.begin(),
                    ls->record_reason_codes.end(),
                    xbits::db::ReasonCode::kEncryptedContent) !=
          ls->record_reason_codes.end());
    CHECK(std::find(ls->record_reason_codes.begin(),
                    ls->record_reason_codes.end(),
                    xbits::db::ReasonCode::kCaptureLoss) !=
          ls->record_reason_codes.end());

    // B1: encrypted + trailing truncated TLS record -> reassembly fault.
    Harness tail;
    feed_mysql_tls_full(tail);
    tail.feed(Direction::kServerToClient,
              std::string("\x17\x03\x03\x00\x10" "abc"));
    tail.finish();
    const auto* tls_tail = find_obs(tail.observations, RecordKind::kSession);
    CHECK(tls_tail != nullptr);
    CHECK(get_str(*tls_tail, "mysql.connection_outcome", str) &&
          str == "incomplete");
    CHECK(get_bool(*tls_tail, "mysql.ssl_negotiated", b) && b == true);
    CHECK(is_reason(*tls_tail, "mysql.username", "R_ENCRYPTED_CONTENT"));
    CHECK(std::find(tls_tail->record_reason_codes.begin(),
                    tls_tail->record_reason_codes.end(),
                    xbits::db::ReasonCode::kReassemblyIncomplete) !=
          tls_tail->record_reason_codes.end());

    // B1: encrypted + malformed TLS record after handshake -> malformed fault.
    Harness encmal;
    feed_mysql_tls_full(encmal);
    encmal.feed(Direction::kServerToClient,
                std::string("\x99\x03\x03\x00\x01\x00", 6));
    encmal.finish();
    const auto* ems = find_obs(encmal.observations, RecordKind::kSession);
    CHECK(ems != nullptr);
    CHECK(get_str(*ems, "mysql.connection_outcome", str) &&
          str == "incomplete");
    CHECK(get_bool(*ems, "mysql.ssl_negotiated", b) && b == true);
    CHECK(is_reason(*ems, "mysql.username", "R_ENCRYPTED_CONTENT"));
    CHECK(std::find(ems->record_reason_codes.begin(),
                    ems->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          ems->record_reason_codes.end());
}

void test_mysql_local_infile() {
    Harness h;
    feed_handshake_ok(h);
    h.feed(Direction::kClientToServer,
           command_packet(
               3, "LOAD DATA LOCAL INFILE 'S3CR3T_LOCALFILE_PATH' INTO TABLE t"));
    std::string infile_req;
    infile_req.push_back(static_cast<char>(0xfb));
    infile_req += "S3CR3T_LOCALFILE_PATH";
    h.feed(Direction::kServerToClient, packet(infile_req, 1));
    h.feed(Direction::kClientToServer, packet("S3CR3T_LOCALFILE_CONTENT", 2));
    h.feed(Direction::kClientToServer, packet("", 3));
    h.feed(Direction::kServerToClient, ok_packet(1, 0x0002, 4));
    h.finish();
    const auto* st = find_obs(h.observations, RecordKind::kStatement, 1);
    CHECK(st != nullptr);
    bool b = false;
    CHECK(get_bool(*st, "mysql.local_infile_requested", b) && b == true);
    const std::string dump = dump_observations(h.observations);
    CHECK(dump.find("S3CR3T_LOCALFILE") == std::string::npos);
}

void test_mysql_fragmentation_truncation_malformed_and_enums() {
    // Byte-by-byte fragmentation of handshake + query + resultset.
    Harness frag;
    const std::vector<std::pair<Direction, std::string>> frames = {
        {Direction::kServerToClient,
         greeting("8.0.36", 42, kCaps, "mysql_native_password")},
        {Direction::kClientToServer,
         handshake_response("alice", "appdb", "mysql_native_password",
                            "S3CR3T_FRAG_AUTH")},
        {Direction::kServerToClient, ok_packet(0, 0x0002, 2)},
        {Direction::kClientToServer, command_packet(3, "SELECT 1")},
        {Direction::kServerToClient,
         resultset(0x0002, {std::string("S3CR3T_FRAG_ROW")}, 1)},
    };
    for (const auto& f : frames) {
        for (std::size_t i = 0; i < f.second.size(); ++i) {
            frag.feed(f.first, f.second.substr(i, 1));
        }
    }
    frag.finish();
    const auto* fs = find_obs(frag.observations, RecordKind::kSession);
    CHECK(fs != nullptr);
    std::string str;
    CHECK(get_str(*fs, "mysql.connection_outcome", str) && str == "ok");
    const auto* fst = find_obs(frag.observations, RecordKind::kStatement, 1);
    CHECK(fst != nullptr);
    CHECK(get_str(*fst, "mysql.sql_template", str) && str == "SELECT ?");
    const auto* frs =
        find_obs(frag.observations, RecordKind::kResultSet, 1, 1);
    CHECK(frs != nullptr);
    std::uint64_t u = 0;
    CHECK(get_uint(*frs, "mysql.returned_rows", u) && u == 1);

    // Truncated COM_QUERY packet occupies next statement index as incomplete.
    Harness trunc;
    feed_handshake_ok(trunc);
    const std::string q = command_packet(3, "SELECT * FROM t WHERE x='S3CR3T_TRUNC'");
    trunc.feed(Direction::kClientToServer, q.substr(0, q.size() - 4));
    trunc.finish();
    const auto* ts = find_obs(trunc.observations, RecordKind::kStatement, 1);
    CHECK(ts != nullptr);
    CHECK(is_reason(*ts, "mysql.sql_template", "R_REASSEMBLY_INCOMPLETE"));
    CHECK(is_reason(*ts, "mysql.sql_sha256", "R_REASSEMBLY_INCOMPLETE"));
    const auto* tses = find_obs(trunc.observations, RecordKind::kSession);
    CHECK(tses != nullptr);
    CHECK(get_str(*tses, "mysql.connection_outcome", str) &&
          str == "incomplete");
    CHECK(dump_observations(trunc.observations).find("S3CR3T_TRUNC") ==
          std::string::npos);

    // Malformed greeting (protocol version != 10).
    Harness mal;
    std::string bad;
    bad.push_back(0x09);
    bad += cstr("5.5.0");
    bad += le32(1);
    bad += std::string(8, '\0');
    bad.push_back('\0');
    bad += le16(0);
    bad += std::string(20, '\0');
    mal.feed(Direction::kServerToClient, packet(bad, 0));
    mal.finish();
    const auto* ms = find_obs(mal.observations, RecordKind::kSession);
    CHECK(ms != nullptr);
    CHECK(get_str(*ms, "mysql.connection_outcome", str) && str == "incomplete");
    for (const auto& cell : ms->fields) {
        if (cell.canonical_name == "mysql.connection_outcome") {
            CHECK(cell.state == FieldState::kPresent);
            continue;
        }
        CHECK(cell.state == FieldState::kNotObserved);
        CHECK(cell.reason_code.has_value() &&
              *cell.reason_code == xbits::db::ReasonCode::kMalformedRecord);
    }

    // Unknown command opcode -> R_FIELD_ENUM_UNKNOWN.
    Harness unk;
    feed_handshake_ok(unk);
    unk.feed(Direction::kClientToServer, command_packet(0x7f));
    unk.finish();
    const auto* us = find_obs(unk.observations, RecordKind::kStatement, 1);
    CHECK(us != nullptr);
    CHECK(is_reason(*us, "mysql.command", "R_FIELD_ENUM_UNKNOWN"));
    CHECK(get_str(*us, "mysql.error_phase", str) && str == "protocol");
    const auto* unks = find_obs(unk.observations, RecordKind::kSession);
    CHECK(unks != nullptr);
    CHECK(get_str(*unks, "mysql.connection_outcome", str) &&
          str == "incomplete");
    CHECK(get_str(*unks, "mysql.error_phase", str) && str == "protocol");
    CHECK(std::find(unks->record_reason_codes.begin(),
                    unks->record_reason_codes.end(),
                    xbits::db::ReasonCode::kFieldDecodeUnsupported) !=
          unks->record_reason_codes.end());
    CHECK(dump_observations(unk.observations).find("R_ANALYZER_UNAVAILABLE") ==
          std::string::npos);

    // Overlong SQL -> R_FIELD_DECODE_UNSUPPORTED; split failure too.
    Harness ov;
    feed_handshake_ok(ov);
    ov.feed(Direction::kClientToServer,
            command_packet(3, "SELECT " + std::string(4100, 'a')));
    ov.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 1));
    ov.finish();
    const auto* os = find_obs(ov.observations, RecordKind::kStatement, 1);
    CHECK(os != nullptr);
    CHECK(is_reason(*os, "mysql.sql_template",
                    "R_FIELD_DECODE_UNSUPPORTED"));
    CHECK(is_reason(*os, "mysql.sql_sha256",
                    "R_FIELD_DECODE_UNSUPPORTED"));
    CHECK(std::find(os->health.reason_codes.begin(),
                    os->health.reason_codes.end(),
                    xbits::db::ReasonCode::kFieldDecodeUnsupported) !=
          os->health.reason_codes.end());

    Harness split;
    feed_handshake_ok(split);
    split.feed(Direction::kClientToServer,
               command_packet(3, "SELECT 'unterminated S3CR3T_SPLIT"));
    split.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 1));
    split.finish();
    const auto* ss = find_obs(split.observations, RecordKind::kStatement, 1);
    CHECK(ss != nullptr);
    CHECK(is_reason(*ss, "mysql.sql_template",
                    "R_FIELD_DECODE_UNSUPPORTED"));
    CHECK(dump_observations(split.observations).find("S3CR3T_SPLIT") ==
          std::string::npos);
}


void test_mysql_registry_and_external_faults() {
    for (const auto proto : {xbits::db::Protocol::kPostgresql,
                             xbits::db::Protocol::kMysql,
                             xbits::db::Protocol::kRedis}) {
        auto decoder = xbits::db::DecoderRegistry::Instance().Create(proto);
        CHECK(decoder != nullptr);
        CHECK(decoder->protocol_name() == xbits::db::ToString(proto));
        const auto parsed = xbits::db::ParseProtocol(decoder->protocol_name());
        CHECK(parsed.has_value() && *parsed == proto);
        CHECK(std::string(xbits::db::AnalyzerComponent(proto)) ==
              std::string("xbits/db/") + std::string(xbits::db::ToString(proto)));
    }

    Harness mal;
    feed_handshake_ok(mal);
    mal.decoder.NotifyMalformed(mal.ts);
    mal.decoder.NotifyMalformed(mal.ts + 7);
    auto first = mal.decoder.Finish(mal.ts + 10);
    auto second = mal.decoder.Finish(mal.ts + 20);
    CHECK(!first.observations.empty());
    CHECK(second.observations.empty());
    for (const auto& o : first.observations) {
        CHECK(xbits::db::ValidateObservation(o).empty());
    }
    const auto* ms = find_obs(first.observations, RecordKind::kSession);
    CHECK(ms != nullptr);
    std::string s;
    CHECK(get_str(*ms, "mysql.connection_outcome", s) && s == "incomplete");
    CHECK(ms->visibility == xbits::db::Visibility::kMalformed);
    CHECK(get_str(*ms, "mysql.username", s) && s == "alice");
    CHECK(is_reason(*ms, "mysql.error_phase", "R_MALFORMED_RECORD"));
    CHECK(std::find(ms->record_reason_codes.begin(),
                    ms->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          ms->record_reason_codes.end());

    Harness both;
    feed_handshake_ok(both);
    both.decoder.NotifyCaptureLoss(both.ts);
    both.decoder.NotifyMalformed(both.ts + 1);
    both.finish();
    const auto* bs = find_obs(both.observations, RecordKind::kSession);
    CHECK(bs != nullptr);
    CHECK(get_str(*bs, "mysql.connection_outcome", s) && s == "incomplete");
    CHECK(bs->visibility == xbits::db::Visibility::kCaptureLoss);
    CHECK(is_reason(*bs, "mysql.error_phase", "R_CAPTURE_LOSS"));
    CHECK(std::find(bs->record_reason_codes.begin(),
                    bs->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          bs->record_reason_codes.end());

    Harness early;
    early.feed(Direction::kServerToClient,
               greeting("8.0.36", 42, kCaps | 0x00000800u,
                        "caching_sha2_password"));
    early.feed(Direction::kClientToServer, ssl_request_packet());
    early.feed(Direction::kClientToServer,
               tls_record(0x16, tls_handshake(1, minimal_client_hello_body()), 0x01));
    early.feed(Direction::kClientToServer,
               tls_record(0x14, std::string(1, '\x01'), 0x03));
    early.feed(Direction::kServerToClient,
               tls_record(0x16, tls_handshake(2, minimal_server_hello_body()), 0x03));
    early.finish();
    const auto* es = find_obs(early.observations, RecordKind::kSession);
    CHECK(es != nullptr);
    CHECK(get_str(*es, "mysql.connection_outcome", s) && s == "incomplete");
    CHECK(!is_reason(*es, "mysql.username", "R_ENCRYPTED_CONTENT"));
    CHECK(is_reason(*es, "mysql.ssl_negotiated",
                    "R_REASSEMBLY_INCOMPLETE"));
    CHECK(std::find(es->record_reason_codes.begin(),
                    es->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          es->record_reason_codes.end());
    // Invalid UTF-8 in greeting server_version: field fails closed.
    const std::vector<std::string> invalid_utf8 = {
        std::string("\x80", 1),
        std::string("\xc3", 1),
        std::string("\xed\xa0\x80", 3),
        std::string("\xc0\xaf", 2),
        std::string("\xff", 1),
    };
    for (const auto& suffix : invalid_utf8) {
        Harness bad_utf8;
        bad_utf8.feed(Direction::kServerToClient,
                      greeting("8.0." + suffix, 42, kCaps,
                               "caching_sha2_password"));
        bad_utf8.feed(Direction::kClientToServer,
                      handshake_response("alice", "appdb",
                                         "caching_sha2_password", "secret"));
        bad_utf8.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 2));
        bad_utf8.finish();
        const auto* bv =
            find_obs(bad_utf8.observations, RecordKind::kSession);
        CHECK(bv != nullptr);
        CHECK(is_reason(*bv, "mysql.server_version", "R_MALFORMED_RECORD"));
        CHECK(get_str(*bv, "mysql.connection_outcome", s) &&
              s == "incomplete");
        CHECK(all_observation_text_valid(bad_utf8.observations));
        for (const auto& o : bad_utf8.observations) {
            CHECK(xbits::db::ValidateObservation(o).empty());
        }
    }

    // Unsupported negotiated client charset in HandshakeResponse41.
    Harness bad_charset;
    bad_charset.feed(Direction::kServerToClient,
                     greeting("8.0.36", 42, kCaps,
                              "caching_sha2_password"));
    std::string resp = handshake_response(
        "alice", "appdb", "caching_sha2_password", "secret");
    CHECK(resp.size() > 12);
    resp[4 + 8] = static_cast<char>(0x3f); // binary collation, unsupported
    bad_charset.feed(Direction::kClientToServer, resp);
    bad_charset.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 2));
    bad_charset.feed(Direction::kClientToServer, command_packet(3, "SELECT 1"));
    bad_charset.feed(Direction::kServerToClient, ok_packet(0, 0x0002, 1));
    bad_charset.finish();
    const auto* bcs = find_obs(bad_charset.observations, RecordKind::kSession);
    CHECK(bcs != nullptr);
    CHECK(is_reason(*bcs, "mysql.server_version",
                    "R_FIELD_DECODE_UNSUPPORTED"));
    CHECK(get_str(*bcs, "mysql.connection_outcome", s) && s == "incomplete");
    CHECK(get_str(*bcs, "mysql.auth_plugin", s) &&
          s == "caching_sha2_password");
    CHECK(is_reason(*bcs, "mysql.username", "R_FIELD_DECODE_UNSUPPORTED"));
    CHECK(is_reason(*bcs, "mysql.schema", "R_FIELD_DECODE_UNSUPPORTED"));
    const auto* bad_stmt =
        find_obs(bad_charset.observations, RecordKind::kStatement, 1);
    CHECK(bad_stmt != nullptr);
    CHECK(get_str(*bad_stmt, "mysql.command", s) && s == "COM_QUERY");
    CHECK(is_reason(*bad_stmt, "mysql.sql_template",
                    "R_FIELD_DECODE_UNSUPPORTED"));
    CHECK(all_observation_text_valid(bad_charset.observations));
    for (const auto& o : bad_charset.observations) {
        CHECK(xbits::db::ValidateObservation(o).empty());
    }

}
} // namespace

int main() {
    const std::vector<std::pair<std::string, std::function<void()>>> tests = {
        {"sql_template_golden_vectors", test_sql_template_golden_vectors_mysql},
        {"cleartext_positive", test_mysql_cleartext_positive},
        {"no_response_ordering", test_mysql_no_response_ordering},
        {"multi_statement_and_multi_resultset",
         test_mysql_multi_statement_and_multi_resultset},
        {"prepared_statements", test_mysql_prepared_statements},
        {"change_user", test_mysql_change_user},
        {"wire_attrs_auth_switch_capture_loss",
         test_mysql_wire_attrs_auth_switch_and_capture_loss},
        {"auth_failure_and_statement_error",
         test_mysql_auth_failure_and_statement_error},
        {"latin1_charset_and_caching_sha2",
         test_mysql_latin1_charset_and_caching_sha2_auth_failure},
        {"cp1252_latin1_mapping", test_mysql_cp1252_latin1_mapping},
        {"invalid_auth_plugin_still_emits",
         test_mysql_invalid_auth_plugin_still_emits},
        {"empty_identity_fields_still_emit",
         test_mysql_empty_identity_fields_still_emit},
        {"empty_identity_transitions",
         test_mysql_empty_identity_transitions},
        {"change_user_charset_atomic",
         test_mysql_change_user_charset_atomic},
        {"fault_preservation_and_multi_error",
         test_mysql_fault_preservation_and_multi_error},
        {"ssl_request_and_tls_blind", test_mysql_ssl_request_and_tls_blind},
        {"local_infile", test_mysql_local_infile},
        {"fragmentation_truncation_malformed_enums",
         test_mysql_fragmentation_truncation_malformed_and_enums},
        {"registry_and_external_faults",
         test_mysql_registry_and_external_faults},
    };
    int failures = 0;
    for (const auto& t : tests) {
        try {
            t.second();
            std::cout << "[PASS] " << t.first << "\n";
        } catch (const std::exception& exc) {
            ++failures;
            std::cout << "[FAIL] " << t.first << ": " << exc.what() << "\n";
        }
    }
    std::cout << "MySQL decoder tests: " << (tests.size() - failures) << "/"
              << tests.size() << " passed\n";
    return failures == 0 ? 0 : 1;
}
