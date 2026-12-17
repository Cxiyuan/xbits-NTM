// Parser unit tests for the PostgreSQL wire decoder.
//
// These frames are real PostgreSQL v3 protocol wire bytes constructed for
// decoder unit tests.  They are NOT real-engine capture acceptance evidence;
// the real pcap corpus is replayed later by the probe/QA harness.
#include <algorithm>
#include <cstdint>
#include <cstdlib>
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
#include "common/sha256.h"
#include "common/unicode.h"

using xbits::db::Direction;
using xbits::db::FieldState;
using xbits::db::Observation;
using xbits::db::RecordKind;
using xbits::db::postgresql::Decoder;

namespace {

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            std::ostringstream oss;                                            \
            oss << __FILE__ << ":" << __LINE__ << ": CHECK failed: " #cond;     \
            throw std::runtime_error(oss.str());                               \
        }                                                                      \
    } while (0)

std::string be16(std::uint16_t v) {
    std::string s;
    s.push_back(static_cast<char>((v >> 8) & 0xff));
    s.push_back(static_cast<char>(v & 0xff));
    return s;
}

std::string be32(std::uint32_t v) {
    std::string s;
    s.push_back(static_cast<char>((v >> 24) & 0xff));
    s.push_back(static_cast<char>((v >> 16) & 0xff));
    s.push_back(static_cast<char>((v >> 8) & 0xff));
    s.push_back(static_cast<char>(v & 0xff));
    return s;
}

std::string cstr(const std::string& s) { return s + std::string(1, '\0'); }

std::string pg_msg(char type, const std::string& payload) {
    return std::string(1, type) +
           be32(static_cast<std::uint32_t>(4 + payload.size())) + payload;
}

std::string startup_msg(std::uint32_t version,
                        const std::vector<std::pair<std::string, std::string>>& params) {
    std::string body = be32(version);
    for (const auto& kv : params) {
        body += cstr(kv.first);
        body += cstr(kv.second);
    }
    body.push_back('\0');
    return be32(static_cast<std::uint32_t>(4 + body.size())) + body;
}

std::string ssl_request() { return be32(8) + be32(80877103u); }

std::string auth_req(std::uint32_t code, const std::string& extra = {}) {
    return pg_msg('R', be32(code) + extra);
}

std::string error_response(
    const std::vector<std::pair<char, std::string>>& fields) {
    std::string payload;
    for (const auto& f : fields) {
        payload.push_back(f.first);
        payload += cstr(f.second);
    }
    payload.push_back('\0');
    return pg_msg('E', payload);
}

std::string row_description(std::uint16_t ncols) {
    std::string payload = be16(ncols);
    for (std::uint16_t i = 0; i < ncols; ++i) {
        payload += cstr("col" + std::to_string(i));
        payload += std::string(18, '\0');
    }
    return pg_msg('T', payload);
}

std::string data_row(const std::vector<std::optional<std::string>>& values) {
    std::string payload = be16(static_cast<std::uint16_t>(values.size()));
    for (const auto& v : values) {
        if (!v.has_value()) {
            payload += be32(0xffffffffu);
        } else {
            payload += be32(static_cast<std::uint32_t>(v->size()));
            payload += *v;
        }
    }
    return pg_msg('D', payload);
}

std::string command_complete(const std::string& tag) {
    return pg_msg('C', cstr(tag));
}

std::string ready_for_query(char status) {
    return pg_msg('Z', std::string(1, status));
}

std::string param_status(const std::string& key, const std::string& value) {
    return pg_msg('S', cstr(key) + cstr(value));
}

std::string tls_record(std::uint8_t type, const std::string& payload,
                       std::uint8_t minor = 0x03) {
    std::string b;
    b.push_back(static_cast<char>(type));
    b.push_back(static_cast<char>(0x03));
    b.push_back(static_cast<char>(minor));
    b += be16(static_cast<std::uint16_t>(payload.size()));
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

std::string parse_msg(const std::string& name, const std::string& sql) {
    return pg_msg('P', cstr(name) + cstr(sql) + be16(0));
}

std::string bind_msg(const std::string& portal, const std::string& stmt,
                     const std::vector<std::optional<std::string>>& params) {
    std::string payload = cstr(portal) + cstr(stmt);
    payload += be16(0);
    payload += be16(static_cast<std::uint16_t>(params.size()));
    for (const auto& p : params) {
        if (!p.has_value()) {
            payload += be32(0xffffffffu);
        } else {
            payload += be32(static_cast<std::uint32_t>(p->size()));
            payload += *p;
        }
    }
    payload += be16(0);
    return pg_msg('B', payload);
}

std::string execute_msg(const std::string& portal) {
    return pg_msg('E', cstr(portal) + be32(0));
}

std::string sync_msg() { return pg_msg('S', ""); }

struct Harness {
    Decoder decoder;
    std::vector<Observation> observations;
    std::int64_t ts = 1000000000;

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

void feed_startup_and_auth_ok(Harness& h, const std::string& user = "alice",
                              const std::string& db = "appdb") {
    h.feed(Direction::kClientToServer,
           startup_msg(196608,
                       {{"user", user},
                        {"database", db},
                        {"application_name", "reporting-tool"},
                        {"client_encoding", "UTF8"}}));
    h.feed(Direction::kServerToClient, auth_req(5, std::string(4, '\x11')));
    h.feed(Direction::kClientToServer,
           pg_msg('p', "S3CR3T_PG_PASSWORD_DO_NOT_LEAK" + std::string(1, '\0')));
    h.feed(Direction::kServerToClient, auth_req(0));
    h.feed(Direction::kServerToClient, param_status("server_version", "16.2"));
    h.feed(Direction::kServerToClient, param_status("client_encoding", "UTF8"));
    h.feed(Direction::kServerToClient, ready_for_query('I'));
}

std::string minimal_client_hello_body() {
    std::string b;
    b += std::string("\x03\x03", 2);          // legacy_version
    b += std::string(32, 'R');                 // random
    b.push_back('\0');                        // empty session_id
    b += std::string("\x00\x04\xc0\x30\x00\x2f", 6); // cipher suites
    b += std::string("\x01\x00", 2);          // compression methods
    return b;
}

std::string minimal_server_hello_body() {
    std::string b;
    b += std::string("\x03\x03", 2);          // legacy_version
    b += std::string(32, 'S');                 // random
    b.push_back('\0');                        // empty session_id
    b += std::string("\xc0\x30", 2);          // cipher suite
    b.push_back('\0');                        // compression
    return b;
}

void feed_pg_tls_full(Harness& h, bool with_ssl_request = true) {
    if (with_ssl_request) {
        h.feed(Direction::kClientToServer, ssl_request());
        h.feed(Direction::kServerToClient, "S");
    }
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
           tls_record(0x17, "S3CR3T_PG_ENCRYPTED_APP_DATA", 0x03));
}

void test_sql_template_golden_vectors() {
    struct Vec {
        std::string input;
        std::string expected_template;
        std::string expected_sha;
    };
    const std::vector<Vec> vecs = {
        {"SELECT * FROM users WHERE id = 42 AND name = 'alice' AND flag = x'deadbeef'",
         "SELECT * FROM users WHERE id = ? AND name = ? AND flag = ?",
         "4441a08254cfa81cb8c9cd38aac02ca3e7d33f2b8348b04c41b832ae861c9895"},
        {"select  N'Bob' , 3.14e-2 , 0x1F from t /* c */ where a=1 -- tail\n;",
         "select ? , ? , ? from t where a=?",
         "ec2a434e41291736b4479119bf90aa3d7d29c723244c45483888d3553930264c"},
        {"SELECT $$hello 'x'$$, $tag$body$tag$, \"col\" FROM t;",
         "SELECT ?, ?, ? FROM t",
         "b1f1385630b68233093109961abeb18ed981e50cce5fcb93982d5fac641009b9"},
        {"SELECT E'it\\'s', b'101', X'0A', .5, 1e+3 FROM t;",
         "SELECT ?, ?, ?, ?, ? FROM t",
         "33282032a428991af940574f39c3b160000408634a5ef289e04a8f78f16647c5"},
        {"SELECT * FROM t WHERE name = '张三' AND n = 100;",
         "SELECT * FROM t WHERE name = ? AND n = ?",
         "daa8b81803f9083d01e8fd69358e73ffda6eaff8d9c69ba64bd5b39e62aabdef"},
    };
    for (const auto& v : vecs) {
        const auto normalized = xbits::db::NormalizeSqlTemplate(v.input);
        CHECK(normalized.status == xbits::db::AlgorithmStatus::kOk);
        CHECK(normalized.sql_template == v.expected_template);
        CHECK(normalized.sha256 == v.expected_sha);
    }
    for (const char* bad :
         {"SELECT 'unterminated", "SELECT 1 /* nested /* x */ */",
          "SELECT 1 # comment", "   ;  "}) {
        CHECK(xbits::db::NormalizeSqlTemplate(bad).status ==
              xbits::db::AlgorithmStatus::kMalformedRecord);
    }
    // Overlong normalized template (>4096 Unicode scalars).
    const std::string overlong = "SELECT " + std::string(4100, 'a');
    CHECK(xbits::db::NormalizeSqlTemplate(overlong).status ==
          xbits::db::AlgorithmStatus::kDecodeUnsupported);
}

void test_postgresql_cleartext_positive_simple_query() {
    Harness h;
    feed_startup_and_auth_ok(h);
    const std::string sql =
        "SELECT * FROM users WHERE phone='+8613800000000' AND email='alice@example.test'";
    h.feed(Direction::kClientToServer, pg_msg('Q', cstr(sql)));
    h.feed(Direction::kServerToClient, row_description(2));
    h.feed(Direction::kServerToClient,
           data_row({std::string("S3CR3T_PG_RESULT_ROW"), std::nullopt}));
    h.feed(Direction::kServerToClient, command_complete("SELECT 1"));
    h.feed(Direction::kServerToClient, ready_for_query('I'));
    h.finish();

    const auto* session = find_obs(h.observations, RecordKind::kSession);
    CHECK(session != nullptr);
    std::string s;
    bool b = false;
    std::uint64_t u = 0;
    CHECK(get_str(*session, "postgresql.protocol_version", s) && s == "3.0");
    CHECK(get_bool(*session, "postgresql.ssl_requested", b) && b == false);
    CHECK(get_bool(*session, "postgresql.ssl_negotiated", b) && b == false);
    CHECK(get_str(*session, "postgresql.database", s) && s == "appdb");
    CHECK(get_str(*session, "postgresql.username", s) && s == "alice");
    CHECK(get_str(*session, "postgresql.application_name", s) &&
          s == "reporting-tool");
    CHECK(get_str(*session, "postgresql.client_encoding", s) && s == "UTF8");
    CHECK(get_str(*session, "postgresql.auth_mechanism", s) && s == "md5");
    CHECK(get_bool(*session, "postgresql.auth_success", b) && b == true);
    CHECK(get_str(*session, "postgresql.server_version", s) && s == "16.2");
    CHECK(get_str(*session, "postgresql.connection_outcome", s) && s == "ok");
    CHECK(get_str(*session, "postgresql.transaction_status", s) &&
          s == "idle");
    CHECK(is_state(*session, "postgresql.sqlstate", FieldState::kAbsent));
    CHECK(is_reason(*session, "postgresql.sqlstate",
                    "R_FIELD_STRUCTURALLY_ABSENT"));

    const auto* stmt =
        find_obs(h.observations, RecordKind::kStatement, 1);
    CHECK(stmt != nullptr);
    CHECK(get_str(*stmt, "postgresql.query_kind", s) && s == "simple");
    CHECK(get_str(*stmt, "postgresql.sql_template", s) &&
          s == "SELECT * FROM users WHERE phone=? AND email=?");
    const std::string tmpl = s;
    CHECK(get_str(*stmt, "postgresql.sql_sha256", s) &&
          s == xbits::db::Sha256Hex(tmpl));
    CHECK(get_str(*stmt, "postgresql.command_tag", s) && s == "SELECT");
    CHECK(get_bool(*stmt, "postgresql.copy_mode", b) && b == false);
    CHECK(is_state(*stmt, "postgresql.raw_sql_ref", FieldState::kNotApplicable));
    CHECK(is_reason(*stmt, "postgresql.raw_sql_ref",
                    "R_FIELD_NOT_APPLICABLE"));
    CHECK(field(*stmt, "postgresql.transaction_status") == nullptr);

    const auto* rs = find_obs(h.observations, RecordKind::kResultSet, 1, 1);
    CHECK(rs != nullptr);
    CHECK(get_uint(*rs, "postgresql.statement_index", u) && u == 1);
    CHECK(get_uint(*rs, "postgresql.resultset_index", u) && u == 1);
    CHECK(get_uint(*rs, "postgresql.row_count", u) && u == 1);

    const std::string dump = dump_observations(h.observations);
    for (const char* forbidden :
         {"S3CR3T_PG_PASSWORD_DO_NOT_LEAK", "S3CR3T_PG_RESULT_ROW",
          "+8613800000000", "alice@example.test"}) {
        CHECK(dump.find(forbidden) == std::string::npos);
    }
}

void test_postgresql_extended_query_insert_and_multi() {
    Harness h;
    feed_startup_and_auth_ok(h);
    const std::string sql = "INSERT INTO audit(msg) VALUES('S3CR3T_PG_PARAM')";
    h.feed(Direction::kClientToServer, parse_msg("s1", sql));
    h.feed(Direction::kClientToServer,
           bind_msg("p1", "s1", {std::string("S3CR3T_PG_BIND_VALUE")}));
    h.feed(Direction::kClientToServer, execute_msg("p1"));
    h.feed(Direction::kClientToServer, sync_msg());
    h.feed(Direction::kServerToClient, pg_msg('1', ""));
    h.feed(Direction::kServerToClient, pg_msg('2', ""));
    h.feed(Direction::kServerToClient, command_complete("INSERT 0 1"));
    h.feed(Direction::kServerToClient, ready_for_query('T'));
    h.finish();

    const auto* stmt = find_obs(h.observations, RecordKind::kStatement, 1);
    CHECK(stmt != nullptr);
    std::string s;
    std::uint64_t u = 0;
    CHECK(get_str(*stmt, "postgresql.query_kind", s) && s == "extended");
    CHECK(get_str(*stmt, "postgresql.portal_name", s) && s == "p1");
    CHECK(get_str(*stmt, "postgresql.sql_template", s) &&
          s == "INSERT INTO audit(msg) VALUES(?)");
    CHECK(get_str(*stmt, "postgresql.command_tag", s) && s == "INSERT");
    CHECK(field(*stmt, "postgresql.row_count") == nullptr);
    CHECK(field(*stmt, "postgresql.resultset_index") == nullptr);
    const auto* irs = find_obs(h.observations, RecordKind::kResultSet, 1, 1);
    CHECK(irs != nullptr);
    CHECK(get_uint(*irs, "postgresql.row_count", u) && u == 1);
    CHECK(get_uint(*irs, "postgresql.resultset_index", u) && u == 1);
    const auto* session = find_obs(h.observations, RecordKind::kSession);
    CHECK(session != nullptr);
    CHECK(get_str(*session, "postgresql.transaction_status", s) &&
          s == "in_transaction");
    CHECK(get_str(*session, "postgresql.connection_outcome", s) && s == "ok");

    const std::string dump = dump_observations(h.observations);
    for (const char* forbidden :
         {"S3CR3T_PG_PARAM", "S3CR3T_PG_BIND_VALUE"}) {
        CHECK(dump.find(forbidden) == std::string::npos);
    }

    // Simple query with multiple top-level statements: independent indexes and
    // templates, never concatenated.
    Harness m;
    feed_startup_and_auth_ok(m);
    m.feed(Direction::kClientToServer,
           pg_msg('Q', cstr("SELECT 1; UPDATE t SET x='S3CR3T_PG_MULTI'")));
    m.feed(Direction::kServerToClient, row_description(1));
    m.feed(Direction::kServerToClient, data_row({std::string("1")}));
    m.feed(Direction::kServerToClient, command_complete("SELECT 1"));
    m.feed(Direction::kServerToClient, command_complete("UPDATE 1"));
    m.feed(Direction::kServerToClient, ready_for_query('I'));
    m.finish();
    const auto* st1 = find_obs(m.observations, RecordKind::kStatement, 1);
    const auto* st2 = find_obs(m.observations, RecordKind::kStatement, 2);
    CHECK(st1 != nullptr && st2 != nullptr);
    CHECK(get_str(*st2, "postgresql.sql_template", s) &&
          s == "UPDATE t SET x=?");
    CHECK(get_str(*st2, "postgresql.command_tag", s) && s == "UPDATE");
    CHECK(field(*st2, "postgresql.row_count") == nullptr);
    CHECK(field(*st2, "postgresql.resultset_index") == nullptr);
    const auto* urs = find_obs(m.observations, RecordKind::kResultSet, 2, 1);
    CHECK(urs != nullptr);
    CHECK(get_uint(*urs, "postgresql.row_count", u) && u == 1);
    CHECK(get_uint(*st1, "postgresql.statement_index", u) && u == 1);
    CHECK(m.observations.size() >= 4);
    CHECK(dump_observations(m.observations).find("S3CR3T_PG_MULTI") ==
          std::string::npos);
}

void test_postgresql_copy() {
    Harness h;
    feed_startup_and_auth_ok(h);
    h.feed(Direction::kClientToServer, pg_msg('Q', cstr("COPY t FROM STDIN")));
    std::string copy_in = std::string(1, '\0') + be16(1) + be16(0);
    h.feed(Direction::kServerToClient, pg_msg('G', copy_in));
    h.feed(Direction::kClientToServer,
           pg_msg('d', "S3CR3T_PG_COPY_LINE_1\n"));
    h.feed(Direction::kClientToServer,
           pg_msg('d', "S3CR3T_PG_COPY_LINE_2\n"));
    h.feed(Direction::kClientToServer, pg_msg('c', ""));
    h.feed(Direction::kServerToClient, command_complete("COPY 2"));
    h.feed(Direction::kServerToClient, ready_for_query('I'));
    h.finish();

    const auto* stmt = find_obs(h.observations, RecordKind::kStatement, 1);
    CHECK(stmt != nullptr);
    std::string s;
    bool b = false;
    std::uint64_t u = 0;
    CHECK(get_bool(*stmt, "postgresql.copy_mode", b) && b == true);
    CHECK(get_str(*stmt, "postgresql.copy_direction", s) && s == "to_server");
    CHECK(get_uint(*stmt, "postgresql.copy_bytes", u) && u > 0);
    CHECK(get_str(*stmt, "postgresql.command_tag", s) && s == "COPY");
    const auto* crs = find_obs(h.observations, RecordKind::kResultSet, 1, 1);
    CHECK(crs != nullptr);
    CHECK(get_uint(*crs, "postgresql.row_count", u) && u == 2);
    const std::string dump = dump_observations(h.observations);
    CHECK(dump.find("S3CR3T_PG_COPY_LINE") == std::string::npos);
}

void test_postgresql_errors_and_multi_error_hash() {
    Harness h;
    feed_startup_and_auth_ok(h);
    h.feed(Direction::kClientToServer, pg_msg('Q', cstr("SELECT * FROM missing")));
    const std::string msg = "S3CR3T_PG_ERROR_TEXT relation missing";
    h.feed(Direction::kServerToClient,
           error_response({{'S', "ERROR"}, {'C', "42P01"}, {'M', msg}}));
    h.feed(Direction::kServerToClient, ready_for_query('I'));
    h.finish();

    const auto* stmt = find_obs(h.observations, RecordKind::kStatement, 1);
    CHECK(stmt != nullptr);
    std::string s;
    CHECK(get_str(*stmt, "postgresql.sqlstate", s) && s == "42P01");
    CHECK(get_str(*stmt, "postgresql.error_phase", s) && s == "statement");
    CHECK(get_str(*stmt, "postgresql.error_message_sha256", s) &&
          s == xbits::db::Sha256Hex(msg));
    const auto* session = find_obs(h.observations, RecordKind::kSession);
    CHECK(session != nullptr);
    CHECK(get_str(*session, "postgresql.connection_outcome", s) && s == "error");
    CHECK(dump_observations(h.observations)
              .find("S3CR3T_PG_ERROR_TEXT") == std::string::npos);

    // Authentication failure.
    Harness af;
    af.feed(Direction::kClientToServer,
            startup_msg(196608,
                        {{"user", "alice"}, {"database", "appdb"}}));
    af.feed(Direction::kServerToClient, auth_req(5, std::string(4, '\x22')));
    af.feed(Direction::kClientToServer,
            pg_msg('p', "S3CR3T_PG_WRONG_PASSWORD" + std::string(1, '\0')));
    const std::string auth_msg = "password authentication failed for user \"alice\"";
    af.feed(Direction::kServerToClient,
            error_response({{'S', "FATAL"}, {'C', "28P01"}, {'M', auth_msg}}));
    af.finish();
    const auto* afs = find_obs(af.observations, RecordKind::kSession);
    CHECK(afs != nullptr);
    bool b = false;
    CHECK(get_bool(*afs, "postgresql.auth_success", b) && b == false);
    CHECK(get_str(*afs, "postgresql.auth_mechanism", s) && s == "md5");
    CHECK(get_str(*afs, "postgresql.connection_outcome", s) &&
          s == "auth_failed");
    CHECK(get_str(*afs, "postgresql.sqlstate", s) && s == "28P01");
    CHECK(get_str(*afs, "postgresql.error_phase", s) && s == "auth");
    CHECK(get_str(*afs, "postgresql.error_message_sha256", s) &&
          s == xbits::db::Sha256Hex(auth_msg));
    CHECK(dump_observations(af.observations)
              .find("S3CR3T_PG_WRONG_PASSWORD") == std::string::npos);

    // Two different error messages in one session: session-level hash cannot
    // pick/concatenate; each statement keeps its own hash.
    Harness me;
    feed_startup_and_auth_ok(me);
    me.feed(Direction::kClientToServer, pg_msg('Q', cstr("SELECT 1")));
    me.feed(Direction::kServerToClient,
            error_response({{'C', "42P01"}, {'M', "first error"}}));
    me.feed(Direction::kServerToClient, ready_for_query('I'));
    me.feed(Direction::kClientToServer, pg_msg('Q', cstr("SELECT 2")));
    me.feed(Direction::kServerToClient,
            error_response({{'C', "42P01"}, {'M', "second error"}}));
    me.feed(Direction::kServerToClient, ready_for_query('I'));
    me.finish();
    const auto* mes = find_obs(me.observations, RecordKind::kSession);
    CHECK(mes != nullptr);
    CHECK(is_reason(*mes, "postgresql.error_message_sha256",
                    "R_FIELD_DECODE_UNSUPPORTED"));
    CHECK(get_str(*mes, "postgresql.sqlstate", s) && s == "42P01");
    const std::string dump = dump_observations(me.observations);
    CHECK(dump.find("first error") == std::string::npos);
    CHECK(dump.find("second error") == std::string::npos);

    // Empty M field hashes the empty byte string.
    Harness em;
    feed_startup_and_auth_ok(em);
    em.feed(Direction::kClientToServer, pg_msg('Q', cstr("SELECT 1")));
    em.feed(Direction::kServerToClient,
            error_response({{'C', "42601"}, {'M', ""}}));
    em.feed(Direction::kServerToClient, ready_for_query('I'));
    em.finish();
    const auto* ems = find_obs(em.observations, RecordKind::kStatement, 1);
    CHECK(ems != nullptr);
    CHECK(get_str(*ems, "postgresql.error_message_sha256", s) &&
          s == xbits::db::Sha256Hex(""));
}

void test_postgresql_ssl_and_tls() {
    // SSLRequest rejected with 'N' (complete clear observation).
    Harness rej;
    rej.feed(Direction::kClientToServer, ssl_request());
    rej.feed(Direction::kServerToClient, "N");
    rej.feed(Direction::kClientToServer,
             startup_msg(196608,
                         {{"user", "alice"}, {"database", "appdb"}}));
    rej.feed(Direction::kServerToClient, auth_req(0));
    rej.feed(Direction::kServerToClient, ready_for_query('I'));
    rej.finish();
    const auto* rs = find_obs(rej.observations, RecordKind::kSession);
    CHECK(rs != nullptr);
    bool b = false;
    std::string s;
    CHECK(get_bool(*rs, "postgresql.ssl_requested", b) && b == true);
    CHECK(get_bool(*rs, "postgresql.ssl_negotiated", b) && b == false);
    CHECK(get_str(*rs, "postgresql.connection_outcome", s) && s == "ok");

    // SSLRequest accepted, no TLS bytes yet -> fault incomplete, not encrypted.
    Harness half;
    half.feed(Direction::kClientToServer, ssl_request());
    half.feed(Direction::kServerToClient, "S");
    half.finish();
    const auto* hs = find_obs(half.observations, RecordKind::kSession);
    CHECK(hs != nullptr);
    CHECK(get_bool(*hs, "postgresql.ssl_requested", b) && b == true);
    CHECK(is_reason(*hs, "postgresql.ssl_negotiated",
                    "R_REASSEMBLY_INCOMPLETE"));
    CHECK(is_reason(*hs, "postgresql.username", "R_REASSEMBLY_INCOMPLETE"));
    CHECK(get_str(*hs, "postgresql.connection_outcome", s) &&
          s == "incomplete");
    CHECK(!is_reason(*hs, "postgresql.username", "R_ENCRYPTED_CONTENT"));

    // ClientHello-only (valid record but no ServerHello/CCS/Finished) -> fault.
    Harness chonly;
    chonly.feed(Direction::kClientToServer, ssl_request());
    chonly.feed(Direction::kServerToClient, "S");
    chonly.feed(Direction::kClientToServer,
                tls_record(0x16, tls_handshake(1, minimal_client_hello_body()), 0x01));
    chonly.finish();
    const auto* cs = find_obs(chonly.observations, RecordKind::kSession);
    CHECK(cs != nullptr);
    CHECK(get_str(*cs, "postgresql.connection_outcome", s) &&
          s == "incomplete");
    CHECK(is_reason(*cs, "postgresql.ssl_negotiated",
                    "R_REASSEMBLY_INCOMPLETE"));
    CHECK(is_reason(*cs, "postgresql.username", "R_REASSEMBLY_INCOMPLETE"));
    CHECK(!is_reason(*cs, "postgresql.username", "R_ENCRYPTED_CONTENT"));

    // Fake 3-byte TLS prefix / invalid handshake payload -> malformed fault,
    // never encrypted.
    Harness fake;
    fake.feed(Direction::kClientToServer, ssl_request());
    fake.feed(Direction::kServerToClient, "S");
    fake.feed(Direction::kClientToServer,
              std::string("\x16\x03\x01\x00\x10S3CR3T_PG_TLS_CLIENT_HELLO",
                          4 + 24));
    fake.finish();
    const auto* fs = find_obs(fake.observations, RecordKind::kSession);
    CHECK(fs != nullptr);
    CHECK(get_str(*fs, "postgresql.connection_outcome", s) &&
          s == "incomplete");
    CHECK(is_reason(*fs, "postgresql.ssl_negotiated",
                    "R_REASSEMBLY_INCOMPLETE"));
    CHECK(is_reason(*fs, "postgresql.username", "R_REASSEMBLY_INCOMPLETE"));
    CHECK(std::find(fs->record_reason_codes.begin(),
                    fs->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          fs->record_reason_codes.end());
    CHECK(!is_reason(*fs, "postgresql.username", "R_ENCRYPTED_CONTENT"));
    CHECK(dump_observations(fake.observations).find("S3CR3T_PG_TLS") ==
          std::string::npos);

    // Zero-body ClientHello/ServerHello records must not establish crypto.
    Harness zerobody;
    zerobody.feed(Direction::kClientToServer, ssl_request());
    zerobody.feed(Direction::kServerToClient, "S");
    zerobody.feed(Direction::kClientToServer,
                  tls_record(0x16, tls_handshake(1, std::string()), 0x01));
    zerobody.feed(Direction::kServerToClient,
                  tls_record(0x16, tls_handshake(2, std::string()), 0x03));
    zerobody.finish();
    const auto* zbs = find_obs(zerobody.observations, RecordKind::kSession);
    CHECK(zbs != nullptr);
    CHECK(get_str(*zbs, "postgresql.connection_outcome", s) &&
          s == "incomplete");
    CHECK(!is_reason(*zbs, "postgresql.username", "R_ENCRYPTED_CONTENT"));
    CHECK(is_reason(*zbs, "postgresql.ssl_negotiated",
                    "R_REASSEMBLY_INCOMPLETE"));
    CHECK(std::find(zbs->record_reason_codes.begin(),
                    zbs->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          zbs->record_reason_codes.end());

    // Single-direction CCS + protected data must not establish encryption.
    Harness single_ccs;
    single_ccs.feed(Direction::kClientToServer, ssl_request());
    single_ccs.feed(Direction::kServerToClient, "S");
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
                    tls_record(0x17, "S3CR3T_PG_SINGLE_CCS", 0x03));
    single_ccs.finish();
    const auto* sccs =
        find_obs(single_ccs.observations, RecordKind::kSession);
    CHECK(sccs != nullptr);
    CHECK(get_str(*sccs, "postgresql.connection_outcome", s) &&
          s == "incomplete");
    CHECK(!is_reason(*sccs, "postgresql.username", "R_ENCRYPTED_CONTENT"));
    CHECK(is_reason(*sccs, "postgresql.ssl_negotiated",
                    "R_REASSEMBLY_INCOMPLETE"));

    // Zero-length application-data record must not set protected_data.
    Harness zero_app;
    zero_app.feed(Direction::kClientToServer, ssl_request());
    zero_app.feed(Direction::kServerToClient, "S");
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
    CHECK(get_str(*zas, "postgresql.connection_outcome", s) &&
          s == "incomplete");
    CHECK(!is_reason(*zas, "postgresql.username", "R_ENCRYPTED_CONTENT"));
    CHECK(is_reason(*zas, "postgresql.ssl_negotiated",
                    "R_REASSEMBLY_INCOMPLETE"));
    CHECK(std::find(zas->record_reason_codes.begin(),
                    zas->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          zas->record_reason_codes.end());

    // Truncated TLS record during handshake -> reassembly fault, no encrypted.
    Harness thalf;
    thalf.feed(Direction::kClientToServer, ssl_request());
    thalf.feed(Direction::kServerToClient, "S");
    thalf.feed(Direction::kClientToServer,
               tls_record(0x16, tls_handshake(1, minimal_client_hello_body()), 0x01));
    thalf.feed(Direction::kServerToClient,
               tls_record(0x16, tls_handshake(2, minimal_server_hello_body()), 0x03));
    thalf.feed(Direction::kServerToClient, std::string("\x17\x03\x03\x00\x10" "abc"));
    thalf.finish();
    const auto* ths = find_obs(thalf.observations, RecordKind::kSession);
    CHECK(ths != nullptr);
    CHECK(get_str(*ths, "postgresql.connection_outcome", s) &&
          s == "incomplete");
    CHECK(!is_reason(*ths, "postgresql.username", "R_ENCRYPTED_CONTENT"));
    CHECK(is_reason(*ths, "postgresql.username", "R_REASSEMBLY_INCOMPLETE"));

    // Full TLS handshake evidence -> encrypted complete session.
    Harness tls;
    feed_pg_tls_full(tls);
    tls.finish();
    const auto* ts = find_obs(tls.observations, RecordKind::kSession);
    CHECK(ts != nullptr);
    CHECK(get_bool(*ts, "postgresql.ssl_requested", b) && b == true);
    CHECK(get_bool(*ts, "postgresql.ssl_negotiated", b) && b == true);
    CHECK(get_str(*ts, "postgresql.connection_outcome", s) &&
          s == "encrypted");
    CHECK(is_reason(*ts, "postgresql.username", "R_ENCRYPTED_CONTENT"));
    CHECK(is_reason(*ts, "postgresql.protocol_version",
                    "R_ENCRYPTED_CONTENT"));
    CHECK(dump_observations(tls.observations).find("S3CR3T_PG_ENCRYPTED") ==
          std::string::npos);

    // B-R1: 0x0300/0x0304/0x0305 record versions are rejected; once the
    // handshake was established, TLS fields stay present, outcome/visibility
    // become malformed fault and record reasons stay sorted (encrypted rank4
    // before malformed rank8).
    auto check_pg_bad_tail = [&](std::uint8_t minor, const char* sentinel) {
        Harness bad;
        feed_pg_tls_full(bad);
        bad.feed(Direction::kServerToClient,
                 tls_record(0x17, sentinel, minor));
        bad.finish();
        const auto* bs = find_obs(bad.observations, RecordKind::kSession);
        CHECK(bs != nullptr);
        CHECK(get_str(*bs, "postgresql.connection_outcome", s) &&
              s == "incomplete");
        CHECK(get_bool(*bs, "postgresql.ssl_negotiated", b) && b == true);
        CHECK(is_reason(*bs, "postgresql.username", "R_ENCRYPTED_CONTENT"));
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
    check_pg_bad_tail(0x00, "S3CR3T_PG_BAD_VER00");
    check_pg_bad_tail(0x04, "S3CR3T_PG_BAD_VER04");
    check_pg_bad_tail(0x05, "S3CR3T_PG_BAD_VER05");

    // Whole 0x0304 chain must fail closed at ClientHello (no encryption).
    Harness chain04;
    chain04.feed(Direction::kClientToServer, ssl_request());
    chain04.feed(Direction::kServerToClient, "S");
    chain04.feed(Direction::kClientToServer,
                 tls_record(0x16,
                            tls_handshake(1, minimal_client_hello_body()),
                            0x04));
    chain04.finish();
    const auto* c04s = find_obs(chain04.observations, RecordKind::kSession);
    CHECK(c04s != nullptr);
    CHECK(get_str(*c04s, "postgresql.connection_outcome", s) &&
          s == "incomplete");
    CHECK(!is_reason(*c04s, "postgresql.username", "R_ENCRYPTED_CONTENT"));
    CHECK(is_reason(*c04s, "postgresql.ssl_negotiated",
                    "R_REASSEMBLY_INCOMPLETE"));
    CHECK(std::find(c04s->record_reason_codes.begin(),
                    c04s->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          c04s->record_reason_codes.end());

    // ClientHello body legacy_version 0x0304 is also rejected.
    Harness body04;
    std::string ch04 = minimal_client_hello_body();
    ch04[0] = static_cast<char>(0x03);
    ch04[1] = static_cast<char>(0x04);
    body04.feed(Direction::kClientToServer, ssl_request());
    body04.feed(Direction::kServerToClient, "S");
    body04.feed(Direction::kClientToServer,
                tls_record(0x16, tls_handshake(1, ch04), 0x01));
    body04.finish();
    const auto* b04s = find_obs(body04.observations, RecordKind::kSession);
    CHECK(b04s != nullptr);
    CHECK(get_str(*b04s, "postgresql.connection_outcome", s) &&
          s == "incomplete");
    CHECK(!is_reason(*b04s, "postgresql.username", "R_ENCRYPTED_CONTENT"));

    // B1: encrypted + capture loss -> fault wins outcome/visibility, inner
    // fields keep rank-4 R_ENCRYPTED_CONTENT, record reasons union sorted.
    Harness loss;
    feed_pg_tls_full(loss);
    loss.decoder.NotifyCaptureLoss(loss.ts);
    loss.finish();
    const auto* ls = find_obs(loss.observations, RecordKind::kSession);
    CHECK(ls != nullptr);
    CHECK(get_str(*ls, "postgresql.connection_outcome", s) &&
          s == "incomplete");
    CHECK(get_bool(*ls, "postgresql.ssl_negotiated", b) && b == true);
    CHECK(is_reason(*ls, "postgresql.username", "R_ENCRYPTED_CONTENT"));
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
    feed_pg_tls_full(tail);
    tail.feed(Direction::kServerToClient, std::string("\x17\x03\x03\x00\x10" "abc"));
    tail.finish();
    const auto* tls_tail = find_obs(tail.observations, RecordKind::kSession);
    CHECK(tls_tail != nullptr);
    CHECK(get_str(*tls_tail, "postgresql.connection_outcome", s) &&
          s == "incomplete");
    CHECK(get_bool(*tls_tail, "postgresql.ssl_negotiated", b) && b == true);
    CHECK(is_reason(*tls_tail, "postgresql.username", "R_ENCRYPTED_CONTENT"));
    CHECK(std::find(tls_tail->record_reason_codes.begin(),
                    tls_tail->record_reason_codes.end(),
                    xbits::db::ReasonCode::kReassemblyIncomplete) !=
          tls_tail->record_reason_codes.end());

    // B1: encrypted + malformed TLS record after handshake -> malformed fault.
    Harness encmal;
    feed_pg_tls_full(encmal);
    encmal.feed(Direction::kServerToClient,
                std::string("\x99\x03\x03\x00\x01\x00", 6));
    encmal.finish();
    const auto* ems = find_obs(encmal.observations, RecordKind::kSession);
    CHECK(ems != nullptr);
    CHECK(get_str(*ems, "postgresql.connection_outcome", s) &&
          s == "incomplete");
    CHECK(get_bool(*ems, "postgresql.ssl_negotiated", b) && b == true);
    CHECK(is_reason(*ems, "postgresql.username", "R_ENCRYPTED_CONTENT"));
    CHECK(std::find(ems->record_reason_codes.begin(),
                    ems->record_reason_codes.end(),
                    xbits::db::ReasonCode::kReassemblyIncomplete) !=
          ems->record_reason_codes.end());
    CHECK(std::find(ems->record_reason_codes.begin(),
                    ems->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          ems->record_reason_codes.end());

    // Direct TLS without SSLRequest: ClientHello-only must not be encrypted.
    Harness direct;
    direct.feed(Direction::kClientToServer,
                tls_record(0x16, tls_handshake(1, minimal_client_hello_body()), 0x01));
    direct.finish();
    const auto* ds = find_obs(direct.observations, RecordKind::kSession);
    CHECK(ds != nullptr);
    CHECK(get_str(*ds, "postgresql.connection_outcome", s) &&
          s == "incomplete");
    CHECK(!is_reason(*ds, "postgresql.username", "R_ENCRYPTED_CONTENT"));
    CHECK(is_reason(*ds, "postgresql.username", "R_REASSEMBLY_INCOMPLETE"));
}

void test_postgresql_fragmentation_truncation_malformed() {
    // Byte-by-byte fragmentation of the positive handshake/query exchange.
    Harness frag;
    const std::vector<std::pair<Direction, std::string>> frames = {
        {Direction::kClientToServer,
         startup_msg(196608, {{"user", "alice"}, {"database", "appdb"}})},
        {Direction::kServerToClient, auth_req(0)},
        {Direction::kServerToClient,
         param_status("server_version", "16.2")},
        {Direction::kServerToClient, ready_for_query('I')},
        {Direction::kClientToServer, pg_msg('Q', cstr("SELECT 1"))},
        {Direction::kServerToClient, row_description(1)},
        {Direction::kServerToClient, data_row({std::string("x")})},
        {Direction::kServerToClient, command_complete("SELECT 1")},
        {Direction::kServerToClient, ready_for_query('I')},
    };
    for (const auto& f : frames) {
        for (std::size_t i = 0; i < f.second.size(); ++i) {
            frag.feed(f.first, f.second.substr(i, 1));
        }
    }
    frag.finish();
    const auto* stmt = find_obs(frag.observations, RecordKind::kStatement, 1);
    CHECK(stmt != nullptr);
    std::string s;
    std::uint64_t u = 0;
    CHECK(get_str(*stmt, "postgresql.sql_template", s) && s == "SELECT ?");
    const auto* rs = find_obs(frag.observations, RecordKind::kResultSet, 1, 1);
    CHECK(rs != nullptr);
    CHECK(get_uint(*rs, "postgresql.row_count", u) && u == 1);

    // Truncated frontend Query frame: occupies next statement index and is
    // marked incomplete; raw SQL text must not leak.
    Harness trunc;
    feed_startup_and_auth_ok(trunc);
    const std::string q = pg_msg('Q', cstr("SELECT * FROM t WHERE x='S3CR3T_PG_TRUNC'"));
    trunc.feed(Direction::kClientToServer, q.substr(0, q.size() - 5));
    trunc.finish();
    const auto* tstmt = find_obs(trunc.observations, RecordKind::kStatement, 1);
    CHECK(tstmt != nullptr);
    CHECK(is_reason(*tstmt, "postgresql.sql_template",
                    "R_REASSEMBLY_INCOMPLETE"));
    CHECK(is_reason(*tstmt, "postgresql.sql_sha256",
                    "R_REASSEMBLY_INCOMPLETE"));
    const auto* tsess = find_obs(trunc.observations, RecordKind::kSession);
    CHECK(tsess != nullptr);
    CHECK(get_str(*tsess, "postgresql.connection_outcome", s) &&
          s == "incomplete");
    CHECK(dump_observations(trunc.observations)
              .find("S3CR3T_PG_TRUNC") == std::string::npos);

    // Malformed startup length (<8).
    Harness mal;
    mal.feed(Direction::kClientToServer, be32(4) + be32(196608));
    mal.finish();
    const auto* ms = find_obs(mal.observations, RecordKind::kSession);
    CHECK(ms != nullptr);
    CHECK(get_str(*ms, "postgresql.connection_outcome", s) &&
          s == "incomplete");
    for (const auto& cell : ms->fields) {
        if (cell.canonical_name == "postgresql.connection_outcome") {
            CHECK(cell.state == FieldState::kPresent);
            continue;
        }
        CHECK(cell.state == FieldState::kNotObserved);
        CHECK(cell.reason_code.has_value() &&
              *cell.reason_code == xbits::db::ReasonCode::kMalformedRecord);
    }
    CHECK(std::find(ms->record_reason_codes.begin(),
                    ms->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          ms->record_reason_codes.end());

    // Capture-loss notification (B7): outcome present incomplete, affected
    // statement occupies next index and fields use rank-6 R_CAPTURE_LOSS.
    Harness loss;
    feed_startup_and_auth_ok(loss);
    loss.decoder.NotifyCaptureLoss(loss.ts);
    loss.finish();
    const auto* ls = find_obs(loss.observations, RecordKind::kSession);
    CHECK(ls != nullptr);
    CHECK(get_str(*ls, "postgresql.connection_outcome", s) &&
          s == "incomplete");
    CHECK(get_str(*ls, "postgresql.username", s) && s == "alice");
    CHECK(is_reason(*ls, "postgresql.error_phase", "R_CAPTURE_LOSS"));
    CHECK(find_obs(loss.observations, RecordKind::kStatement, 1) == nullptr);
    CHECK(std::find(ls->record_reason_codes.begin(),
                    ls->record_reason_codes.end(),
                    xbits::db::ReasonCode::kCaptureLoss) !=
          ls->record_reason_codes.end());
}

void test_postgresql_capture_loss_orphan_response_not_rebound() {
    auto lost_response = [] {
        return row_description(2) +
               data_row({std::string("1"), std::string("alice")}) +
               command_complete("SELECT 1") + ready_for_query('I');
    };

    // Response to a request whose bytes were lost arrives before the next
    // request.  It must not be queued and later rebound to BEGIN.
    Harness h;
    feed_startup_and_auth_ok(h);
    h.feed(Direction::kClientToServer,
           pg_msg('Q', cstr("CREATE TABLE t(id int)")));
    h.feed(Direction::kServerToClient, command_complete("CREATE TABLE"));
    h.feed(Direction::kServerToClient, ready_for_query('I'));
    h.feed(Direction::kClientToServer,
           pg_msg('Q', cstr("INSERT INTO t VALUES (1)")));
    h.feed(Direction::kServerToClient, command_complete("INSERT 0 1"));
    h.feed(Direction::kServerToClient, ready_for_query('I'));
    h.decoder.NotifyCaptureLoss(h.ts);
    h.feed(Direction::kServerToClient, lost_response());
    h.feed(Direction::kClientToServer, pg_msg('Q', cstr("BEGIN")));
    h.feed(Direction::kServerToClient, command_complete("BEGIN"));
    h.feed(Direction::kServerToClient, ready_for_query('T'));
    h.finish();

    std::string s;
    const auto* st3 = find_obs(h.observations, RecordKind::kStatement, 3);
    CHECK(st3 != nullptr);
    CHECK(get_str(*st3, "postgresql.sql_template", s) && s == "BEGIN");
    CHECK(get_str(*st3, "postgresql.command_tag", s) && s == "BEGIN");
    CHECK(find_obs(h.observations, RecordKind::kResultSet, 3, 1) == nullptr);
    const auto* sess = find_obs(h.observations, RecordKind::kSession);
    CHECK(sess != nullptr);
    CHECK(get_str(*sess, "postgresql.connection_outcome", s) &&
          s == "incomplete");

    // Lost request: a response with no request at all must not create a
    // phantom statement or result child.
    Harness missing;
    feed_startup_and_auth_ok(missing);
    missing.decoder.NotifyCaptureLoss(missing.ts);
    missing.feed(Direction::kServerToClient, lost_response());
    missing.finish();
    CHECK(find_obs(missing.observations, RecordKind::kStatement, 1) == nullptr);
    CHECK(find_obs(missing.observations, RecordKind::kResultSet, 1, 1) ==
          nullptr);
    const auto* ms = find_obs(missing.observations, RecordKind::kSession);
    CHECK(ms != nullptr);
    CHECK(get_str(*ms, "postgresql.connection_outcome", s) &&
          s == "incomplete");

    // Out-of-order response frames: a row description starts the orphan
    // response before BEGIN is queued; its remaining rows/command tag must
    // still be discarded rather than attached to BEGIN.
    Harness reordered;
    feed_startup_and_auth_ok(reordered);
    reordered.decoder.NotifyCaptureLoss(reordered.ts);
    reordered.feed(Direction::kServerToClient, row_description(2));
    reordered.feed(Direction::kClientToServer, pg_msg('Q', cstr("BEGIN")));
    reordered.feed(Direction::kServerToClient,
                   data_row({std::string("1"), std::string("alice")}) +
                       command_complete("SELECT 1") + ready_for_query('I'));
    reordered.feed(Direction::kServerToClient, command_complete("BEGIN"));
    reordered.feed(Direction::kServerToClient, ready_for_query('T'));
    reordered.finish();
    const auto* rst =
        find_obs(reordered.observations, RecordKind::kStatement, 1);
    CHECK(rst != nullptr);
    CHECK(get_str(*rst, "postgresql.sql_template", s) && s == "BEGIN");
    CHECK(get_str(*rst, "postgresql.command_tag", s) && s == "BEGIN");
    CHECK(find_obs(reordered.observations, RecordKind::kResultSet, 1, 1) ==
          nullptr);

    // New request is queued before the stale response arrives.  The stale
    // SELECT response must not become BEGIN's command tag or result child.
    Harness stale;
    feed_startup_and_auth_ok(stale);
    stale.decoder.NotifyCaptureLoss(stale.ts);
    stale.feed(Direction::kClientToServer, pg_msg('Q', cstr("BEGIN")));
    stale.feed(Direction::kServerToClient, row_description(2));
    stale.feed(Direction::kServerToClient,
               data_row({std::string("1"), std::string("alice")}) +
                   command_complete("SELECT 1") + ready_for_query('I'));
    stale.feed(Direction::kServerToClient, command_complete("BEGIN"));
    stale.feed(Direction::kServerToClient, ready_for_query('T'));
    stale.finish();
    const auto* sst =
        find_obs(stale.observations, RecordKind::kStatement, 1);
    CHECK(sst != nullptr);
    CHECK(get_str(*sst, "postgresql.sql_template", s) && s == "BEGIN");
    CHECK(get_str(*sst, "postgresql.command_tag", s) && s == "BEGIN");
    CHECK(find_obs(stale.observations, RecordKind::kResultSet, 1, 1) ==
          nullptr);

    // An orphan batch already queued before the loss is cleared, and the
    // remaining terminal frames cannot be attached to the next request.
    Harness queued;
    feed_startup_and_auth_ok(queued);
    queued.feed(Direction::kServerToClient, row_description(2));
    queued.feed(Direction::kServerToClient,
                data_row({std::string("1"), std::string("alice")}) +
                    command_complete("SELECT 1"));
    queued.decoder.NotifyCaptureLoss(queued.ts);
    queued.feed(Direction::kServerToClient, ready_for_query('I'));
    queued.feed(Direction::kClientToServer, pg_msg('Q', cstr("BEGIN")));
    queued.feed(Direction::kServerToClient, command_complete("BEGIN"));
    queued.feed(Direction::kServerToClient, ready_for_query('T'));
    queued.finish();
    const auto* qst =
        find_obs(queued.observations, RecordKind::kStatement, 1);
    CHECK(qst != nullptr);
    CHECK(get_str(*qst, "postgresql.sql_template", s) && s == "BEGIN");
    CHECK(get_str(*qst, "postgresql.command_tag", s) && s == "BEGIN");
    CHECK(find_obs(queued.observations, RecordKind::kResultSet, 1, 1) ==
          nullptr);

    // Stale ErrorResponse: the error of the lost SELECT (SQLSTATE 22012)
    // arrives after the new BEGIN is queued.  It cannot be positively
    // attributed to BEGIN, so it must gap/resync to its own ReadyForQuery and
    // leave the genuine BEGIN CommandComplete to complete the statement.
    Harness stale_error;
    feed_startup_and_auth_ok(stale_error);
    stale_error.decoder.NotifyCaptureLoss(stale_error.ts);
    stale_error.feed(Direction::kClientToServer, pg_msg('Q', cstr("BEGIN")));
    stale_error.feed(Direction::kServerToClient,
                     error_response({{'S', "ERROR"},
                                     {'C', "22012"},
                                     {'M', "division by zero"}}));
    stale_error.feed(Direction::kServerToClient, ready_for_query('I'));
    stale_error.feed(Direction::kServerToClient, command_complete("BEGIN"));
    stale_error.feed(Direction::kServerToClient, ready_for_query('T'));
    stale_error.finish();
    const auto* est =
        find_obs(stale_error.observations, RecordKind::kStatement, 1);
    CHECK(est != nullptr);
    CHECK(get_str(*est, "postgresql.sql_template", s) && s == "BEGIN");
    CHECK(get_str(*est, "postgresql.command_tag", s) && s == "BEGIN");
    // The stale 22012 must not be rebound to BEGIN.
    CHECK(!get_str(*est, "postgresql.sqlstate", s));
    std::string est_phase;
    CHECK(!get_str(*est, "postgresql.error_phase", est_phase) ||
          est_phase != "statement");
    CHECK(find_obs(stale_error.observations, RecordKind::kResultSet, 1, 1) ==
          nullptr);
    const auto* es = find_obs(stale_error.observations, RecordKind::kSession);
    CHECK(es != nullptr);
    CHECK(get_str(*es, "postgresql.connection_outcome", s) &&
          s == "incomplete");
    CHECK(!get_str(*es, "postgresql.sqlstate", s));

    // Genuine post-loss BEGIN response: nothing stale precedes it, so the
    // positive CommandComplete path still completes the new statement.
    Harness after_gap;
    feed_startup_and_auth_ok(after_gap);
    after_gap.decoder.NotifyCaptureLoss(after_gap.ts);
    after_gap.feed(Direction::kClientToServer, pg_msg('Q', cstr("BEGIN")));
    after_gap.feed(Direction::kServerToClient, command_complete("BEGIN"));
    after_gap.feed(Direction::kServerToClient, ready_for_query('T'));
    after_gap.finish();
    const auto* gst = find_obs(after_gap.observations, RecordKind::kStatement, 1);
    CHECK(gst != nullptr);
    CHECK(get_str(*gst, "postgresql.sql_template", s) && s == "BEGIN");
    CHECK(get_str(*gst, "postgresql.command_tag", s) && s == "BEGIN");
    CHECK(find_obs(after_gap.observations, RecordKind::kResultSet, 1, 1) ==
          nullptr);

    // A genuine post-loss BEGIN response remains accepted.
    Harness normal;
    feed_startup_and_auth_ok(normal);
    normal.decoder.NotifyCaptureLoss(normal.ts);
    normal.feed(Direction::kClientToServer, pg_msg('Q', cstr("BEGIN")));
    normal.feed(Direction::kServerToClient, command_complete("BEGIN"));
    normal.feed(Direction::kServerToClient, ready_for_query('T'));
    normal.finish();
    const auto* nst =
        find_obs(normal.observations, RecordKind::kStatement, 1);
    CHECK(nst != nullptr);
    CHECK(get_str(*nst, "postgresql.sql_template", s) && s == "BEGIN");
    CHECK(get_str(*nst, "postgresql.command_tag", s) && s == "BEGIN");
    CHECK(find_obs(normal.observations, RecordKind::kResultSet, 1, 1) ==
          nullptr);
}

void test_postgresql_fault_preservation_and_multi_error() {
    // B3: malformed frame after a completed statement must preserve the
    // completed statement and early complete session fields.
    Harness h;
    feed_startup_and_auth_ok(h, "alice", "appdb");
    h.feed(Direction::kClientToServer, pg_msg('Q', cstr("SELECT 1")));
    h.feed(Direction::kServerToClient, command_complete("SELECT 1"));
    h.feed(Direction::kClientToServer, pg_msg('?', "bad"));
    h.finish();
    std::string s;
    const auto* st = find_obs(h.observations, RecordKind::kStatement, 1);
    CHECK(st != nullptr);
    CHECK(get_str(*st, "postgresql.sql_template", s) && s == "SELECT ?");
    const auto* sess = find_obs(h.observations, RecordKind::kSession);
    CHECK(sess != nullptr);
    CHECK(get_str(*sess, "postgresql.connection_outcome", s) &&
          s == "incomplete");
    CHECK(get_str(*sess, "postgresql.username", s) && s == "alice");
    CHECK(get_str(*sess, "postgresql.database", s) && s == "appdb");
    bool b = false;
    CHECK(get_bool(*sess, "postgresql.auth_success", b) && b == true);
    CHECK(is_reason(*sess, "postgresql.error_phase", "R_MALFORMED_RECORD"));
    CHECK(find_obs(h.observations, RecordKind::kStatement, 2) == nullptr);

    // B4: identical duplicate ERROR blocks are idempotent per field.
    {
        Harness d;
        feed_startup_and_auth_ok(d);
        d.feed(Direction::kClientToServer, pg_msg('Q', cstr("SELECT 1")));
        d.feed(Direction::kServerToClient,
               error_response({{'C', "42P01"}, {'M', "same error"}}));
        d.feed(Direction::kServerToClient,
               error_response({{'C', "42P01"}, {'M', "same error"}}));
        d.feed(Direction::kServerToClient, ready_for_query('I'));
        d.finish();
        const auto* st1 = find_obs(d.observations, RecordKind::kStatement, 1);
        CHECK(st1 != nullptr);
        CHECK(get_str(*st1, "postgresql.sqlstate", s) && s == "42P01");
        CHECK(get_str(*st1, "postgresql.error_phase", s) &&
              s == "statement");
        CHECK(get_str(*st1, "postgresql.error_message_sha256", s) &&
              s == xbits::db::Sha256Hex("same error"));
        const auto* se = find_obs(d.observations, RecordKind::kSession);
        CHECK(se != nullptr);
        CHECK(get_str(*se, "postgresql.sqlstate", s) && s == "42P01");
        CHECK(get_str(*se, "postgresql.error_message_sha256", s) &&
              s == xbits::db::Sha256Hex("same error"));
    }
    // B4: differing only sqlstate -> only sqlstate unsupported; message/phase
    // stay present; session field comparison independent.
    {
        Harness d;
        feed_startup_and_auth_ok(d);
        d.feed(Direction::kClientToServer, pg_msg('Q', cstr("SELECT 1")));
        d.feed(Direction::kServerToClient,
               error_response({{'C', "42P01"}, {'M', "same error"}}));
        d.feed(Direction::kServerToClient,
               error_response({{'C', "42P02"}, {'M', "same error"}}));
        d.feed(Direction::kServerToClient, ready_for_query('I'));
        d.finish();
        const auto* st1 = find_obs(d.observations, RecordKind::kStatement, 1);
        CHECK(st1 != nullptr);
        CHECK(is_reason(*st1, "postgresql.sqlstate",
                        "R_FIELD_DECODE_UNSUPPORTED"));
        CHECK(get_str(*st1, "postgresql.error_phase", s) &&
              s == "statement");
        CHECK(get_str(*st1, "postgresql.error_message_sha256", s) &&
              s == xbits::db::Sha256Hex("same error"));
        const auto* se = find_obs(d.observations, RecordKind::kSession);
        CHECK(se != nullptr);
        CHECK(is_reason(*se, "postgresql.sqlstate",
                        "R_FIELD_DECODE_UNSUPPORTED"));
        CHECK(get_str(*se, "postgresql.error_message_sha256", s) &&
              s == xbits::db::Sha256Hex("same error"));
    }
    // B4: A-B-A error messages stay unsupported (sticky, no reset to present).
    {
        Harness d;
        feed_startup_and_auth_ok(d);
        d.feed(Direction::kClientToServer, pg_msg('Q', cstr("SELECT 1")));
        d.feed(Direction::kServerToClient,
               error_response({{'C', "42P01"}, {'M', "err A"}}));
        d.feed(Direction::kServerToClient,
               error_response({{'C', "42P01"}, {'M', "err B"}}));
        d.feed(Direction::kServerToClient,
               error_response({{'C', "42P01"}, {'M', "err A"}}));
        d.feed(Direction::kServerToClient, ready_for_query('I'));
        d.finish();
        const auto* st1 = find_obs(d.observations, RecordKind::kStatement, 1);
        CHECK(st1 != nullptr);
        CHECK(is_reason(*st1, "postgresql.error_message_sha256",
                        "R_FIELD_DECODE_UNSUPPORTED"));
        CHECK(get_str(*st1, "postgresql.sqlstate", s) && s == "42P01");
        const auto* se = find_obs(d.observations, RecordKind::kSession);
        CHECK(se != nullptr);
        CHECK(is_reason(*se, "postgresql.error_message_sha256",
                        "R_FIELD_DECODE_UNSUPPORTED"));
        CHECK(get_str(*se, "postgresql.sqlstate", s) && s == "42P01");
    }
    // B4: phase conflict (auth vs statement) never "unknown"; conflicted
    // fields only become R_FIELD_DECODE_UNSUPPORTED.
    {
        Harness d;
        d.feed(Direction::kClientToServer,
               startup_msg(196608,
                           {{"user", "alice"}, {"database", "appdb"}}));
        d.feed(Direction::kServerToClient,
               error_response({{'C', "28P01"}, {'M', "same error"}}));
        d.feed(Direction::kClientToServer, pg_msg('Q', cstr("SELECT 1")));
        d.feed(Direction::kServerToClient,
               error_response({{'C', "42P01"}, {'M', "same error"}}));
        d.feed(Direction::kServerToClient, ready_for_query('I'));
        d.finish();
        const auto* se = find_obs(d.observations, RecordKind::kSession);
        CHECK(se != nullptr);
        CHECK(is_reason(*se, "postgresql.error_phase",
                        "R_FIELD_DECODE_UNSUPPORTED"));
        CHECK(is_reason(*se, "postgresql.sqlstate",
                        "R_FIELD_DECODE_UNSUPPORTED"));
        CHECK(get_str(*se, "postgresql.error_message_sha256", s) &&
              s == xbits::db::Sha256Hex("same error"));
        CHECK(dump_observations(d.observations).find("unknown") ==
              std::string::npos);
    }
}

void test_postgresql_enums_auth_mechanisms_and_overlong() {
    // Unknown auth identifier -> R_FIELD_ENUM_UNKNOWN (not analyzer unavailable).
    Harness unk;
    unk.feed(Direction::kClientToServer,
             startup_msg(196608, {{"user", "alice"}, {"database", "appdb"}}));
    unk.feed(Direction::kServerToClient, auth_req(250));
    unk.finish();
    const auto* us = find_obs(unk.observations, RecordKind::kSession);
    CHECK(us != nullptr);
    CHECK(is_reason(*us, "postgresql.auth_mechanism",
                    "R_FIELD_ENUM_UNKNOWN"));
    CHECK(std::find(us->record_reason_codes.begin(),
                    us->record_reason_codes.end(),
                    xbits::db::ReasonCode::kAnalyzerUnavailable) ==
          us->record_reason_codes.end());

    // SASL / SCRAM mapping (material discarded).
    for (const auto& pair :
         std::vector<std::pair<std::uint32_t, std::string>>{
             {7, "gss"}, {9, "sspi"}}) {
        Harness h;
        h.feed(Direction::kClientToServer,
               startup_msg(196608, {{"user", "alice"}, {"database", "appdb"}}));
        h.feed(Direction::kServerToClient, auth_req(pair.first));
        h.finish();
        const auto* hs = find_obs(h.observations, RecordKind::kSession);
        CHECK(hs != nullptr);
        std::string s;
        CHECK(get_str(*hs, "postgresql.auth_mechanism", s) &&
              s == pair.second);
    }
    Harness scram;
    scram.feed(Direction::kClientToServer,
               startup_msg(196608, {{"user", "alice"}, {"database", "appdb"}}));
    scram.feed(Direction::kServerToClient,
               auth_req(10, std::string("SCRAM-SHA-256\0\0", 15)));
    scram.feed(Direction::kClientToServer,
               pg_msg('p', cstr("SCRAM-SHA-256") +
                                be32(8) + "S3CR3T_SASL_INITIAL"));
    scram.feed(Direction::kServerToClient, auth_req(11, "r=abc,s=def,i=4096"));
    scram.feed(Direction::kClientToServer, pg_msg('p', "S3CR3T_SASL_RESPONSE"));
    scram.feed(Direction::kServerToClient, auth_req(12, "v=xyz"));
    scram.feed(Direction::kServerToClient, auth_req(0));
    scram.feed(Direction::kServerToClient, ready_for_query('I'));
    scram.finish();
    const auto* ss = find_obs(scram.observations, RecordKind::kSession);
    CHECK(ss != nullptr);
    std::string s;
    CHECK(get_str(*ss, "postgresql.auth_mechanism", s) &&
          s == "scram-sha-256");
    CHECK(dump_observations(scram.observations)
              .find("S3CR3T_SASL") == std::string::npos);

    // Overlong SQL template -> R_FIELD_DECODE_UNSUPPORTED, no partial hash.
    Harness ov;
    feed_startup_and_auth_ok(ov);
    ov.feed(Direction::kClientToServer,
            pg_msg('Q', cstr("SELECT " + std::string(4100, 'a'))));
    ov.feed(Direction::kServerToClient, ready_for_query('I'));
    ov.finish();
    const auto* os = find_obs(ov.observations, RecordKind::kStatement, 1);
    CHECK(os != nullptr);
    CHECK(is_reason(*os, "postgresql.sql_template",
                    "R_FIELD_DECODE_UNSUPPORTED"));
    CHECK(is_reason(*os, "postgresql.sql_sha256",
                    "R_FIELD_DECODE_UNSUPPORTED"));
    CHECK(std::find(os->health.reason_codes.begin(),
                    os->health.reason_codes.end(),
                    xbits::db::ReasonCode::kFieldDecodeUnsupported) !=
          os->health.reason_codes.end());
}


void test_postgresql_registry_and_external_faults() {
    for (const auto proto : {xbits::db::Protocol::kPostgresql,
                             xbits::db::Protocol::kMysql,
                             xbits::db::Protocol::kRedis}) {
        auto decoder = xbits::db::DecoderRegistry::Instance().Create(proto);
        CHECK(decoder != nullptr);
        CHECK(decoder->protocol_name() == xbits::db::ToString(proto));
        const auto parsed = xbits::db::ParseProtocol(decoder->protocol_name());
        CHECK(parsed.has_value() && *parsed == proto);
        const std::string component(xbits::db::AnalyzerComponent(proto));
        CHECK(component == std::string("xbits/db/") +
                                std::string(xbits::db::ToString(proto)));
        CHECK(!decoder->analyzer_version().empty());
    }

    Harness mal;
    feed_startup_and_auth_ok(mal);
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
    CHECK(get_str(*ms, "postgresql.connection_outcome", s) && s == "incomplete");
    CHECK(ms->visibility == xbits::db::Visibility::kMalformed);
    CHECK(get_str(*ms, "postgresql.username", s) && s == "alice");
    CHECK(is_reason(*ms, "postgresql.error_phase", "R_MALFORMED_RECORD"));
    CHECK(std::find(ms->record_reason_codes.begin(),
                    ms->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          ms->record_reason_codes.end());

    Harness both;
    feed_startup_and_auth_ok(both);
    both.decoder.NotifyCaptureLoss(both.ts);
    both.decoder.NotifyMalformed(both.ts + 1);
    both.finish();
    const auto* bs = find_obs(both.observations, RecordKind::kSession);
    CHECK(bs != nullptr);
    CHECK(get_str(*bs, "postgresql.connection_outcome", s) && s == "incomplete");
    CHECK(bs->visibility == xbits::db::Visibility::kCaptureLoss);
    CHECK(is_reason(*bs, "postgresql.error_phase", "R_CAPTURE_LOSS"));
    CHECK(std::find(bs->record_reason_codes.begin(),
                    bs->record_reason_codes.end(),
                    xbits::db::ReasonCode::kCaptureLoss) !=
          bs->record_reason_codes.end());
    CHECK(std::find(bs->record_reason_codes.begin(),
                    bs->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          bs->record_reason_codes.end());

    // Early client CCS before a TLS 1.2 ServerHello must fail closed.
    Harness early;
    early.feed(Direction::kClientToServer, ssl_request());
    early.feed(Direction::kServerToClient, "S");
    early.feed(Direction::kClientToServer,
               tls_record(0x16, tls_handshake(1, minimal_client_hello_body()), 0x01));
    early.feed(Direction::kClientToServer,
               tls_record(0x14, std::string(1, '\x01'), 0x03));
    early.feed(Direction::kServerToClient,
               tls_record(0x16, tls_handshake(2, minimal_server_hello_body()), 0x03));
    early.finish();
    const auto* es = find_obs(early.observations, RecordKind::kSession);
    CHECK(es != nullptr);
    CHECK(get_str(*es, "postgresql.connection_outcome", s) && s == "incomplete");
    CHECK(!is_reason(*es, "postgresql.username", "R_ENCRYPTED_CONTENT"));
    CHECK(is_reason(*es, "postgresql.ssl_negotiated",
                    "R_REASSEMBLY_INCOMPLETE"));
    CHECK(std::find(es->record_reason_codes.begin(),
                    es->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          es->record_reason_codes.end());
    // Invalid UTF-8 in startup username: field fails closed, never present.
    // Covers isolated continuation, truncated sequence, surrogate, overlong,
    // and a raw 0xff byte.
    const std::vector<std::string> invalid_utf8 = {
        std::string("\x80", 1),
        std::string("\xc3", 1),
        std::string("\xed\xa0\x80", 3),
        std::string("\xc0\xaf", 2),
        std::string("\xff", 1),
    };
    for (const auto& suffix : invalid_utf8) {
        Harness bad_utf8;
        bad_utf8.feed(Direction::kClientToServer,
                      startup_msg(196608,
                                  {{"user", "bad" + suffix},
                                   {"database", "appdb"}}));
        bad_utf8.feed(Direction::kServerToClient, auth_req(0));
        bad_utf8.feed(Direction::kServerToClient, ready_for_query('I'));
        bad_utf8.finish();
        const auto* bu =
            find_obs(bad_utf8.observations, RecordKind::kSession);
        CHECK(bu != nullptr);
        CHECK(is_reason(*bu, "postgresql.username", "R_MALFORMED_RECORD"));
        CHECK(get_str(*bu, "postgresql.connection_outcome", s) &&
              s == "incomplete");
        CHECK(all_observation_text_valid(bad_utf8.observations));
        for (const auto& o : bad_utf8.observations) {
            CHECK(xbits::db::ValidateObservation(o).empty());
        }
    }

    // Unsupported negotiated client_encoding: text fields fail closed with
    // R_FIELD_DECODE_UNSUPPORTED, never invalid/present text.
    Harness bad_charset;
    bad_charset.feed(Direction::kClientToServer,
                     startup_msg(196608,
                                 {{"user", "alice"},
                                  {"database", "appdb"},
                                  {"client_encoding", "LATIN1"}}));
    bad_charset.feed(Direction::kServerToClient, auth_req(0));
    bad_charset.feed(Direction::kServerToClient, ready_for_query('I'));
    bad_charset.finish();
    const auto* bc = find_obs(bad_charset.observations, RecordKind::kSession);
    CHECK(bc != nullptr);
    CHECK(is_reason(*bc, "postgresql.username", "R_FIELD_DECODE_UNSUPPORTED"));
    CHECK(get_str(*bc, "postgresql.connection_outcome", s) &&
          s == "incomplete");
    CHECK(all_observation_text_valid(bad_charset.observations));
    for (const auto& o : bad_charset.observations) {
        CHECK(xbits::db::ValidateObservation(o).empty());
    }

}
} // namespace

int main() {
    const std::vector<std::pair<std::string, std::function<void()>>> tests = {
        {"sql_template_golden_vectors", test_sql_template_golden_vectors},
        {"cleartext_positive_simple_query",
         test_postgresql_cleartext_positive_simple_query},
        {"extended_query_insert_and_multi",
         test_postgresql_extended_query_insert_and_multi},
        {"copy", test_postgresql_copy},
        {"errors_and_multi_error_hash",
         test_postgresql_errors_and_multi_error_hash},
        {"ssl_and_tls", test_postgresql_ssl_and_tls},
        {"fragmentation_truncation_malformed",
         test_postgresql_fragmentation_truncation_malformed},
        {"fault_preservation_and_multi_error",
         test_postgresql_fault_preservation_and_multi_error},
        {"capture_loss_orphan_response",
         test_postgresql_capture_loss_orphan_response_not_rebound},
        {"enums_auth_mechanisms_and_overlong",
         test_postgresql_enums_auth_mechanisms_and_overlong},
        {"registry_and_external_faults",
         test_postgresql_registry_and_external_faults},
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
    std::cout << "PostgreSQL decoder tests: " << (tests.size() - failures)
              << "/" << tests.size() << " passed\n";
    return failures == 0 ? 0 : 1;
}
