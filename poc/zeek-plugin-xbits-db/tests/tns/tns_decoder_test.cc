// Protocol-level unit fixtures for the Oracle TNS/TTC decoder core.
// These frames are constructed with the real Oracle 21c TNS/TTC v6 wire
// layout (validated against the real gvenzl/oracle-xe:21-slim capture set)
// but are synthetic unit fixtures only: they are NOT real engine acceptance
// evidence and contain no real pcap, credentials, or sensitive corpus data.
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "common/observation.h"
#include "tns_crypto.h"
#include "tns_decoder.h"
#include "tns_field_manifest.h"
#include "tns_protocol.h"

namespace {

using Bytes = std::vector<std::uint8_t>;
using namespace xbits::db;
using namespace xbits::db::tns;

int g_failures = 0;

void Check(bool cond, const std::string& msg) {
    if (!cond) {
        ++g_failures;
        std::cerr << "FAIL: " << msg << "\n";
    }
}

Bytes ToBytes(std::string_view s) {
    return Bytes(s.begin(), s.end());
}

void U16Be(Bytes& out, std::uint16_t v) {
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xff));
    out.push_back(static_cast<std::uint8_t>(v & 0xff));
}

void U32Be(Bytes& out, std::uint32_t v) {
    out.push_back(static_cast<std::uint8_t>((v >> 24) & 0xff));
    out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xff));
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xff));
    out.push_back(static_cast<std::uint8_t>(v & 0xff));
}

void U32Le(Bytes& out, std::uint32_t v) {
    out.push_back(static_cast<std::uint8_t>(v & 0xff));
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xff));
    out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xff));
    out.push_back(static_cast<std::uint8_t>((v >> 24) & 0xff));
}

Bytes TnsControl(std::uint8_t type, const Bytes& payload) {
    Bytes out;
    if (type == 12) { // MARKER uses the 4-byte length data-style header on real 21c wire
        U32Be(out, static_cast<std::uint32_t>(8 + payload.size()));
        out.push_back(type);
        out.push_back(0x20);
        U16Be(out, 0);
    } else {
        U16Be(out, static_cast<std::uint16_t>(8 + payload.size()));
        U16Be(out, 0);
        out.push_back(type);
        out.push_back(0);
        U16Be(out, 0);
    }
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

Bytes TnsData(std::uint8_t data_id, const Bytes& body, std::uint16_t flags = 0) {
    Bytes out;
    const std::size_t total = 8 + 2 + 1 + body.size();
    U32Be(out, static_cast<std::uint32_t>(total));
    out.push_back(6);
    out.push_back(0x20);
    U16Be(out, 0);
    U16Be(out, flags);
    out.push_back(data_id);
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

Bytes TnsSns(const Bytes& sns_body) {
    Bytes out;
    const std::size_t total = 8 + 2 + 6 + sns_body.size();
    U32Be(out, static_cast<std::uint32_t>(total));
    out.push_back(6);
    out.push_back(0x20);
    U16Be(out, 0);
    U16Be(out, 0);
    out.insert(out.end(), {0xde, 0xad, 0xbe, 0xef});
    U16Be(out, static_cast<std::uint16_t>(6 + sns_body.size()));
    out.insert(out.end(), sns_body.begin(), sns_body.end());
    return out;
}

Bytes SnsBody(bool encryption_offer) {
    Bytes body(32, 0);
    // Service parameter marker observed in Oracle 21c SNS payloads; value
    // starts at marker+8 with little-endian service type.
    body[4] = 0x04; body[5] = 0x00; body[6] = 0x05; body[7] = 0x15;
    body[8] = 0x00; body[9] = 0x10; body[10] = 0x00; body[11] = 0x00;
    if (encryption_offer) {
        body[12] = 0x0b; body[13] = 0x00; body[14] = 0x01; body[15] = 0x11;
        body[16] = 0x06; body[17] = 0x10; body[18] = 0x0c; body[19] = 0x0f;
    } else {
        body[12] = 0x01; body[13] = 0x00; body[14] = 0x01; body[15] = 0x00;
    }
    return body;
}

Bytes SnsKeyExchangeBody() {
    Bytes body(281, 0x5a);
    body[0] = 0; body[1] = 0; body[2] = 0; body[3] = 0;
    body[4] = 0x00; body[5] = 0x01; // real 21c NNE key-exchange services=1 shape
    return body;
}

Bytes ConnectPacket(const std::string& descriptor) {
    Bytes payload(66, 0);
    auto put16 = [&](std::size_t off, std::uint16_t v) {
        payload[off] = static_cast<std::uint8_t>(v >> 8);
        payload[off + 1] = static_cast<std::uint8_t>(v & 0xff);
    };
    put16(0, 0x013e); // version 318
    put16(2, 0x012c);
    put16(4, 0x0041);
    put16(6, 0x2000);
    put16(8, 0xffff);
    put16(10, 0x7f08);
    put16(12, 0);
    put16(14, 0x0100);
    put16(16, static_cast<std::uint16_t>(descriptor.size()));
    put16(18, 74); // 8-byte TNS header + 66-byte connect fixed header
    U32Be(payload, 0); // placeholder at 20 overwritten below
    payload.resize(66);
    payload[20] = 0x00; payload[21] = 0x00; payload[22] = 0x14; payload[23] = 0x00;
    payload[24] = 0x41; payload[25] = 0x41;
    payload.insert(payload.end(), descriptor.begin(), descriptor.end());
    return TnsControl(kTnsConnect, payload);
}

Bytes AcceptPacket() {
    Bytes payload(37, 0);
    payload[0] = 0x01; payload[1] = 0x3e;
    payload[2] = 0x00; payload[3] = 0x41;
    payload[4] = 0x00; payload[5] = 0x00;
    return TnsControl(kTnsAccept, payload);
}

Bytes RefusePacket(const std::string& descriptor) {
    return TnsControl(kTnsRefuse, ToBytes(descriptor));
}

Bytes RedirectPacket(const std::string& descriptor) {
    return TnsControl(kTnsRedirect, ToBytes(descriptor));
}

Bytes OpiParam(std::string_view name, std::string_view value) {
    Bytes out;
    U32Le(out, static_cast<std::uint32_t>(name.size()));
    out.push_back(static_cast<std::uint8_t>(name.size()));
    out.insert(out.end(), name.begin(), name.end());
    U32Le(out, static_cast<std::uint32_t>(value.size()));
    if (!value.empty()) {
        out.push_back(static_cast<std::uint8_t>(value.size()));
        out.insert(out.end(), value.begin(), value.end());
    }
    out.insert(out.end(), {0, 0, 0, 0});
    return out;
}

Bytes ClientAuthBody(std::uint8_t call_id, std::string_view username,
                     const std::vector<std::pair<std::string, std::string>>& params) {
    Bytes body(50, 0);
    body[0] = call_id;
    body[1] = 3;
    body.push_back(static_cast<std::uint8_t>(username.size()));
    body.insert(body.end(), username.begin(), username.end());
    for (const auto& [name, value] : params) {
        const Bytes p = OpiParam(name, value);
        body.insert(body.end(), p.begin(), p.end());
    }
    return body;
}

Bytes ServerOpiBody(const std::vector<std::pair<std::string, std::string>>& params) {
    Bytes body;
    body.push_back(static_cast<std::uint8_t>(params.size()));
    body.push_back(0x00);
    for (const auto& [name, value] : params) {
        const Bytes p = OpiParam(name, value);
        body.insert(body.end(), p.begin(), p.end());
    }
    return body;
}

Bytes SetProtocolBody(std::uint8_t version) {
    Bytes body{version, 0x00, 0x00};
    const std::string platform = "x86_64/Linux 2.4.xx";
    body.insert(body.end(), platform.begin(), platform.end());
    body.push_back(0);
    return body;
}

Bytes ExecuteBody(std::uint8_t seq, std::uint8_t flags, std::string_view sql) {
    Bytes body(275 + sql.size(), 0);
    body[0] = 0x5e;
    body[1] = seq;
    body[2] = flags;
    body[274] = static_cast<std::uint8_t>(sql.size());
    std::copy(sql.begin(), sql.end(), body.begin() + 275);
    return body;
}

Bytes FetchBody(std::uint8_t seq) {
    return Bytes{0x05, seq, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00};
}

Bytes ErrorReturnBody(const std::string& code, const std::string& message_with_newline) {
    Bytes body(24, 0);
    const std::string text = code + ": " + message_with_newline;
    body.push_back(static_cast<std::uint8_t>(text.size()));
    body.insert(body.end(), text.begin(), text.end());
    body.push_back(0x1d);
    return body;
}

Bytes MultiErrorBody(const std::vector<std::string>& error_texts) {
    Bytes body(24, 0);
    for (const auto& text : error_texts) {
        body.push_back(static_cast<std::uint8_t>(text.size()));
        body.insert(body.end(), text.begin(), text.end());
        body.push_back(0x1d);
    }
    return body;
}

Bytes TlsRecord(std::uint8_t type, const Bytes& payload) {
    Bytes out{type, 0x03, 0x03};
    U16Be(out, static_cast<std::uint16_t>(payload.size()));
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

Bytes TlsHandshake(std::uint8_t type, const Bytes& body) {
    Bytes out;
    out.push_back(type);
    out.push_back(static_cast<std::uint8_t>((body.size() >> 16) & 0xff));
    out.push_back(static_cast<std::uint8_t>((body.size() >> 8) & 0xff));
    out.push_back(static_cast<std::uint8_t>(body.size() & 0xff));
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

Bytes TlsClientHelloBody() {
    Bytes body;
    U16Be(body, 0x0303); // legacy_version
    for (int i = 0; i < 32; ++i) body.push_back(static_cast<std::uint8_t>(i));
    body.push_back(0); // session_id length
    U16Be(body, 4);    // cipher_suites length
    U16Be(body, 0x1301);
    U16Be(body, 0x1302);
    body.push_back(1); // compression_methods length
    body.push_back(0); // null compression
    return body;
}

Bytes TlsServerHelloBody() {
    Bytes body;
    U16Be(body, 0x0303); // legacy_version
    for (int i = 0; i < 32; ++i) body.push_back(static_cast<std::uint8_t>(0x80 + i));
    body.push_back(0); // session_id length
    U16Be(body, 0x1301); // cipher_suite
    body.push_back(0);   // null compression
    return body;
}

Bytes TlsClientHello() {
    return TlsRecord(0x16, TlsHandshake(0x01, TlsClientHelloBody()));
}

Bytes TlsServerHello() {
    return TlsRecord(0x16, TlsHandshake(0x02, TlsServerHelloBody()));
}

Bytes TlsShortClientHello() {
    const Bytes handshake{0x01, 0x00, 0x00, 0x02, 0x03, 0x03};
    return TlsRecord(0x16, handshake);
}

Bytes TlsAppData() {
    return TlsRecord(0x17, Bytes{0x11, 0x22, 0x33, 0x44});
}

std::vector<Observation> RunChunks(
    const std::vector<std::pair<Direction, Bytes>>& steps,
    bool parser_enabled = true,
    std::uint64_t ts0 = 1766000000000000000ULL) {
    TnsDecoderConfig cfg;
    cfg.parser_enabled = parser_enabled;
    TnsDecoder dec(cfg);
    std::uint64_t ts = ts0;
    for (const auto& [dir, bytes] : steps) {
        ts += 1000;
        dec.Feed(dir, bytes, ts);
    }
    auto batch = dec.Finish(ts + 1000);
    return batch.observations;
}

const Observation* FindObs(const std::vector<Observation>& obs, RecordKind kind,
                           std::optional<std::uint64_t> stmt = std::nullopt,
                           std::optional<std::uint64_t> rs = std::nullopt) {
    for (const auto& o : obs) {
        if (o.record_kind != kind) continue;
        if (stmt.has_value() && o.statement_index != stmt) continue;
        if (rs.has_value() && o.resultset_index != rs) continue;
        return &o;
    }
    return nullptr;
}

std::vector<const Observation*> FindAll(const std::vector<Observation>& obs,
                                        RecordKind kind) {
    std::vector<const Observation*> out;
    for (const auto& o : obs) {
        if (o.record_kind == kind) out.push_back(&o);
    }
    return out;
}

const FieldCell* Cell(const Observation& obs, std::string_view name) {
    for (const auto& c : obs.fields) {
        if (c.canonical_name == name) return &c;
    }
    return nullptr;
}

std::string CellString(const Observation& obs, std::string_view name) {
    const auto* c = Cell(obs, name);
    if (c == nullptr || !c->value.has_value()) return "<missing>";
    if (const auto* s = std::get_if<std::string>(&*c->value)) return *s;
    if (const auto* b = std::get_if<bool>(&*c->value)) return *b ? "true" : "false";
    if (const auto* u = std::get_if<std::uint64_t>(&*c->value)) return std::to_string(*u);
    if (const auto* i = std::get_if<std::int64_t>(&*c->value)) return std::to_string(*i);
    return "<variant>";
}

bool CellIs(const Observation& obs, std::string_view name, FieldState state,
            std::optional<ReasonCode> reason = std::nullopt) {
    const auto* c = Cell(obs, name);
    if (c == nullptr || c->state != state) return false;
    if (reason.has_value()) return c->reason_code == reason;
    return !c->reason_code.has_value() || c->reason_code == reason;
}

std::string SafeSerialize(const std::vector<Observation>& observations) {
    std::string out;
    for (const auto& o : observations) {
        out += std::string(ToString(o.record_kind)) + "|" +
               std::string(ToString(o.visibility)) + "|" + o.analyzer_version + "|";
        for (auto r : o.record_reason_codes) out += std::string(ToString(r)) + ",";
        for (const auto& c : o.fields) {
            out += c.canonical_name + "=" + std::string(ToString(c.state)) + ":";
            if (c.value.has_value()) {
                if (const auto* s = std::get_if<std::string>(&*c.value)) out += *s;
                else if (const auto* b = std::get_if<bool>(&*c.value)) out += *b ? "1" : "0";
                else if (const auto* u = std::get_if<std::uint64_t>(&*c.value))
                    out += std::to_string(*u);
                else if (const auto* i = std::get_if<std::int64_t>(&*c.value))
                    out += std::to_string(*i);
            }
            if (c.reason_code.has_value()) out += std::string("[") + std::string(ToString(*c.reason_code)) + "]";
            out += ";";
        }
        out += "\n";
    }
    return out;
}

void CheckObservationValidity(const std::vector<Observation>& observations,
                              const std::string& label) {
    for (const auto& o : observations) {
        const auto issues = ValidateObservation(o);
        if (!issues.empty()) {
            Check(false, label + ": ValidateObservation issues: " + issues[0].path + " " +
                            issues[0].message);
        }
        for (const auto& c : o.fields) {
            Check(ManifestHasField(c.canonical_name),
                  label + ": field not in manifest: " + c.canonical_name);
        }
    }
}

void TestFieldManifest() {
    Check(kOracleFieldCount == 26, "manifest field count must be 26 from overlay v0.3");
    Check(kOracleMustFieldCount == 17, "manifest must count must be 17");
    Check(ManifestHasAllMustFields(), "manifest must flag count mismatch");
    Check(IsMustField(OracleFieldId::command_code), "command_code must be must");
    Check(IsMustField(OracleFieldId::connection_outcome), "connection_outcome must be must");
    Check(!IsMustField(OracleFieldId::sid), "sid should be should");
    Check(IsEnumValueAllowed(OracleFieldId::connection_outcome, "encrypted"),
          "connection_outcome encrypted enum missing");
    Check(IsEnumValueAllowed(OracleFieldId::statement_kind, "plsql"),
          "statement_kind plsql enum missing");
    Check(!IsEnumValueAllowed(OracleFieldId::error_phase, "unknown"),
          "error_phase unknown must not be allowed");
    Check(!ManifestHasField("db.encrypted"), "db.encrypted must not exist");
    std::set<std::string> names;
    for (const auto& spec : kOracleFieldSpecs) {
        Check(names.insert(spec.canonical_name).second,
              std::string("duplicate manifest field: ") + spec.canonical_name);
        Check(std::string(spec.canonical_name).rfind("oracle.", 0) == 0,
              "canonical name must be oracle-prefixed");
    }
}

void TestCryptoAndSqlTemplateGoldenVectors() {
    Check(Sha256Hex("") ==
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "sha256 empty vector");
    struct Vec {
        std::string_view in;
        std::string_view out;
        std::string_view sha;
    };
    const Vec vectors[] = {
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
    for (const auto& v : vectors) {
        const auto r = NormalizeSqlTemplateV1(v.in);
        Check(r.status == SqlTemplateStatus::kOk, "golden sql template failed to parse");
        Check(r.sql_template == v.out, "golden sql template mismatch: " + std::string(v.out));
        Check(r.sql_sha256 == v.sha, "golden sql sha mismatch: " + std::string(v.sha));
        Check(Sha256Hex(r.sql_template) == r.sql_sha256, "sql sha must hash emitted template");
    }
    for (const std::string_view bad : {
             "SELECT 'unterminated", "SELECT 1 /* nested /* x */ */",
             "SELECT 1 # comment", "   ;  "}) {
        const auto r = NormalizeSqlTemplateV1(bad);
        Check(r.status == SqlTemplateStatus::kMalformedRecord,
              "malformed sql must fail closed");
        Check(r.sql_template.empty() && r.sql_sha256.empty(),
              "malformed sql must not emit partial hash");
    }
    const std::string overlong(4097, 'a');
    const auto long_r = NormalizeSqlTemplateV1("SELECT " + overlong);
    Check(long_r.status == SqlTemplateStatus::kDecodeUnsupported,
          "overlong template must be decode unsupported");
    Check(long_r.sql_sha256.empty(), "overlong template must not emit partial hash");
}

void TestClearSessionAuthSqlAndErrors() {
    const std::string service = "XEPDB1";
    const std::string descriptor =
        "(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=" + service +
        ")(SID=ORCL)(CID=(PROGRAM=sqlplus)(HOST=client01)(USER=oracle)))"
        "(ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.2)(PORT=1521)))";
    const std::string password_sentinel = "SuperSecretOracle123_SENTINEL";
    const std::string sesskey_sentinel = "AUTHMATERIAL_SENTINEL_0123456789";
    const std::string sql_literal_sentinel = "+19990001111";
    const std::string sql = "SELECT id, phone FROM app.users WHERE phone = '" +
                            sql_literal_sentinel + "'";
    const std::string error_text_sentinel = "table or view does not exist";
    const std::string error_line = "ORA-00942: " + error_text_sentinel + "\n";

    std::vector<std::pair<Direction, Bytes>> steps;
    const auto C = Direction::kClientToServer;
    const auto S = Direction::kServerToClient;
    steps.push_back({C, ConnectPacket(descriptor)});
    steps.push_back({S, AcceptPacket()});
    steps.push_back({C, TnsSns(SnsBody(false))});
    steps.push_back({S, TnsSns(SnsBody(false))});
    steps.push_back({C, TnsData(0x01, SetProtocolBody(6))});
    steps.push_back({S, TnsData(0x01, SetProtocolBody(6))});
    steps.push_back(
        {C, TnsData(0x03, ClientAuthBody(0x76, "appuser",
                                         {{"AUTH_TERMINAL", "pts/1"},
                                          {"AUTH_PROGRAM_NM", "sqlplus"},
                                          {"AUTH_MACHINE", "client01"}}))});
    steps.push_back({C, TnsData(0x03, ClientAuthBody(
                                      0x73, "appuser",
                                      {{"AUTH_SESSKEY", sesskey_sentinel},
                                       {"AUTH_PBKDF2_SPEEDY_KEY", sesskey_sentinel},
                                       {"AUTH_PASSWORD", password_sentinel}}))});
    steps.push_back({S, TnsData(0x08, ServerOpiBody({{"AUTH_DBNAME", "XEPDB1"},
                                                     {"AUTH_SESSION_ID", "4"}}))});
    steps.push_back({C, TnsData(0x03, ExecuteBody(6, 0x61, sql))});
    steps.push_back({S, TnsData(0x10, Bytes{0x17, 0x00, 0x00, 0x00, 0x01})});
    steps.push_back({C, TnsData(0x03, FetchBody(7))});
    steps.push_back({S, TnsData(0x04, ErrorReturnBody("ORA-01403", "no data found\n"))});
    steps.push_back({C, TnsData(0x03, ExecuteBody(
                                    8, 0x29, "BEGIN APP_PKG.RUN(:1); END;" ),
                                0)});
    steps.push_back({S, TnsData(0x09, Bytes{0x05, 0x00, 0x00, 0x00, 0x9a, 0x00, 0x1d})});
    steps.push_back({C, TnsData(0x03, ExecuteBody(
                                    9, 0x61, "SELECT * FROM app.missing_table"))});
    steps.push_back({S, TnsData(0x04, ErrorReturnBody("ORA-00942",
                                                      error_text_sentinel + "\n"))});

    const auto obs = RunChunks(steps);
    CheckObservationValidity(obs, "clear_session");
    const auto* session = FindObs(obs, RecordKind::kSession);
    Check(session != nullptr, "clear session missing");
    if (session != nullptr) {
        Check(CellIs(*session, "oracle.service_name", FieldState::kPresent),
              "service_name missing");
        Check(CellString(*session, "oracle.service_name") == "XEPDB1",
              "service_name value mismatch");
        Check(CellIs(*session, "oracle.sid", FieldState::kPresent) &&
                  CellString(*session, "oracle.sid") == "ORCL",
              "sid mismatch");
        Check(CellIs(*session, "oracle.username", FieldState::kPresent) &&
                  CellString(*session, "oracle.username") == "appuser",
              "username mismatch");
        Check(CellIs(*session, "oracle.auth_mechanism", FieldState::kPresent) &&
                  CellString(*session, "oracle.auth_mechanism") == "o5logon",
              "auth_mechanism mismatch");
        Check(CellIs(*session, "oracle.auth_success", FieldState::kPresent) &&
                  CellString(*session, "oracle.auth_success") == "true",
              "auth_success should be true");
        Check(CellIs(*session, "oracle.native_encryption", FieldState::kPresent) &&
                  CellString(*session, "oracle.native_encryption") == "false",
              "native_encryption should be false");
        Check(CellIs(*session, "oracle.tls_negotiated", FieldState::kPresent) &&
                  CellString(*session, "oracle.tls_negotiated") == "false",
              "tls_negotiated should be false");
        Check(CellIs(*session, "oracle.client_program", FieldState::kPresent) &&
                  CellString(*session, "oracle.client_program") == "sqlplus",
              "client_program mismatch");
        Check(CellIs(*session, "oracle.terminal", FieldState::kPresent) &&
                  CellString(*session, "oracle.terminal") == "pts/1",
              "terminal mismatch");
        Check(CellIs(*session, "oracle.client_machine", FieldState::kPresent) &&
                  CellString(*session, "oracle.client_machine") == "client01",
              "client_machine mismatch");
        Check(CellIs(*session, "oracle.connection_outcome", FieldState::kPresent) &&
                  CellString(*session, "oracle.connection_outcome") == "error",
              "session outcome should be error due statement error");
        Check(CellIs(*session, "oracle.command_code", FieldState::kPresent) &&
                  CellString(*session, "oracle.command_code") == "6",
              "command_code should carry latest TNS type 6");
    }
    const auto statements = FindAll(obs, RecordKind::kStatement);
    Check(statements.size() == 3, "expected 3 statement observations");
    if (statements.size() == 3) {
        const auto& s1 = *statements[0];
        Check(s1.statement_index == 1, "statement 1 index mismatch");
        Check(CellIs(s1, "oracle.statement_kind", FieldState::kNotObserved,
                     ReasonCode::kFieldDecodeUnsupported),
              "stmt1 statement_kind must stay not_observed+decode_unsupported");
        Check(CellIs(s1, "oracle.sql_class", FieldState::kNotObserved,
                     ReasonCode::kFieldDecodeUnsupported),
              "stmt1 sql_class must stay not_observed+decode_unsupported");
        Check(CellString(s1, "oracle.sql_template") ==
                  "SELECT id, phone FROM app.users WHERE phone = ?",
              "stmt1 template mismatch: " + CellString(s1, "oracle.sql_template"));
        Check(CellString(s1, "oracle.sql_sha256") ==
                  Sha256Hex("SELECT id, phone FROM app.users WHERE phone = ?"),
              "stmt1 sql_sha256 must hash emitted template");
        Check(CellIs(s1, "oracle.raw_sql_ref", FieldState::kNotApplicable,
                     ReasonCode::kFieldNotApplicable),
              "raw_sql_ref must be not_applicable default");
        Check(CellIs(s1, "oracle.cursor_id", FieldState::kNotObserved,
                     ReasonCode::kFieldDecodeUnsupported),
              "cursor_id should be decode unsupported");

        const auto& s2 = *statements[1];
        Check(s2.statement_index == 2, "statement 2 index mismatch");
        Check(CellIs(s2, "oracle.statement_kind", FieldState::kNotObserved,
                     ReasonCode::kFieldDecodeUnsupported),
              "stmt2 statement_kind must stay not_observed+decode_unsupported");
        Check(CellIs(s2, "oracle.sql_class", FieldState::kNotObserved,
                     ReasonCode::kFieldDecodeUnsupported),
              "stmt2 sql_class must stay not_observed+decode_unsupported");

        const auto& s3 = *statements[2];
        Check(s3.statement_index == 3, "statement 3 index mismatch");
        Check(CellIs(s3, "oracle.error_code", FieldState::kPresent) &&
                  CellString(s3, "oracle.error_code") == "ORA-00942",
              "stmt3 error_code mismatch");
        Check(CellIs(s3, "oracle.error_phase", FieldState::kPresent) &&
                  CellString(s3, "oracle.error_phase") == "statement",
              "stmt3 error_phase statement");
        Check(CellString(s3, "oracle.error_message_sha256") ==
                  "84abbdc818a509638711992ad04769c93387c71c8b4520ec6f457d09691240b0",
              "stmt3 error_message_sha256 mismatch");
    }
    const auto results = FindAll(obs, RecordKind::kResultSet);
    Check(results.size() == 1, "only statement 1 has a result set");
    if (!results.empty()) {
        Check(results[0]->statement_index == 1 && results[0]->resultset_index == 1,
              "result set key mismatch");
        Check(CellIs(*results[0], "oracle.row_count", FieldState::kNotObserved,
                     ReasonCode::kFieldDecodeUnsupported),
              "row_count must not be inferred from packet length");
        Check(CellIs(*results[0], "oracle.error_code", FieldState::kAbsent,
                     ReasonCode::kFieldStructurallyAbsent),
              "success result has no error -> absent structurally");
    }

    const std::string serialized = SafeSerialize(obs);
    for (const std::string& sentinel : {password_sentinel, sesskey_sentinel,
                                        sql_literal_sentinel, error_text_sentinel}) {
        Check(serialized.find(sentinel) == std::string::npos,
              "sensitive sentinel leaked: " + sentinel);
    }
    Check(serialized.find("invalid username") == std::string::npos,
          "raw error text leaked");
    Check(serialized.find("ORA-01403") == std::string::npos,
          "normal end-of-fetch ORA-01403 must not be emitted as statement error");
}

void TestAuthFailureAndRefuseAndRedirect() {
    const std::string descriptor =
        "(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=XEPDB1)(SID=ORCL)"
        "(CID=(PROGRAM=sqlplus)(HOST=client01)(USER=oracle)))"
        "(ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.2)(PORT=1521)))";
    // Auth failure
    {
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer, ConnectPacket(descriptor)});
        steps.push_back({Direction::kServerToClient, AcceptPacket()});
        steps.push_back({Direction::kClientToServer, TnsSns(SnsBody(false))});
        steps.push_back({Direction::kServerToClient, TnsSns(SnsBody(false))});
        steps.push_back({Direction::kClientToServer,
                         TnsData(0x03, ClientAuthBody(0x76, "scott",
                                                      {{"AUTH_TERMINAL", "pts/0"}}))});
        steps.push_back({Direction::kClientToServer,
                         TnsData(0x03, ClientAuthBody(0x73, "scott",
                                                      {{"AUTH_SESSKEY", "SENTINEL_KEY"},
                                                       {"AUTH_PASSWORD", "WrongPass_SENTINEL"}}))});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0x04, ErrorReturnBody(
                                           "ORA-01017",
                                           "invalid username/password; logon denied\n"))});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "auth_failure");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "auth failure session missing");
        if (session != nullptr) {
            Check(CellIs(*session, "oracle.auth_success", FieldState::kPresent) &&
                      CellString(*session, "oracle.auth_success") == "false",
                  "auth_success false");
            Check(CellString(*session, "oracle.connection_outcome") == "auth_failed",
                  "outcome auth_failed");
            Check(CellString(*session, "oracle.error_code") == "ORA-01017",
                  "auth error code");
            Check(CellString(*session, "oracle.error_phase") == "auth",
                  "auth error phase");
            Check(CellString(*session, "oracle.error_message_sha256") ==
                      "a69d73b1e9e6ec3af305570c681daeffa2c559be026798ad4382b16f4fbc1fa2",
                  "auth error message hash");
            Check(CellIs(*session, "oracle.native_encryption", FieldState::kPresent) &&
                      CellString(*session, "oracle.native_encryption") == "false",
                  "auth failure clear SNS native false");
        }
        const auto serialized = SafeSerialize(obs);
        Check(serialized.find("WrongPass_SENTINEL") == std::string::npos,
              "auth password sentinel leaked");
        Check(serialized.find("SENTINEL_KEY") == std::string::npos,
              "auth sesskey sentinel leaked");
        Check(serialized.find("invalid username") == std::string::npos,
              "auth raw error text leaked");
    }
    // REFUSE
    {
        const std::string refuse =
            "(DESCRIPTION=(ERR=12514)(TEXT=ORA-12514: TNS:listener does not currently "
            "know of service requested in connect descriptor))";
        const auto obs = RunChunks({{Direction::kClientToServer,
                                     ConnectPacket(
                                         "(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=MISSING_SVC)(SID=ORCL))(ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.2)(PORT=1521)))")},
                                    {Direction::kServerToClient, RefusePacket(refuse)}});
        CheckObservationValidity(obs, "refuse");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "refuse session missing");
        if (session != nullptr) {
            Check(CellString(*session, "oracle.service_name") == "MISSING_SVC",
                  "refuse service_name");
            Check(CellString(*session, "oracle.error_code") == "ORA-12514",
                  "refuse error code");
            Check(CellString(*session, "oracle.error_phase") == "protocol",
                  "refuse error phase protocol");
            Check(CellString(*session, "oracle.connection_outcome") == "error",
                  "refuse outcome error");
            Check(CellString(*session, "oracle.command_code") == "4",
                  "refuse command_code 4");
            Check(CellIs(*session, "oracle.auth_success", FieldState::kAbsent,
                         ReasonCode::kFieldStructurallyAbsent),
                  "refuse auth_success absent");
        }
    }
    // REDIRECT
    {
        const std::string redirect =
            "(DESCRIPTION=(ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.2)(PORT=1522))"
            "(CONNECT_DATA=(SERVICE_NAME=ORCLPDB1)))";
        const auto obs = RunChunks({{Direction::kClientToServer,
                                     ConnectPacket(descriptor)},
                                    {Direction::kServerToClient,
                                     RedirectPacket(redirect)}});
        CheckObservationValidity(obs, "redirect");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "redirect session missing");
        if (session != nullptr) {
            Check(CellString(*session, "oracle.service_name") == "XEPDB1",
                  "redirect keeps original service_name");
            Check(CellString(*session, "oracle.command_code") == "5",
                  "redirect command_code 5");
            Check(CellString(*session, "oracle.connection_outcome") == "incomplete",
                  "redirect outcome incomplete");
        }
    }
}

void TestNativeEncryptionAndTlsBlindness() {
    // Native encryption offer + server SNS response + opaque DATA.
    {
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer,
                         ConnectPacket(
                             "(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=XEPDB1)(SID=ORCL)"
                             "(CID=(PROGRAM=sqlplus)(HOST=client01)(USER=oracle)))"
                             "(ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.2)(PORT=1521)))")});
        steps.push_back({Direction::kServerToClient, AcceptPacket()});
        steps.push_back({Direction::kClientToServer, TnsSns(SnsBody(true))});
        steps.push_back({Direction::kServerToClient, TnsSns(SnsBody(true))});
        steps.push_back({Direction::kClientToServer,
                         TnsSns(SnsKeyExchangeBody())});
        steps.push_back({Direction::kServerToClient,
                         TnsSns(SnsKeyExchangeBody())});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0xa5, Bytes{0x13, 0x37, 0x42})});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "native_encrypted");
        Check(FindAll(obs, RecordKind::kStatement).empty(),
              "encrypted native session must not fabricate statements");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "native encrypted session missing");
        if (session != nullptr) {
            Check(session->visibility == Visibility::kEncrypted, "visibility encrypted");
            Check(CellIs(*session, "oracle.native_encryption", FieldState::kPresent) &&
                      CellString(*session, "oracle.native_encryption") == "true",
                  "native_encryption true");
            Check(CellIs(*session, "oracle.tls_negotiated", FieldState::kPresent) &&
                      CellString(*session, "oracle.tls_negotiated") == "false",
                  "native encryption tls_negotiated false");
            Check(CellString(*session, "oracle.connection_outcome") == "encrypted",
                  "native outcome encrypted");
            // v0.3.4 direction (pending final whitelist): NNE plaintext TNS
            // CONNECT fields observed before ciphertext stay present.
            Check(CellIs(*session, "oracle.service_name", FieldState::kPresent) &&
                      CellString(*session, "oracle.service_name") == "XEPDB1",
                  "native pre-encryption service_name preserved");
            Check(CellIs(*session, "oracle.sid", FieldState::kPresent) &&
                      CellString(*session, "oracle.sid") == "ORCL",
                  "native pre-encryption sid preserved");
            Check(CellIs(*session, "oracle.username", FieldState::kPresent) &&
                      CellString(*session, "oracle.username") == "oracle",
                  "native pre-encryption descriptor username preserved");
            Check(CellIs(*session, "oracle.client_program", FieldState::kPresent) &&
                      CellString(*session, "oracle.client_program") == "sqlplus",
                  "native pre-encryption client_program preserved");
            Check(CellIs(*session, "oracle.client_machine", FieldState::kPresent) &&
                      CellString(*session, "oracle.client_machine") == "client01",
                  "native pre-encryption client_machine preserved");
            Check(CellIs(*session, "oracle.terminal", FieldState::kAbsent,
                         ReasonCode::kFieldStructurallyAbsent),
                  "native missing terminal absent structurally");
            Check(CellIs(*session, "oracle.command_code", FieldState::kNotObserved,
                         ReasonCode::kEncryptedContent),
                  "v0.3.4 command_code excluded from NNE whitelist");
            for (const std::string_view name :
                 {"oracle.auth_mechanism", "oracle.auth_success",
                  "oracle.error_code", "oracle.error_phase", "oracle.server_version",
                  "oracle.transaction_status"}) {
                Check(CellIs(*session, name, FieldState::kNotObserved,
                             ReasonCode::kEncryptedContent) ||
                          Cell(*session, name) == nullptr,
                      "inner encrypted field must be encrypted_content: " +
                          std::string(name));
            }
        }
    }
    // TCPS/TLS full handshake + app data.
    {
        const auto obs = RunChunks(
            {{Direction::kClientToServer, TlsClientHello()},
             {Direction::kServerToClient,
              [&] {
                  Bytes b = TlsServerHello();
                  const Bytes app = TlsAppData();
                  b.insert(b.end(), app.begin(), app.end());
                  return b;
              }()}});
        CheckObservationValidity(obs, "tcps_tls");
        Check(FindAll(obs, RecordKind::kStatement).empty(),
              "TLS flow must not fabricate statements");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "tcps session missing");
        if (session != nullptr) {
            Check(session->visibility == Visibility::kEncrypted, "tcps visibility encrypted");
            Check(CellIs(*session, "oracle.tls_negotiated", FieldState::kPresent) &&
                      CellString(*session, "oracle.tls_negotiated") == "true",
                  "tls_negotiated true");
            Check(CellIs(*session, "oracle.native_encryption", FieldState::kNotObserved,
                         ReasonCode::kEncryptedContent),
                  "tcps native_encryption encrypted_content");
            Check(CellString(*session, "oracle.service_name") == "<missing>" ||
                      CellIs(*session, "oracle.service_name", FieldState::kNotObserved,
                             ReasonCode::kEncryptedContent),
                  "tcps service_name encrypted_content");
            Check(CellString(*session, "oracle.connection_outcome") == "encrypted",
                  "tcps outcome encrypted");
            for (const std::string_view name :
                 {"oracle.command_code", "oracle.service_name", "oracle.sid",
                  "oracle.username", "oracle.client_program",
                  "oracle.client_machine", "oracle.terminal"}) {
                Check(CellIs(*session, name, FieldState::kNotObserved,
                             ReasonCode::kEncryptedContent),
                      "TCPS descriptor/command field must be hidden: " +
                          std::string(name));
            }
        }
    }
    // TLS ClientHello only (no server response) must not prove encryption.
    {
        const auto obs = RunChunks({{Direction::kClientToServer, TlsClientHello()}});
        CheckObservationValidity(obs, "tcps_clienthello_only");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "tcps partial session missing");
        if (session != nullptr) {
            Check(CellIs(*session, "oracle.tls_negotiated", FieldState::kNotObserved,
                         ReasonCode::kReassemblyIncomplete),
                  "clienthello only tls_negotiated incomplete");
            Check(CellIs(*session, "oracle.connection_outcome", FieldState::kPresent) &&
                      CellString(*session, "oracle.connection_outcome") == "incomplete",
                  "clienthello only outcome present incomplete");
            Check(session->visibility == Visibility::kTruncated,
                  "clienthello only visibility truncated");
        }
    }
}

void TestMalformedTruncatedFragmentedAndUnsupported() {
    // Malformed TNS DATA length < minimum.
    {
        const Bytes bad{0x00, 0x00, 0x00, 0x04, 0x06, 0x20, 0x00, 0x00, 0x00, 0x00};
        const auto obs = RunChunks({{Direction::kClientToServer, bad}});
        CheckObservationValidity(obs, "malformed_length");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "malformed session missing");
        if (session != nullptr) {
            Check(session->visibility == Visibility::kMalformed, "malformed visibility");
            Check(CellIs(*session, "oracle.connection_outcome", FieldState::kPresent) &&
                      CellString(*session, "oracle.connection_outcome") == "incomplete",
                  "malformed outcome present incomplete");
            Check(CellIs(*session, "oracle.service_name", FieldState::kNotObserved,
                         ReasonCode::kMalformedRecord),
                  "malformed service_name reason");
            Check(CellIs(*session, "oracle.sql_template", FieldState::kNotObserved,
                         ReasonCode::kMalformedRecord) ||
                      Cell(*session, "oracle.sql_template") == nullptr,
                  "malformed session has no present sql");
        }
    }
    // Unknown TNS packet type fails closed.
    {
        Bytes bad{0x00, 0x08, 0x00, 0x00, 0x63, 0x00, 0x00, 0x00};
        const auto obs = RunChunks({{Direction::kClientToServer, bad}});
        CheckObservationValidity(obs, "malformed_type");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr && session->visibility == Visibility::kMalformed,
              "unknown TNS type must be malformed");
    }
    // Truncated CONNECT: declared length exceeds available stream bytes.
    {
        Bytes connect = ConnectPacket(
            "(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=XEPDB1)(SID=ORCL))"
            "(ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.2)(PORT=1521)))");
        connect.resize(60); // truncate mid-descriptor
        const auto obs = RunChunks({{Direction::kClientToServer, connect}});
        CheckObservationValidity(obs, "truncated_connect");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "truncated session missing");
        if (session != nullptr) {
            Check(session->visibility == Visibility::kTruncated, "truncated visibility");
            Check(CellIs(*session, "oracle.connection_outcome", FieldState::kPresent) &&
                      CellString(*session, "oracle.connection_outcome") == "incomplete",
                  "truncated outcome present incomplete");
            Check(CellIs(*session, "oracle.service_name", FieldState::kNotObserved,
                         ReasonCode::kReassemblyIncomplete),
                  "truncated service_name reassembly");
        }
    }
    // Truncated execute request occupies next statement_index + incomplete.
    {
        const Bytes full = TnsData(0x03, ExecuteBody(6, 0x61,
                                                     "SELECT 1 FROM dual WHERE x='SENTINEL'"));
        Bytes partial(full.begin(), full.begin() + 40);
        const auto obs = RunChunks({{Direction::kClientToServer, partial}});
        CheckObservationValidity(obs, "truncated_execute");
        const auto stmts = FindAll(obs, RecordKind::kStatement);
        Check(stmts.size() == 1, "truncated request must occupy statement_index 1");
        if (!stmts.empty()) {
            Check(CellIs(*stmts[0], "oracle.statement_index", FieldState::kPresent) &&
                      CellString(*stmts[0], "oracle.statement_index") == "1",
                  "truncated statement index 1");
            Check(CellIs(*stmts[0], "oracle.sql_template", FieldState::kNotObserved,
                         ReasonCode::kReassemblyIncomplete),
                  "truncated sql_template reassembly");
            Check(CellIs(*stmts[0], "oracle.sql_sha256", FieldState::kNotObserved,
                         ReasonCode::kReassemblyIncomplete),
                  "truncated sql_sha reassembly");
        }
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr && session->visibility == Visibility::kTruncated,
              "truncated execute session visibility");
    }
    // Fragmentation across Feed calls and multiple packets in one Feed.
    {
        Bytes stream;
        Bytes pkt1 = TnsData(0x03, ExecuteBody(6, 0x61, "SELECT a FROM t WHERE b = 'x'"));
        Bytes pkt2 = TnsData(0x03, ExecuteBody(7, 0x61, "UPDATE t SET a = 'y' WHERE b = 'z'"));
        stream.insert(stream.end(), pkt1.begin(), pkt1.end());
        stream.insert(stream.end(), pkt2.begin(), pkt2.end());
        std::vector<std::pair<Direction, Bytes>> steps;
        std::size_t off = 0;
        const std::size_t chunks[] = {7, 19, 5, 64, 3};
        int ci = 0;
        while (off < stream.size()) {
            const std::size_t n = std::min(chunks[ci % 5], stream.size() - off);
            steps.push_back({Direction::kClientToServer,
                             Bytes(stream.begin() + off, stream.begin() + off + n)});
            off += n;
            ++ci;
        }
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "fragmented");
        const auto stmts = FindAll(obs, RecordKind::kStatement);
        Check(stmts.size() == 2, "fragmentation must yield exactly 2 statements");
        if (stmts.size() == 2) {
            Check(stmts[0]->statement_index == 1 && stmts[1]->statement_index == 2,
                  "statement indices monotonic");
            Check(CellString(*stmts[0], "oracle.sql_template") ==
                      "SELECT a FROM t WHERE b = ?",
                  "fragment stmt1 template");
            Check(CellString(*stmts[1], "oracle.sql_template") ==
                      "UPDATE t SET a = ? WHERE b = ?",
                  "fragment stmt2 template");
            Check(CellIs(*stmts[1], "oracle.sql_class", FieldState::kNotObserved,
                         ReasonCode::kFieldDecodeUnsupported),
                  "fragment stmt2 sql_class decode_unsupported");
        }
    }
    // Unsupported TTC negotiated version -> field-level decode unsupported.
    {
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer, TnsData(0x01, SetProtocolBody(5))});
        steps.push_back({Direction::kClientToServer,
                         TnsData(0x03, ExecuteBody(6, 0x61, "SELECT 1 FROM dual"))});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "unsupported_ttc");
        const auto stmts = FindAll(obs, RecordKind::kStatement);
        Check(stmts.size() == 1, "unsupported TTC execute still occupies index");
        if (!stmts.empty()) {
            Check(CellIs(*stmts[0], "oracle.statement_kind", FieldState::kNotObserved,
                         ReasonCode::kFieldDecodeUnsupported),
                  "unsupported TTC kind decode_unsupported");
            Check(CellIs(*stmts[0], "oracle.sql_template", FieldState::kNotObserved,
                         ReasonCode::kFieldDecodeUnsupported),
                  "unsupported TTC sql decode_unsupported");
        }
    }
    // TNS control/marker variants expose command codes without fabricating data.
    {
        for (const auto& [type, payload] :
             std::vector<std::pair<std::uint8_t, Bytes>>{
                 {kTnsMarker, Bytes{0x01, 0x00, 0x01}},
                 {kTnsResend, {}},
                 {kTnsAbort, ToBytes("ABORT-DATA")},
                 {kTnsNull, {}}}) {
            const auto obs = RunChunks({{Direction::kClientToServer,
                                         TnsControl(type, payload)}});
            CheckObservationValidity(obs, "tns_variant");
            const auto* session = FindObs(obs, RecordKind::kSession);
            Check(session != nullptr, "variant session missing");
            if (session != nullptr) {
                Check(CellIs(*session, "oracle.command_code", FieldState::kPresent) &&
                          CellString(*session, "oracle.command_code") ==
                              std::to_string(type),
                      "variant command_code mismatch");
                Check(CellIs(*session, "oracle.service_name", FieldState::kNotObserved,
                             ReasonCode::kFieldDecodeUnsupported),
                      "variant must not fabricate service_name");
            }
        }
    }
}

void TestReal21cFrameShapesAndNegatives() {
    // Real 21c execute flags: 0x21 for DML/DDL/TCL and PL/SQL without binds,
    // 0x61 for query/fetch SQL, 0x29 for PL/SQL with binds; derive sql/plsql/call
    // from complete normalized template where 0x21 covers both.
    {
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer,
                         TnsData(0x03, ExecuteBody(
                                           6, 0x21,
                                           "CREATE TABLE accounts(id NUMBER, name VARCHAR2(64))"))});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0x08, Bytes{0x06, 0x00, 0x64, 0x6c, 0x2d})});
        steps.push_back({Direction::kClientToServer,
                         TnsData(0x03, ExecuteBody(
                                           7, 0x21,
                                           "INSERT INTO accounts VALUES (1,'alice')"))});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0x08, Bytes{0x06, 0x00, 0x64, 0x6c, 0x2d})});
        steps.push_back({Direction::kClientToServer,
                         TnsData(0x03, ExecuteBody(8, 0x21, "COMMIT"))});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0x08, Bytes{0x06, 0x00, 0x64, 0x6c, 0x2d})});
        steps.push_back({Direction::kClientToServer,
                         TnsData(0x03, ExecuteBody(
                                           9, 0x21, "BEGIN p_ins(2,'bob'); END;"))});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0x08, Bytes{0x06, 0x00, 0x64, 0x6c, 0x2d})});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "execute_flags_0x21");
        const auto stmts = FindAll(obs, RecordKind::kStatement);
        Check(stmts.size() == 4, "0x21 execute flags must parse 4 statements");
        if (stmts.size() == 4) {
            Check(CellString(*stmts[0], "oracle.sql_template") ==
                      "CREATE TABLE accounts(id NUMBER, name VARCHAR2(?))",
                  "0x21 CREATE TABLE template");
            for (int idx = 0; idx < 4; ++idx) {
                Check(CellIs(*stmts[idx], "oracle.statement_kind",
                             FieldState::kNotObserved,
                             ReasonCode::kFieldDecodeUnsupported),
                      "0x21 statement_kind must not be keyword-inferred");
                Check(CellIs(*stmts[idx], "oracle.sql_class",
                             FieldState::kNotObserved,
                             ReasonCode::kFieldDecodeUnsupported),
                      "0x21 sql_class must not be keyword-inferred");
            }
            Check(CellString(*stmts[2], "oracle.sql_template") == "COMMIT",
                  "0x21 COMMIT template");
            Check(CellString(*stmts[3], "oracle.sql_template") ==
                      "BEGIN p_ins(?,?); END",
                  "0x21 BEGIN block template");
        }
    }
    // Real 21c cursor fetch call (0x5e flags 0x40, zero SQL length) must not
    // fabricate a new statement_index; result sets stay aligned.
    {
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer,
                         TnsData(0x03, ExecuteBody(6, 0x61, "SELECT id FROM t ORDER BY id"))});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0x10, Bytes{0x17, 0x00, 0x00, 0x00, 0x01})});
        steps.push_back({Direction::kClientToServer,
                         TnsData(0x03, ExecuteBody(7, 0x40, ""))});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0x06, Bytes{0x01, 0x02, 0x03})});
        steps.push_back({Direction::kClientToServer,
                         TnsData(0x03, ExecuteBody(8, 0x61, "SELECT COUNT(*) FROM t"))});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0x10, Bytes{0x17, 0x00, 0x00, 0x00, 0x02})});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "cursor_fetch_0x40");
        const auto stmts = FindAll(obs, RecordKind::kStatement);
        Check(stmts.size() == 2, "cursor fetch 0x40 must not create a statement_index");
        const auto results = FindAll(obs, RecordKind::kResultSet);
        Check(results.size() == 2, "two observed result sets expected");
        if (stmts.size() == 2 && results.size() == 2) {
            Check(stmts[0]->statement_index == 1 && stmts[1]->statement_index == 2,
                  "cursor fetch statement indices 1,2");
            Check(results[0]->statement_index == 1 &&
                      results[1]->statement_index == 2,
                  "cursor fetch resultsets aligned to statements 1,2");
        }
    }
    // Negative: unsupported execute opcode fails closed per field.
    {
        const auto obs = RunChunks({{Direction::kClientToServer,
                                     TnsData(0x03, ExecuteBody(6, 0x99, "SELECT 1"))}});
        CheckObservationValidity(obs, "unsupported_execute_flags");
        const auto stmts = FindAll(obs, RecordKind::kStatement);
        Check(stmts.size() == 1, "unsupported execute still occupies statement_index");
        if (!stmts.empty()) {
            Check(CellIs(*stmts[0], "oracle.statement_kind", FieldState::kNotObserved,
                         ReasonCode::kFieldDecodeUnsupported),
                  "unsupported flag statement_kind decode_unsupported");
            Check(CellIs(*stmts[0], "oracle.sql_template", FieldState::kNotObserved,
                         ReasonCode::kFieldDecodeUnsupported),
                  "unsupported flag sql_template decode_unsupported");
        }
    }
    // Real 21c native-encryption key exchange shape (SNS services=1, 281 bytes)
    // followed by opaque DATA must prove native_encryption + encrypted blind.
    {
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer, TnsSns(SnsBody(true))});
        steps.push_back({Direction::kServerToClient, TnsSns(SnsBody(true))});
        steps.push_back({Direction::kClientToServer,
                         TnsSns(SnsKeyExchangeBody())});
        steps.push_back({Direction::kServerToClient,
                         TnsSns(SnsKeyExchangeBody())});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0xa5, Bytes{0x13, 0x37, 0x42})});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "native_key_exchange");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "native key exchange session missing");
        if (session != nullptr) {
            Check(session->visibility == Visibility::kEncrypted,
                  "native key exchange visibility encrypted");
            Check(CellIs(*session, "oracle.native_encryption", FieldState::kPresent) &&
                      CellString(*session, "oracle.native_encryption") == "true",
                  "native key exchange native_encryption true");
            Check(CellIs(*session, "oracle.tls_negotiated", FieldState::kPresent) &&
                      CellString(*session, "oracle.tls_negotiated") == "false",
                  "native key exchange tls_negotiated false");
            Check(CellString(*session, "oracle.connection_outcome") == "encrypted",
                  "native key exchange outcome encrypted");
            Check(CellIs(*session, "oracle.command_code", FieldState::kNotObserved,
                         ReasonCode::kEncryptedContent),
                  "native key exchange command_code encrypted_content");
            Check(CellIs(*session, "oracle.service_name", FieldState::kNotObserved,
                         ReasonCode::kEncryptedContent),
                  "native key exchange without CONNECT keeps service_name encrypted");
        }
    }
    // Negative: encryption offer without opaque data is not proof of encryption.
    {
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer,
                         ConnectPacket(
                             "(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=XEPDB1)(SID=ORCL))"
                             "(ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.2)(PORT=1521)))")});
        steps.push_back({Direction::kServerToClient, AcceptPacket()});
        steps.push_back({Direction::kClientToServer, TnsSns(SnsBody(true))});
        steps.push_back({Direction::kServerToClient, TnsSns(SnsBody(false))});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "native_offer_only");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "native offer-only session missing");
        if (session != nullptr) {
            Check(CellIs(*session, "oracle.native_encryption", FieldState::kNotObserved,
                         ReasonCode::kFieldDecodeUnsupported),
                  "offer without ciphertext must be decode_unsupported, not true");
            Check(CellString(*session, "oracle.connection_outcome") == "incomplete",
                  "offer-only outcome incomplete, not encrypted/ok");
        }
    }
}

void TestOracleV034Whitelist() {
    // Real Gate1 Oracle 21c NNE shape: plaintext TNS CONNECT descriptor has
    // SERVICE_NAME + CID PROGRAM/HOST/USER, no SID/TERMINAL; after NNE key
    // exchange + opaque DATA only the v0.3.4 8-field whitelist may be present.
    {
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer,
                         ConnectPacket(
                             "(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=XEPDB1)"
                             "(CID=(PROGRAM=sqlplus@nss)(HOST=nss)(USER=oracle)))"
                             "(ADDRESS=(PROTOCOL=tcp)(HOST=127.0.0.1)(PORT=1521)))")});
        steps.push_back({Direction::kServerToClient, AcceptPacket()});
        steps.push_back({Direction::kClientToServer, TnsSns(SnsBody(true))});
        steps.push_back({Direction::kServerToClient, TnsSns(SnsBody(true))});
        steps.push_back({Direction::kClientToServer, TnsSns(SnsKeyExchangeBody())});
        steps.push_back({Direction::kServerToClient, TnsSns(SnsKeyExchangeBody())});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0x76, Bytes{0x13, 0x37, 0x42, 0x99})});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "v034_nne_real_shape");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "v034 NNE session missing");
        if (session != nullptr) {
            Check(session->visibility == Visibility::kEncrypted,
                  "v034 NNE visibility encrypted");
            Check(CellIs(*session, "oracle.native_encryption", FieldState::kPresent) &&
                      CellString(*session, "oracle.native_encryption") == "true",
                  "v034 NNE native_encryption true");
            Check(CellIs(*session, "oracle.tls_negotiated", FieldState::kPresent) &&
                      CellString(*session, "oracle.tls_negotiated") == "false",
                  "v034 NNE tls_negotiated false");
            Check(CellString(*session, "oracle.connection_outcome") == "encrypted",
                  "v034 NNE outcome encrypted");
            Check(CellString(*session, "oracle.service_name") == "XEPDB1",
                  "v034 NNE service_name XEPDB1");
            Check(CellString(*session, "oracle.username") == "oracle",
                  "v034 NNE CONNECT USER username oracle");
            Check(CellString(*session, "oracle.client_program") == "sqlplus@nss",
                  "v034 NNE client_program sqlplus@nss");
            Check(CellString(*session, "oracle.client_machine") == "nss",
                  "v034 NNE client_machine nss");
            Check(CellIs(*session, "oracle.sid", FieldState::kAbsent,
                         ReasonCode::kFieldStructurallyAbsent),
                  "v034 NNE absent sid structurally absent");
            Check(CellIs(*session, "oracle.terminal", FieldState::kAbsent,
                         ReasonCode::kFieldStructurallyAbsent),
                  "v034 NNE absent terminal structurally absent");
            Check(CellIs(*session, "oracle.command_code", FieldState::kNotObserved,
                         ReasonCode::kEncryptedContent),
                  "v034 command_code excluded from whitelist");
            for (const std::string_view name :
                 {"oracle.auth_mechanism", "oracle.auth_success",
                  "oracle.error_code", "oracle.error_phase",
                  "oracle.server_version", "oracle.transaction_status"}) {
                Check(CellIs(*session, name, FieldState::kNotObserved,
                             ReasonCode::kEncryptedContent),
                      "v034 NNE inner/non-whitelist encrypted_content: " +
                          std::string(name));
            }
            Check(CellIs(*session, "oracle.auth_success", FieldState::kNotObserved,
                         ReasonCode::kEncryptedContent),
                  "v034 username must not infer auth_success");
        }
    }
    // NNE with actual SID/TERMINAL present in CONNECT descriptor may present them.
    {
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer,
                         ConnectPacket(
                             "(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=XEPDB1)(SID=ORCL)"
                             "(TERMINAL=pts/9)(CID=(PROGRAM=sqlplus)(HOST=client01)(USER=scott)))"
                             "(ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.2)(PORT=1521)))")});
        steps.push_back({Direction::kServerToClient, AcceptPacket()});
        steps.push_back({Direction::kClientToServer, TnsSns(SnsBody(true))});
        steps.push_back({Direction::kServerToClient, TnsSns(SnsBody(true))});
        steps.push_back({Direction::kClientToServer, TnsSns(SnsKeyExchangeBody())});
        steps.push_back({Direction::kServerToClient, TnsSns(SnsKeyExchangeBody())});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0xa5, Bytes{0x11, 0x22, 0x33})});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "v034_nne_with_sid_terminal");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "v034 NNE sid/terminal session missing");
        if (session != nullptr) {
            Check(CellString(*session, "oracle.sid") == "ORCL",
                  "v034 present sid preserved");
            Check(CellString(*session, "oracle.terminal") == "pts/9",
                  "v034 present terminal preserved");
            Check(CellString(*session, "oracle.username") == "scott",
                  "v034 direct CONNECT USER preferred");
            Check(CellIs(*session, "oracle.command_code", FieldState::kNotObserved,
                         ReasonCode::kEncryptedContent),
                  "v034 command_code still encrypted_content");
        }
    }
    // TCPS: only tls_negotiated=true + connection_outcome=encrypted present.
    {
        const auto obs = RunChunks(
            {{Direction::kClientToServer, TlsClientHello()},
             {Direction::kServerToClient,
              [&] {
                  Bytes b = TlsServerHello();
                  const Bytes app = TlsAppData();
                  b.insert(b.end(), app.begin(), app.end());
                  return b;
              }()}});
        CheckObservationValidity(obs, "v034_tcps");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "v034 tcps session missing");
        if (session != nullptr) {
            Check(CellIs(*session, "oracle.tls_negotiated", FieldState::kPresent) &&
                      CellString(*session, "oracle.tls_negotiated") == "true",
                  "v034 tcps tls_negotiated true");
            Check(CellString(*session, "oracle.connection_outcome") == "encrypted",
                  "v034 tcps outcome encrypted");
            Check(CellIs(*session, "oracle.native_encryption", FieldState::kNotObserved,
                         ReasonCode::kEncryptedContent),
                  "v034 tcps native_encryption encrypted_content");
            for (const std::string_view name :
                 {"oracle.command_code", "oracle.service_name", "oracle.sid",
                  "oracle.username", "oracle.client_program",
                  "oracle.client_machine", "oracle.terminal"}) {
                Check(CellIs(*session, name, FieldState::kNotObserved,
                             ReasonCode::kEncryptedContent),
                      "v034 tcps hidden field: " + std::string(name));
            }
        }
    }
}

void TestCaptureLossAndHighLengthMalformed() {
    // Gate1 derived malformed_length shape: DATA length high bytes 0x0004 =>
    // 32-bit TNS length > 65535 cap -> fail closed R_MALFORMED_RECORD.
    {
        Bytes bad;
        U32Be(bad, 0x00040010u);
        bad.push_back(6);
        bad.push_back(0x20);
        U16Be(bad, 0);
        bad.insert(bad.end(), {0x00, 0x00, 0x01, 0x02, 0x03});
        const auto obs = RunChunks({{Direction::kClientToServer, bad}});
        CheckObservationValidity(obs, "malformed_high_length");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "high length session missing");
        if (session != nullptr) {
            Check(session->visibility == Visibility::kMalformed,
                  "high length visibility malformed");
            Check(CellIs(*session, "oracle.connection_outcome", FieldState::kPresent) &&
                      CellString(*session, "oracle.connection_outcome") == "incomplete",
                  "high length outcome present incomplete");
            Check(CellIs(*session, "oracle.service_name", FieldState::kNotObserved,
                         ReasonCode::kMalformedRecord),
                  "high length service_name malformed");
        }
    }
    // Gate1 capture_loss_simulated expectation: explicit capture-loss signal
    // maps connection_outcome to not_observed+R_CAPTURE_LOSS (rank above
    // reassembly/malformed), and unresolved session cells follow it.
    {
        TnsDecoderConfig cfg;
        cfg.parser_enabled = true;
        TnsDecoder dec(cfg);
        std::uint64_t ts = 1766000000000000000ULL;
        const Bytes connect = ConnectPacket(
            "(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=XEPDB1)(SID=ORCL))"
            "(ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.2)(PORT=1521)))");
        dec.Feed(Direction::kClientToServer, connect, ts + 1000);
        dec.Feed(Direction::kServerToClient, AcceptPacket(), ts + 2000);
        dec.Feed(Direction::kClientToServer, TnsData(0x03, ExecuteBody(
                                                  6, 0x61, "SELECT 1 FROM dual")),
                 ts + 3000);
        dec.NoteCaptureLoss(ts + 4000);
        auto batch = dec.Finish(ts + 5000);
        const auto& obs = batch.observations;
        CheckObservationValidity(obs, "capture_loss_signal");
        const auto capture_stmts = FindAll(obs, RecordKind::kStatement);
        Check(capture_stmts.size() == 1,
              "capture loss preserves earlier complete statement observations");
        if (!capture_stmts.empty()) {
            Check(CellString(*capture_stmts[0], "oracle.sql_template") ==
                      "SELECT ? FROM dual",
                  "capture loss preserves earlier complete sql_template");
            Check(CellIs(*capture_stmts[0], "oracle.sql_sha256",
                         FieldState::kPresent),
                  "capture loss preserves earlier complete sql_sha256");
        }
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "capture loss session missing");
        if (session != nullptr) {
            Check(session->visibility == Visibility::kCaptureLoss,
                  "capture loss visibility");
            Check(CellIs(*session, "oracle.connection_outcome", FieldState::kPresent) &&
                      CellString(*session, "oracle.connection_outcome") == "incomplete",
                  "capture loss connection_outcome present incomplete");
            Check(CellIs(*session, "oracle.username", FieldState::kNotObserved,
                         ReasonCode::kAnalyzerRecordMissing),
                  "capture loss keeps higher-rank record-missing reason");
            Check(CellIs(*session, "oracle.service_name", FieldState::kPresent),
                  "capture loss keeps pre-loss decoded service_name");
        }
    }
}

void TestOperationalReviewBlockers() {
    // 1) B7: malformed/capture-loss sessions keep earlier complete fields and
    // statement/result rows; outcome is present "incomplete" and affected
    // cells carry their own reason codes.
    {
        const std::string descriptor =
            "(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=XEPDB1)(SID=ORCL)"
            "(CID=(PROGRAM=sqlplus)(HOST=client01)(USER=oracle)))"
            "(ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.2)(PORT=1521)))";
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer, ConnectPacket(descriptor)});
        steps.push_back({Direction::kServerToClient, AcceptPacket()});
        steps.push_back({Direction::kClientToServer,
                         TnsData(0x03, ExecuteBody(6, 0x61, "SELECT 1 FROM dual"))});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0x10, Bytes{0x17, 0x00, 0x00, 0x00, 0x01})});
        // Then malformed TNS data length (< 10).
        steps.push_back({Direction::kClientToServer,
                         Bytes{0x00, 0x00, 0x00, 0x04, 0x06, 0x20, 0x00, 0x00,
                               0x00, 0x00}});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "b7_malformed_preserve");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr && session->visibility == Visibility::kMalformed,
              "b7 malformed session visibility");
        if (session != nullptr) {
            Check(CellIs(*session, "oracle.connection_outcome", FieldState::kPresent) &&
                      CellString(*session, "oracle.connection_outcome") == "incomplete",
                  "b7 malformed outcome present incomplete");
            Check(CellIs(*session, "oracle.service_name", FieldState::kPresent) &&
                      CellString(*session, "oracle.service_name") == "XEPDB1",
                  "b7 malformed preserves earlier service_name");
            Check(CellIs(*session, "oracle.server_version", FieldState::kNotObserved,
                         ReasonCode::kMalformedRecord),
                  "b7 malformed affected server_version gets malformed reason");
            Check(CellIs(*session, "oracle.error_message_sha256",
                         FieldState::kNotObserved,
                         ReasonCode::kMalformedRecord),
                  "b7 malformed affected error_message_sha256 is not_observed");
            Check(std::find(session->record_reason_codes.begin(),
                            session->record_reason_codes.end(),
                            ReasonCode::kMalformedRecord) !=
                      session->record_reason_codes.end(),
                  "b7 malformed record reason present");
        }
        const auto stmts = FindAll(obs, RecordKind::kStatement);
        Check(stmts.size() == 1, "b7 malformed preserves earlier statement");
        if (!stmts.empty()) {
            Check(CellIs(*stmts[0], "oracle.sql_template", FieldState::kPresent) &&
                      CellString(*stmts[0], "oracle.sql_template") == "SELECT ? FROM dual",
                  "b7 malformed preserves statement sql_template");
        }
        const auto results = FindAll(obs, RecordKind::kResultSet);
        Check(results.size() == 1, "b7 malformed preserves earlier result observation");
    }
    // 2) SNS: client offer + unknown DATA alone must not prove encryption.
    {
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer, TnsSns(SnsBody(true))});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0xa5, Bytes{0x13, 0x37, 0x42})});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "sns_fake_offer_negative");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "sns fake offer session missing");
        if (session != nullptr) {
            Check(session->visibility != Visibility::kEncrypted,
                  "sns client offer + unknown DATA must not be encrypted");
            Check(!CellIs(*session, "oracle.native_encryption", FieldState::kPresent),
                  "sns client offer must not set native_encryption present");
            Check(!(CellIs(*session, "oracle.connection_outcome", FieldState::kPresent) &&
                    CellString(*session, "oracle.connection_outcome") == "encrypted"),
                  "sns client offer must not yield outcome encrypted");
            Check(CellIs(*session, "oracle.connection_outcome", FieldState::kPresent) &&
                      CellString(*session, "oracle.connection_outcome") == "incomplete",
                  "sns fake offer outcome incomplete");
        }
    }
    // Server decline plus key-exchange shape alone must not accept encryption.
    {
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer, TnsSns(SnsBody(true))});
        steps.push_back({Direction::kServerToClient, TnsSns(SnsBody(false))});
        steps.push_back({Direction::kClientToServer,
                         TnsSns(SnsKeyExchangeBody())});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0xa5, Bytes{0x13, 0x37, 0x42})});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "sns_server_decline_negative");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "sns server decline session missing");
        if (session != nullptr) {
            Check(session->visibility != Visibility::kEncrypted,
                  "sns server decline must not be encrypted");
            Check(!CellIs(*session, "oracle.native_encryption", FieldState::kPresent),
                  "sns server decline must not set native_encryption");
        }
    }
    // services=1 + body>200 key-exchange shape alone is not proof.
    {
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer,
                         TnsSns(SnsKeyExchangeBody())});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0xa5, Bytes{0x13, 0x37, 0x42})});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "sns_key_exchange_only_negative");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "sns key exchange only session missing");
        if (session != nullptr) {
            Check(session->visibility != Visibility::kEncrypted,
                  "key-exchange shape alone must not be encrypted");
            Check(!CellIs(*session, "oracle.native_encryption", FieldState::kPresent),
                  "key-exchange shape alone must not set native_encryption");
            Check(CellIs(*session, "oracle.connection_outcome", FieldState::kPresent) &&
                      CellString(*session, "oracle.connection_outcome") == "incomplete",
                  "key-exchange shape alone outcome incomplete");
        }
    }
    // Full bidirectional negotiation but no ciphertext transition yet.
    {
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer, TnsSns(SnsBody(true))});
        steps.push_back({Direction::kServerToClient, TnsSns(SnsBody(true))});
        steps.push_back({Direction::kClientToServer,
                         TnsSns(SnsKeyExchangeBody())});
        steps.push_back({Direction::kServerToClient,
                         TnsSns(SnsKeyExchangeBody())});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "sns_no_ciphertext_transition");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "sns no transition session missing");
        if (session != nullptr) {
            Check(session->visibility != Visibility::kEncrypted,
                  "negotiation without opaque DATA must not mark encrypted");
            Check(!CellIs(*session, "oracle.native_encryption", FieldState::kPresent),
                  "negotiation without opaque DATA must not set native true");
        }
    }
    // 3) TLS: 6-byte hello payload must fail minimal structure validation.
    {
        const Bytes short_hello = TlsShortClientHello();
        const auto short_hi =
            InspectTlsBytes(short_hello.data(), short_hello.size());
        Check(!short_hi.saw_client_hello,
              "short TLS ClientHello must not be accepted");
        Check(short_hi.malformed, "short TLS ClientHello must be malformed");
        const auto obs = RunChunks(
            {{Direction::kClientToServer, TlsShortClientHello()},
             {Direction::kServerToClient, TlsServerHello()}});
        CheckObservationValidity(obs, "tls_short_hello_negative");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "tls short hello session missing");
        if (session != nullptr) {
            Check(!(CellIs(*session, "oracle.tls_negotiated", FieldState::kPresent) &&
                    CellString(*session, "oracle.tls_negotiated") == "true"),
                  "short TLS hello must not prove tls_negotiated");
            Check(CellIs(*session, "oracle.connection_outcome", FieldState::kPresent) &&
                      CellString(*session, "oracle.connection_outcome") == "incomplete",
                  "short TLS hello outcome incomplete");
        }
        // Oversized TLS record is rejected and its buffer is discarded.
        Bytes huge{TlsRecord(0x17, Bytes{})};
        huge[3] = 0x9c; huge[4] = 0x40; // 40000 > TLS record cap
        const auto huge_obs = RunChunks({{Direction::kClientToServer, huge}});
        CheckObservationValidity(huge_obs, "tls_oversized_record_negative");
        const auto* hs = FindObs(huge_obs, RecordKind::kSession);
        Check(hs != nullptr && hs->visibility == Visibility::kMalformed,
              "oversized TLS record must fail closed malformed");
    }
    // 4) error_message_sha256: identical repeated blocks hash deterministically;
    // differing messages fail closed with decode_unsupported reason.
    {
        OracleError same;
        const std::string text1 = "ORA-00942: table or view does not exist";
        const Bytes same_body = MultiErrorBody({text1, text1});
        Check(ExtractOracleError(same_body.data(), same_body.size(), same),
              "identical repeated ORA blocks must extract");
        Check(!same.error_message_conflict,
              "identical repeated ORA blocks must not conflict");
        const Bytes single_body = MultiErrorBody({text1});
        // Compare message bytes against a single-block extraction.
        OracleError single;
        Check(ExtractOracleError(single_body.data(), single_body.size(), single),
              "single ORA block extracts");
        Check(same.message_bytes == single.message_bytes,
              "identical repeated block yields deterministic message bytes");

        OracleError diff;
        const Bytes diff_body = MultiErrorBody(
            {"ORA-00942: table or view does not exist",
             "ORA-01017: invalid username/password; logon denied"});
        Check(ExtractOracleError(diff_body.data(), diff_body.size(), diff),
              "differing ORA blocks still expose first error code");
        Check(diff.error_message_conflict,
              "differing ORA blocks must set conflict");

        // Decoder: two identical error responses keep a present hash.
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer,
                         TnsData(0x03, ExecuteBody(6, 0x61,
                                                   "SELECT * FROM app.missing_table"))});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0x04, ErrorReturnBody(
                                           "ORA-00942",
                                           "table or view does not exist\n"))});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0x04, ErrorReturnBody(
                                           "ORA-00942",
                                           "table or view does not exist\n"))});
        const auto obs_same = RunChunks(steps);
        CheckObservationValidity(obs_same, "multi_error_identical");
        const auto same_stmts = FindAll(obs_same, RecordKind::kStatement);
        Check(same_stmts.size() == 1, "multi error identical statement missing");
        if (!same_stmts.empty()) {
            Check(CellIs(*same_stmts[0], "oracle.error_message_sha256",
                         FieldState::kPresent),
                  "identical repeated error must keep present hash");
        }

        // Decoder: differing error responses fail closed at field level + reason.
        std::vector<std::pair<Direction, Bytes>> steps_diff;
        steps_diff.push_back({Direction::kClientToServer,
                              TnsData(0x03, ExecuteBody(
                                               6, 0x61,
                                               "SELECT * FROM app.missing_table"))});
        steps_diff.push_back({Direction::kServerToClient,
                              TnsData(0x04, ErrorReturnBody(
                                                "ORA-00942",
                                                "table or view does not exist\n"))});
        steps_diff.push_back({Direction::kServerToClient,
                              TnsData(0x04, ErrorReturnBody(
                                                "ORA-01017",
                                                "invalid username/password; logon denied\n"))});
        const auto obs_diff = RunChunks(steps_diff);
        CheckObservationValidity(obs_diff, "multi_error_conflict");
        const auto diff_stmts = FindAll(obs_diff, RecordKind::kStatement);
        Check(diff_stmts.size() == 1, "multi error conflict statement missing");
        if (!diff_stmts.empty()) {
            Check(CellIs(*diff_stmts[0], "oracle.error_message_sha256",
                         FieldState::kNotObserved,
                         ReasonCode::kFieldDecodeUnsupported),
                  "differing errors error_message_sha256 decode_unsupported");
            Check(std::find(diff_stmts[0]->record_reason_codes.begin(),
                            diff_stmts[0]->record_reason_codes.end(),
                            ReasonCode::kFieldDecodeUnsupported) !=
                      diff_stmts[0]->record_reason_codes.end(),
                  "differing errors must add decode_unsupported health reason");
        }
    }
    // Session-level identical vs differing error blocks.
    {
        const auto session_obs = [](const Bytes& body) {
            return RunChunks(
                {{Direction::kServerToClient, TnsData(0x04, body)}});
        };
        const std::string auth_msg = "ORA-01017: invalid username/password; logon denied\n";
        const auto obs_same = session_obs(MultiErrorBody({auth_msg, auth_msg}));
        CheckObservationValidity(obs_same, "session_multi_error_identical");
        const auto* same_session = FindObs(obs_same, RecordKind::kSession);
        Check(same_session != nullptr, "session multi error identical missing");
        if (same_session != nullptr) {
            Check(CellIs(*same_session, "oracle.error_message_sha256",
                         FieldState::kPresent),
                  "session identical repeated error keeps present hash");
            Check(CellIs(*same_session, "oracle.connection_outcome",
                         FieldState::kPresent) &&
                      CellString(*same_session, "oracle.connection_outcome") ==
                          "auth_failed",
                  "session identical repeated error outcome auth_failed");
        }
        const auto obs_diff = session_obs(MultiErrorBody(
            {auth_msg, "ORA-00942: table or view does not exist\n"}));
        CheckObservationValidity(obs_diff, "session_multi_error_conflict");
        const auto* diff_session = FindObs(obs_diff, RecordKind::kSession);
        Check(diff_session != nullptr, "session multi error conflict missing");
        if (diff_session != nullptr) {
            Check(CellIs(*diff_session, "oracle.error_message_sha256",
                         FieldState::kNotObserved,
                         ReasonCode::kFieldDecodeUnsupported),
                  "session differing errors hash decode_unsupported");
            Check(std::find(diff_session->record_reason_codes.begin(),
                            diff_session->record_reason_codes.end(),
                            ReasonCode::kFieldDecodeUnsupported) !=
                      diff_session->record_reason_codes.end(),
                  "session differing errors health reason present");
        }
    }
    // 5) sql_class/statement_kind must never be present via keyword heuristic.
    {
        Check(!ClassifySqlClass(
                   "SELECT ? FROM dual", TtcExecuteMessage::Kind::kSql).has_value(),
              "ClassifySqlClass must not keyword-infer");
        const auto obs = RunChunks({{Direction::kClientToServer,
                                     TnsData(0x03, ExecuteBody(
                                                       6, 0x61,
                                                       "SELECT 1 FROM dual"))}});
        CheckObservationValidity(obs, "sql_class_no_heuristic");
        const auto stmts = FindAll(obs, RecordKind::kStatement);
        Check(stmts.size() == 1, "sql_class negative statement missing");
        if (!stmts.empty()) {
            Check(CellIs(*stmts[0], "oracle.statement_kind", FieldState::kNotObserved,
                         ReasonCode::kFieldDecodeUnsupported),
                  "SELECT 1 FROM dual statement_kind decode_unsupported");
            Check(CellIs(*stmts[0], "oracle.sql_class", FieldState::kNotObserved,
                         ReasonCode::kFieldDecodeUnsupported),
                  "SELECT 1 FROM dual sql_class decode_unsupported");
        }
    }
    // 6) SQL containing embedded NUL must fail closed before normalization/hash.
    {
        const std::string bad_sql = std::string("SELECT 1") + '\0' + "FROM dual";
        Check(NormalizeSqlTemplateV1(bad_sql).status ==
                  SqlTemplateStatus::kMalformedRecord,
              "normalizer must reject embedded NUL SQL");
        const auto obs = RunChunks(
            {{Direction::kClientToServer,
              TnsData(0x03, ExecuteBody(6, 0x61, bad_sql))}});
        CheckObservationValidity(obs, "sql_nul_negative");
        const auto stmts = FindAll(obs, RecordKind::kStatement);
        Check(stmts.size() == 1, "NUL SQL statement observation missing");
        if (!stmts.empty()) {
            Check(stmts[0]->visibility == Visibility::kMalformed,
                  "NUL SQL statement visibility malformed");
            Check(CellIs(*stmts[0], "oracle.sql_template", FieldState::kNotObserved,
                         ReasonCode::kMalformedRecord),
                  "NUL SQL sql_template not_observed malformed");
            Check(CellIs(*stmts[0], "oracle.sql_sha256", FieldState::kNotObserved,
                         ReasonCode::kMalformedRecord),
                  "NUL SQL sql_sha256 not_observed malformed");
            const std::string serialized = SafeSerialize(obs);
            Check(serialized.find("SELECT") == std::string::npos &&
                      serialized.find("FROM dual") == std::string::npos,
                  "NUL SQL must not emit present template");
        }
    }
    // 7) REFUSE ORA code parsing requires 5 ASCII digits + colon with bounds.
    {
        const auto expect_no_code = [](const std::string& payload,
                                       const std::string& label) {
            const auto obs = RunChunks(
                {{Direction::kServerToClient, RefusePacket(payload)}});
            CheckObservationValidity(obs, label);
            const auto* session = FindObs(obs, RecordKind::kSession);
            Check(session != nullptr, label + " session missing");
            if (session != nullptr) {
                Check(!CellIs(*session, "oracle.error_code", FieldState::kPresent),
                      label + " must not parse invalid ORA code");
            }
        };
        expect_no_code("ORA-12514", "refuse_boundary_no_colon");
        expect_no_code("ORA-1251: four digits", "refuse_four_digits");
        expect_no_code("ORA-12A14: non-digit", "refuse_non_digit");
        {
            const auto obs = RunChunks(
                {{Direction::kServerToClient,
                  RefusePacket("ORA-12514: valid refuse text")}});
            CheckObservationValidity(obs, "refuse_valid_strict");
            const auto* session = FindObs(obs, RecordKind::kSession);
            Check(session != nullptr, "refuse valid session missing");
            if (session != nullptr) {
                Check(CellIs(*session, "oracle.error_code", FieldState::kPresent) &&
                          CellString(*session, "oracle.error_code") == "ORA-12514",
                      "valid REFUSE ORA code must parse");
            }
        }
    }
}

void TestBlindRuntimeGate() {
    const std::string descriptor =
        "(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=XEPDB1)(SID=ORCL))"
        "(ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.2)(PORT=1521)))";
    const auto obs = RunChunks(
        {{Direction::kClientToServer, ConnectPacket(descriptor)},
         {Direction::kServerToClient, AcceptPacket()},
         {Direction::kClientToServer, TnsSns(SnsBody(true))},
         {Direction::kServerToClient, TnsData(0xa5, Bytes{0x13, 0x37})}},
        /*parser_enabled=*/false);
    CheckObservationValidity(obs, "blind");
    Check(obs.size() == 1, "blind mode emits exactly one session observation");
    if (!obs.empty()) {
        const auto& session = obs[0];
        Check(session.record_kind == RecordKind::kSession, "blind record kind session");
        Check(session.visibility == Visibility::kAnalyzerUnavailable,
              "blind visibility analyzer_unavailable");
        Check(std::find(session.record_reason_codes.begin(),
                        session.record_reason_codes.end(),
                        ReasonCode::kAnalyzerUnavailable) !=
                  session.record_reason_codes.end(),
              "blind record reason unavailable");
        for (const auto& spec : kOracleFieldSpecs) {
            const auto* cell = Cell(session, spec.canonical_name);
            Check(cell != nullptr, "blind missing field " + std::string(spec.canonical_name));
            if (cell != nullptr) {
                Check(cell->state == FieldState::kNotObserved &&
                          cell->reason_code == ReasonCode::kAnalyzerUnavailable,
                      "blind field must be not_observed+unavailable: " +
                          std::string(spec.canonical_name));
            }
        }
        Check(CellIs(session, "oracle.connection_outcome", FieldState::kNotObserved,
                     ReasonCode::kAnalyzerUnavailable),
              "blind connection_outcome must not be encrypted/ok");
    }
}

} // namespace

int main() {
    TestFieldManifest();
    TestCryptoAndSqlTemplateGoldenVectors();
    TestClearSessionAuthSqlAndErrors();
    TestAuthFailureAndRefuseAndRedirect();
    TestNativeEncryptionAndTlsBlindness();
    TestMalformedTruncatedFragmentedAndUnsupported();
    TestReal21cFrameShapesAndNegatives();
    TestOracleV034Whitelist();
    TestCaptureLossAndHighLengthMalformed();
    TestOperationalReviewBlockers();
    TestBlindRuntimeGate();
    if (g_failures != 0) {
        std::cerr << g_failures << " check(s) failed\n";
        return 1;
    }
    std::cout << "all TNS/TTC decoder unit checks passed\n";
    return 0;
}
