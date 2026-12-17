// Protocol-level unit fixtures for the Oracle TNS/TTC decoder core.
// These frames are constructed with the real Oracle 21c TNS/TTC v6 wire
// layout (validated against the real gvenzl/oracle-xe:21-slim capture set)
// but are synthetic unit fixtures only: they are NOT real engine acceptance
// evidence and contain no real pcap, credentials, or sensitive corpus data.
#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "analyzer/registry.h"
#include "common/algorithms.h"
#include "common/field_catalog.h"
#include "common/observation.h"
#include "common/sha256.h"
#include "common/tls_state_machine.h"
#include "common/unicode.h"
#include "transport/tcp_causal_reassembler.h"
#include "tns_decoder.h"
#include "tns_protocol.h"

namespace {

using Bytes = std::vector<std::uint8_t>;
using namespace xbits::db;
using namespace xbits::db::tns;

int g_failures = 0;

bool IsCatalogEnumAllowed(std::string_view field_name, std::string_view value) {
    const auto* field = FindCatalogField(Protocol::kOracle, field_name);
    if (field == nullptr) return false;
    const auto values = CatalogEnumValues(*field);
    return std::find(values.begin(), values.end(), value) != values.end();
}

bool CatalogHasOracleField(std::string_view name) {
    return FindCatalogField(Protocol::kOracle, name) != nullptr;
}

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

void SnsAppendRecord(Bytes& body, std::uint8_t index, std::uint8_t flag,
                     bool first, const Bytes& value) {
    // Preamble observed before each real Oracle 21c SNS service marker.
    body.push_back(index);
    body.push_back(0);
    body.push_back(flag);
    body.push_back(0);
    body.insert(body.end(), {0, 0, 0, 0});
    body.insert(body.end(), {0x04, 0x00, 0x05, 0x15});
    if (first) {
        body.insert(body.end(), {0, 0, 0, 0});
    } else {
        body.insert(body.end(), {0x00, 0x10, 0x00, 0x00});
    }
    body.insert(body.end(), value.begin(), value.end());
}

Bytes SnsBody(bool encryption_offer) {
    Bytes body{0, 0, 0, 0, 0x00, 0x04, 0x00, 0x00};
    Bytes service8{0x08, 0x00, 0x01, 0x00, 0x00, 0x01,
                   0x24, 0xd9, 0x99, 0x5b, 0x64, 0x00, 0x12, 0x00,
                   0x01, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x03, 0x00,
                   0x00, 0x00, 0x04, 0x00, 0x04, 0x00, 0x01, 0x00,
                   0x01, 0x00, 0x02, 0x00};
    SnsAppendRecord(body, 4, 3, true, service8);
    SnsAppendRecord(body, 1, 3, false,
                    Bytes{0x02, 0x00, 0x03, 0xe0, 0xe1, 0x00, 0x02, 0x00,
                          0x06, 0xfc, 0xff, 0x00});
    if (encryption_offer) {
        // type 0x0001 with selected non-zero algorithm (AES256 id 0x11).
        SnsAppendRecord(body, 2, 2, false,
                        Bytes{0x01, 0x00, 0x01, 0x11, 0x00});
    } else {
        // type 0x000c encryption list without active selection.
        SnsAppendRecord(body, 2, 2, false,
                        Bytes{0x0c, 0x00, 0x01, 0x00, 0x11, 0x06, 0x10,
                              0x0c, 0x0f, 0x0a, 0x0b, 0x08, 0x02, 0x01,
                              0x03, 0x00});
    }
    SnsAppendRecord(body, 3, 2, false,
                    Bytes{0x06, 0x00, 0x01, 0x00, 0x03, 0x01, 0x04, 0x05,
                          0x06});
    return body;
}

Bytes SnsServerBody(bool accept, bool with_key_exchange = false) {
    Bytes body{0, 0, 0, 0, 0x00, 0x04, 0x00, 0x00};
    SnsAppendRecord(body, 4, 3, true,
                    Bytes{0x02, 0x00, 0x06, 0x00, 0x1f, 0x00, 0x0e, 0x00,
                          0x01, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x03, 0x00,
                          0x00, 0x00, 0x02, 0x00, 0x04, 0x00, 0x01, 0x00});
    SnsAppendRecord(body, 1, 2, false,
                    Bytes{0x02, 0x00, 0x06, 0xfb, 0xff, 0x00});
    SnsAppendRecord(body, 2, 2, false,
                    Bytes{0x01, 0x00, 0x02,
                          static_cast<std::uint8_t>(accept ? 0x11 : 0x00), 0x00});
    if (!with_key_exchange) {
        SnsAppendRecord(body, 3, 2, false,
                        Bytes{0x01, 0x00, 0x02, 0x00});
        return body;
    }
    Bytes kx{0x01, 0x00, 0x02, 0x00};
    auto append_tlv = [&](std::uint16_t type, const Bytes& data) {
        U16Be(kx, static_cast<std::uint16_t>(data.size()));
        U16Be(kx, type);
        kx.insert(kx.end(), data.begin(), data.end());
    };
    append_tlv(3, Bytes{0x08, 0x00});
    append_tlv(3, Bytes{0x08, 0x00});
    Bytes zeros(256, 0);
    zeros[255] = 0x02;
    append_tlv(1, zeros);
    Bytes prime(256, 0);
    const std::uint8_t head[16] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                   0xff, 0xff, 0xc9, 0x0f, 0xda, 0xa2,
                                   0x21, 0x68, 0xc2, 0x34};
    const std::uint8_t tail[16] = {0x15, 0x72, 0x8e, 0x5a, 0x8a, 0xac,
                                   0xaa, 0x68, 0xff, 0xff, 0xff, 0xff,
                                   0xff, 0xff, 0xff, 0xff};
    std::copy(std::begin(head), std::end(head), prime.begin());
    std::copy(std::begin(tail), std::end(tail), prime.end() - 16);
    for (std::size_t i = 16; i < 240; ++i) {
        if (prime[i] == 0) prime[i] = static_cast<std::uint8_t>(i * 29u + 1u);
    }
    append_tlv(1, prime);
    Bytes pub(256, 0);
    for (std::size_t i = 0; i < pub.size(); ++i) {
        pub[i] = static_cast<std::uint8_t>((i * 37u + 13u) & 0xffu);
    }
    append_tlv(1, pub);
    Bytes token(20, 0);
    const char* msg = "synthetic_token_20b";
    std::copy(msg, msg + 20, token.begin());
    append_tlv(1, token);
    SnsAppendRecord(body, 3, 8, false, kx);
    return body;
}

Bytes SnsFakeShapeBody() {
    // Services=4 + magic marker + padding only: no valid encryption params.
    Bytes body(208, 0);
    body[5] = 0x04;
    body[16] = 0x04; body[17] = 0x00; body[18] = 0x05; body[19] = 0x15;
    body[20] = 0x00; body[21] = 0x10; body[22] = 0x00; body[23] = 0x00;
    body[24] = 0x01; body[25] = 0x00; body[26] = 0x01; body[27] = 0x11;
    return body;
}

Bytes SnsKeyExchangeBody() {
    // Real Oracle 21c services=1 key-exchange SNS body shape (275 bytes).
    Bytes body(275, 0);
    const std::uint8_t header[20] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x03, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x67};
    std::copy(std::begin(header), std::end(header), body.begin());
    for (std::size_t i = 20; i < body.size(); ++i) {
        body[i] = static_cast<std::uint8_t>((i * 37u + 11u) & 0xffu);
    }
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
    U16Be(body, 6);    // cipher_suites length
    U16Be(body, 0x1301);
    U16Be(body, 0x1302);
    U16Be(body, 0xC030); // real Oracle 21c TCPS AES256-GCM suite
    body.push_back(1); // compression_methods length
    body.push_back(0); // null compression
    // supported_versions: TLS 1.3 (0x0304) preferred, TLS 1.2 (0x0303)
    // fallback, matching the shared TLS profile.
    U16Be(body, 9);
    U16Be(body, 0x002b);
    U16Be(body, 5);
    body.push_back(4);
    U16Be(body, 0x0304);
    U16Be(body, 0x0303);
    return body;
}

Bytes TlsServerHelloBody(std::uint16_t cipher_suite = 0xC030) {
    Bytes body;
    U16Be(body, 0x0303); // legacy_version
    for (int i = 0; i < 32; ++i) body.push_back(static_cast<std::uint8_t>(0x80 + i));
    body.push_back(0); // session_id length
    U16Be(body, cipher_suite); // cipher_suite
    body.push_back(0);   // null compression
    return body;
}

Bytes TlsClientHello() {
    return TlsRecord(0x16, TlsHandshake(0x01, TlsClientHelloBody()));
}

Bytes TlsServerHello() {
    return TlsRecord(0x16, TlsHandshake(0x02, TlsServerHelloBody()));
}

Bytes TlsServerHello12(std::uint16_t cipher_suite) {
    return TlsRecord(0x16, TlsHandshake(0x02, TlsServerHelloBody(cipher_suite)));
}

Bytes TlsOpaqueHandshake(std::size_t payload_len) {
    Bytes payload(payload_len, 0x6b);
    return TlsRecord(0x16, payload);
}

Bytes TlsShortClientHello() {
    const Bytes handshake{0x01, 0x00, 0x00, 0x02, 0x03, 0x03};
    return TlsRecord(0x16, handshake);
}

Bytes TlsAppData() {
    return TlsRecord(0x17, Bytes{0x11, 0x22, 0x33, 0x44});
}

Bytes TlsChangeCipherSpec() {
    return TlsRecord(0x14, Bytes{0x01});
}

Bytes TlsFinishedWithLength(std::size_t verify_len) {
    Bytes verify_data(verify_len, 0x5a);
    return TlsRecord(0x16, TlsHandshake(20, verify_data));
}

Bytes TlsFinished() {
    return TlsFinishedWithLength(12);
}

Bytes TlsServerHello13(std::uint16_t cipher_suite) {
    Bytes body;
    U16Be(body, 0x0303);
    for (int i = 0; i < 32; ++i) body.push_back(static_cast<std::uint8_t>(0x40 + i));
    body.push_back(0);
    U16Be(body, cipher_suite);
    body.push_back(0);
    U16Be(body, 6);        // extensions length
    U16Be(body, 0x002b);   // supported_versions
    U16Be(body, 2);
    body.push_back(0x03);
    body.push_back(0x04);
    return TlsRecord(0x16, TlsHandshake(0x02, body));
}

std::vector<std::pair<Direction, Bytes>> TlsFullHandshakeSteps() {
    return {
        {Direction::kClientToServer, TlsClientHello()},
        {Direction::kServerToClient, TlsServerHello()},
        {Direction::kClientToServer, TlsChangeCipherSpec()},
        {Direction::kClientToServer, TlsOpaqueHandshake(40)},
        {Direction::kServerToClient, TlsChangeCipherSpec()},
        {Direction::kServerToClient, TlsOpaqueHandshake(40)},
        {Direction::kServerToClient, TlsAppData()},
    };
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
        Check(o.analyzer_component == AnalyzerComponent(Protocol::kOracle),
              label + ": analyzer component mismatch");
        for (const auto& c : o.fields) {
            Check(CatalogHasOracleField(c.canonical_name),
                  label + ": field not in effective catalog: " + c.canonical_name);
        }
    }
}

void TestFieldManifest() {
    Check(CatalogFieldCount(Protocol::kOracle) == 26,
          "effective catalog Oracle field count must be 26");
    Check(CatalogMustFieldCount(Protocol::kOracle) == 17,
          "effective catalog Oracle must count must be 17");
    const auto* command = FindCatalogField(Protocol::kOracle, "oracle.command_code");
    const auto* outcome =
        FindCatalogField(Protocol::kOracle, "oracle.connection_outcome");
    const auto* sid = FindCatalogField(Protocol::kOracle, "oracle.sid");
    Check(command != nullptr && command->must, "command_code must be must");
    Check(outcome != nullptr && outcome->must,
          "connection_outcome must be must");
    Check(sid != nullptr && !sid->must, "sid should be should");
    Check(IsCatalogEnumAllowed("oracle.connection_outcome", "encrypted"),
          "connection_outcome encrypted enum missing");
    Check(IsCatalogEnumAllowed("oracle.statement_kind", "plsql"),
          "statement_kind plsql enum missing");
    Check(!IsCatalogEnumAllowed("oracle.error_phase", "unknown"),
          "error_phase unknown must not be allowed");
    for (const std::string_view candidate :
         {"password", "o5logon", "os_auth", "kerberos", "ssl_cert",
          "external", "other"}) {
        Check(IsCatalogEnumAllowed("oracle.auth_mechanism", candidate),
              "auth_mechanism closed candidate missing: " +
                  std::string(candidate));
    }
    Check(!IsCatalogEnumAllowed("oracle.auth_mechanism", "bogus"),
          "auth_mechanism unknown value must be rejected");
    Check(!CatalogHasOracleField("db.encrypted"),
          "db.encrypted must not exist in effective catalog");
    Check(FindCatalogField(Protocol::kOracle, "oracle.service_name") != nullptr &&
              FindCatalogField(Protocol::kOracle, "oracle.service_name")
                  ->pre_encryption_preserved,
          "service_name must be pre-encryption preserved");
    Check(FindCatalogField(Protocol::kOracle, "oracle.command_code") != nullptr &&
              !FindCatalogField(Protocol::kOracle, "oracle.command_code")
                   ->pre_encryption_preserved,
          "command_code must be excluded from pre-encryption whitelist");
    Check(kCatalogSourceSha256 ==
              "648e95fcaee8f87cff216ab12b8162a1a9d710db31afc1a15473008fe719f27d",
          "effective catalog source sha mismatch");
    std::set<std::string> names;
    for (const auto& field : CatalogFields()) {
        if (field.protocol != Protocol::kOracle) continue;
        Check(names.insert(std::string(field.canonical_name)).second,
              std::string("duplicate catalog field: ") +
                  std::string(field.canonical_name));
        Check(std::string(field.canonical_name).rfind("oracle.", 0) == 0,
              "canonical name must be oracle-prefixed");
    }
    Check(names.size() == 26, "catalog Oracle unique field count mismatch");

    // Protocol-local registrar really registers Protocol::kOracle with the
    // exact shared analyzer component.
    auto decoder = DecoderRegistry::Instance().Create(Protocol::kOracle);
    Check(decoder != nullptr, "DecoderRegistry Create(kOracle) must be non-null");
    if (decoder != nullptr) {
        Check(decoder->protocol_name() == "oracle",
              "registered Oracle decoder protocol_name mismatch");
        Check(std::string(AnalyzerComponent(Protocol::kOracle)) ==
                  "xbits/db/oracle",
              "AnalyzerComponent(kOracle) mismatch");
    }
    auto blind = TnsDecoder::CreateDefault();
    Check(blind != nullptr, "CreateDefault must return a decoder");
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
        const auto r = NormalizeSqlTemplate(v.in);
        Check(r.status == AlgorithmStatus::kOk, "golden sql template failed to parse");
        Check(r.sql_template == v.out, "golden sql template mismatch: " + std::string(v.out));
        Check(r.sha256 == v.sha, "golden sql sha mismatch: " + std::string(v.sha));
        Check(Sha256Hex(r.sql_template) == r.sha256, "sql sha must hash emitted template");
    }
    for (const std::string_view bad : {
             "SELECT 'unterminated", "SELECT 1 /* nested /* x */ */",
             "SELECT 1 # comment", "   ;  "}) {
        const auto r = NormalizeSqlTemplate(bad);
        Check(r.status == AlgorithmStatus::kMalformedRecord,
              "malformed sql must fail closed");
        Check(r.sql_template.empty() && r.sha256.empty(),
              "malformed sql must not emit partial hash");
    }
    const std::string overlong(4097, 'a');
    const auto long_r = NormalizeSqlTemplate("SELECT " + overlong);
    Check(long_r.status == AlgorithmStatus::kDecodeUnsupported,
          "overlong template must be decode unsupported");
    Check(long_r.sha256.empty(), "overlong template must not emit partial hash");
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
    steps.push_back({S, TnsSns(SnsServerBody(false))});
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
                  "d7957e62c1bb783022eee8cf48eb8dc9c9939a92d9013809017b0ea1ca937fc3",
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
        steps.push_back({Direction::kServerToClient, TnsSns(SnsServerBody(false))});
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
                      "7e42618fe60a00a7f45ceed8b6c9fe088b2f69680fdd25625f0259dd56b8df1f",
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
            Check(CellIs(*session, "oracle.connection_outcome",
                         FieldState::kNotObserved,
                         ReasonCode::kAnalyzerRecordMissing),
                  "redirect outcome stays not_observed (no fault/complete decode)");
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
        steps.push_back({Direction::kServerToClient, TnsSns(SnsServerBody(true))});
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
        const auto obs = RunChunks(TlsFullHandshakeSteps());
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
        steps.push_back({Direction::kServerToClient, TnsSns(SnsServerBody(true))});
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
        steps.push_back({Direction::kServerToClient, TnsSns(SnsServerBody(false))});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "native_offer_only");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "native offer-only session missing");
        if (session != nullptr) {
            Check(CellIs(*session, "oracle.native_encryption", FieldState::kNotObserved,
                         ReasonCode::kFieldDecodeUnsupported),
                  "offer without ciphertext must be decode_unsupported, not true");
            Check(!(CellIs(*session, "oracle.connection_outcome",
                           FieldState::kPresent) &&
                    CellString(*session, "oracle.connection_outcome") ==
                        "encrypted"),
                  "offer-only outcome must not be encrypted");
            Check(CellIs(*session, "oracle.connection_outcome",
                         FieldState::kNotObserved,
                         ReasonCode::kAnalyzerRecordMissing),
                  "offer-only outcome stays not_observed (no fault/decode failure)");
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
        steps.push_back({Direction::kServerToClient, TnsSns(SnsServerBody(true))});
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
        steps.push_back({Direction::kServerToClient, TnsSns(SnsServerBody(true))});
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
        const auto obs = RunChunks(TlsFullHandshakeSteps());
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
    // keeps connection_outcome=present "incomplete" (PM B7), marks unresolved
    // cells with R_CAPTURE_LOSS, while preserving earlier complete fields.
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
        dec.NotifyCaptureLoss(ts + 4000);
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
                         ReasonCode::kCaptureLoss),
                  "capture loss overrides predelivery missing with R_CAPTURE_LOSS");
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
        steps.push_back({Direction::kServerToClient, TnsSns(SnsServerBody(false))});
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
        steps.push_back({Direction::kServerToClient, TnsSns(SnsServerBody(true))});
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
        TlsStateMachine short_tls;
        short_tls.Feed(Direction::kClientToServer, short_hello, 10);
        short_tls.Finish(11);
        const auto short_snapshot = short_tls.Snapshot();
        Check(!short_snapshot.encrypted && !short_snapshot.tls_negotiated,
              "short TLS ClientHello must not be accepted");
        Check(std::find(short_snapshot.faults.begin(),
                        short_snapshot.faults.end(),
                        TlsFault::kMalformed) != short_snapshot.faults.end(),
              "short TLS ClientHello must be malformed");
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
        // Oversized TLS record is rejected by the shared state machine; the
        // incomplete-record fault ranks above malformed and both are reported.
        Bytes huge{TlsRecord(0x17, Bytes{})};
        huge[3] = 0x9c; huge[4] = 0x40; // 40000 > TLS record cap
        const auto huge_obs = RunChunks({{Direction::kClientToServer, huge}});
        CheckObservationValidity(huge_obs, "tls_oversized_record_negative");
        const auto* hs = FindObs(huge_obs, RecordKind::kSession);
        Check(hs != nullptr && hs->visibility == Visibility::kTruncated &&
                  CellString(*hs, "oracle.connection_outcome") == "incomplete",
              "oversized TLS record must fail closed incomplete/truncated");
        if (hs != nullptr) {
            Check(std::find(hs->record_reason_codes.begin(),
                            hs->record_reason_codes.end(),
                            ReasonCode::kReassemblyIncomplete) !=
                      hs->record_reason_codes.end() &&
                      std::find(hs->record_reason_codes.begin(),
                                hs->record_reason_codes.end(),
                                ReasonCode::kMalformedRecord) !=
                          hs->record_reason_codes.end(),
                  "oversized TLS record records ranked reassembly+malformed");
        }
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
            Check(CellIs(*same_stmts[0], "oracle.error_code",
                         FieldState::kPresent) &&
                      CellString(*same_stmts[0], "oracle.error_code") ==
                          "ORA-00942",
                  "identical repeated same code stays present");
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
            Check(std::find(diff_stmts[0]->health.reason_codes.begin(),
                            diff_stmts[0]->health.reason_codes.end(),
                            ReasonCode::kFieldDecodeUnsupported) !=
                      diff_stmts[0]->health.reason_codes.end(),
                  "differing errors keep field-local decode_unsupported health reason");
            Check(std::find(diff_stmts[0]->record_reason_codes.begin(),
                            diff_stmts[0]->record_reason_codes.end(),
                            ReasonCode::kFieldDecodeUnsupported) ==
                      diff_stmts[0]->record_reason_codes.end(),
                  "field-local multi-error conflict must not become record fault");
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
            Check(CellIs(*same_session, "oracle.error_code",
                         FieldState::kPresent) &&
                      CellString(*same_session, "oracle.error_code") ==
                          "ORA-01017",
                  "session identical repeated code stays present");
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
            Check(std::find(diff_session->health.reason_codes.begin(),
                            diff_session->health.reason_codes.end(),
                            ReasonCode::kFieldDecodeUnsupported) !=
                      diff_session->health.reason_codes.end(),
                  "session differing errors keep field-local health reason");
            Check(std::find(diff_session->record_reason_codes.begin(),
                            diff_session->record_reason_codes.end(),
                            ReasonCode::kFieldDecodeUnsupported) ==
                      diff_session->record_reason_codes.end(),
                  "session field-local error conflict must not become record fault");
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
        Check(NormalizeSqlTemplate(bad_sql).status ==
                  AlgorithmStatus::kMalformedRecord,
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

void TestQaReviewRound2Blockers() {
    // 1) ExtractOracleError must not read one byte past the buffer when
    // pos + msg_len == size (terminator byte absent at the boundary).
    {
        Bytes boundary(32, 0);
        boundary[9] = 22; // msg_len; pos=10 => pos+msg_len==size
        const char* code = "ORA-00001";
        std::copy(code, code + 9, boundary.begin() + 10);
        boundary[19] = ':';
        OracleError err;
        Check(!ExtractOracleError(boundary.data(), boundary.size(), err),
              "0-byte ORA terminator boundary must be rejected without OOB");
    }
    // 2) Multiple error blocks: same code is idempotent; differing codes fail
    // closed for oracle.error_code (independently of error_message_sha256).
    {
        OracleError same;
        Bytes body = MultiErrorBody({"ORA-00001: duplicate key",
                                     "ORA-00001: duplicate key"});
        Check(ExtractOracleError(body.data(), body.size(), same),
              "same-code same-message blocks extract");
        Check(!same.error_code_conflict && !same.error_message_conflict,
              "same-code same-message blocks are idempotent");

        OracleError diff_code;
        body = MultiErrorBody({"ORA-00001: duplicate key",
                               "ORA-00942: duplicate key"});
        Check(ExtractOracleError(body.data(), body.size(), diff_code),
              "diff-code same-message blocks extract first error for comparison");
        Check(diff_code.error_code_conflict && !diff_code.error_message_conflict,
              "diff-code same-message must set only error_code conflict");

        OracleError same_code_diff_msg;
        body = MultiErrorBody({"ORA-00001: first text",
                               "ORA-00001: second text"});
        Check(ExtractOracleError(body.data(), body.size(), same_code_diff_msg),
              "same-code diff-message blocks extract");
        Check(!same_code_diff_msg.error_code_conflict &&
                  same_code_diff_msg.error_message_conflict,
              "same-code diff-message must set only message conflict");

        // Statement path: differing codes with identical message.
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer,
                         TnsData(0x03, ExecuteBody(
                                           6, 0x61,
                                           "SELECT * FROM app.missing_table"))});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0x04, ErrorReturnBody(
                                           "ORA-00001", "duplicate key\n"))});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0x04, ErrorReturnBody(
                                           "ORA-00942", "duplicate key\n"))});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "statement_diff_code_same_msg");
        const auto stmts = FindAll(obs, RecordKind::kStatement);
        Check(stmts.size() == 1, "diff-code same-msg statement missing");
        if (!stmts.empty()) {
            Check(CellIs(*stmts[0], "oracle.error_code", FieldState::kNotObserved,
                         ReasonCode::kFieldDecodeUnsupported),
                  "diff-code statement error_code decode_unsupported");
            Check(CellIs(*stmts[0], "oracle.error_message_sha256",
                         FieldState::kPresent),
                  "diff-code same-msg keeps deterministic error hash");
            Check(std::find(stmts[0]->health.reason_codes.begin(),
                            stmts[0]->health.reason_codes.end(),
                            ReasonCode::kFieldDecodeUnsupported) !=
                      stmts[0]->health.reason_codes.end(),
                  "diff-code statement keeps field-local decode_unsupported reason");
        }

        // Statement path: same code repeated with different message.
        std::vector<std::pair<Direction, Bytes>> steps_msg_diff;
        steps_msg_diff.push_back({Direction::kClientToServer,
                                  TnsData(0x03, ExecuteBody(
                                                   6, 0x61,
                                                   "SELECT * FROM app.missing_table"))});
        steps_msg_diff.push_back({Direction::kServerToClient,
                                  TnsData(0x04, ErrorReturnBody(
                                                    "ORA-00001", "first text\n"))});
        steps_msg_diff.push_back({Direction::kServerToClient,
                                  TnsData(0x04, ErrorReturnBody(
                                                    "ORA-00001", "second text\n"))});
        const auto obs_msg_diff = RunChunks(steps_msg_diff);
        CheckObservationValidity(obs_msg_diff, "statement_same_code_diff_msg");
        const auto stmts_msg_diff = FindAll(obs_msg_diff, RecordKind::kStatement);
        Check(stmts_msg_diff.size() == 1,
              "same-code diff-msg statement missing");
        if (!stmts_msg_diff.empty()) {
            Check(CellIs(*stmts_msg_diff[0], "oracle.error_code",
                         FieldState::kPresent) &&
                      CellString(*stmts_msg_diff[0], "oracle.error_code") ==
                          "ORA-00001",
                  "same-code repeated keeps present error_code");
            Check(CellIs(*stmts_msg_diff[0], "oracle.error_message_sha256",
                         FieldState::kNotObserved,
                         ReasonCode::kFieldDecodeUnsupported),
                  "same-code diff-msg hash decode_unsupported");
        }

        // Session auth path: differing codes with identical message.
        const auto auth_steps = [] {
            return RunChunks(
                {{Direction::kServerToClient,
                  TnsData(0x04, ErrorReturnBody("ORA-01017", "same text\n"))},
                 {Direction::kServerToClient,
                  TnsData(0x04, ErrorReturnBody("ORA-00001", "same text\n"))}});
        }();
        CheckObservationValidity(auth_steps, "session_auth_diff_code_same_msg");
        const auto* auth_session = FindObs(auth_steps, RecordKind::kSession);
        Check(auth_session != nullptr, "session auth diff code missing");
        if (auth_session != nullptr) {
            Check(CellIs(*auth_session, "oracle.error_code",
                         FieldState::kNotObserved,
                         ReasonCode::kFieldDecodeUnsupported),
                  "session auth diff-code error_code decode_unsupported");
            Check(CellIs(*auth_session, "oracle.error_message_sha256",
                         FieldState::kPresent),
                  "session auth diff-code same-msg hash present");
            Check(std::find(auth_session->health.reason_codes.begin(),
                            auth_session->health.reason_codes.end(),
                            ReasonCode::kFieldDecodeUnsupported) !=
                      auth_session->health.reason_codes.end(),
                  "session auth diff-code keeps field-local decode_unsupported reason");
        }

        // Session protocol path: auth server confirmation + two differing codes.
        std::vector<std::pair<Direction, Bytes>> proto_steps;
        proto_steps.push_back(
            {Direction::kServerToClient,
             TnsData(0x08, ServerOpiBody({{"AUTH_DBNAME", "XEPDB1"}}))});
        proto_steps.push_back(
            {Direction::kServerToClient,
             TnsData(0x04, ErrorReturnBody("ORA-00001", "same text\n"))});
        proto_steps.push_back(
            {Direction::kServerToClient,
             TnsData(0x04, ErrorReturnBody("ORA-00942", "same text\n"))});
        const auto proto_obs = RunChunks(proto_steps);
        CheckObservationValidity(proto_obs, "session_protocol_diff_code");
        const auto* proto_session = FindObs(proto_obs, RecordKind::kSession);
        Check(proto_session != nullptr, "session protocol diff-code missing");
        if (proto_session != nullptr) {
            Check(CellIs(*proto_session, "oracle.error_code",
                         FieldState::kNotObserved,
                         ReasonCode::kFieldDecodeUnsupported),
                  "session protocol diff-code error_code decode_unsupported");
            Check(CellIs(*proto_session, "oracle.error_phase", FieldState::kPresent) &&
                      CellString(*proto_session, "oracle.error_phase") == "protocol",
                  "session protocol diff-code keeps phase");
            Check(CellIs(*proto_session, "oracle.error_message_sha256",
                         FieldState::kPresent),
                  "session protocol diff-code same-msg hash present");
        }
    }
    // 3) TLS proof: CH+SH+AppData without CCS/Finished must stay incomplete,
    // never tls_negotiated=true/encrypted; one-sided Finished also insufficient.
    {
        std::vector<std::pair<Direction, Bytes>> appdata_only;
        appdata_only.push_back({Direction::kClientToServer, TlsClientHello()});
        appdata_only.push_back({Direction::kServerToClient, TlsServerHello()});
        appdata_only.push_back({Direction::kServerToClient, TlsAppData()});
        const auto obs = RunChunks(appdata_only);
        CheckObservationValidity(obs, "tls_hello_appdata_no_finished");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "tls no-finished session missing");
        if (session != nullptr) {
            Check(session->visibility == Visibility::kTruncated,
                  "TLS AppData without Finished visibility truncated");
            Check(CellIs(*session, "oracle.connection_outcome",
                         FieldState::kPresent) &&
                      CellString(*session, "oracle.connection_outcome") ==
                          "incomplete",
                  "TLS AppData without Finished outcome incomplete");
            Check(!(CellIs(*session, "oracle.tls_negotiated", FieldState::kPresent) &&
                    CellString(*session, "oracle.tls_negotiated") == "true"),
                  "TLS AppData without Finished must not prove tls_negotiated");
        }

        std::vector<std::pair<Direction, Bytes>> one_sided;
        one_sided.push_back({Direction::kClientToServer, TlsClientHello()});
        one_sided.push_back({Direction::kServerToClient, TlsServerHello()});
        one_sided.push_back({Direction::kClientToServer, TlsChangeCipherSpec()});
        one_sided.push_back({Direction::kClientToServer, TlsFinished()});
        one_sided.push_back({Direction::kServerToClient, TlsAppData()});
        const auto obs_one = RunChunks(one_sided);
        CheckObservationValidity(obs_one, "tls_one_sided_finished");
        const auto* one_session = FindObs(obs_one, RecordKind::kSession);
        Check(one_session != nullptr, "TLS one-sided session missing");
        if (one_session != nullptr) {
            Check(one_session->visibility == Visibility::kTruncated,
                  "TLS one-sided Finished visibility truncated");
            Check(CellIs(*one_session, "oracle.connection_outcome",
                         FieldState::kPresent) &&
                      CellString(*one_session, "oracle.connection_outcome") ==
                          "incomplete",
                  "TLS one-sided Finished outcome incomplete");
            Check(!(CellIs(*one_session, "oracle.tls_negotiated",
                           FieldState::kPresent) &&
                    CellString(*one_session, "oracle.tls_negotiated") == "true"),
                  "TLS one-sided Finished must not prove tls_negotiated");
        }

        // Finished before CCS is not an ordered CCS+Finished proof.
        std::vector<std::pair<Direction, Bytes>> wrong_order;
        wrong_order.push_back({Direction::kClientToServer, TlsClientHello()});
        wrong_order.push_back({Direction::kServerToClient, TlsServerHello()});
        wrong_order.push_back({Direction::kClientToServer, TlsFinished()});
        wrong_order.push_back({Direction::kClientToServer, TlsChangeCipherSpec()});
        wrong_order.push_back({Direction::kServerToClient, TlsFinished()});
        wrong_order.push_back({Direction::kServerToClient, TlsChangeCipherSpec()});
        wrong_order.push_back({Direction::kServerToClient, TlsAppData()});
        const auto obs_order = RunChunks(wrong_order);
        CheckObservationValidity(obs_order, "tls_finished_before_ccs");
        const auto* order_session = FindObs(obs_order, RecordKind::kSession);
        Check(order_session != nullptr, "TLS wrong-order session missing");
        if (order_session != nullptr) {
            Check(order_session->visibility == Visibility::kTruncated,
                  "TLS Finished-before-CCS visibility truncated");
            Check(CellIs(*order_session, "oracle.connection_outcome",
                         FieldState::kPresent) &&
                      CellString(*order_session, "oracle.connection_outcome") ==
                          "incomplete",
                  "TLS Finished-before-CCS outcome incomplete");
        }
    }
    // 4) SNS strict real shape validation: shape-only fake bodies/key exchange
    // must fail closed even with unknown DATA 0xa5.
    {
        SnsNegotiationInfo info;
        Bytes offer = SnsBody(true);
        Check(ParseSnsNegotiation(offer.data(), offer.size(), info) &&
                  info.valid_layout && info.has_encryption_params,
              "real-shape SNS encryption offer must parse");
        Bytes clear = SnsBody(false);
        Check(ParseSnsNegotiation(clear.data(), clear.size(), info) &&
                  info.valid_layout && !info.has_encryption_params,
              "real-shape SNS non-encryption offer must have no encryption params");
        Bytes fake_shape = SnsFakeShapeBody();
        Check(!ParseSnsNegotiation(fake_shape.data(), fake_shape.size(), info),
              "shape-only SNS fake body must fail layout parse");
        Bytes real_kx = SnsKeyExchangeBody();
        Check(ValidateSnsKeyExchange(real_kx.data(), real_kx.size()),
              "real-shape SNS key exchange must validate");
        Bytes old_const_kx(281, 0x5a);
        old_const_kx[0] = 0; old_const_kx[1] = 0; old_const_kx[2] = 0;
        old_const_kx[3] = 0; old_const_kx[4] = 0; old_const_kx[5] = 1;
        Check(!ValidateSnsKeyExchange(old_const_kx.data(), old_const_kx.size()),
              "constant fake SNS key exchange must fail validation");

        std::vector<std::pair<Direction, Bytes>> spoof_steps;
        spoof_steps.push_back(
            {Direction::kClientToServer, TnsSns(SnsFakeShapeBody())});
        spoof_steps.push_back(
            {Direction::kServerToClient, TnsSns(SnsFakeShapeBody())});
        spoof_steps.push_back(
            {Direction::kClientToServer, TnsSns(SnsKeyExchangeBody())});
        spoof_steps.push_back(
            {Direction::kServerToClient,
             TnsData(0xa5, Bytes{0x13, 0x37, 0x42})});
        const auto obs = RunChunks(spoof_steps);
        CheckObservationValidity(obs, "sns_spoof_shape_only");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "SNS spoof session missing");
        if (session != nullptr) {
            Check(session->visibility != Visibility::kEncrypted,
                  "SNS shape-only spoof must not be encrypted");
            Check(!CellIs(*session, "oracle.native_encryption",
                          FieldState::kPresent),
                  "SNS shape-only spoof must not set native_encryption");
            Check(CellIs(*session, "oracle.connection_outcome",
                         FieldState::kPresent) &&
                      CellString(*session, "oracle.connection_outcome") ==
                          "incomplete",
                  "SNS shape-only spoof outcome incomplete");
        }

        // Valid negotiation shapes plus old constant fake key exchange still
        // fail closed; the key-exchange structure is independently validated.
        std::vector<std::pair<Direction, Bytes>> spoof_kx_steps;
        spoof_kx_steps.push_back(
            {Direction::kClientToServer, TnsSns(SnsBody(true))});
        spoof_kx_steps.push_back(
            {Direction::kServerToClient, TnsSns(SnsServerBody(true, true))});
        spoof_kx_steps.push_back(
            {Direction::kClientToServer, TnsSns(old_const_kx)});
        spoof_kx_steps.push_back(
            {Direction::kServerToClient,
             TnsData(0xa5, Bytes{0x13, 0x37, 0x42})});
        const auto obs_kx = RunChunks(spoof_kx_steps);
        CheckObservationValidity(obs_kx, "sns_spoof_const_key_exchange");
        const auto* kx_session = FindObs(obs_kx, RecordKind::kSession);
        Check(kx_session != nullptr, "SNS spoof KX session missing");
        if (kx_session != nullptr) {
            Check(kx_session->visibility != Visibility::kEncrypted,
                  "SNS constant fake key exchange must not be encrypted");
            Check(!CellIs(*kx_session, "oracle.native_encryption",
                          FieldState::kPresent),
                  "SNS constant fake key exchange must not set native true");
        }
    }
}

void TestAdvisorReviewB1B10AndNs() {
    // B1: closed auth_mechanism candidate enum gate.
    {
        Check(IsCatalogEnumAllowed("oracle.auth_mechanism", "password"),
              "auth_mechanism password candidate allowed");
        Check(IsCatalogEnumAllowed("oracle.auth_mechanism", "o5logon"),
              "auth_mechanism o5logon candidate allowed");
        Check(IsCatalogEnumAllowed("oracle.auth_mechanism", "os_auth"),
              "auth_mechanism os_auth candidate allowed");
        Check(IsCatalogEnumAllowed("oracle.auth_mechanism", "kerberos"),
              "auth_mechanism kerberos candidate allowed");
        Check(IsCatalogEnumAllowed("oracle.auth_mechanism", "ssl_cert"),
              "auth_mechanism ssl_cert candidate allowed");
        Check(IsCatalogEnumAllowed("oracle.auth_mechanism", "external"),
              "auth_mechanism external candidate allowed");
        Check(IsCatalogEnumAllowed("oracle.auth_mechanism", "other"),
              "auth_mechanism other candidate allowed");
        Check(!IsCatalogEnumAllowed("oracle.auth_mechanism", "bogus"),
              "auth_mechanism unknown value rejected");

        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer,
                         TnsData(0x03, ClientAuthBody(
                                           0x76, "u",
                                           {{"AUTH_KRB5_SERVICE", "x"}}))});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "b1_auth_unknown_enum");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "b1 unknown auth session missing");
        if (session != nullptr) {
            Check(CellIs(*session, "oracle.auth_mechanism",
                         FieldState::kNotObserved,
                         ReasonCode::kFieldEnumUnknown),
                  "B1 unknown auth token -> R_FIELD_ENUM_UNKNOWN");
            Check(!CellIs(*session, "oracle.auth_mechanism",
                          FieldState::kPresent),
                  "B1 unknown auth token not present");
        }
    }
    // B2: NNE whitelist source must be CONNECT descriptor snapshot only.
    {
        const std::string descriptor_only_service =
            "(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=XEPDB1))"
            "(ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.2)(PORT=1521)))";
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer,
                         ConnectPacket(descriptor_only_service)});
        steps.push_back({Direction::kServerToClient, AcceptPacket()});
        steps.push_back({Direction::kClientToServer,
                         TnsData(0x03, ClientAuthBody(
                                           0x76, "authuser",
                                           {{"AUTH_PROGRAM_NM", "sqlplus"},
                                            {"AUTH_TERMINAL", "pts/9"},
                                            {"AUTH_MACHINE", "host9"}}))});
        steps.push_back({Direction::kClientToServer, TnsSns(SnsBody(true))});
        steps.push_back({Direction::kServerToClient, TnsSns(SnsServerBody(true))});
        steps.push_back({Direction::kClientToServer,
                         TnsSns(SnsKeyExchangeBody())});
        steps.push_back({Direction::kServerToClient,
                         TnsSns(SnsKeyExchangeBody())});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0xa5, Bytes{0x13, 0x37, 0x42})});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "b2_nne_descriptor_only_source");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr && session->visibility == Visibility::kEncrypted,
              "B2 NNE encrypted session missing");
        if (session != nullptr) {
            Check(CellString(*session, "oracle.service_name") == "XEPDB1",
                  "B2 NNE service_name present from descriptor");
            for (const std::string_view name :
                 {"oracle.client_program", "oracle.terminal",
                  "oracle.client_machine", "oracle.username", "oracle.sid"}) {
                Check(CellIs(*session, name, FieldState::kAbsent,
                             ReasonCode::kFieldStructurallyAbsent),
                      "B2 descriptor-missing whitelist field absent: " +
                          std::string(name));
            }
        }
    }
    // B3/B5/B6: fault precedence, derived false suppression, encrypted+fault.
    {
        const std::string descriptor =
            "(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=XEPDB1)(SID=ORCL)"
            "(CID=(PROGRAM=sqlplus)(HOST=client01)(USER=oracle)))"
            "(ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.2)(PORT=1521)))";
        // Complete clear CONNECT + truncated tail: no tls_negotiated=false.
        {
            std::vector<std::pair<Direction, Bytes>> steps;
            steps.push_back({Direction::kClientToServer, ConnectPacket(descriptor)});
            steps.push_back({Direction::kServerToClient, AcceptPacket()});
            steps.push_back({Direction::kClientToServer, TnsSns(SnsBody(false))});
            steps.push_back({Direction::kServerToClient, TnsSns(SnsServerBody(false))});
            Bytes partial = TnsData(0x03, ExecuteBody(6, 0x61, "SELECT 1 FROM dual"));
            partial.resize(40);
            steps.push_back({Direction::kClientToServer, partial});
            const auto obs = RunChunks(steps);
            CheckObservationValidity(obs, "b3_truncated_no_false");
            const auto* session = FindObs(obs, RecordKind::kSession);
            Check(session != nullptr && session->visibility == Visibility::kTruncated,
                  "B3 truncated session visibility");
            if (session != nullptr) {
                Check(CellIs(*session, "oracle.tls_negotiated",
                             FieldState::kNotObserved,
                             ReasonCode::kReassemblyIncomplete),
                      "B3 truncated tls_negotiated is not_observed+reassembly");
                Check(!CellIs(*session, "oracle.tls_negotiated",
                              FieldState::kPresent),
                      "B3 truncated must not present tls_negotiated=false");
                Check(CellIs(*session, "oracle.native_encryption",
                             FieldState::kNotObserved,
                             ReasonCode::kReassemblyIncomplete),
                      "B3 truncated native_encryption is not_observed+reassembly");
                Check(!CellIs(*session, "oracle.native_encryption",
                              FieldState::kPresent),
                      "B3 truncated must not present native_encryption=false");
                Check(CellString(*session, "oracle.connection_outcome") ==
                          "incomplete",
                      "B3 truncated outcome incomplete");
            }
        }
        // NNE encrypted + capture loss: fault wins outcome/visibility; true
        // encryption state and earlier complete descriptor fields preserved;
        // tls_negotiated=false suppressed; reasons sorted/deduped.
        {
            std::vector<std::pair<Direction, Bytes>> steps;
            steps.push_back({Direction::kClientToServer, ConnectPacket(descriptor)});
            steps.push_back({Direction::kServerToClient, AcceptPacket()});
            steps.push_back({Direction::kClientToServer, TnsSns(SnsBody(true))});
            steps.push_back({Direction::kServerToClient, TnsSns(SnsServerBody(true))});
            steps.push_back({Direction::kClientToServer,
                             TnsSns(SnsKeyExchangeBody())});
            steps.push_back({Direction::kServerToClient,
                             TnsSns(SnsKeyExchangeBody())});
            steps.push_back({Direction::kServerToClient,
                             TnsData(0xa5, Bytes{0x13, 0x37, 0x42})});
            TnsDecoderConfig cfg;
            cfg.parser_enabled = true;
            TnsDecoder dec(cfg);
            std::uint64_t ts = 1766000000000000000ULL;
            for (const auto& [dir, bytes] : steps) {
                ts += 1000;
                dec.Feed(dir, bytes, ts);
            }
            dec.NotifyCaptureLoss(ts + 1000);
            const auto batch = dec.Finish(ts + 2000);
            CheckObservationValidity(batch.observations, "b6_nne_capture_loss");
            const auto* session = FindObs(batch.observations, RecordKind::kSession);
            Check(session != nullptr, "B6 NNE capture loss session missing");
            if (session != nullptr) {
                Check(session->visibility == Visibility::kCaptureLoss,
                      "B6 encrypted+capture_loss visibility capture_loss");
                Check(CellString(*session, "oracle.connection_outcome") ==
                          "incomplete",
                      "B6 encrypted+capture_loss outcome incomplete");
                Check(CellString(*session, "oracle.native_encryption") == "true",
                      "B6 native_encryption=true preserved");
                Check(CellIs(*session, "oracle.tls_negotiated",
                             FieldState::kNotObserved,
                             ReasonCode::kCaptureLoss),
                      "B6 encrypted+capture_loss tls_negotiated false suppressed");
                Check(CellIs(*session, "oracle.service_name", FieldState::kPresent) &&
                          CellString(*session, "oracle.service_name") == "XEPDB1",
                      "B6 earlier complete service_name preserved");
                Check(CellIs(*session, "oracle.auth_mechanism",
                             FieldState::kNotObserved,
                             ReasonCode::kEncryptedContent),
                      "B6 inner field keeps R_ENCRYPTED_CONTENT rank4");
                int enc_idx = -1, loss_idx = -1;
                for (std::size_t i = 0; i < session->record_reason_codes.size(); ++i) {
                    if (session->record_reason_codes[i] ==
                        ReasonCode::kEncryptedContent) enc_idx = static_cast<int>(i);
                    if (session->record_reason_codes[i] ==
                        ReasonCode::kCaptureLoss) loss_idx = static_cast<int>(i);
                }
                Check(enc_idx >= 0 && loss_idx >= 0 && enc_idx < loss_idx,
                      "B6 record reasons sorted/deduped union");
            }
        }
        // B5 ClientHello-only must not use R_ENCRYPTED_CONTENT anywhere.
        {
            const auto obs = RunChunks(
                {{Direction::kClientToServer, TlsClientHello()}});
            CheckObservationValidity(obs, "b5_clienthello_reasons");
            const auto* session = FindObs(obs, RecordKind::kSession);
            Check(session != nullptr && session->visibility == Visibility::kTruncated,
                  "B5 ClientHello-only session truncated");
            if (session != nullptr) {
                for (const std::string_view name :
                     {"oracle.native_encryption", "oracle.username",
                      "oracle.auth_mechanism", "oracle.auth_success",
                      "oracle.tls_negotiated", "oracle.service_name"}) {
                    Check(CellIs(*session, name, FieldState::kNotObserved,
                                 ReasonCode::kReassemblyIncomplete),
                          "B5 ClientHello-only field reassembly: " +
                              std::string(name));
                }
                for (const auto& cell : session->fields) {
                    Check(!(cell.state == FieldState::kNotObserved &&
                            cell.reason_code == ReasonCode::kEncryptedContent),
                          "B5 ClientHello-only must not emit R_ENCRYPTED_CONTENT: " +
                              cell.canonical_name);
                }
                Check(CellString(*session, "oracle.connection_outcome") ==
                          "incomplete",
                      "B5 ClientHello-only outcome incomplete");
            }
        }
    }
    // B4: malformed + truncated co-occurrence uses one ranked reason set.
    {
        const Bytes bad{0x00, 0x00, 0x00, 0x04, 0x06, 0x20, 0x00, 0x00,
                        0x00, 0x00};
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer, bad});
        steps.push_back({Direction::kServerToClient, Bytes{0x00, 0x08, 0x01}});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "b4_malformed_truncated");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "B4 session missing");
        if (session != nullptr) {
            Check(session->visibility == Visibility::kTruncated,
                  "B4 malformed+truncated visibility uses min rank truncated");
            Check(CellString(*session, "oracle.connection_outcome") ==
                      "incomplete",
                  "B4 malformed+truncated outcome incomplete");
            Check(CellIs(*session, "oracle.service_name", FieldState::kNotObserved,
                         ReasonCode::kReassemblyIncomplete),
                  "B4 field uses min rank reassembly");
            Check(CellIs(*session, "oracle.native_encryption",
                         FieldState::kNotObserved,
                         ReasonCode::kReassemblyIncomplete),
                  "B4 native_encryption uses min rank reassembly");
            int re_idx = -1, mal_idx = -1;
            for (std::size_t i = 0; i < session->record_reason_codes.size(); ++i) {
                if (session->record_reason_codes[i] ==
                    ReasonCode::kReassemblyIncomplete) re_idx = static_cast<int>(i);
                if (session->record_reason_codes[i] ==
                    ReasonCode::kMalformedRecord) mal_idx = static_cast<int>(i);
            }
            Check(re_idx >= 0 && mal_idx >= 0 && re_idx < mal_idx,
                  "B4 record reasons include both sorted by rank");
        }
    }
    // B7: non-fetch ORA-01403 on 0x10/0x06 must be recorded as error, not
    // swallowed into a clean ResultSet.
    {
        for (std::uint8_t data_id : {std::uint8_t{0x10}, std::uint8_t{0x06}}) {
            std::vector<std::pair<Direction, Bytes>> steps;
            steps.push_back({Direction::kClientToServer,
                             TnsData(0x03, ExecuteBody(
                                               6, 0x61, "SELECT 1 FROM dual"))});
            steps.push_back({Direction::kServerToClient,
                             TnsData(data_id, ErrorReturnBody(
                                                  "ORA-01403", "no data found\n"))});
            const auto obs = RunChunks(steps);
            CheckObservationValidity(obs, "b7_non_fetch_ora01403");
            const auto stmts = FindAll(obs, RecordKind::kStatement);
            Check(stmts.size() == 1, "B7 statement missing");
            if (!stmts.empty()) {
                Check(CellIs(*stmts[0], "oracle.error_code", FieldState::kPresent) &&
                          CellString(*stmts[0], "oracle.error_code") == "ORA-01403",
                      "B7 non-fetch ORA-01403 attached as statement error");
                Check(CellIs(*stmts[0], "oracle.error_phase", FieldState::kPresent) &&
                          CellString(*stmts[0], "oracle.error_phase") == "statement",
                      "B7 non-fetch error_phase statement");
                Check(CellIs(*stmts[0], "oracle.error_message_sha256",
                             FieldState::kPresent),
                      "B7 non-fetch ORA-01403 hash present");
            }
            Check(FindAll(obs, RecordKind::kResultSet).empty(),
                  "B7 non-fetch ORA-01403 must not fabricate ResultSet");
            const auto* session = FindObs(obs, RecordKind::kSession);
            Check(session != nullptr &&
                      CellString(*session, "oracle.connection_outcome") == "error",
                  "B7 non-fetch ORA-01403 session outcome error");
        }
        // Verified fetch-end context still suppresses ORA-01403.
        std::vector<std::pair<Direction, Bytes>> fetch_steps;
        fetch_steps.push_back({Direction::kClientToServer,
                               TnsData(0x03, ExecuteBody(
                                                 6, 0x61, "SELECT 1 FROM dual"))});
        fetch_steps.push_back({Direction::kServerToClient,
                               TnsData(0x10, Bytes{0x17, 0x00, 0x00, 0x00, 0x01})});
        fetch_steps.push_back({Direction::kClientToServer,
                               TnsData(0x03, FetchBody(7))});
        fetch_steps.push_back({Direction::kServerToClient,
                               TnsData(0x06, ErrorReturnBody(
                                                 "ORA-01403", "no data found\n"))});
        const auto obs_fetch = RunChunks(fetch_steps);
        CheckObservationValidity(obs_fetch, "b7_fetch_end_ora01403");
        const auto fetch_stmts = FindAll(obs_fetch, RecordKind::kStatement);
        Check(!fetch_stmts.empty(), "B7 fetch statement missing");
        if (!fetch_stmts.empty()) {
            Check(CellIs(*fetch_stmts[0], "oracle.error_code", FieldState::kAbsent,
                         ReasonCode::kFieldStructurallyAbsent),
                  "B7 fetch-end ORA-01403 suppressed");
        }
    }
    // B8/N1: per-field multi-error independence including phase conflict and
    // successful statement error_* absent cells.
    {
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kServerToClient,
                         TnsData(0x04, ErrorReturnBody("ORA-01017", "same text\n"))});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0x08, ServerOpiBody({{"AUTH_DBNAME", "XEPDB1"}}))});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0x04, ErrorReturnBody("ORA-01017", "same text\n"))});
        const auto obs_phase = RunChunks(steps);
        CheckObservationValidity(obs_phase, "b8_phase_conflict");
        const auto* phase_session = FindObs(obs_phase, RecordKind::kSession);
        Check(phase_session != nullptr, "B8 phase conflict session missing");
        if (phase_session != nullptr) {
            Check(CellIs(*phase_session, "oracle.error_code", FieldState::kPresent) &&
                      CellString(*phase_session, "oracle.error_code") == "ORA-01017",
                  "B8 same error_code stays present across phase conflict");
            Check(CellIs(*phase_session, "oracle.error_message_sha256",
                         FieldState::kPresent),
                  "B8 same message hash stays present across phase conflict");
            Check(CellIs(*phase_session, "oracle.error_phase", FieldState::kNotObserved,
                         ReasonCode::kFieldDecodeUnsupported),
                  "B8 differing error phases fail closed");
        }
        // Successful statement emits explicit error_* absent cells (N1).
        std::vector<std::pair<Direction, Bytes>> ok_steps;
        ok_steps.push_back({Direction::kClientToServer,
                            TnsData(0x03, ExecuteBody(6, 0x61, "SELECT 1 FROM dual"))});
        ok_steps.push_back({Direction::kServerToClient,
                            TnsData(0x08, Bytes{0x06, 0x00, 0x64, 0x6c, 0x2d})});
        const auto obs_ok = RunChunks(ok_steps);
        CheckObservationValidity(obs_ok, "n1_success_statement_absent");
        const auto ok_stmts = FindAll(obs_ok, RecordKind::kStatement);
        Check(ok_stmts.size() == 1, "N1 success statement missing");
        if (!ok_stmts.empty()) {
            for (const std::string_view name :
                 {"oracle.error_code", "oracle.error_phase",
                  "oracle.error_message_sha256"}) {
                Check(CellIs(*ok_stmts[0], name, FieldState::kAbsent,
                             ReasonCode::kFieldStructurallyAbsent),
                      "N1 success statement error cell absent: " +
                          std::string(name));
            }
        }
    }
    // N6: pre-auth non-authentication errors are protocol errors, not auth.
    {
        const auto obs = RunChunks(
            {{Direction::kServerToClient,
              TnsData(0x04, ErrorReturnBody("ORA-12514", "listener error\n"))}});
        CheckObservationValidity(obs, "n6_preauth_protocol_error");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "N6 preauth error session missing");
        if (session != nullptr) {
            Check(CellIs(*session, "oracle.error_code", FieldState::kPresent) &&
                      CellString(*session, "oracle.error_code") == "ORA-12514",
                  "N6 preauth ORA-12514 present");
            Check(CellIs(*session, "oracle.error_phase", FieldState::kPresent) &&
                      CellString(*session, "oracle.error_phase") == "protocol",
                  "N6 preauth non-auth error_phase protocol");
            Check(CellString(*session, "oracle.connection_outcome") == "error",
                  "N6 preauth non-auth outcome error not auth_failed");
        }
    }
    // B9/N3/N7: sql-template hex tail IDENT, charset unsupported, >255 SQL,
    // error-message/REFUSE raw byte slice boundaries.
    {
        auto norm = NormalizeSqlTemplate("SELECT 0x1G");
        Check(norm.status == AlgorithmStatus::kOk &&
                  norm.sql_template == "SELECT 0x1G",
              "B9 0x1G not a hex literal");
        norm = NormalizeSqlTemplate("SELECT 0x1_");
        Check(norm.status == AlgorithmStatus::kOk &&
                  norm.sql_template == "SELECT 0x1_",
              "B9 0x1_ not a hex literal");
        norm = NormalizeSqlTemplate("SELECT 0x1+2");
        Check(norm.status == AlgorithmStatus::kOk &&
                  norm.sql_template == "SELECT ?+?",
              "B9 0x1+2 numeric literals");
        norm = NormalizeSqlTemplate("SELECT 0x1");
        Check(norm.status == AlgorithmStatus::kOk &&
                  norm.sql_template == "SELECT ?",
              "B9 0x1 hex literal");

        Check(!IsValidUtf8("\xff"),
              "shared UTF-8 decoder must reject invalid UTF-8");
        const std::string invalid_utf8("\xff", 1);
        auto bad_utf8 = NormalizeSqlTemplate(invalid_utf8);
        Check(bad_utf8.status == AlgorithmStatus::kMalformedRecord &&
                  bad_utf8.sql_template.empty() && bad_utf8.sha256.empty(),
              "B9 invalid UTF-8 malformed with no partial output");
        const std::string huge(4097, 'A');
        auto huge_res = NormalizeSqlTemplate("SELECT " + huge);
        Check(huge_res.status == AlgorithmStatus::kDecodeUnsupported &&
                  huge_res.sql_template.empty() && huge_res.sha256.empty(),
              "N7 >4096 code points decode_unsupported with no partial output");

        // >255 byte SQL must fail closed, not silently truncate.
        const std::string long_sql = "SELECT " + std::string(300, 'A');
        const auto obs_long = RunChunks(
            {{Direction::kClientToServer,
              TnsData(0x03, ExecuteBody(6, 0x61, long_sql))}});
        CheckObservationValidity(obs_long, "b9_long_sql_over_255");
        const auto long_stmts = FindAll(obs_long, RecordKind::kStatement);
        Check(long_stmts.size() == 1, "B9 >255 SQL statement missing");
        if (!long_stmts.empty()) {
            Check(CellIs(*long_stmts[0], "oracle.sql_template",
                         FieldState::kNotObserved,
                         ReasonCode::kFieldDecodeUnsupported),
                  "B9 >255 SQL sql_template decode_unsupported");
            Check(CellIs(*long_stmts[0], "oracle.sql_sha256",
                         FieldState::kNotObserved,
                         ReasonCode::kFieldDecodeUnsupported),
                  "B9 >255 SQL sql_sha256 decode_unsupported");
        }

        // Empty raw error message payload is hashable as empty bytes.
        Bytes empty_err(24, 0);
        empty_err.push_back(10);
        const char* empty_code = "ORA-00001:";
        empty_err.insert(empty_err.end(), empty_code, empty_code + 10);
        empty_err.push_back(0x1d);
        OracleError empty_out;
        Check(ExtractOracleError(empty_err.data(), empty_err.size(), empty_out),
              "B9 empty error payload extracts");
        Check(empty_out.message_bytes.empty(),
              "B9 empty error payload has zero bytes");

        // Oracle error raw slice keeps leading space/newline exactly.
        const std::string raw_msg = " message\n";
        std::vector<std::pair<Direction, Bytes>> err_steps;
        err_steps.push_back({Direction::kClientToServer,
                             TnsData(0x03, ExecuteBody(
                                               6, 0x61, "SELECT * FROM t"))});
        err_steps.push_back({Direction::kServerToClient,
                             TnsData(0x04, ErrorReturnBody("ORA-00001", "message\n"))});
        const auto obs_err = RunChunks(err_steps);
        CheckObservationValidity(obs_err, "b9_error_slice");
        const auto err_stmts = FindAll(obs_err, RecordKind::kStatement);
        Check(err_stmts.size() == 1, "B9 error statement missing");
        if (!err_stmts.empty()) {
            Check(CellString(*err_stmts[0], "oracle.error_message_sha256") ==
                      Sha256Hex(raw_msg),
                  "B9 Oracle raw error message includes leading space/newline");
        }

        // REFUSE direct message with ')' is not truncated at first ')'.
        const std::string refuse_direct = "ORA-12514: message with ) inside";
        const auto obs_refuse = RunChunks(
            {{Direction::kServerToClient, RefusePacket(refuse_direct)}});
        CheckObservationValidity(obs_refuse, "n3_refuse_direct_slice");
        const auto* refuse_session = FindObs(obs_refuse, RecordKind::kSession);
        Check(refuse_session != nullptr, "N3 refuse direct session missing");
        if (refuse_session != nullptr) {
            Check(CellString(*refuse_session, "oracle.error_message_sha256") ==
                      Sha256Hex(" message with ) inside"),
                  "N3 REFUSE raw message keeps inner ')' and leading space");
        }
        // Descriptor TEXT with nested parentheses is balanced, not first ')'.
        const std::string refuse_desc =
            "(DESCRIPTION=(ERR=12514)(TEXT=ORA-12514: msg (with) parens))";
        const auto obs_desc = RunChunks(
            {{Direction::kServerToClient, RefusePacket(refuse_desc)}});
        CheckObservationValidity(obs_desc, "n3_refuse_text_slice");
        const auto* desc_session = FindObs(obs_desc, RecordKind::kSession);
        Check(desc_session != nullptr, "N3 refuse descriptor session missing");
        if (desc_session != nullptr) {
            Check(CellString(*desc_session, "oracle.error_message_sha256") ==
                      Sha256Hex(" msg (with) parens"),
                  "N3 REFUSE descriptor TEXT balanced slicing");
        }
    }
}

void TestQaFinalBlockersABC() {
    auto tls13_outer_steps = [](std::uint16_t cipher,
                                std::size_t server_finished,
                                std::size_t client_finished,
                                std::uint8_t seed) {
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer, TlsClientHello()});
        steps.push_back({Direction::kServerToClient, TlsServerHello13(cipher)});
        steps.push_back({Direction::kServerToClient, TlsChangeCipherSpec()});
        steps.push_back({Direction::kServerToClient,
                         TlsRecord(0x17, Bytes(23, seed))});
        steps.push_back({Direction::kServerToClient,
                         TlsRecord(0x17, Bytes(server_finished, seed + 1))});
        steps.push_back({Direction::kClientToServer, TlsChangeCipherSpec()});
        steps.push_back({Direction::kClientToServer,
                         TlsRecord(0x17, Bytes(client_finished, seed + 2))});
        steps.push_back({Direction::kServerToClient,
                         TlsRecord(0x17, Bytes(60, seed + 3))});
        return steps;
    };
    // A) Shared TLS Finished evidence is suite-bound ciphertext shape only:
    // TLS1.2 AES-GCM 0xC030 requires exact 40-byte opaque Finished; TLS1.3
    // uses real outer 0x17 ciphertext shapes (0x1301->53, 0x1302->69).  A
    // plaintext Finished handshake is never accepted as encryption evidence.
    {
        for (const std::size_t bad_len :
             {std::size_t{0}, std::size_t{1}, std::size_t{11},
              std::size_t{13}, std::size_t{16}, std::size_t{32},
              std::size_t{36}, std::size_t{39}}) {
            std::vector<std::pair<Direction, Bytes>> steps;
            steps.push_back({Direction::kClientToServer, TlsClientHello()});
            steps.push_back(
                {Direction::kServerToClient, TlsServerHello12(0xC030)});
            steps.push_back({Direction::kClientToServer, TlsChangeCipherSpec()});
            steps.push_back({Direction::kClientToServer,
                             TlsOpaqueHandshake(bad_len)});
            steps.push_back({Direction::kServerToClient, TlsChangeCipherSpec()});
            steps.push_back({Direction::kServerToClient,
                             TlsOpaqueHandshake(bad_len)});
            steps.push_back({Direction::kServerToClient, TlsAppData()});
            const auto obs = RunChunks(steps);
            CheckObservationValidity(obs, "tls12_bad_finished_len");
            const auto* session = FindObs(obs, RecordKind::kSession);
            Check(session != nullptr, "TLS1.2 bad Finished session missing");
            if (session != nullptr) {
                Check(session->visibility != Visibility::kEncrypted &&
                          CellString(*session, "oracle.connection_outcome") ==
                              "incomplete" &&
                          !(CellIs(*session, "oracle.tls_negotiated",
                                   FieldState::kPresent) &&
                            CellString(*session, "oracle.tls_negotiated") ==
                                "true"),
                      "TLS1.2 non-suite-bound Finished must stay incomplete");
            }
        }
        // TLS1.2 valid 40-byte opaque Finished positive remains encrypted.
        {
            const auto obs = RunChunks(TlsFullHandshakeSteps());
            CheckObservationValidity(obs, "tls12_valid_finished");
            const auto* session = FindObs(obs, RecordKind::kSession);
            Check(session != nullptr &&
                      session->visibility == Visibility::kEncrypted,
                  "TLS1.2 valid Finished remains encrypted");
        }
        // TLS1.3 SHA-256 cipher 0x1301 requires 53-byte outer 0x17 shape.
        {
            const auto obs =
                RunChunks(tls13_outer_steps(0x1301, 53, 53, 0x61));
            CheckObservationValidity(obs, "tls13_sha256_valid");
            const auto* session = FindObs(obs, RecordKind::kSession);
            Check(session != nullptr &&
                      session->visibility == Visibility::kEncrypted &&
                      CellString(*session, "oracle.tls_negotiated") == "true" &&
                      CellString(*session, "oracle.connection_outcome") ==
                          "encrypted",
                  "TLS1.3 SHA256 valid 53-byte outer 0x17 Finished encrypted");
        }
        for (const std::size_t bad_len :
             {std::size_t{0}, std::size_t{1}, std::size_t{12},
              std::size_t{16}, std::size_t{32}, std::size_t{52}}) {
            const auto obs =
                RunChunks(tls13_outer_steps(0x1301, bad_len, bad_len, 0x71));
            CheckObservationValidity(obs, "tls13_sha256_bad_finished");
            const auto* session = FindObs(obs, RecordKind::kSession);
            Check(session != nullptr &&
                      session->visibility != Visibility::kEncrypted &&
                      !(CellIs(*session, "oracle.tls_negotiated",
                               FieldState::kPresent) &&
                        CellString(*session, "oracle.tls_negotiated") == "true"),
                  "TLS1.3 SHA256 wrong outer 0x17 length must not encrypted");
        }
        // TLS1.3 SHA-384 cipher 0x1302 requires 69-byte outer 0x17 shape.
        {
            const auto obs =
                RunChunks(tls13_outer_steps(0x1302, 69, 69, 0x81));
            CheckObservationValidity(obs, "tls13_sha384_valid");
            const auto* session = FindObs(obs, RecordKind::kSession);
            Check(session != nullptr &&
                      session->visibility == Visibility::kEncrypted,
                  "TLS1.3 SHA384 valid 69-byte outer 0x17 Finished encrypted");
        }
        {
            const auto obs =
                RunChunks(tls13_outer_steps(0x1302, 53, 53, 0x91));
            CheckObservationValidity(obs, "tls13_sha384_short_finished");
            const auto* session = FindObs(obs, RecordKind::kSession);
            Check(session != nullptr &&
                      session->visibility != Visibility::kEncrypted,
                  "TLS1.3 SHA384 53-byte Finished must not encrypted");
        }
    }
    // B) Server key exchange is required: offer+accept+client-only KX must
    // not trigger encrypted.
    {
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer, TnsSns(SnsBody(true))});
        steps.push_back({Direction::kServerToClient, TnsSns(SnsServerBody(true))});
        steps.push_back({Direction::kClientToServer,
                         TnsSns(SnsKeyExchangeBody())});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0xa5, Bytes{0x13, 0x37, 0x42})});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "sns_missing_server_key_exchange");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "SNS missing server KX session missing");
        if (session != nullptr) {
            Check(session->visibility != Visibility::kEncrypted,
                  "client-only key exchange must not be encrypted");
            Check(!CellIs(*session, "oracle.native_encryption",
                          FieldState::kPresent),
                  "client-only key exchange must not set native true");
            Check(CellString(*session, "oracle.connection_outcome") ==
                      "incomplete",
                  "client-only key exchange outcome incomplete");
        }
        // Embedded real server negotiation key-exchange structure is accepted.
        std::vector<std::pair<Direction, Bytes>> embedded;
        embedded.push_back({Direction::kClientToServer, TnsSns(SnsBody(true))});
        embedded.push_back(
            {Direction::kServerToClient, TnsSns(SnsServerBody(true, true))});
        embedded.push_back({Direction::kClientToServer,
                            TnsSns(SnsKeyExchangeBody())});
        embedded.push_back({Direction::kServerToClient,
                            TnsData(0xa5, Bytes{0x13, 0x37, 0x42})});
        const auto obs_embedded = RunChunks(embedded);
        CheckObservationValidity(obs_embedded, "sns_embedded_server_kx");
        const auto* emb_session = FindObs(obs_embedded, RecordKind::kSession);
        Check(emb_session != nullptr &&
                  emb_session->visibility == Visibility::kEncrypted &&
                  CellString(*emb_session, "oracle.native_encryption") == "true",
              "real embedded server KEX + client KX becomes encrypted");
    }
    // C) Strict real-shape SNS negotiation/key-exchange validation; arbitrary
    // shape-only contents fail closed.
    {
        SnsNegotiationInfo info;
        Bytes offer = SnsBody(true);
        Check(ParseSnsNegotiation(offer.data(), offer.size(), info) &&
                  info.is_client_offer && info.has_encryption_params,
              "strict real client offer shape parses");
        Bytes server = SnsServerBody(true);
        Check(ParseSnsNegotiation(server.data(), server.size(), info) &&
                  info.is_server_response && info.has_encryption_params &&
                  !info.has_server_key_exchange,
              "strict real server response shape parses");
        Bytes server_kx = SnsServerBody(true, true);
        Check(ParseSnsNegotiation(server_kx.data(), server_kx.size(), info) &&
                  info.is_server_response && info.has_encryption_params &&
                  info.has_server_key_exchange,
              "strict real server embedded KX shape parses");

        // Corrupt one strict negotiation field (unknown algorithm id 0xAA).
        Bytes bad_offer = offer;
        auto find_magics = [](const Bytes& b) {
            std::vector<std::size_t> out;
            for (std::size_t i = 0; i + 4 <= b.size(); ++i) {
                if (b[i] == 0x04 && b[i + 1] == 0x00 && b[i + 2] == 0x05 &&
                    b[i + 3] == 0x15) {
                    out.push_back(i);
                }
            }
            return out;
        };
        const auto om = find_magics(bad_offer);
        Check(om.size() == 4, "client offer magic count");
        if (om.size() == 4) {
            bad_offer[om[2] + 8 + 3] = 0xAA;
            Check(!ParseSnsNegotiation(bad_offer.data(), bad_offer.size(),
                                       info),
                  "unknown SNS algorithm parameter rejected");
        }
        // Corrupt server embedded key-exchange prime prefix.
        Bytes bad_server_kx = server_kx;
        const auto sm = find_magics(bad_server_kx);
        Check(sm.size() == 4, "server response magic count");
        if (sm.size() == 4) {
            const std::size_t last_value = sm[3] + 8;
            // First TLV header is 4 bytes; TLV2 starts after two 6-byte TLVs.
            const std::size_t tlv2 = last_value + 4 + 6 + 6;
            if (tlv2 + 4 + 16 <= bad_server_kx.size()) {
                bad_server_kx[tlv2 + 4] ^= 0xFF;
                Check(!ParseSnsNegotiation(bad_server_kx.data(),
                                           bad_server_kx.size(), info),
                      "corrupted embedded server KEX prime rejected");
            }
        }

        Bytes real_kx = SnsKeyExchangeBody();
        Check(ValidateSnsKeyExchange(real_kx.data(), real_kx.size()),
              "real-shape client KX validates");
        Bytes bad_len = real_kx;
        bad_len.push_back(0x00);
        Check(!ValidateSnsKeyExchange(bad_len.data(), bad_len.size()),
              "wrong-size client KX rejected");
        Bytes bad_type = real_kx;
        bad_type[18] = 0x02;
        Check(!ValidateSnsKeyExchange(bad_type.data(), bad_type.size()),
              "wrong type byte client KX rejected");
        Bytes low_entropy(275, 0);
        std::copy(real_kx.begin(), real_kx.begin() + 18, low_entropy.begin());
        low_entropy[18] = 0x01;
        Check(!ValidateSnsKeyExchange(low_entropy.data(), low_entropy.size()),
              "low-entropy fake client KX rejected");

        // Decoder negative: valid negotiation + arbitrary old-shape KX fails.
        Bytes old_shape_kx(300, 0);
        const std::uint8_t old_header[20] = {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x03, 0x00,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x67};
        std::copy(std::begin(old_header), std::end(old_header),
                  old_shape_kx.begin());
        for (std::size_t i = 20; i < old_shape_kx.size(); ++i) {
            old_shape_kx[i] = static_cast<std::uint8_t>((i * 17u + 3u) & 0xffu);
        }
        std::vector<std::pair<Direction, Bytes>> spoof_steps;
        spoof_steps.push_back(
            {Direction::kClientToServer, TnsSns(SnsBody(true))});
        spoof_steps.push_back(
            {Direction::kServerToClient, TnsSns(SnsServerBody(true, true))});
        spoof_steps.push_back(
            {Direction::kClientToServer, TnsSns(old_shape_kx)});
        spoof_steps.push_back(
            {Direction::kServerToClient,
             TnsData(0xa5, Bytes{0x13, 0x37, 0x42})});
        const auto obs = RunChunks(spoof_steps);
        CheckObservationValidity(obs, "sns_c_arbitrary_kx_shape");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr && session->visibility != Visibility::kEncrypted &&
                  !CellIs(*session, "oracle.native_encryption",
                          FieldState::kPresent),
              "arbitrary old-shape KX contents fail closed");
    }
}

void TestR3BlockersB11B12AndTlsOpaque() {
    auto clear_baseline_steps = [] {
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back(
            {Direction::kClientToServer,
             ConnectPacket(
                 "(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=XEPDB1)(SID=ORCL)"
                 "(CID=(PROGRAM=sqlplus)(HOST=client01)(USER=oracle)))"
                 "(ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.2)(PORT=1521)))")});
        steps.push_back({Direction::kServerToClient, AcceptPacket()});
        steps.push_back({Direction::kClientToServer, TnsSns(SnsBody(false))});
        steps.push_back({Direction::kServerToClient, TnsSns(SnsServerBody(false))});
        steps.push_back({Direction::kClientToServer,
                         TnsData(0x01, SetProtocolBody(6))});
        steps.push_back({Direction::kClientToServer,
                         TnsData(0x03, ClientAuthBody(
                                           0x76, "appuser",
                                           {{"AUTH_TERMINAL", "pts/1"},
                                            {"AUTH_PROGRAM_NM", "sqlplus"},
                                            {"AUTH_MACHINE", "client01"}}))});
        steps.push_back({Direction::kClientToServer,
                         TnsData(0x03, ClientAuthBody(
                                           0x73, "appuser",
                                           {{"AUTH_SESSKEY", "KEY"},
                                            {"AUTH_PASSWORD", "PASS"}}))});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0x08, ServerOpiBody(
                                           {{"AUTH_DBNAME", "XEPDB1"},
                                            {"AUTH_SESSION_ID", "4"}}))});
        return steps;
    };

    // New blocker: opaque 0x16 handshake records after CCS must not be
    // accepted as Finished by length alone.  TLS1.3 (0x1301 expects 32)
    // with a 16/32-byte opaque 0x16 must fail closed, TLS1.2 arbitrary
    // 16/39-byte records must fail, and only the suite-bound AES-GCM 40-byte
    // ciphertext record proves encrypted Finished.
    {
        for (std::size_t opaque_len : {std::size_t{16}, std::size_t{32}}) {
            std::vector<std::pair<Direction, Bytes>> steps;
            steps.push_back({Direction::kClientToServer, TlsClientHello()});
            steps.push_back(
                {Direction::kServerToClient, TlsServerHello13(0x1301)});
            steps.push_back({Direction::kClientToServer, TlsChangeCipherSpec()});
            steps.push_back({Direction::kClientToServer,
                             TlsOpaqueHandshake(opaque_len)});
            steps.push_back({Direction::kServerToClient, TlsChangeCipherSpec()});
            steps.push_back({Direction::kServerToClient,
                             TlsOpaqueHandshake(opaque_len)});
            steps.push_back({Direction::kServerToClient, TlsAppData()});
            const auto obs = RunChunks(steps);
            CheckObservationValidity(obs, "tls13_opaque_0x16_rejected");
            const auto* session = FindObs(obs, RecordKind::kSession);
            Check(session != nullptr &&
                      session->visibility != Visibility::kEncrypted &&
                      !(CellIs(*session, "oracle.tls_negotiated",
                               FieldState::kPresent) &&
                        CellString(*session, "oracle.tls_negotiated") == "true") &&
                      CellString(*session, "oracle.connection_outcome") ==
                          "incomplete",
                  "TLS1.3 opaque 0x16 record must stay incomplete, not encrypted");
        }
        // TLS1.3 0x1301 with opaque exactly 16 bytes at each side, but one
        // direction only -> bidirectional CCS/Finished required; still not
        // encrypted/incomplete.
        {
            std::vector<std::pair<Direction, Bytes>> one;
            one.push_back({Direction::kClientToServer, TlsClientHello()});
            one.push_back(
                {Direction::kServerToClient, TlsServerHello13(0x1301)});
            one.push_back({Direction::kClientToServer, TlsChangeCipherSpec()});
            one.push_back({Direction::kClientToServer,
                           TlsOpaqueHandshake(16)});
            one.push_back({Direction::kServerToClient, TlsChangeCipherSpec()});
            one.push_back({Direction::kServerToClient, TlsAppData()});
            const auto obs = RunChunks(one);
            CheckObservationValidity(obs, "tls13_opaque16_one_sided_rejected");
            const auto* session = FindObs(obs, RecordKind::kSession);
            Check(session != nullptr &&
                      session->visibility != Visibility::kEncrypted &&
                      CellString(*session, "oracle.connection_outcome") ==
                          "incomplete",
                  "TLS1.3 one-sided opaque 16-byte record rejected");
        }
        // TLS1.2 selected AES-GCM cipher 0xC030: 16/39-byte opaque rejected,
        // exact real-shaped 40-byte ciphertext Finished accepted.
        for (std::size_t bad_len : {std::size_t{16}, std::size_t{32},
                                    std::size_t{36}, std::size_t{39}}) {
            std::vector<std::pair<Direction, Bytes>> bad;
            bad.push_back({Direction::kClientToServer, TlsClientHello()});
            bad.push_back(
                {Direction::kServerToClient, TlsServerHello12(0xC030)});
            bad.push_back({Direction::kClientToServer, TlsChangeCipherSpec()});
            bad.push_back(
                {Direction::kClientToServer, TlsOpaqueHandshake(bad_len)});
            bad.push_back({Direction::kServerToClient, TlsChangeCipherSpec()});
            bad.push_back(
                {Direction::kServerToClient, TlsOpaqueHandshake(bad_len)});
            bad.push_back({Direction::kServerToClient, TlsAppData()});
            const auto obs_bad = RunChunks(bad);
            CheckObservationValidity(obs_bad, "tls12_opaque_bad_rejected");
            const auto* bad_session = FindObs(obs_bad, RecordKind::kSession);
            Check(bad_session != nullptr &&
                      bad_session->visibility != Visibility::kEncrypted &&
                      !(CellIs(*bad_session, "oracle.tls_negotiated",
                               FieldState::kPresent) &&
                        CellString(*bad_session, "oracle.tls_negotiated") ==
                            "true") &&
                      CellString(*bad_session, "oracle.connection_outcome") ==
                          "incomplete",
                  "TLS1.2 non-suite-bound opaque record rejected incomplete");
        }
        {
            std::vector<std::pair<Direction, Bytes>> ok;
            ok.push_back({Direction::kClientToServer, TlsClientHello()});
            ok.push_back(
                {Direction::kServerToClient, TlsServerHello12(0xC030)});
            ok.push_back({Direction::kClientToServer, TlsChangeCipherSpec()});
            ok.push_back(
                {Direction::kClientToServer, TlsOpaqueHandshake(40)});
            ok.push_back({Direction::kServerToClient, TlsChangeCipherSpec()});
            ok.push_back(
                {Direction::kServerToClient, TlsOpaqueHandshake(40)});
            ok.push_back({Direction::kServerToClient, TlsAppData()});
            const auto obs_ok = RunChunks(ok);
            CheckObservationValidity(obs_ok, "tls12_opaque40_valid");
            const auto* ok_session = FindObs(obs_ok, RecordKind::kSession);
            Check(ok_session != nullptr &&
                      ok_session->visibility == Visibility::kEncrypted &&
                      CellString(*ok_session, "oracle.tls_negotiated") == "true" &&
                      CellString(*ok_session, "oracle.connection_outcome") ==
                          "encrypted",
                  "TLS1.2 AES-GCM 40-byte ciphertext Finished accepted");
        }
        // Real 21c TCPS capture shape: TLS1.2 renegotiation on the same TCP
        // flow (new ClientHello/ServerHello) must still require and accept
        // fresh bidirectional CCS + 40-byte AES-GCM Finished + AppData.
        {
            std::vector<std::pair<Direction, Bytes>> reneg;
            for (int round = 0; round < 2; ++round) {
                reneg.push_back({Direction::kClientToServer, TlsClientHello()});
                reneg.push_back(
                    {Direction::kServerToClient, TlsServerHello12(0xC030)});
                reneg.push_back(
                    {Direction::kClientToServer, TlsChangeCipherSpec()});
                reneg.push_back(
                    {Direction::kClientToServer, TlsOpaqueHandshake(40)});
                reneg.push_back(
                    {Direction::kServerToClient, TlsChangeCipherSpec()});
                reneg.push_back(
                    {Direction::kServerToClient, TlsOpaqueHandshake(40)});
                reneg.push_back(
                    {Direction::kClientToServer, TlsAppData()});
                reneg.push_back(
                    {Direction::kServerToClient, TlsAppData()});
            }
            const auto obs_reneg = RunChunks(reneg);
            CheckObservationValidity(obs_reneg, "tls12_renegotiation_valid");
            const auto* reneg_session =
                FindObs(obs_reneg, RecordKind::kSession);
            Check(reneg_session != nullptr &&
                      reneg_session->visibility == Visibility::kEncrypted &&
                      CellString(*reneg_session, "oracle.tls_negotiated") ==
                          "true" &&
                      CellString(*reneg_session, "oracle.connection_outcome") ==
                          "encrypted",
                  "TLS1.2 renegotiation encrypted positive preserved");
        }
        // Version/cipher mismatch: TLS1.3-only 0x1301 suite in a TLS1.2
        // (no supported_versions) ServerHello must fail closed malformed.
        {
            std::vector<std::pair<Direction, Bytes>> mismatch;
            mismatch.push_back({Direction::kClientToServer, TlsClientHello()});
            mismatch.push_back(
                {Direction::kServerToClient, TlsServerHello12(0x1301)});
            mismatch.push_back({Direction::kClientToServer,
                                TlsChangeCipherSpec()});
            mismatch.push_back({Direction::kClientToServer, TlsFinished()});
            mismatch.push_back({Direction::kServerToClient,
                                TlsChangeCipherSpec()});
            mismatch.push_back({Direction::kServerToClient, TlsFinished()});
            mismatch.push_back({Direction::kServerToClient, TlsAppData()});
            const auto obs = RunChunks(mismatch);
            CheckObservationValidity(obs, "tls12_with_tls13_cipher_rejected");
            const auto* session = FindObs(obs, RecordKind::kSession);
            Check(session != nullptr &&
                      session->visibility != Visibility::kEncrypted &&
                      !(CellIs(*session, "oracle.tls_negotiated",
                               FieldState::kPresent) &&
                        CellString(*session, "oracle.tls_negotiated") == "true"),
                  "TLS1.2 ServerHello selecting TLS1.3 cipher rejected");
        }
        // Empty post-CCS 0x16 record, truncated post-CCS record, and
        // AppData-before-Finished illegal order.
        {
            std::vector<std::pair<Direction, Bytes>> empty_steps;
            empty_steps.push_back({Direction::kClientToServer, TlsClientHello()});
            empty_steps.push_back({Direction::kServerToClient, TlsServerHello()});
            empty_steps.push_back({Direction::kClientToServer, TlsChangeCipherSpec()});
            empty_steps.push_back({Direction::kClientToServer, TlsRecord(0x16, {})});
            empty_steps.push_back({Direction::kServerToClient, TlsChangeCipherSpec()});
            empty_steps.push_back({Direction::kServerToClient, TlsRecord(0x16, {})});
            empty_steps.push_back({Direction::kServerToClient, TlsAppData()});
            const auto obs_empty = RunChunks(empty_steps);
            CheckObservationValidity(obs_empty, "tls_empty_post_ccs");
            const auto* empty_session =
                FindObs(obs_empty, RecordKind::kSession);
            Check(empty_session != nullptr &&
                      empty_session->visibility != Visibility::kEncrypted &&
                      CellString(*empty_session, "oracle.connection_outcome") ==
                          "incomplete",
                  "empty post-CCS 0x16 record rejected incomplete");
        }
        {
            std::vector<std::pair<Direction, Bytes>> trunc_steps;
            trunc_steps.push_back({Direction::kClientToServer, TlsClientHello()});
            trunc_steps.push_back(
                {Direction::kServerToClient, TlsServerHello12(0xC030)});
            trunc_steps.push_back(
                {Direction::kClientToServer, TlsChangeCipherSpec()});
            Bytes partial = TlsOpaqueHandshake(40);
            partial.resize(15); // header declares 40, only 10 payload bytes
            trunc_steps.push_back(
                {Direction::kClientToServer, partial});
            trunc_steps.push_back(
                {Direction::kServerToClient, TlsChangeCipherSpec()});
            trunc_steps.push_back(
                {Direction::kServerToClient, TlsOpaqueHandshake(40)});
            trunc_steps.push_back({Direction::kServerToClient, TlsAppData()});
            const auto obs_trunc = RunChunks(trunc_steps);
            CheckObservationValidity(obs_trunc, "tls_truncated_post_ccs");
            const auto* trunc_session =
                FindObs(obs_trunc, RecordKind::kSession);
            Check(trunc_session != nullptr &&
                      trunc_session->visibility == Visibility::kTruncated &&
                      CellString(*trunc_session, "oracle.connection_outcome") ==
                          "incomplete" &&
                      !(CellIs(*trunc_session, "oracle.tls_negotiated",
                               FieldState::kPresent) &&
                        CellString(*trunc_session, "oracle.tls_negotiated") ==
                            "true"),
                  "truncated post-CCS record stays truncated/incomplete");
        }
        {
            std::vector<std::pair<Direction, Bytes>> order_steps;
            order_steps.push_back({Direction::kClientToServer, TlsClientHello()});
            order_steps.push_back(
                {Direction::kServerToClient, TlsServerHello12(0xC030)});
            order_steps.push_back(
                {Direction::kClientToServer, TlsChangeCipherSpec()});
            order_steps.push_back(
                {Direction::kClientToServer, TlsOpaqueHandshake(40)});
            order_steps.push_back(
                {Direction::kServerToClient, TlsChangeCipherSpec()});
            order_steps.push_back({Direction::kServerToClient, TlsAppData()});
            order_steps.push_back(
                {Direction::kServerToClient, TlsOpaqueHandshake(40)});
            order_steps.push_back({Direction::kServerToClient, TlsAppData()});
            const auto obs_order = RunChunks(order_steps);
            CheckObservationValidity(obs_order, "tls_appdata_before_finished");
            const auto* order_session =
                FindObs(obs_order, RecordKind::kSession);
            Check(order_session != nullptr &&
                      order_session->visibility != Visibility::kEncrypted &&
                      CellString(*order_session, "oracle.connection_outcome") ==
                          "incomplete",
                  "AppData before post-CCS Finished rejected incomplete");
        }
        {
            // Both directions CCS + Finished but no post-Finished AppData ->
            // no encrypted-record evidence, stays incomplete/truncated.
            std::vector<std::pair<Direction, Bytes>> no_app;
            no_app.push_back({Direction::kClientToServer, TlsClientHello()});
            no_app.push_back(
                {Direction::kServerToClient, TlsServerHello12(0xC030)});
            no_app.push_back({Direction::kClientToServer, TlsChangeCipherSpec()});
            no_app.push_back(
                {Direction::kClientToServer, TlsOpaqueHandshake(40)});
            no_app.push_back({Direction::kServerToClient, TlsChangeCipherSpec()});
            no_app.push_back(
                {Direction::kServerToClient, TlsOpaqueHandshake(40)});
            const auto obs_no_app = RunChunks(no_app);
            CheckObservationValidity(obs_no_app, "tls_no_appdata_evidence");
            const auto* no_app_session =
                FindObs(obs_no_app, RecordKind::kSession);
            Check(no_app_session != nullptr &&
                      no_app_session->visibility != Visibility::kEncrypted &&
                      CellString(*no_app_session, "oracle.connection_outcome") ==
                          "incomplete",
                  "TLS handshake without app data evidence stays incomplete");
        }
    }
    // B11: TLS tail incomplete record upgrades session to truncated fault
    // while retaining proven encryption state and encrypted-content rank4.
    {
        auto steps = TlsFullHandshakeSteps();
        Bytes partial = TlsAppData();
        partial.resize(6); // header declares 4-byte payload, only 1 byte present
        steps.push_back({Direction::kServerToClient, partial});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "b11_tls_tail_incomplete");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr, "B11 session missing");
        if (session != nullptr) {
            Check(session->visibility == Visibility::kTruncated,
                  "B11 TLS tail incomplete visibility truncated");
            Check(CellString(*session, "oracle.connection_outcome") ==
                      "incomplete",
                  "B11 TLS tail incomplete outcome incomplete");
            Check(CellIs(*session, "oracle.tls_negotiated", FieldState::kPresent) &&
                      CellString(*session, "oracle.tls_negotiated") == "true",
                  "B11 proven tls_negotiated=true retained");
            Check(CellIs(*session, "oracle.native_encryption",
                         FieldState::kNotObserved,
                         ReasonCode::kEncryptedContent),
                  "B11 encrypted inner field keeps R_ENCRYPTED_CONTENT");
            int enc_idx = -1, re_idx = -1;
            for (std::size_t i = 0; i < session->record_reason_codes.size(); ++i) {
                if (session->record_reason_codes[i] ==
                    ReasonCode::kEncryptedContent) enc_idx = static_cast<int>(i);
                if (session->record_reason_codes[i] ==
                    ReasonCode::kReassemblyIncomplete) re_idx = static_cast<int>(i);
            }
            Check(enc_idx >= 0 && re_idx >= 0 && enc_idx < re_idx,
                  "B11 record reasons sorted encrypted(4) before reassembly(7)");
        }
        // Real 21c TCPS tail record shape: 39-byte record header declares
        // rec_len=34; truncating 1/5/20 bytes from the tail is a session fault.
        for (std::size_t cut : {std::size_t{1}, std::size_t{5},
                                std::size_t{20}}) {
            auto steps_cut = TlsFullHandshakeSteps();
            Bytes tail = TlsRecord(0x17, Bytes(34, 0x5a));
            tail.resize(tail.size() - cut);
            steps_cut.push_back({Direction::kServerToClient, tail});
            const auto obs_cut = RunChunks(steps_cut);
            CheckObservationValidity(obs_cut, "b11_tls_tail_39b_cut");
            const auto* cut_session =
                FindObs(obs_cut, RecordKind::kSession);
            Check(cut_session != nullptr, "B11 39B cut session missing");
            if (cut_session != nullptr) {
                Check(cut_session->visibility == Visibility::kTruncated,
                      "B11 39B cut visibility truncated");
                Check(CellString(*cut_session, "oracle.connection_outcome") ==
                          "incomplete",
                      "B11 39B cut outcome incomplete");
                Check(CellString(*cut_session, "oracle.tls_negotiated") ==
                          "true",
                      "B11 39B cut retains tls_negotiated=true");
                Check(CellIs(*cut_session, "oracle.native_encryption",
                             FieldState::kNotObserved,
                             ReasonCode::kEncryptedContent),
                      "B11 39B cut inner field keeps R_ENCRYPTED_CONTENT");
                int enc_idx = -1, re_idx = -1;
                for (std::size_t i = 0;
                     i < cut_session->record_reason_codes.size(); ++i) {
                    if (cut_session->record_reason_codes[i] ==
                        ReasonCode::kEncryptedContent)
                        enc_idx = static_cast<int>(i);
                    if (cut_session->record_reason_codes[i] ==
                        ReasonCode::kReassemblyIncomplete)
                        re_idx = static_cast<int>(i);
                }
                Check(enc_idx >= 0 && re_idx >= 0 && enc_idx < re_idx,
                      "B11 39B cut reasons encrypted(4) before reassembly(7)");
            }
        }
        // Header truncation tail (<5 bytes) also triggers B11 fault.
        auto steps_hdr = TlsFullHandshakeSteps();
        steps_hdr.push_back(
            {Direction::kServerToClient, Bytes{0x17, 0x03, 0x03}});
        const auto obs_hdr = RunChunks(steps_hdr);
        CheckObservationValidity(obs_hdr, "b11_tls_header_tail");
        const auto* hdr_session = FindObs(obs_hdr, RecordKind::kSession);
        Check(hdr_session != nullptr &&
                  hdr_session->visibility == Visibility::kTruncated &&
                  CellString(*hdr_session, "oracle.connection_outcome") ==
                      "incomplete",
              "B11 TLS header tail incomplete -> truncated/incomplete");
    }
    // B12: unknown/unsupported TTC token or profile is a protocol fault.
    {
        const auto check_fault = [&](const std::vector<std::pair<Direction, Bytes>>& extra,
                                     const std::string& label) {
            auto steps = clear_baseline_steps();
            steps.insert(steps.end(), extra.begin(), extra.end());
            const auto obs = RunChunks(steps);
            CheckObservationValidity(obs, label);
            const auto* session = FindObs(obs, RecordKind::kSession);
            Check(session != nullptr, label + " session missing");
            if (session == nullptr) return;
            Check(session->visibility == Visibility::kMalformed,
                  label + " visibility malformed");
            Check(CellIs(*session, "oracle.connection_outcome",
                         FieldState::kPresent) &&
                      CellString(*session, "oracle.connection_outcome") ==
                          "incomplete",
                  label + " outcome incomplete not ok");
            Check(CellIs(*session, "oracle.error_phase", FieldState::kPresent) &&
                      CellString(*session, "oracle.error_phase") == "protocol",
                  label + " error_phase protocol");
            Check(std::find(session->record_reason_codes.begin(),
                            session->record_reason_codes.end(),
                            ReasonCode::kFieldDecodeUnsupported) !=
                      session->record_reason_codes.end(),
                  label + " reasons include R_FIELD_DECODE_UNSUPPORTED");
            Check(std::is_sorted(
                      session->record_reason_codes.begin(),
                      session->record_reason_codes.end(),
                      [](ReasonCode a, ReasonCode b) {
                          return ReasonPrecedence(a) < ReasonPrecedence(b);
                      }),
                  label + " reasons sorted by precedence");
            Check(!CellIs(*session, "oracle.tls_negotiated",
                          FieldState::kPresent),
                  label + " must not present tls_negotiated=false");
            Check(!CellIs(*session, "oracle.native_encryption",
                          FieldState::kPresent),
                  label + " must not present native_encryption=false");
            Check(CellIs(*session, "oracle.auth_success", FieldState::kPresent) &&
                      CellString(*session, "oracle.auth_success") == "true",
                  label + " earlier auth_success preserved");
        };
        // baseline without extra should be ok (no fault)
        {
            const auto obs = RunChunks(clear_baseline_steps());
            CheckObservationValidity(obs, "b12_clear_baseline_complete");
            const auto* session = FindObs(obs, RecordKind::kSession);
            Check(session != nullptr &&
                      CellString(*session, "oracle.connection_outcome") == "ok",
                  "B12 clear baseline without fault is ok");
        }
        // Real 21c clear/auth corpus tokens must stay recognized profile
        // tokens (not unknown-token faults): data_id 0x00 auth exchange and
        // client call_id 0x0e cursor-close/end-of-fetch control.
        {
            auto steps_known = clear_baseline_steps();
            steps_known.push_back(
                {Direction::kClientToServer,
                 TnsData(0x00, Bytes{0x00, 0x01, 0x54, 0x48})});
            steps_known.push_back(
                {Direction::kServerToClient,
                 TnsData(0x00, Bytes{0x00, 0x00, 0x00})});
            steps_known.push_back(
                {Direction::kClientToServer,
                 TnsData(0x03, Bytes{0x0e, 0x0c})});
            const auto obs_known = RunChunks(steps_known);
            CheckObservationValidity(obs_known, "b12_real_known_tokens");
            const auto* known_session =
                FindObs(obs_known, RecordKind::kSession);
            Check(known_session != nullptr &&
                      known_session->visibility == Visibility::kClear &&
                      CellString(*known_session, "oracle.connection_outcome") ==
                          "ok" &&
                      std::find(known_session->record_reason_codes.begin(),
                                known_session->record_reason_codes.end(),
                                ReasonCode::kFieldDecodeUnsupported) ==
                          known_session->record_reason_codes.end(),
                  "real 21c data_id 0x00 / call_id 0x0e keep clear/ok");
        }
        check_fault(
            {{Direction::kServerToClient,
              TnsData(0x99, Bytes{0x01, 0x02})}},
            "b12_unknown_data_id_0x99");
        check_fault(
            {{Direction::kClientToServer,
              TnsData(0x03, Bytes{0x77, 0x00, 0x00})}},
            "b12_unknown_call_id_0x77");
        check_fault(
            {{Direction::kClientToServer,
              TnsData(0x03, ExecuteBody(6, 0x63, "SELECT 1 FROM dual"))}},
            "b12_unsupported_execute_flags_0x63");
        check_fault(
            {{Direction::kClientToServer,
              TnsData(0x01, SetProtocolBody(5))}},
            "b12_unsupported_setprotocol_v5");

        // Encrypted + decode fault keeps incomplete, retains native=true and
        // R_ENCRYPTED_CONTENT rank4 ahead of R_FIELD_DECODE_UNSUPPORTED(9).
        std::vector<std::pair<Direction, Bytes>> enc_steps;
        enc_steps.push_back(
            {Direction::kClientToServer,
             ConnectPacket(
                 "(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=XEPDB1)(SID=ORCL)"
                 "(CID=(PROGRAM=sqlplus)(HOST=client01)(USER=oracle)))"
                 "(ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.2)(PORT=1521)))")});
        enc_steps.push_back({Direction::kServerToClient, AcceptPacket()});
        enc_steps.push_back({Direction::kClientToServer, TnsSns(SnsBody(true))});
        enc_steps.push_back(
            {Direction::kServerToClient, TnsSns(SnsServerBody(true, true))});
        enc_steps.push_back(
            {Direction::kClientToServer, TnsSns(SnsKeyExchangeBody())});
        enc_steps.push_back(
            {Direction::kClientToServer,
             TnsData(0x03, Bytes{0x77, 0x00, 0x00})});
        enc_steps.push_back(
            {Direction::kServerToClient, TnsData(0xa5, Bytes{0x13, 0x37})});
        const auto obs_enc = RunChunks(enc_steps);
        CheckObservationValidity(obs_enc, "b12_encrypted_decode_fault");
        const auto* enc_session = FindObs(obs_enc, RecordKind::kSession);
        Check(enc_session != nullptr, "B12 encrypted fault session missing");
        if (enc_session != nullptr) {
            Check(enc_session->visibility == Visibility::kMalformed,
                  "B12 encrypted+fault visibility malformed (fault wins)");
            Check(CellString(*enc_session, "oracle.connection_outcome") ==
                      "incomplete",
                  "B12 encrypted+fault outcome incomplete");
            Check(CellString(*enc_session, "oracle.native_encryption") == "true",
                  "B12 encrypted+fault native_encryption true retained");
            Check(CellIs(*enc_session, "oracle.auth_mechanism",
                         FieldState::kNotObserved,
                         ReasonCode::kEncryptedContent),
                  "B12 encrypted+fault inner field R_ENCRYPTED_CONTENT rank4");
            int enc_idx = -1, dec_idx = -1;
            for (std::size_t i = 0; i < enc_session->record_reason_codes.size(); ++i) {
                if (enc_session->record_reason_codes[i] ==
                    ReasonCode::kEncryptedContent) enc_idx = static_cast<int>(i);
                if (enc_session->record_reason_codes[i] ==
                    ReasonCode::kFieldDecodeUnsupported) dec_idx = static_cast<int>(i);
            }
            Check(enc_idx >= 0 && dec_idx >= 0 && enc_idx < dec_idx,
                  "B12 encrypted+fault reasons sorted rank4 before rank9");
        }
    }
}

void TestSharedTlsAcceptance() {
    auto tls13_steps = [](std::uint16_t cipher, std::uint8_t seed) {
        const std::size_t finished = cipher == 0x1302 ? 69 : 53;
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer, TlsClientHello()});
        steps.push_back({Direction::kServerToClient, TlsServerHello13(cipher)});
        steps.push_back({Direction::kServerToClient, TlsChangeCipherSpec()});
        steps.push_back({Direction::kServerToClient,
                         TlsRecord(0x17, Bytes(23, seed))});
        steps.push_back({Direction::kServerToClient,
                         TlsRecord(0x17, Bytes(finished, seed + 1))});
        steps.push_back({Direction::kClientToServer, TlsChangeCipherSpec()});
        steps.push_back({Direction::kClientToServer,
                         TlsRecord(0x17, Bytes(finished, seed + 2))});
        steps.push_back({Direction::kServerToClient,
                         TlsRecord(0x17, Bytes(60, seed + 3))});
        return steps;
    };

    // Record-layer version closed set: 0x0300/0x0302/0x0304/0x0305 rejected.
    for (const std::uint16_t version :
         {std::uint16_t{0x0300}, std::uint16_t{0x0302},
          std::uint16_t{0x0304}, std::uint16_t{0x0305}}) {
        Bytes hello = TlsClientHello();
        hello[1] = static_cast<std::uint8_t>(version >> 8);
        hello[2] = static_cast<std::uint8_t>(version & 0xff);
        const auto obs =
            RunChunks({{Direction::kClientToServer, hello}});
        CheckObservationValidity(obs, "tls_record_version_closed");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr &&
                  session->visibility != Visibility::kEncrypted &&
                  CellString(*session, "oracle.connection_outcome") ==
                      "incomplete" &&
                  !(CellIs(*session, "oracle.tls_negotiated",
                           FieldState::kPresent) &&
                    CellString(*session, "oracle.tls_negotiated") == "true"),
              "forbidden TLS record-layer version must fail closed");
    }
    // TLS1.3 hello must keep legacy_version=0x0303 and use supported_versions.
    {
        Bytes hello = TlsClientHello();
        hello[9] = 0x03;
        hello[10] = 0x04;
        const auto obs =
            RunChunks({{Direction::kClientToServer, hello}});
        CheckObservationValidity(obs, "tls13_legacy_version_0304_rejected");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr &&
                  session->visibility != Visibility::kEncrypted &&
                  CellString(*session, "oracle.connection_outcome") ==
                      "incomplete",
              "TLS1.3 legacy_version=0x0304 must fail closed");
    }
    // TLS1.0/1.1 are not supported (reject 0x0301 with TLS1.2 C030).
    {
        Bytes hello = TlsClientHello();
        hello[1] = 0x03;
        hello[2] = 0x01;
        hello[9] = 0x03;
        hello[10] = 0x01;
        Bytes server_hello = TlsServerHello12(0xC030);
        server_hello[1] = 0x03;
        server_hello[2] = 0x01;
        const auto obs = RunChunks(
            {{Direction::kClientToServer, hello},
             {Direction::kServerToClient, server_hello}});
        CheckObservationValidity(obs, "tls10_rejected");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr &&
                  session->visibility != Visibility::kEncrypted &&
                  CellString(*session, "oracle.connection_outcome") ==
                      "incomplete",
              "TLS1.0 with TLS1.2 suite must fail closed");
    }
    // Early client CCS before TLS1.2 ServerHello is rejected.
    {
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer, TlsClientHello()});
        steps.push_back({Direction::kClientToServer, TlsChangeCipherSpec()});
        steps.push_back(
            {Direction::kServerToClient, TlsServerHello12(0xC030)});
        steps.push_back({Direction::kClientToServer,
                         TlsOpaqueHandshake(40)});
        steps.push_back({Direction::kServerToClient, TlsChangeCipherSpec()});
        steps.push_back({Direction::kServerToClient,
                         TlsOpaqueHandshake(40)});
        steps.push_back({Direction::kServerToClient, TlsAppData()});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "tls12_early_client_ccs_rejected");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr &&
                  session->visibility != Visibility::kEncrypted &&
                  CellString(*session, "oracle.connection_outcome") ==
                      "incomplete" &&
                  !(CellIs(*session, "oracle.tls_negotiated",
                           FieldState::kPresent) &&
                    CellString(*session, "oracle.tls_negotiated") == "true"),
              "TLS1.2 early client CCS must be rejected after ServerHello");
    }
    // TLS1.3 middlebox compatibility client CCS before ServerHello is legal.
    {
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer, TlsClientHello()});
        steps.push_back({Direction::kClientToServer, TlsChangeCipherSpec()});
        steps.push_back(
            {Direction::kServerToClient, TlsServerHello13(0x1301)});
        steps.push_back({Direction::kServerToClient, TlsChangeCipherSpec()});
        steps.push_back({Direction::kServerToClient,
                         TlsRecord(0x17, Bytes(23, 0x31))});
        steps.push_back({Direction::kServerToClient,
                         TlsRecord(0x17, Bytes(53, 0x32))});
        steps.push_back({Direction::kClientToServer,
                         TlsRecord(0x17, Bytes(53, 0x33))});
        steps.push_back({Direction::kServerToClient,
                         TlsRecord(0x17, Bytes(60, 0x34))});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "tls13_compat_client_ccs_valid");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr &&
                  session->visibility == Visibility::kEncrypted &&
                  CellString(*session, "oracle.tls_negotiated") == "true" &&
                  CellString(*session, "oracle.connection_outcome") ==
                      "encrypted",
              "TLS1.3 compatibility CCS before ServerHello must stay legal");
    }
    // Both CCS + ciphertext Finished but no post-Finished protected record ->
    // incomplete; one protected record from either direction establishes
    // encryption.
    {
        std::vector<std::pair<Direction, Bytes>> no_app;
        no_app.push_back({Direction::kClientToServer, TlsClientHello()});
        no_app.push_back(
            {Direction::kServerToClient, TlsServerHello12(0xC030)});
        no_app.push_back({Direction::kClientToServer, TlsChangeCipherSpec()});
        no_app.push_back({Direction::kClientToServer,
                          TlsOpaqueHandshake(40)});
        no_app.push_back({Direction::kServerToClient, TlsChangeCipherSpec()});
        no_app.push_back({Direction::kServerToClient,
                          TlsOpaqueHandshake(40)});
        const auto obs_no = RunChunks(no_app);
        CheckObservationValidity(obs_no, "tls12_no_protected_record");
        const auto* no_session = FindObs(obs_no, RecordKind::kSession);
        Check(no_session != nullptr &&
                  no_session->visibility != Visibility::kEncrypted &&
                  CellString(*no_session, "oracle.connection_outcome") ==
                      "incomplete",
              "bidirectional CCS+Finished without protected record incomplete");
        auto one_app = no_app;
        one_app.push_back({Direction::kClientToServer, TlsAppData()});
        const auto obs_one = RunChunks(one_app);
        CheckObservationValidity(obs_one, "tls12_one_protected_record");
        const auto* one_session = FindObs(obs_one, RecordKind::kSession);
        Check(one_session != nullptr &&
                  one_session->visibility == Visibility::kEncrypted &&
                  CellString(*one_session, "oracle.connection_outcome") ==
                      "encrypted",
              "one post-Finished protected record establishes encryption");
    }
    // Plaintext Finished is never encryption evidence.
    {
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back({Direction::kClientToServer, TlsClientHello()});
        steps.push_back(
            {Direction::kServerToClient, TlsServerHello12(0xC030)});
        steps.push_back({Direction::kClientToServer, TlsChangeCipherSpec()});
        steps.push_back({Direction::kClientToServer, TlsFinishedWithLength(12)});
        steps.push_back({Direction::kServerToClient, TlsChangeCipherSpec()});
        steps.push_back({Direction::kServerToClient,
                         TlsFinishedWithLength(12)});
        steps.push_back({Direction::kServerToClient, TlsAppData()});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "tls_plaintext_finished_rejected");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr &&
                  session->visibility != Visibility::kEncrypted &&
                  CellString(*session, "oracle.connection_outcome") ==
                      "incomplete" &&
                  !(CellIs(*session, "oracle.tls_negotiated",
                           FieldState::kPresent) &&
                    CellString(*session, "oracle.tls_negotiated") == "true"),
              "plaintext Finished must not prove encryption");
    }
    // TLS1.2 renegotiation generation: new ServerHello + fresh bidirectional
    // CCS/Finished + protected record required; half renegotiation / CH-only
    // stay incomplete.
    {
        auto reneg = TlsFullHandshakeSteps();
        reneg.push_back({Direction::kClientToServer, TlsClientHello()});
        reneg.push_back({Direction::kClientToServer, TlsChangeCipherSpec()});
        reneg.push_back(
            {Direction::kClientToServer, TlsOpaqueHandshake(40)});
        const auto obs = RunChunks(reneg);
        CheckObservationValidity(obs, "tls12_half_renegotiation_no_new_sh");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr &&
                  session->visibility != Visibility::kEncrypted &&
                  CellString(*session, "oracle.connection_outcome") ==
                      "incomplete" &&
                  !(CellIs(*session, "oracle.tls_negotiated",
                           FieldState::kPresent) &&
                    CellString(*session, "oracle.tls_negotiated") == "true"),
              "TLS1.2 half renegotiation without new SH must stay incomplete");
    }
    {
        auto ch_only = TlsFullHandshakeSteps();
        ch_only.push_back({Direction::kClientToServer, TlsClientHello()});
        const auto obs = RunChunks(ch_only);
        CheckObservationValidity(obs, "tls12_renegotiation_ch_only");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr &&
                  session->visibility != Visibility::kEncrypted &&
                  CellString(*session, "oracle.connection_outcome") ==
                      "incomplete",
              "TLS1.2 CH-only renegotiation must stay incomplete");
    }
    {
        auto steps = tls13_steps(0x1301, 0x41);
        steps.push_back({Direction::kClientToServer, TlsClientHello()});
        const auto obs = RunChunks(steps);
        CheckObservationValidity(obs, "tls13_renegotiation_rejected");
        const auto* session = FindObs(obs, RecordKind::kSession);
        Check(session != nullptr &&
                  session->visibility != Visibility::kEncrypted &&
                  CellString(*session, "oracle.connection_outcome") ==
                      "incomplete",
              "TLS1.3 renegotiation must fail closed");
    }
}

void TestFaultHooksIdempotent() {
    auto clear_baseline = [] {
        std::vector<std::pair<Direction, Bytes>> steps;
        steps.push_back(
            {Direction::kClientToServer,
             ConnectPacket(
                 "(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=XEPDB1)(SID=ORCL)"
                 "(CID=(PROGRAM=sqlplus)(HOST=client01)(USER=oracle)))"
                 "(ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.2)(PORT=1521)))")});
        steps.push_back({Direction::kServerToClient, AcceptPacket()});
        steps.push_back({Direction::kClientToServer, TnsSns(SnsBody(false))});
        steps.push_back(
            {Direction::kServerToClient, TnsSns(SnsServerBody(false))});
        steps.push_back({Direction::kClientToServer,
                         TnsData(0x01, SetProtocolBody(6))});
        steps.push_back({Direction::kClientToServer,
                         TnsData(0x03, ClientAuthBody(
                                           0x76, "appuser",
                                           {{"AUTH_TERMINAL", "pts/1"},
                                            {"AUTH_PROGRAM_NM", "sqlplus"},
                                            {"AUTH_MACHINE", "client01"}}))});
        steps.push_back({Direction::kClientToServer,
                         TnsData(0x03, ClientAuthBody(
                                           0x73, "appuser",
                                           {{"AUTH_SESSKEY", "KEY"},
                                            {"AUTH_PASSWORD", "PASS"}}))});
        steps.push_back({Direction::kServerToClient,
                         TnsData(0x08, ServerOpiBody(
                                           {{"AUTH_DBNAME", "XEPDB1"},
                                            {"AUTH_SESSION_ID", "4"}}))});
        return steps;
    };
    const auto baseline = clear_baseline();
    {
        TnsDecoderConfig cfg;
        cfg.parser_enabled = true;
        TnsDecoder dec(cfg);
        std::uint64_t ts = 1766000000000000000ULL;
        for (const auto& [dir, bytes] : baseline) {
            ts += 1000;
            dec.Feed(dir, bytes, ts);
        }
        dec.NotifyMalformed(ts + 1000);
        dec.NotifyMalformed(ts + 2000);
        const auto batch = dec.Finish(ts + 3000);
        CheckObservationValidity(batch.observations, "notify_malformed");
        const auto* session =
            FindObs(batch.observations, RecordKind::kSession);
        Check(session != nullptr &&
                  session->visibility == Visibility::kMalformed &&
                  CellString(*session, "oracle.connection_outcome") ==
                      "incomplete" &&
                  CellIs(*session, "oracle.service_name", FieldState::kPresent) &&
                  CellIs(*session, "oracle.username", FieldState::kPresent) &&
                  CellIs(*session, "oracle.auth_success", FieldState::kPresent) &&
                  CellString(*session, "oracle.auth_success") == "true",
              "NotifyMalformed must preserve earlier complete fields and mark incomplete");
        if (session != nullptr) {
            Check(std::find(session->record_reason_codes.begin(),
                            session->record_reason_codes.end(),
                            ReasonCode::kMalformedRecord) !=
                      session->record_reason_codes.end(),
                  "NotifyMalformed records R_MALFORMED_RECORD");
            Check(!CellIs(*session, "oracle.tls_negotiated",
                          FieldState::kPresent) &&
                      !CellIs(*session, "oracle.native_encryption",
                              FieldState::kPresent),
                  "NotifyMalformed must not present negative encryption states");
        }
        const auto second = dec.Finish(ts + 4000);
        Check(second.empty(), "Finish must be idempotent");
        dec.NotifyCaptureLoss(ts + 5000);
        dec.NotifyMalformed(ts + 6000);
        Check(dec.Finish(ts + 7000).empty(),
              "hooks after Finish must be idempotent no-ops");
    }
    {
        TnsDecoderConfig cfg;
        cfg.parser_enabled = true;
        TnsDecoder dec(cfg);
        std::uint64_t ts = 1766000000000000000ULL;
        for (const auto& [dir, bytes] : baseline) {
            ts += 1000;
            dec.Feed(dir, bytes, ts);
        }
        dec.NotifyMalformed(ts + 1000);
        dec.NotifyCaptureLoss(ts + 2000);
        const auto batch = dec.Finish(ts + 3000);
        CheckObservationValidity(batch.observations,
                                 "notify_malformed_then_capture_loss");
        const auto* session =
            FindObs(batch.observations, RecordKind::kSession);
        Check(session != nullptr &&
                  session->visibility == Visibility::kCaptureLoss &&
                  CellString(*session, "oracle.connection_outcome") ==
                      "incomplete",
              "capture loss must outrank malformed");
        if (session != nullptr) {
            int cap = -1;
            int mal = -1;
            for (std::size_t i = 0; i < session->record_reason_codes.size(); ++i) {
                if (session->record_reason_codes[i] ==
                    ReasonCode::kCaptureLoss) cap = static_cast<int>(i);
                if (session->record_reason_codes[i] ==
                    ReasonCode::kMalformedRecord) mal = static_cast<int>(i);
            }
            Check(cap >= 0 && mal >= 0 && cap < mal,
                  "capture-loss and malformed reasons ranked in order");
        }
    }
}

// ---- Optional read-only real-corpus replay -------------------------------
// The restricted pcaps never enter the repository or CI.  When the operator
// supplies XBITS_TNS_REAL_CORPUS_DIR, every required case must exist and any
// missing/unreadable/malformed pcap fails closed (no silent skip).  When the
// variable is unset only the in-tree synthetic fixtures run.

struct ReplayChunk {
    Direction direction = Direction::kClientToServer;
    Bytes bytes;
    std::uint64_t ts = 0;
};

struct ReplayData {
    std::vector<ReplayChunk> chunks;
    bool capture_loss = false;
    std::uint64_t capture_loss_ts = 0;
    std::uint64_t last_ts = 1;
    std::size_t frames = 0;
};

std::uint16_t PcapBe16(const std::uint8_t* p) noexcept {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(p[0]) << 8) | p[1]);
}

std::uint32_t PcapBe32(const std::uint8_t* p) noexcept {
    return (static_cast<std::uint32_t>(p[0]) << 24) |
           (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) |
           static_cast<std::uint32_t>(p[3]);
}

std::uint32_t PcapRead32(const std::uint8_t* p, bool little) noexcept {
    if (little) {
        return static_cast<std::uint32_t>(p[0]) |
               (static_cast<std::uint32_t>(p[1]) << 8) |
               (static_cast<std::uint32_t>(p[2]) << 16) |
               (static_cast<std::uint32_t>(p[3]) << 24);
    }
    return PcapBe32(p);
}

bool ReadWholeFile(const std::string& path, Bytes* out, std::string* error) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        *error = "cannot open " + path;
        return false;
    }
    in.seekg(0, std::ios::end);
    const std::streamoff size = in.tellg();
    if (size < 24) {
        *error = "pcap shorter than global header: " + path;
        return false;
    }
    in.seekg(0, std::ios::beg);
    out->resize(static_cast<std::size_t>(size));
    in.read(reinterpret_cast<char*>(out->data()), size);
    if (!in || in.gcount() != size) {
        *error = "cannot read complete pcap: " + path;
        return false;
    }
    return true;
}

bool LoadReplayPcap(const std::string& path, ReplayData* data,
                    std::string* error) {
    Bytes pcap;
    if (!ReadWholeFile(path, &pcap, error)) return false;
    bool little = true;
    bool nano = false;
    const std::uint8_t* magic = pcap.data();
    if (magic[0] == 0xd4 && magic[1] == 0xc3 && magic[2] == 0xb2 &&
        magic[3] == 0xa1) {
        little = true;
        nano = false;
    } else if (magic[0] == 0x4d && magic[1] == 0x3c && magic[2] == 0xb2 &&
               magic[3] == 0xa1) {
        little = true;
        nano = true;
    } else if (magic[0] == 0xa1 && magic[1] == 0xb2 && magic[2] == 0xc3 &&
               magic[3] == 0xd4) {
        little = false;
        nano = false;
    } else if (magic[0] == 0xa1 && magic[1] == 0xb2 && magic[2] == 0x3c &&
               magic[3] == 0x4d) {
        little = false;
        nano = true;
    } else {
        *error = "unsupported pcap magic: " + path;
        return false;
    }
    const std::uint32_t link_type = PcapRead32(pcap.data() + 20, little);
    struct Segment {
        Direction direction;
        std::string client_ip;
        std::string server_ip;
        std::uint16_t client_port = 0;
        std::uint16_t server_port = 0;
        std::uint32_t seq = 0;
        std::uint64_t ts = 0;
        bool syn = false;
        bool ack = false;
        bool fin = false;
        bool rst = false;
        std::span<const std::uint8_t> payload;
    };
    std::vector<Segment> segments;
    std::size_t offset = 24;
    while (offset + 16 <= pcap.size()) {
        const std::uint8_t* rec = pcap.data() + offset;
        const std::uint32_t sec = PcapRead32(rec, little);
        const std::uint32_t frac = PcapRead32(rec + 4, little);
        const std::uint32_t incl = PcapRead32(rec + 8, little);
        const std::uint32_t orig = PcapRead32(rec + 12, little);
        offset += 16;
        if (incl > pcap.size() - offset || incl != orig) {
            *error = "invalid pcap record length: " + path;
            return false;
        }
        const std::span<const std::uint8_t> frame(pcap.data() + offset, incl);
        offset += incl;
        ++data->frames;
        const std::uint64_t ts =
            static_cast<std::uint64_t>(sec) * 1000000000ull +
            static_cast<std::uint64_t>(frac) * (nano ? 1ull : 1000ull);
        data->last_ts = std::max(data->last_ts, ts);
        std::size_t ip_off = 0;
        std::uint16_t ether = 0;
        if (link_type == 1) {
            if (frame.size() < 14) {
                *error = "short Ethernet frame: " + path;
                return false;
            }
            ether = PcapBe16(frame.data() + 12);
            ip_off = 14;
            for (int tags = 0;
                 tags < 2 && (ether == 0x8100 || ether == 0x88a8); ++tags) {
                if (frame.size() - ip_off < 4) {
                    *error = "short VLAN frame: " + path;
                    return false;
                }
                ether = PcapBe16(frame.data() + ip_off + 2);
                ip_off += 4;
            }
        } else if (link_type == 0) {
            if (frame.size() < 4) {
                *error = "short loopback frame: " + path;
                return false;
            }
            ip_off = 4;
        } else if (link_type == 101 || link_type == 12) {
            ip_off = 0;
        } else if (link_type == 113) {
            if (frame.size() < 16) {
                *error = "short SLL frame: " + path;
                return false;
            }
            ether = PcapBe16(frame.data() + 14);
            ip_off = 16;
        } else if (link_type == 228) {
            ether = 0x0800;
        } else {
            *error = "unsupported pcap link type: " + path;
            return false;
        }
        if (ether != 0 && ether != 0x0800) {
            continue;  // non-IPv4 frames are outside Oracle captures
        }
        if (ip_off >= frame.size() || (frame[ip_off] >> 4) != 4) {
            continue;
        }
        const std::uint8_t* ip = frame.data() + ip_off;
        const std::size_t ip_len = frame.size() - ip_off;
        if (ip_len < 20) {
            *error = "short IPv4 header: " + path;
            return false;
        }
        const std::size_t ihl = static_cast<std::size_t>(ip[0] & 0x0f) * 4u;
        const std::size_t total = PcapBe16(ip + 2);
        if (ihl < 20 || total < ihl || total > ip_len) {
            *error = "invalid IPv4 packet: " + path;
            return false;
        }
        if ((PcapBe16(ip + 6) & 0x3fff) != 0 || ip[9] != 6) continue;
        const std::size_t tcp_off = ihl;
        if (total - tcp_off < 20) {
            *error = "short TCP header: " + path;
            return false;
        }
        const std::uint8_t* tcp = ip + tcp_off;
        const std::size_t doff = static_cast<std::size_t>(tcp[12] >> 4) * 4u;
        if (doff < 20 || doff > total - tcp_off) {
            *error = "invalid TCP data offset: " + path;
            return false;
        }
        std::array<char, INET_ADDRSTRLEN> src_buf{};
        std::array<char, INET_ADDRSTRLEN> dst_buf{};
        if (inet_ntop(AF_INET, ip + 12, src_buf.data(), src_buf.size()) ==
                nullptr ||
            inet_ntop(AF_INET, ip + 16, dst_buf.data(), dst_buf.size()) ==
                nullptr) {
            *error = "cannot format IPv4 addresses: " + path;
            return false;
        }
        Segment seg;
        const std::uint16_t src_port = PcapBe16(tcp);
        const std::uint16_t dst_port = PcapBe16(tcp + 2);
        const bool server_src = src_port == 1521 || src_port == 2484;
        const bool server_dst = dst_port == 1521 || dst_port == 2484;
        if (server_src == server_dst) continue;
        if (server_src) {
            seg.direction = Direction::kServerToClient;
            seg.client_ip = dst_buf.data();
            seg.server_ip = src_buf.data();
            seg.client_port = dst_port;
            seg.server_port = src_port;
        } else {
            seg.direction = Direction::kClientToServer;
            seg.client_ip = src_buf.data();
            seg.server_ip = dst_buf.data();
            seg.client_port = src_port;
            seg.server_port = dst_port;
        }
        seg.seq = PcapBe32(tcp + 4);
        seg.ts = ts;
        seg.syn = (tcp[13] & 0x02) != 0;
        seg.ack = (tcp[13] & 0x10) != 0;
        seg.fin = (tcp[13] & 0x01) != 0;
        seg.rst = (tcp[13] & 0x04) != 0;
        seg.payload = std::span<const std::uint8_t>(
            tcp + doff, total - tcp_off - doff);
        segments.push_back(seg);
    }
    if (offset != pcap.size()) {
        *error = "trailing partial pcap record: " + path;
        return false;
    }
    if (segments.empty()) {
        *error = "no Oracle TCP flow in pcap: " + path;
        return false;
    }
    const auto& first = segments.front();
    FourTuple tuple{"tcp", first.client_ip, first.client_port, first.server_ip,
                    first.server_port};
    std::uint64_t loss_ts = 0;
    TcpCausalReassembler reassembler(
        [&](std::uint64_t ts) {
            if (loss_ts == 0) loss_ts = ts;
        });
    auto append_output = [&](const ReassemblyOutput& out) {
        for (const auto& chunk : out.chunks) {
            if (chunk.bytes.empty()) continue;
            data->chunks.push_back(ReplayChunk{
                chunk.direction,
                Bytes(chunk.bytes.begin(), chunk.bytes.end()),
                chunk.capture_ts_ns});
        }
        if (out.capture_loss_new && loss_ts == 0) {
            loss_ts = out.capture_loss_ts_ns;
        }
    };
    for (const auto& seg : segments) {
        if (seg.client_ip != tuple.orig_h ||
            seg.server_ip != tuple.resp_h ||
            seg.client_port != tuple.orig_p ||
            seg.server_port != tuple.resp_p) {
            continue;
        }
        const TcpPacket packet{
            seg.direction, seg.seq, seg.syn, seg.ack, seg.fin, seg.rst,
            seg.ts};
        append_output(reassembler.Feed(tuple, packet, seg.payload));
    }
    const auto finished = reassembler.FinishAll(data->last_ts + 1);
    append_output(finished);
    if (loss_ts != 0) {
        data->capture_loss = true;
        data->capture_loss_ts = loss_ts;
    }
    if (data->chunks.empty()) {
        *error = "Oracle flow has no payload chunks: " + path;
        return false;
    }
    return true;
}

std::vector<Observation> ReplayDecode(const ReplayData& data) {
    TnsDecoderConfig cfg;
    cfg.parser_enabled = true;
    TnsDecoder decoder(cfg);
    for (const auto& chunk : data.chunks) {
        decoder.Feed(chunk.direction, chunk.bytes, chunk.ts);
    }
    if (data.capture_loss) {
        decoder.NotifyCaptureLoss(data.capture_loss_ts);
    }
    auto batch = decoder.Finish(data.last_ts + 1);
    return batch.observations;
}

void TestRealCorpusReplay() {
    const char* env_dir = std::getenv("XBITS_TNS_REAL_CORPUS_DIR");
    if (env_dir == nullptr || *env_dir == '\0') {
        return;
    }
    const std::string base(env_dir);
    struct ReplayCase {
        std::string relative;
        std::string label;
        std::vector<Observation> observations;
        ReplayData data;
    };
    auto load_case = [&](ReplayCase& test_case) {
        std::string error;
        const std::string path = base + "/" + test_case.relative;
        if (!LoadReplayPcap(path, &test_case.data, &error)) {
            Check(false, test_case.label + ": " + error);
            return false;
        }
        test_case.observations = ReplayDecode(test_case.data);
        CheckObservationValidity(test_case.observations,
                                 "replay_" + test_case.label);
        return true;
    };
    auto session_of = [](const ReplayCase& tc) -> const Observation* {
        return FindObs(tc.observations, RecordKind::kSession);
    };

    std::vector<ReplayCase> real_cases;
    for (const auto& [file, label] :
         std::vector<std::pair<std::string, std::string>>{
             {"oracle_auth_failure.pcap", "oracle_auth_failure"},
             {"oracle_clear_auth_sql_select.pcap",
              "oracle_clear_auth_sql_select"},
             {"oracle_cursor_multi_resultset.pcap",
              "oracle_cursor_multi_resultset"},
             {"oracle_plsql_block_procedure.pcap",
              "oracle_plsql_block_procedure"},
             {"oracle_native_encryption_select.pcap",
              "oracle_native_encryption_select"},
             {"oracle_tcps_encrypted_select.pcap",
              "oracle_tcps_encrypted_select"},
             {"oracle_unknown_service_refuse.pcap",
              "oracle_unknown_service_refuse"}}) {
        ReplayCase tc;
        tc.relative = file;
        tc.label = label;
        if (load_case(tc)) real_cases.push_back(std::move(tc));
    }
    for (const auto& tc : real_cases) {
        const auto* session = session_of(tc);
        Check(session != nullptr, tc.label + ": session missing");
        if (session == nullptr) continue;
        if (tc.label == "oracle_auth_failure") {
            Check(session->visibility == Visibility::kClear &&
                      CellString(*session, "oracle.connection_outcome") ==
                          "auth_failed" &&
                      CellString(*session, "oracle.error_code") == "ORA-01017" &&
                      CellString(*session, "oracle.error_phase") == "auth" &&
                      CellString(*session, "oracle.native_encryption") == "false" &&
                      CellString(*session, "oracle.tls_negotiated") == "false",
                  "real 21c auth_failure replay mismatch");
        } else if (tc.label == "oracle_clear_auth_sql_select") {
            Check(session->visibility == Visibility::kClear &&
                      CellString(*session, "oracle.connection_outcome") ==
                          "error" &&
                      CellString(*session, "oracle.native_encryption") == "false" &&
                      CellString(*session, "oracle.tls_negotiated") == "false" &&
                      FindObs(tc.observations, RecordKind::kStatement) !=
                          nullptr,
                  "real 21c clear/auth/sql replay mismatch");
        } else if (tc.label == "oracle_cursor_multi_resultset") {
            Check(session->visibility == Visibility::kClear &&
                      !FindAll(tc.observations, RecordKind::kResultSet).empty(),
                  "real 21c cursor multi resultset replay mismatch");
        } else if (tc.label == "oracle_plsql_block_procedure") {
            Check(session->visibility == Visibility::kClear &&
                      !FindAll(tc.observations, RecordKind::kStatement).empty(),
                  "real 21c PLSQL replay mismatch");
        } else if (tc.label == "oracle_native_encryption_select") {
            Check(session->visibility == Visibility::kEncrypted &&
                      CellString(*session, "oracle.connection_outcome") ==
                          "encrypted" &&
                      CellString(*session, "oracle.native_encryption") ==
                          "true" &&
                      CellString(*session, "oracle.tls_negotiated") == "false" &&
                      CellIs(*session, "oracle.command_code",
                             FieldState::kNotObserved,
                             ReasonCode::kEncryptedContent),
                  "real 21c NNE replay mismatch");
        } else if (tc.label == "oracle_tcps_encrypted_select") {
            Check(session->visibility == Visibility::kEncrypted &&
                      CellString(*session, "oracle.connection_outcome") ==
                          "encrypted" &&
                      CellString(*session, "oracle.tls_negotiated") == "true" &&
                      CellIs(*session, "oracle.native_encryption",
                             FieldState::kNotObserved,
                             ReasonCode::kEncryptedContent) &&
                      CellIs(*session, "oracle.service_name",
                             FieldState::kNotObserved,
                             ReasonCode::kEncryptedContent),
                  "real 21c TCPS replay mismatch");
            TlsStateMachine tls;
            for (const auto& chunk : tc.data.chunks) {
                tls.Feed(chunk.direction, chunk.bytes, chunk.ts);
            }
            if (tc.data.capture_loss) {
                tls.NotifyCaptureLoss(tc.data.capture_loss_ts);
            }
            tls.Finish(tc.data.last_ts + 1);
            const auto snapshot = tls.Snapshot();
            Check(snapshot.encrypted && snapshot.tls_negotiated &&
                      !snapshot.faulted() && !snapshot.tls13 &&
                      snapshot.negotiated_version == 0x0303 &&
                      snapshot.cipher_suite == 0xc030 &&
                      snapshot.generation == 2,
                  "real 21c TCPS shared TLS renegotiation snapshot mismatch");
        } else if (tc.label == "oracle_unknown_service_refuse") {
            Check(CellString(*session, "oracle.connection_outcome") ==
                      "error" &&
                      CellString(*session, "oracle.error_code") == "ORA-12514" &&
                      CellString(*session, "oracle.error_phase") == "protocol",
                  "real 21c REFUSE replay mismatch");
        }
    }

    std::vector<ReplayCase> derived_cases;
    for (const auto& [file, label] :
         std::vector<std::pair<std::string, std::string>>{
             {"derived/oracle_derived_truncated.pcap",
              "oracle_derived_truncated"},
             {"derived/oracle_derived_malformed_length.pcap",
              "oracle_derived_malformed_length"},
             {"derived/oracle_derived_capture_loss_simulated.pcap",
              "oracle_derived_capture_loss_simulated"},
             {"derived/oracle_derived_fragmented.pcap",
              "oracle_derived_fragmented"},
             {"derived/oracle_derived_reordered.pcap",
              "oracle_derived_reordered"}}) {
        ReplayCase tc;
        tc.relative = file;
        tc.label = label;
        if (load_case(tc)) derived_cases.push_back(std::move(tc));
    }
    for (const auto& tc : derived_cases) {
        const auto* session = session_of(tc);
        Check(session != nullptr, tc.label + ": session missing");
        if (session == nullptr) continue;
        if (tc.label == "oracle_derived_truncated") {
            Check(session->visibility == Visibility::kTruncated &&
                      CellString(*session, "oracle.connection_outcome") ==
                          "incomplete" &&
                      std::find(session->record_reason_codes.begin(),
                                session->record_reason_codes.end(),
                                ReasonCode::kReassemblyIncomplete) !=
                          session->record_reason_codes.end(),
                  "derived truncated replay mismatch");
        } else if (tc.label == "oracle_derived_malformed_length") {
            Check(session->visibility == Visibility::kMalformed &&
                      CellString(*session, "oracle.connection_outcome") ==
                          "incomplete" &&
                      std::find(session->record_reason_codes.begin(),
                                session->record_reason_codes.end(),
                                ReasonCode::kMalformedRecord) !=
                          session->record_reason_codes.end(),
                  "derived malformed_length replay mismatch");
        } else if (tc.label ==
                   "oracle_derived_capture_loss_simulated") {
            Check(session->visibility == Visibility::kCaptureLoss &&
                      CellString(*session, "oracle.connection_outcome") ==
                          "incomplete" &&
                      std::find(session->record_reason_codes.begin(),
                                session->record_reason_codes.end(),
                                ReasonCode::kCaptureLoss) !=
                          session->record_reason_codes.end(),
                  "derived capture_loss_simulated replay mismatch");
        } else {
            Check(session->visibility == Visibility::kClear &&
                      CellString(*session, "oracle.connection_outcome") ==
                          "error",
                  tc.label + " replay outcome mismatch");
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
        for (const auto& field : CatalogFields()) {
            if (field.protocol != Protocol::kOracle) continue;
            const bool session_allowed =
                field.scope == FieldScope::kSession ||
                field.canonical_name == "oracle.error_code" ||
                field.canonical_name == "oracle.error_phase" ||
                field.canonical_name == "oracle.error_message_sha256";
            const auto* cell = Cell(session, field.canonical_name);
            if (!session_allowed) {
                Check(cell == nullptr,
                      "blind session must not carry non-session field: " +
                          std::string(field.canonical_name));
                continue;
            }
            Check(cell != nullptr,
                  "blind missing session field " + std::string(field.canonical_name));
            if (cell != nullptr) {
                Check(cell->state == FieldState::kNotObserved &&
                          cell->reason_code == ReasonCode::kAnalyzerUnavailable,
                      "blind field must be not_observed+unavailable: " +
                          std::string(field.canonical_name));
            }
        }
        for (const auto& cell : session.fields) {
            Check(cell.state == FieldState::kNotObserved &&
                      cell.reason_code == ReasonCode::kAnalyzerUnavailable,
                  "blind session cell must be unavailable: " + cell.canonical_name);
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
    TestQaReviewRound2Blockers();
    TestAdvisorReviewB1B10AndNs();
    TestQaFinalBlockersABC();
    TestR3BlockersB11B12AndTlsOpaque();
    TestSharedTlsAcceptance();
    TestFaultHooksIdempotent();
    TestRealCorpusReplay();
    TestBlindRuntimeGate();
    if (g_failures != 0) {
        std::cerr << g_failures << " check(s) failed\n";
        return 1;
    }
    std::cout << "all TNS/TTC decoder unit checks passed\n";
    return 0;
}
