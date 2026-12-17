// Parser unit tests for the Redis RESP2/RESP3 wire decoder.
//
// These frames are constructed RESP wire bytes for decoder unit tests, NOT
// real-engine capture acceptance evidence.
#include <algorithm>
#include <cstdint>
#include <functional>
#include <iostream>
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
using xbits::db::redis::Decoder;

namespace {

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            std::ostringstream oss;                                            \
            oss << __FILE__ << ":" << __LINE__ << ": CHECK failed: " #cond;     \
            throw std::runtime_error(oss.str());                               \
        }                                                                      \
    } while (0)

std::string bulk(const std::string& bytes) {
    return "$" + std::to_string(bytes.size()) + "\r\n" + bytes + "\r\n";
}

std::string array(const std::vector<std::string>& elements) {
    std::string out = "*" + std::to_string(elements.size()) + "\r\n";
    for (const auto& e : elements) {
        out += bulk(e);
    }
    return out;
}

std::string command(const std::vector<std::string>& args) {
    return array(args);
}

std::string simple(const std::string& s) { return "+" + s + "\r\n"; }
std::string error_reply(const std::string& s) { return "-" + s + "\r\n"; }
std::string integer_reply(std::int64_t v) {
    return ":" + std::to_string(v) + "\r\n";
}
std::string bulk_reply(const std::string& s) { return bulk(s); }
std::string array_reply(const std::vector<std::string>& values) {
    std::string out = "*" + std::to_string(values.size()) + "\r\n";
    for (const auto& v : values) {
        out += bulk_reply(v);
    }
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

struct Harness {
    Decoder decoder;
    std::vector<Observation> observations;
    std::uint64_t ts = 3000000000ull;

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

void feed_redis_tls_full(Harness& h) {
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
           tls_record(0x17, "S3CR3T_REDIS_ENCRYPTED_APP", 0x03));
}

const Observation* find_obs(const std::vector<Observation>& obs,
                            RecordKind kind, std::uint64_t pipeline_index = 0) {
    for (const auto& o : obs) {
        if (o.record_kind != kind) {
            continue;
        }
        if (pipeline_index != 0 &&
            (!o.pipeline_index.has_value() ||
             *o.pipeline_index != pipeline_index)) {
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

void test_redis_golden_vectors() {
    CHECK(xbits::db::Sha256Hex("abc") ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    const std::string bin2("\x00\xff", 2);
    CHECK(xbits::db::Sha256Hex(bin2) ==
          "06eb7d6a69ee19e5fbdf749018d3d2abfa04bcbd1365db312eb86dc7169389b8");
    CHECK(xbits::db::Sha256Hex("return 1") ==
          "486d9affb60dbb0063b03d8e23a6ccf6364ce203dc3a9f56f20e750eb41ecade");
    std::string script = "redis.call(\"GET\", KEYS[1])\n";
    script.push_back('\0');
    script.push_back(static_cast<char>(0xff));
    CHECK(xbits::db::Sha256Hex(script) ==
          "e0506a33b2b9310d4014364db90f0606926502f4a524ed0524379a14e2c1ec7b");
    CHECK(xbits::db::Sha256Hex("") ==
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(xbits::db::Sha256Hex("password authentication failed for user \"alice\"") ==
          "620bac3660f38a98e1f82fd8c142a0281d206fff5a15c4dc7b4ed59e086d3226");
    CHECK(!xbits::db::IsSafeRedisRedactedKey("session:alice@example.test"));
    CHECK(xbits::db::IsSafeRedisRedactedKey("***"));
    CHECK(xbits::db::IsSafeRedisRedactedKey("[redacted]"));
    CHECK(xbits::db::IsSafeRedisRedactedKey("sess***"));
}

void test_redis_cleartext_pipeline_resp2() {
    const std::string key = "session:alice@example.test";
    const std::string value = "S3CR3T_REDIS_VALUE_1234567890";
    const std::string auth_arg = "S3CR3T_REDIS_PASSWORD";
    const std::string script =
        "redis.call('GET', KEYS[1]) -- S3CR3T_REDIS_SCRIPT";
    const std::string key_sha = xbits::db::Sha256Hex(key);

    Harness h;
    std::string pipeline;
    pipeline += command({"AUTH", auth_arg});
    pipeline += command({"SELECT", "2"});
    pipeline += command({"SET", key, value});
    pipeline += command({"GET", key});
    pipeline += command({"CONFIG", "GET", "maxmemory"});
    pipeline += command({"EVAL", script, "0"});
    pipeline += command({"PING"});
    h.feed(Direction::kClientToServer, pipeline);

    std::string replies;
    replies += simple("OK");
    replies += simple("OK");
    replies += simple("OK");
    replies += bulk_reply(value);
    replies += array_reply({"maxmemory", "0"});
    replies += integer_reply(1);
    replies += simple("PONG");
    h.feed(Direction::kServerToClient, replies);
    h.finish();

    const auto* session = find_obs(h.observations, RecordKind::kSession);
    CHECK(session != nullptr);
    std::string str;
    bool b = false;
    std::uint64_t u = 0;
    CHECK(get_str(*session, "redis.resp_version", str) && str == "2");
    CHECK(get_bool(*session, "redis.tls_detected", b) && b == false);
    CHECK(get_str(*session, "redis.auth_mechanism", str) && str == "auth");
    CHECK(get_bool(*session, "redis.auth_success", b) && b == true);
    CHECK(get_str(*session, "redis.connection_outcome", str) && str == "ok");
    CHECK(get_uint(*session, "redis.db_index", u) && u == 2);
    CHECK(is_state(*session, "redis.username", FieldState::kAbsent));
    CHECK(is_state(*session, "redis.error_code", FieldState::kAbsent));

    const auto* c1 = find_obs(h.observations, RecordKind::kCommand, 1);
    const auto* c2 = find_obs(h.observations, RecordKind::kCommand, 2);
    const auto* c3 = find_obs(h.observations, RecordKind::kCommand, 3);
    const auto* c4 = find_obs(h.observations, RecordKind::kCommand, 4);
    const auto* c5 = find_obs(h.observations, RecordKind::kCommand, 5);
    const auto* c6 = find_obs(h.observations, RecordKind::kCommand, 6);
    const auto* c7 = find_obs(h.observations, RecordKind::kCommand, 7);
    CHECK(c1 && c2 && c3 && c4 && c5 && c6 && c7);
    const auto* r1 = find_obs(h.observations, RecordKind::kResultSet, 1);
    const auto* r3 = find_obs(h.observations, RecordKind::kResultSet, 3);
    const auto* r4 = find_obs(h.observations, RecordKind::kResultSet, 4);
    const auto* r5 = find_obs(h.observations, RecordKind::kResultSet, 5);
    const auto* r6 = find_obs(h.observations, RecordKind::kResultSet, 6);
    const auto* r7 = find_obs(h.observations, RecordKind::kResultSet, 7);
    CHECK(r1 && r3 && r4 && r5 && r6 && r7);

    CHECK(get_str(*c1, "redis.command", str) && str == "AUTH");
    CHECK(field(*c1, "redis.auth_success") == nullptr);
    CHECK(get_uint(*c1, "redis.argc", u) && u == 2);
    CHECK(get_str(*r1, "redis.reply_type", str) && str == "simple");
    CHECK(get_uint(*r1, "redis.reply_payload_bytes", u) && u == 0);

    CHECK(get_str(*c2, "redis.command", str) && str == "SELECT");
    CHECK(field(*c2, "redis.db_index") == nullptr);

    CHECK(get_str(*c3, "redis.command", str) && str == "SET");
    CHECK(get_uint(*c3, "redis.argc", u) && u == 3);
    CHECK(field(*c3, "redis.db_index") == nullptr);
    CHECK(get_str(*c3, "redis.key_sha256", str) && str == key_sha);
    CHECK(get_uint(*c3, "redis.key_bytes", u) && u == key.size());
    CHECK(get_str(*c3, "redis.key_redacted", str) && str == "***");
    CHECK(get_uint(*c3, "redis.payload_bytes", u) &&
          u == key.size() + value.size());
    CHECK(get_str(*r3, "redis.reply_type", str) && str == "simple");

    CHECK(get_str(*c4, "redis.command", str) && str == "GET");
    CHECK(get_str(*c4, "redis.key_sha256", str) && str == key_sha);
    CHECK(get_uint(*c4, "redis.payload_bytes", u) && u == key.size());
    CHECK(get_str(*r4, "redis.reply_type", str) && str == "bulk");
    CHECK(get_uint(*r4, "redis.reply_payload_bytes", u) && u == value.size());

    CHECK(get_str(*c5, "redis.command", str) && str == "CONFIG");
    CHECK(get_str(*c5, "redis.subcommand", str) && str == "GET");
    CHECK(get_str(*r5, "redis.reply_type", str) && str == "array");
    CHECK(get_uint(*r5, "redis.reply_payload_bytes", u) &&
          u == std::string("maxmemory").size() + std::string("0").size());

    CHECK(get_str(*c6, "redis.command", str) && str == "EVAL");
    CHECK(get_str(*c6, "redis.eval_script_sha256", str) &&
          str == xbits::db::Sha256Hex(script));
    CHECK(get_uint(*c6, "redis.payload_bytes", u) &&
          u == script.size() + 1);
    CHECK(get_str(*r6, "redis.reply_type", str) && str == "integer");
    CHECK(is_state(*c6, "redis.key_sha256", FieldState::kAbsent));

    CHECK(get_str(*c7, "redis.command", str) && str == "PING");
    CHECK(get_uint(*c7, "redis.argc", u) && u == 1);
    CHECK(get_uint(*c7, "redis.payload_bytes", u) && u == 0);
    CHECK(get_str(*r7, "redis.reply_type", str) && str == "simple");
    CHECK(is_state(*c7, "redis.key_sha256", FieldState::kAbsent));
    CHECK(is_state(*c7, "redis.eval_script_sha256", FieldState::kNotApplicable));
    CHECK(field(*c7, "redis.auth_success") == nullptr);

    const std::string dump = dump_observations(h.observations);
    for (const char* forbidden :
         {"S3CR3T_REDIS_PASSWORD", "S3CR3T_REDIS_VALUE",
          "S3CR3T_REDIS_SCRIPT", "session:alice@example.test"}) {
        CHECK(dump.find(forbidden) == std::string::npos);
    }
    // Raw key bytes in binary-safe form must also be absent.
    CHECK(dump.find(key) == std::string::npos);
}

void test_redis_resp3_hello_auth_and_reply_types() {
    const std::string auth_arg = "S3CR3T_REDIS_ACL_PASSWORD";
    Harness h;
    h.feed(Direction::kClientToServer,
           command({"HELLO", "3", "AUTH", "alice", auth_arg}));
    // RESP3 map reply: %2 followed by 2 pairs of bulk strings.
    std::string hello_reply = "%2\r\n";
    hello_reply += bulk("server") + bulk("redis");
    hello_reply += bulk("mode") + bulk("standalone");
    h.feed(Direction::kServerToClient, hello_reply);
    h.finish();

    const auto* session = find_obs(h.observations, RecordKind::kSession);
    CHECK(session != nullptr);
    std::string str;
    bool b = false;
    CHECK(get_str(*session, "redis.resp_version", str) && str == "3");
    CHECK(get_str(*session, "redis.auth_mechanism", str) && str == "acl");
    CHECK(get_str(*session, "redis.username", str) && str == "alice");
    CHECK(get_bool(*session, "redis.auth_success", b) && b == true);
    const auto* cmd = find_obs(h.observations, RecordKind::kCommand, 1);
    const auto* cmd_rs = find_obs(h.observations, RecordKind::kResultSet, 1);
    CHECK(cmd != nullptr && cmd_rs != nullptr);
    CHECK(get_str(*cmd_rs, "redis.reply_type", str) && str == "map");
    CHECK(dump_observations(h.observations).find(auth_arg) ==
          std::string::npos);

    // Exercise all 14 canonical reply_type values in one RESP3 pipeline.
    const std::vector<std::pair<std::string, std::string>> replies = {
        {"PING", simple("OK")},
        {"PING", error_reply("ERR syntax problem S3CR3T_ERR")},
        {"PING", integer_reply(42)},
        {"PING", bulk_reply("S3CR3T_BULK_VALUE")},
        {"PING", "*1\r\n$3\r\nabc\r\n"},
        {"PING", "_\r\n"},
        {"PING", "#t\r\n"},
        {"PING", ",1.5\r\n"},
        {"PING", "(123456789012345678901234567890\r\n"},
        {"PING", "!5\r\nERR x\r\n"},
        {"PING", "=8\r\ntxt:abcd\r\n"},
        {"PING", "%1\r\n" + bulk("k") + bulk("v")},
        {"PING", "~1\r\n" + bulk("m")},
        {"PING", ">1\r\n" + bulk("p")},
    };
    Harness t;
    std::string req;
    std::string resp;
    for (const auto& r : replies) {
        req += command({r.first});
        resp += r.second;
    }
    t.feed(Direction::kClientToServer, req);
    t.feed(Direction::kServerToClient, resp);
    t.finish();
    const std::vector<std::string> expected_types = {
        "simple", "error", "integer", "bulk", "array", "null",
        "boolean", "double", "big_number", "bulk_error", "verbatim",
        "map", "set", "push",
    };
    for (std::size_t i = 0; i < expected_types.size(); ++i) {
        const auto* c =
            find_obs(t.observations, RecordKind::kResultSet, i + 1);
        CHECK(c != nullptr);
        CHECK(get_str(*c, "redis.reply_type", str) &&
              str == expected_types[i]);
        if (expected_types[i] == "bulk") {
            std::uint64_t u = 0;
            CHECK(get_uint(*c, "redis.reply_payload_bytes", u) &&
                  u == std::string("S3CR3T_BULK_VALUE").size());
        }
        if (expected_types[i] == "error") {
            CHECK(get_str(*c, "redis.error_code", str) && str == "ERR");
            CHECK(get_str(*c, "redis.error_phase", str) && str == "statement");
        }
        if (expected_types[i] == "bulk_error") {
            CHECK(get_str(*c, "redis.error_code", str) && str == "ERR");
        }
    }
    const auto* ts = find_obs(t.observations, RecordKind::kSession);
    CHECK(ts != nullptr);
    CHECK(get_str(*ts, "redis.resp_version", str) && str == "3");
    CHECK(get_str(*ts, "redis.connection_outcome", str) && str == "error");
    const std::string dump = dump_observations(t.observations);
    CHECK(dump.find("S3CR3T_ERR") == std::string::npos);
    CHECK(dump.find("S3CR3T_BULK_VALUE") == std::string::npos);

    // RESP2 null bulk and null array both map to canonical null.
    Harness r2;
    r2.feed(Direction::kClientToServer, command({"GET", "k1"}) +
                                             command({"GET", "k2"}));
    r2.feed(Direction::kServerToClient, "$-1\r\n*-1\r\n");
    r2.finish();
    const auto* n1 = find_obs(r2.observations, RecordKind::kResultSet, 1);
    const auto* n2 = find_obs(r2.observations, RecordKind::kResultSet, 2);
    CHECK(n1 && n2);
    CHECK(get_str(*n1, "redis.reply_type", str) && str == "null");
    CHECK(get_str(*n2, "redis.reply_type", str) && str == "null");
}

void test_redis_auth_failure_and_no_auth() {
    Harness af;
    af.feed(Direction::kClientToServer,
            command({"AUTH", "S3CR3T_REDIS_WRONG_PASSWORD"}));
    const std::string raw_error =
        "WRONGPASS invalid username-password pair or user is disabled. "
        "S3CR3T_REDIS_ERROR_TEXT";
    af.feed(Direction::kServerToClient, error_reply(raw_error));
    af.finish();
    const auto* session = find_obs(af.observations, RecordKind::kSession);
    CHECK(session != nullptr);
    std::string str;
    bool b = false;
    CHECK(get_str(*session, "redis.auth_mechanism", str) && str == "auth");
    CHECK(get_bool(*session, "redis.auth_success", b) && b == false);
    CHECK(get_str(*session, "redis.error_code", str) && str == "WRONGPASS");
    CHECK(get_str(*session, "redis.error_phase", str) && str == "auth");
    CHECK(get_str(*session, "redis.connection_outcome", str) &&
          str == "auth_failed");
    CHECK(get_str(*session, "redis.error_message_sha256", str) &&
          str == xbits::db::Sha256Hex(raw_error));
    const auto* cmd = find_obs(af.observations, RecordKind::kResultSet, 1);
    CHECK(cmd != nullptr);
    CHECK(get_str(*cmd, "redis.error_code", str) && str == "WRONGPASS");
    CHECK(get_str(*cmd, "redis.error_phase", str) && str == "auth");
    const std::string dump = dump_observations(af.observations);
    CHECK(dump.find("S3CR3T_REDIS_WRONG_PASSWORD") == std::string::npos);
    CHECK(dump.find("S3CR3T_REDIS_ERROR_TEXT") == std::string::npos);

    // No AUTH at all -> mechanism=none, auth_success absent structural.
    Harness na;
    na.feed(Direction::kClientToServer, command({"PING"}));
    na.feed(Direction::kServerToClient, simple("PONG"));
    na.finish();
    const auto* ns = find_obs(na.observations, RecordKind::kSession);
    CHECK(ns != nullptr);
    CHECK(get_str(*ns, "redis.auth_mechanism", str) && str == "none");
    CHECK(is_state(*ns, "redis.auth_success", FieldState::kAbsent));
    CHECK(is_reason(*ns, "redis.auth_success",
                    "R_FIELD_STRUCTURALLY_ABSENT"));
    CHECK(get_str(*ns, "redis.connection_outcome", str) && str == "ok");
    CHECK(is_state(*ns, "redis.error_code", FieldState::kAbsent));
    CHECK(get_bool(*ns, "redis.tls_detected", b) && b == false);
}

void test_redis_binary_key_and_evalsha() {
    const std::string key("k\0\xff\x01""ab", 6);
    const std::string value = "S3CR3T_BINARY_VALUE";
    const std::string script = "S3CR3T_REDIS_SCRIPT_SENTINEL\n\x00\xff";
    Harness h;
    h.feed(Direction::kClientToServer,
           command({"SET", key, value}) + command({"EVAL", script, "0"}) +
               command({"EVALSHA", std::string(40, 'a'), "0"}));
    h.feed(Direction::kServerToClient,
           simple("OK") + simple("OK") + simple("OK"));
    h.finish();
    const auto* c1 = find_obs(h.observations, RecordKind::kCommand, 1);
    const auto* c2 = find_obs(h.observations, RecordKind::kCommand, 2);
    const auto* c3 = find_obs(h.observations, RecordKind::kCommand, 3);
    CHECK(c1 && c2 && c3);
    std::string str;
    std::uint64_t u = 0;
    CHECK(get_str(*c1, "redis.key_sha256", str) &&
          str == xbits::db::Sha256Hex(key));
    CHECK(get_uint(*c1, "redis.key_bytes", u) && u == key.size());
    CHECK(get_uint(*c1, "redis.payload_bytes", u) &&
          u == key.size() + value.size());
    CHECK(get_str(*c2, "redis.eval_script_sha256", str) &&
          str == xbits::db::Sha256Hex(script));
    CHECK(get_uint(*c2, "redis.payload_bytes", u) &&
          u == script.size() + 1);
    // EVALSHA without script body: absent+R_FIELD_STRUCTURALLY_ABSENT, never
    // hash the SHA1 identifier.
    CHECK(is_state(*c3, "redis.eval_script_sha256", FieldState::kAbsent));
    CHECK(is_reason(*c3, "redis.eval_script_sha256",
                    "R_FIELD_STRUCTURALLY_ABSENT"));
    const std::string dump = dump_observations(h.observations);
    CHECK(dump.find("S3CR3T_BINARY_VALUE") == std::string::npos);
    CHECK(dump.find("S3CR3T_REDIS_SCRIPT_SENTINEL") == std::string::npos);
    CHECK(dump.find(std::string("k\0", 2)) == std::string::npos);
    CHECK(dump.find("k\xff") == std::string::npos);
}

void test_redis_truncation_malformed_tls_enums() {
    // Truncated pipeline: 2 complete commands + partial 3rd.
    Harness t;
    t.feed(Direction::kClientToServer, command({"PING"}));
    t.feed(Direction::kServerToClient, simple("PONG"));
    t.feed(Direction::kClientToServer,
           command({"GET", "S3CR3T_TRUNC_KEY"}) +
               std::string("*2\r\n$3\r\nGE"));
    t.finish();
    const auto* c1 = find_obs(t.observations, RecordKind::kResultSet, 1);
    const auto* c2 = find_obs(t.observations, RecordKind::kCommand, 2);
    const auto* r2 = find_obs(t.observations, RecordKind::kResultSet, 2);
    const auto* c3 = find_obs(t.observations, RecordKind::kCommand, 3);
    CHECK(c1 && c2 && r2 && c3);
    std::string str;
    CHECK(get_str(*c1, "redis.reply_type", str) && str == "simple");
    CHECK(c2->visibility == xbits::db::Visibility::kClear);
    CHECK(c2->record_reason_codes.empty());
    CHECK(get_str(*c2, "redis.command", str) && str == "GET");
    CHECK(get_str(*c2, "redis.key_sha256", str) &&
          str == xbits::db::Sha256Hex("S3CR3T_TRUNC_KEY"));
    CHECK(is_state(*c2, "redis.subcommand", FieldState::kAbsent));
    CHECK(is_reason(*c2, "redis.eval_script_sha256",
                    "R_FIELD_NOT_APPLICABLE"));
    CHECK(r2->visibility == xbits::db::Visibility::kTruncated);
    CHECK(is_reason(*r2, "redis.reply_type", "R_REASSEMBLY_INCOMPLETE"));
    CHECK(c3->visibility == xbits::db::Visibility::kTruncated);
    std::uint64_t u = 0;
    CHECK(get_uint(*c3, "redis.pipeline_index", u) && u == 3);
    CHECK(is_reason(*c3, "redis.command", "R_REASSEMBLY_INCOMPLETE"));
    CHECK(is_reason(*c3, "redis.key_sha256", "R_REASSEMBLY_INCOMPLETE"));
    std::size_t i_rs1 = t.observations.size();
    std::size_t i_c2 = t.observations.size();
    std::size_t i_r2 = t.observations.size();
    std::size_t i_c3 = t.observations.size();
    std::size_t i_sess = t.observations.size();
    for (std::size_t i = 0; i < t.observations.size(); ++i) {
        const auto& o = t.observations[i];
        if (o.record_kind == RecordKind::kResultSet && o.pipeline_index &&
            *o.pipeline_index == 1) {
            i_rs1 = std::min(i_rs1, i);
        } else if (o.record_kind == RecordKind::kCommand && o.pipeline_index &&
                   *o.pipeline_index == 2) {
            i_c2 = std::min(i_c2, i);
        } else if (o.record_kind == RecordKind::kResultSet && o.pipeline_index &&
                   *o.pipeline_index == 2) {
            i_r2 = std::min(i_r2, i);
        } else if (o.record_kind == RecordKind::kCommand && o.pipeline_index &&
                   *o.pipeline_index == 3) {
            i_c3 = std::min(i_c3, i);
        } else if (o.record_kind == RecordKind::kSession) {
            i_sess = std::min(i_sess, i);
        }
    }
    CHECK(i_rs1 < i_c2 && i_c2 < i_r2 && i_r2 < i_c3 && i_c3 < i_sess);
    const auto* ts = find_obs(t.observations, RecordKind::kSession);
    CHECK(ts != nullptr);
    CHECK(get_str(*ts, "redis.connection_outcome", str) &&
          str == "incomplete");
    CHECK(ts->visibility == xbits::db::Visibility::kTruncated);
    CHECK(dump_observations(t.observations).find("S3CR3T_TRUNC_KEY") ==
          std::string::npos);

    // Request parsed but reply missing at capture end -> pending command
    // incomplete, outcome incomplete.
    Harness pr;
    pr.feed(Direction::kClientToServer, command({"PING"}));
    pr.finish();
    const auto* pc = find_obs(pr.observations, RecordKind::kResultSet, 1);
    const auto* pcmd = find_obs(pr.observations, RecordKind::kCommand, 1);
    CHECK(pc != nullptr && pcmd != nullptr);
    CHECK(pcmd->visibility == xbits::db::Visibility::kClear);
    CHECK(pcmd->record_reason_codes.empty());
    CHECK(pc->visibility == xbits::db::Visibility::kTruncated);
    CHECK(is_reason(*pc, "redis.reply_type", "R_REASSEMBLY_INCOMPLETE"));
    CHECK(get_str(*pcmd, "redis.command", str) && str == "PING");
    CHECK(is_state(*pcmd, "redis.subcommand", FieldState::kAbsent));
    CHECK(is_reason(*pcmd, "redis.eval_script_sha256",
                    "R_FIELD_NOT_APPLICABLE"));
    const auto* prs = find_obs(pr.observations, RecordKind::kSession);
    CHECK(prs != nullptr);
    CHECK(get_str(*prs, "redis.connection_outcome", str) &&
          str == "incomplete");
    CHECK(prs->visibility == xbits::db::Visibility::kTruncated);

    // Fake 3-byte TLS prefix / invalid handshake -> malformed fault, never
    // encrypted or tls_detected=true.
    Harness tls;
    tls.feed(Direction::kClientToServer,
             std::string("\x16\x03\x01\x00\x10S3CR3T_REDIS_TLS_HELLO", 4 + 22));
    tls.finish();
    const auto* tls_s = find_obs(tls.observations, RecordKind::kSession);
    CHECK(tls_s != nullptr);
    bool b = false;
    CHECK(get_str(*tls_s, "redis.connection_outcome", str) &&
          str == "incomplete");
    CHECK(is_reason(*tls_s, "redis.tls_detected", "R_REASSEMBLY_INCOMPLETE"));
    CHECK(std::find(tls_s->record_reason_codes.begin(),
                    tls_s->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          tls_s->record_reason_codes.end());
    CHECK(!is_reason(*tls_s, "redis.tls_detected", "R_ENCRYPTED_CONTENT"));
    CHECK(dump_observations(tls.observations).find("S3CR3T_REDIS_TLS") ==
          std::string::npos);

    // ClientHello-only (valid record, no ServerHello/CCS/Finished) -> fault.
    Harness chonly;
    chonly.feed(Direction::kClientToServer,
                tls_record(0x16, tls_handshake(1, minimal_client_hello_body()), 0x01));
    chonly.finish();
    const auto* cos = find_obs(chonly.observations, RecordKind::kSession);
    CHECK(cos != nullptr);
    CHECK(get_str(*cos, "redis.connection_outcome", str) &&
          str == "incomplete");
    CHECK(is_reason(*cos, "redis.tls_detected", "R_REASSEMBLY_INCOMPLETE"));
    CHECK(!is_reason(*cos, "redis.tls_detected", "R_ENCRYPTED_CONTENT"));

    // Exact end-to-end counterexample from review: zero-body CH/SH + single
    // client CCS + zero-length server appdata must never establish crypto.
    Harness exact_ce;
    exact_ce.feed(Direction::kClientToServer,
                  std::string("\x16\x03\x01\x00\x04\x01\x00\x00\x00", 9));
    exact_ce.feed(Direction::kServerToClient,
                  std::string("\x16\x03\x03\x00\x04\x02\x00\x00\x00", 9));
    exact_ce.feed(Direction::kClientToServer,
                  std::string("\x14\x03\x03\x00\x01\x01", 6));
    exact_ce.feed(Direction::kServerToClient,
                  std::string("\x17\x03\x03\x00\x00", 5));
    exact_ce.finish();
    const auto* eces = find_obs(exact_ce.observations, RecordKind::kSession);
    CHECK(eces != nullptr);
    CHECK(get_str(*eces, "redis.connection_outcome", str) &&
          str == "incomplete");
    CHECK(!get_bool(*eces, "redis.tls_detected", b));
    CHECK(is_reason(*eces, "redis.tls_detected", "R_REASSEMBLY_INCOMPLETE"));
    CHECK(std::find(eces->record_reason_codes.begin(),
                    eces->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          eces->record_reason_codes.end());
    CHECK(!is_reason(*eces, "redis.tls_detected", "R_ENCRYPTED_CONTENT"));

    // Single-direction CCS + protected data must not establish crypto.
    Harness single_ccs;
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
                    tls_record(0x17, "S3CR3T_REDIS_SINGLE_CCS", 0x03));
    single_ccs.finish();
    const auto* sccs =
        find_obs(single_ccs.observations, RecordKind::kSession);
    CHECK(sccs != nullptr);
    CHECK(get_str(*sccs, "redis.connection_outcome", str) &&
          str == "incomplete");
    CHECK(!get_bool(*sccs, "redis.tls_detected", b));
    CHECK(!is_reason(*sccs, "redis.tls_detected", "R_ENCRYPTED_CONTENT"));

    // Zero-length appdata record is rejected; does not set protected_data.
    Harness zero_app;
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
    CHECK(get_str(*zas, "redis.connection_outcome", str) &&
          str == "incomplete");
    CHECK(!get_bool(*zas, "redis.tls_detected", b));
    CHECK(!is_reason(*zas, "redis.tls_detected", "R_ENCRYPTED_CONTENT"));

    // Truncated TLS record during handshake -> reassembly fault, no crypto.
    Harness trunc_hs;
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
    CHECK(get_str(*ths, "redis.connection_outcome", str) &&
          str == "incomplete");
    CHECK(!get_bool(*ths, "redis.tls_detected", b));
    CHECK(!is_reason(*ths, "redis.tls_detected", "R_ENCRYPTED_CONTENT"));

    // Full TLS handshake evidence -> encrypted blind spot with tls_detected.
    Harness full;
    feed_redis_tls_full(full);
    full.finish();
    const auto* fulls = find_obs(full.observations, RecordKind::kSession);
    CHECK(fulls != nullptr);
    CHECK(get_bool(*fulls, "redis.tls_detected", b) && b == true);
    CHECK(get_str(*fulls, "redis.connection_outcome", str) &&
          str == "encrypted");
    CHECK(is_reason(*fulls, "redis.resp_version", "R_ENCRYPTED_CONTENT"));
    CHECK(dump_observations(full.observations).find(
              "S3CR3T_REDIS_ENCRYPTED") == std::string::npos);

    // B-R1: 0x0300/0x0304/0x0305 record versions rejected; established TLS
    // fields preserved, outcome incomplete malformed, sorted reasons.
    auto check_redis_bad_tail = [&](std::uint8_t minor, const char* sentinel) {
        Harness bad;
        feed_redis_tls_full(bad);
        bad.feed(Direction::kServerToClient,
                 tls_record(0x17, sentinel, minor));
        bad.finish();
        const auto* bs = find_obs(bad.observations, RecordKind::kSession);
        CHECK(bs != nullptr);
        CHECK(get_str(*bs, "redis.connection_outcome", str) &&
              str == "incomplete");
        CHECK(get_bool(*bs, "redis.tls_detected", b) && b == true);
        CHECK(is_reason(*bs, "redis.resp_version", "R_ENCRYPTED_CONTENT"));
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
    check_redis_bad_tail(0x00, "S3CR3T_REDIS_BAD_VER00");
    check_redis_bad_tail(0x04, "S3CR3T_REDIS_BAD_VER04");
    check_redis_bad_tail(0x05, "S3CR3T_REDIS_BAD_VER05");

    Harness chain04;
    chain04.feed(Direction::kClientToServer,
                 tls_record(0x16,
                            tls_handshake(1, minimal_client_hello_body()),
                            0x04));
    chain04.finish();
    const auto* c04s = find_obs(chain04.observations, RecordKind::kSession);
    CHECK(c04s != nullptr);
    CHECK(get_str(*c04s, "redis.connection_outcome", str) &&
          str == "incomplete");
    CHECK(!is_reason(*c04s, "redis.tls_detected", "R_ENCRYPTED_CONTENT"));
    CHECK(is_reason(*c04s, "redis.tls_detected", "R_REASSEMBLY_INCOMPLETE"));
    CHECK(std::find(c04s->record_reason_codes.begin(),
                    c04s->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          c04s->record_reason_codes.end());

    Harness body04;
    std::string ch04 = minimal_client_hello_body();
    ch04[0] = static_cast<char>(0x03);
    ch04[1] = static_cast<char>(0x04);
    body04.feed(Direction::kClientToServer,
                tls_record(0x16, tls_handshake(1, ch04), 0x01));
    body04.finish();
    const auto* b04s = find_obs(body04.observations, RecordKind::kSession);
    CHECK(b04s != nullptr);
    CHECK(get_str(*b04s, "redis.connection_outcome", str) &&
          str == "incomplete");
    CHECK(!is_reason(*b04s, "redis.tls_detected", "R_ENCRYPTED_CONTENT"));

    // B1: encrypted + capture loss -> outcome incomplete, inner fields keep
    // rank-4 R_ENCRYPTED_CONTENT, record reasons union sorted.
    Harness tls_loss;
    feed_redis_tls_full(tls_loss);
    tls_loss.decoder.NotifyCaptureLoss(tls_loss.ts);
    tls_loss.finish();
    const auto* tls_ls = find_obs(tls_loss.observations, RecordKind::kSession);
    CHECK(tls_ls != nullptr);
    CHECK(get_str(*tls_ls, "redis.connection_outcome", str) &&
          str == "incomplete");
    CHECK(get_bool(*tls_ls, "redis.tls_detected", b) && b == true);
    CHECK(is_reason(*tls_ls, "redis.resp_version", "R_ENCRYPTED_CONTENT"));
    CHECK(std::find(tls_ls->record_reason_codes.begin(),
                    tls_ls->record_reason_codes.end(),
                    xbits::db::ReasonCode::kEncryptedContent) !=
          tls_ls->record_reason_codes.end());
    CHECK(std::find(tls_ls->record_reason_codes.begin(),
                    tls_ls->record_reason_codes.end(),
                    xbits::db::ReasonCode::kCaptureLoss) !=
          tls_ls->record_reason_codes.end());

    // B1: encrypted + trailing truncated TLS record -> reassembly fault.
    Harness tls_tail;
    feed_redis_tls_full(tls_tail);
    tls_tail.feed(Direction::kServerToClient,
                  std::string("\x17\x03\x03\x00\x10" "abc"));
    tls_tail.finish();
    const auto* tls_ts = find_obs(tls_tail.observations, RecordKind::kSession);
    CHECK(tls_ts != nullptr);
    CHECK(get_str(*tls_ts, "redis.connection_outcome", str) &&
          str == "incomplete");
    CHECK(get_bool(*tls_ts, "redis.tls_detected", b) && b == true);
    CHECK(is_reason(*tls_ts, "redis.resp_version", "R_ENCRYPTED_CONTENT"));
    CHECK(std::find(tls_ts->record_reason_codes.begin(),
                    tls_ts->record_reason_codes.end(),
                    xbits::db::ReasonCode::kReassemblyIncomplete) !=
          tls_ts->record_reason_codes.end());

    // B1: encrypted + malformed TLS record after handshake -> malformed fault.
    Harness tls_mal;
    feed_redis_tls_full(tls_mal);
    tls_mal.feed(Direction::kServerToClient,
                 std::string("\x99\x03\x03\x00\x01\x00", 6));
    tls_mal.finish();
    const auto* tls_ms = find_obs(tls_mal.observations, RecordKind::kSession);
    CHECK(tls_ms != nullptr);
    CHECK(get_str(*tls_ms, "redis.connection_outcome", str) &&
          str == "incomplete");
    CHECK(get_bool(*tls_ms, "redis.tls_detected", b) && b == true);
    CHECK(is_reason(*tls_ms, "redis.resp_version", "R_ENCRYPTED_CONTENT"));
    CHECK(std::find(tls_ms->record_reason_codes.begin(),
                    tls_ms->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          tls_ms->record_reason_codes.end());

    // Malformed RESP.
    Harness m;
    m.feed(Direction::kClientToServer, "*abc\r\nS3CR3T_MALFORMED\r\n");
    m.finish();
    const auto* ms = find_obs(m.observations, RecordKind::kSession);
    CHECK(ms != nullptr);
    CHECK(get_str(*ms, "redis.connection_outcome", str) &&
          str == "incomplete");
    for (const auto& cell : ms->fields) {
        if (cell.canonical_name == "redis.connection_outcome") {
            CHECK(cell.state == FieldState::kPresent);
            continue;
        }
        CHECK(cell.state == FieldState::kNotObserved);
        CHECK(cell.reason_code.has_value() &&
              *cell.reason_code == xbits::db::ReasonCode::kMalformedRecord);
    }
    CHECK(dump_observations(m.observations).find("S3CR3T_MALFORMED") ==
          std::string::npos);

    // Unknown RESP reply type byte -> R_FIELD_ENUM_UNKNOWN.
    Harness unk;
    unk.feed(Direction::kClientToServer, command({"PING"}));
    unk.feed(Direction::kServerToClient, "?S3CR3T_UNKNOWN_TYPE\r\n");
    unk.finish();
    const auto* uc = find_obs(unk.observations, RecordKind::kResultSet, 1);
    CHECK(uc != nullptr);
    CHECK(is_reason(*uc, "redis.reply_type", "R_FIELD_ENUM_UNKNOWN"));
    CHECK(is_reason(*uc, "redis.reply_payload_bytes",
                    "R_FIELD_DECODE_UNSUPPORTED"));
    CHECK(get_str(*uc, "redis.error_phase", str) && str == "protocol");
    const auto* unks = find_obs(unk.observations, RecordKind::kSession);
    CHECK(unks != nullptr);
    CHECK(get_str(*unks, "redis.connection_outcome", str) &&
          str == "incomplete");
    CHECK(get_str(*unks, "redis.error_phase", str) && str == "protocol");
    CHECK(std::find(unks->record_reason_codes.begin(),
                    unks->record_reason_codes.end(),
                    xbits::db::ReasonCode::kFieldDecodeUnsupported) !=
          unks->record_reason_codes.end());
    CHECK(dump_observations(unk.observations).find("S3CR3T_UNKNOWN_TYPE") ==
          std::string::npos);

    // RESP3 attribute (valid framing, no canonical enum) ->
    // R_FIELD_DECODE_UNSUPPORTED and included in record health reasons.
    Harness attr;
    attr.feed(Direction::kClientToServer, command({"PING"}));
    attr.feed(Direction::kServerToClient,
              "|1\r\n" + bulk("key") + bulk("val") + simple("PONG"));
    attr.finish();
    const auto* ac = find_obs(attr.observations, RecordKind::kResultSet, 1);
    CHECK(ac != nullptr);
    CHECK(is_reason(*ac, "redis.reply_type", "R_FIELD_DECODE_UNSUPPORTED"));
    CHECK(get_str(*ac, "redis.error_phase", str) && str == "protocol");
    const auto* attrs = find_obs(attr.observations, RecordKind::kSession);
    CHECK(attrs != nullptr);
    CHECK(get_str(*attrs, "redis.connection_outcome", str) &&
          str == "incomplete");
    CHECK(get_str(*attrs, "redis.error_phase", str) && str == "protocol");
    CHECK(std::find(ac->record_reason_codes.begin(),
                    ac->record_reason_codes.end(),
                    xbits::db::ReasonCode::kFieldDecodeUnsupported) !=
          ac->record_reason_codes.end());
}

void test_redis_capture_loss_b7() {
    Harness h;
    h.feed(Direction::kClientToServer, command({"AUTH", "S3CR3T_LOSS_PASSWORD"}));
    h.feed(Direction::kServerToClient, simple("OK"));
    h.decoder.NotifyCaptureLoss(h.ts);
    h.finish();
    std::string s;
    const auto* auth = find_obs(h.observations, RecordKind::kCommand, 1);
    CHECK(auth != nullptr);
    CHECK(get_str(*auth, "redis.command", s) && s == "AUTH");
    const auto* sess = find_obs(h.observations, RecordKind::kSession);
    CHECK(sess != nullptr);
    CHECK(get_str(*sess, "redis.connection_outcome", s) && s == "incomplete");
    CHECK(is_reason(*sess, "redis.tls_detected", "R_CAPTURE_LOSS"));
    CHECK(is_reason(*sess, "redis.error_phase", "R_CAPTURE_LOSS"));
    CHECK(find_obs(h.observations, RecordKind::kCommand, 2) == nullptr);
    CHECK(std::find(sess->record_reason_codes.begin(),
                    sess->record_reason_codes.end(),
                    xbits::db::ReasonCode::kCaptureLoss) !=
          sess->record_reason_codes.end());
    CHECK(dump_observations(h.observations).find("S3CR3T_LOSS_PASSWORD") ==
          std::string::npos);
}

void test_redis_fault_preservation_and_multi_error() {
    // B3: malformed RESP after valid frame preserves early fields/commands.
    Harness h;
    h.feed(Direction::kClientToServer, command({"PING"}));
    h.feed(Direction::kServerToClient, simple("PONG"));
    h.feed(Direction::kClientToServer, "*abc\r\nS3CR3T_MALFORMED\r\n");
    h.finish();
    std::string str;
    const auto* c1 = find_obs(h.observations, RecordKind::kCommand, 1);
    CHECK(c1 != nullptr);
    CHECK(get_str(*c1, "redis.command", str) && str == "PING");
    const auto* sess = find_obs(h.observations, RecordKind::kSession);
    CHECK(sess != nullptr);
    CHECK(get_str(*sess, "redis.connection_outcome", str) &&
          str == "incomplete");
    CHECK(get_str(*sess, "redis.resp_version", str) && str == "2");
    CHECK(is_reason(*sess, "redis.error_phase", "R_MALFORMED_RECORD"));
    CHECK(is_reason(*sess, "redis.tls_detected", "R_MALFORMED_RECORD"));
    CHECK(!is_reason(*sess, "redis.tls_detected", "R_ENCRYPTED_CONTENT"));
    CHECK(dump_observations(h.observations).find("S3CR3T_MALFORMED") ==
          std::string::npos);

    // B4: identical duplicate errors stay present; differing only message ->
    // message unsupported only; code/phase stay present.
    {
        Harness d;
        d.feed(Direction::kClientToServer,
               command({"PING"}) + command({"PING"}));
        d.feed(Direction::kServerToClient,
               error_reply("WRONGTYPE same msg") +
                   error_reply("WRONGTYPE same msg"));
        d.finish();
        const auto* s = find_obs(d.observations, RecordKind::kSession);
        CHECK(s != nullptr);
        CHECK(get_str(*s, "redis.error_code", str) && str == "WRONGTYPE");
        CHECK(is_state(*s, "redis.error_phase", FieldState::kAbsent));
        CHECK(get_str(*s, "redis.error_message_sha256", str) &&
              str == xbits::db::Sha256Hex("WRONGTYPE same msg"));
        const auto* rs = find_obs(d.observations, RecordKind::kResultSet, 1);
        CHECK(rs != nullptr);
        CHECK(get_str(*rs, "redis.error_phase", str) && str == "statement");
    }
    // B4: phrase conflict (auth vs statement) with identical error bytes:
    // error_code and message hash stay present, phase only unsupported.
    {
        Harness d;
        d.feed(Direction::kClientToServer,
               command({"AUTH", "pw"}) + command({"GET", "k"}));
        d.feed(Direction::kServerToClient,
               error_reply("WRONGTYPE same msg") +
                   error_reply("WRONGTYPE same msg"));
        d.finish();
        const auto* s = find_obs(d.observations, RecordKind::kSession);
        CHECK(s != nullptr);
        CHECK(get_str(*s, "redis.error_code", str) && str == "WRONGTYPE");
        CHECK(is_reason(*s, "redis.error_phase",
                        "R_FIELD_DECODE_UNSUPPORTED"));
        CHECK(get_str(*s, "redis.error_message_sha256", str) &&
              str == xbits::db::Sha256Hex("WRONGTYPE same msg"));
        CHECK(dump_observations(d.observations).find("unknown") ==
              std::string::npos);
    }
    // B4: A-B-A messages stay unsupported sticky; code/phase still present.
    {
        Harness d;
        d.feed(Direction::kClientToServer,
               command({"PING"}) + command({"PING"}) + command({"PING"}));
        d.feed(Direction::kServerToClient,
               error_reply("WRONGTYPE msgA") +
                   error_reply("WRONGTYPE msgB") +
                   error_reply("WRONGTYPE msgA"));
        d.finish();
        const auto* s = find_obs(d.observations, RecordKind::kSession);
        CHECK(s != nullptr);
        CHECK(is_reason(*s, "redis.error_message_sha256",
                        "R_FIELD_DECODE_UNSUPPORTED"));
        CHECK(get_str(*s, "redis.error_code", str) && str == "WRONGTYPE");
        const auto* rs = find_obs(d.observations, RecordKind::kResultSet, 1);
        CHECK(rs != nullptr);
        CHECK(get_str(*rs, "redis.error_phase", str) && str == "statement");
    }
    // B4: differing error codes -> code unsupported (sticky), phase present.
    {
        Harness d;
        d.feed(Direction::kClientToServer,
               command({"PING"}) + command({"PING"}));
        d.feed(Direction::kServerToClient,
               error_reply("WRONGTYPE msgX") +
                   error_reply("ERR msgY"));
        d.finish();
        const auto* s = find_obs(d.observations, RecordKind::kSession);
        CHECK(s != nullptr);
        CHECK(is_reason(*s, "redis.error_code",
                        "R_FIELD_DECODE_UNSUPPORTED"));
        CHECK(is_state(*s, "redis.error_phase", FieldState::kAbsent));
        CHECK(is_reason(*s, "redis.error_message_sha256",
                        "R_FIELD_DECODE_UNSUPPORTED"));
        const auto* rs = find_obs(d.observations, RecordKind::kResultSet, 1);
        CHECK(rs != nullptr);
        CHECK(get_str(*rs, "redis.error_phase", str) && str == "statement");
    }
    // Unknown single error code -> R_FIELD_ENUM_UNKNOWN, decodable ERROR keeps
    // connection_outcome=error (not protocol fault).
    {
        Harness d;
        d.feed(Direction::kClientToServer, command({"PING"}));
        d.feed(Direction::kServerToClient, error_reply("NEWCODE payload"));
        d.finish();
        const auto* s = find_obs(d.observations, RecordKind::kSession);
        CHECK(s != nullptr);
        CHECK(get_str(*s, "redis.connection_outcome", str) && str == "error");
        CHECK(is_reason(*s, "redis.error_code", "R_FIELD_ENUM_UNKNOWN"));
        const auto* rs = find_obs(d.observations, RecordKind::kResultSet, 1);
        CHECK(rs != nullptr);
        CHECK(get_str(*rs, "redis.error_phase", str) && str == "statement");
    }
}

void test_redis_error_hash_multi_and_empty() {
    Harness h;
    h.feed(Direction::kClientToServer,
           command({"PING"}) + command({"PING"}));
    h.feed(Direction::kServerToClient,
           error_reply("ERR first error S3CR3T") +
               error_reply("ERR second error S3CR3T"));
    h.finish();
    const auto* c1 = find_obs(h.observations, RecordKind::kResultSet, 1);
    const auto* c2 = find_obs(h.observations, RecordKind::kResultSet, 2);
    CHECK(c1 && c2);
    std::string str;
    CHECK(get_str(*c1, "redis.error_message_sha256", str) &&
          str == xbits::db::Sha256Hex("ERR first error S3CR3T"));
    CHECK(get_str(*c2, "redis.error_message_sha256", str) &&
          str == xbits::db::Sha256Hex("ERR second error S3CR3T"));
    const auto* s = find_obs(h.observations, RecordKind::kSession);
    CHECK(s != nullptr);
    CHECK(is_reason(*s, "redis.error_message_sha256",
                    "R_FIELD_DECODE_UNSUPPORTED"));
    CHECK(get_str(*s, "redis.error_code", str) && str == "ERR");
    CHECK(get_str(*s, "redis.connection_outcome", str) && str == "error");
    CHECK(dump_observations(h.observations).find("S3CR3T") ==
          std::string::npos);

    // Empty error payload hashes the empty byte string.
    Harness e;
    e.feed(Direction::kClientToServer, command({"PING"}));
    e.feed(Direction::kServerToClient, "-\r\n");
    e.finish();
    const auto* ec = find_obs(e.observations, RecordKind::kResultSet, 1);
    CHECK(ec != nullptr);
    CHECK(get_str(*ec, "redis.error_message_sha256", str) &&
          str == xbits::db::Sha256Hex(""));
    CHECK(is_reason(*ec, "redis.error_code", "R_FIELD_ENUM_UNKNOWN"));
}

void test_redis_fragmentation() {
    Harness h;
    const std::string req =
        command({"AUTH", "S3CR3T_FRAG_PASSWORD"}) + command({"SELECT", "3"}) +
        command({"SET", "frag-key", "S3CR3T_FRAG_VALUE"});
    const std::string resp = simple("OK") + simple("OK") + simple("OK");
    for (char c : req) {
        h.feed(Direction::kClientToServer, std::string(1, c));
    }
    for (char c : resp) {
        h.feed(Direction::kServerToClient, std::string(1, c));
    }
    h.finish();
    const auto* c3 = find_obs(h.observations, RecordKind::kCommand, 3);
    CHECK(c3 != nullptr);
    std::string str;
    std::uint64_t u = 0;
    CHECK(get_str(*c3, "redis.command", str) && str == "SET");
    CHECK(field(*c3, "redis.db_index") == nullptr);
    CHECK(get_str(*c3, "redis.key_sha256", str) &&
          str == xbits::db::Sha256Hex("frag-key"));
    const auto* r3 = find_obs(h.observations, RecordKind::kResultSet, 3);
    CHECK(r3 != nullptr);
    CHECK(get_str(*r3, "redis.reply_type", str) && str == "simple");
    const auto* s = find_obs(h.observations, RecordKind::kSession);
    CHECK(s != nullptr);
    CHECK(get_str(*s, "redis.connection_outcome", str) && str == "ok");
    CHECK(get_uint(*s, "redis.db_index", u) && u == 3);
    const std::string dump = dump_observations(h.observations);
    CHECK(dump.find("S3CR3T_FRAG_PASSWORD") == std::string::npos);
    CHECK(dump.find("S3CR3T_FRAG_VALUE") == std::string::npos);
    CHECK(dump.find("frag-key") == std::string::npos);
}


void test_redis_registry_and_external_faults() {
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
    mal.feed(Direction::kClientToServer, command({"PING"}));
    mal.feed(Direction::kServerToClient, simple("PONG"));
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
    CHECK(get_str(*ms, "redis.connection_outcome", s) && s == "incomplete");
    CHECK(ms->visibility == xbits::db::Visibility::kMalformed);
    CHECK(get_str(*ms, "redis.resp_version", s) && s == "2");
    CHECK(is_reason(*ms, "redis.error_phase", "R_MALFORMED_RECORD"));
    CHECK(std::find(ms->record_reason_codes.begin(),
                    ms->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          ms->record_reason_codes.end());

    Harness both;
    both.feed(Direction::kClientToServer, command({"PING"}));
    both.feed(Direction::kServerToClient, simple("PONG"));
    both.decoder.NotifyCaptureLoss(both.ts);
    both.decoder.NotifyMalformed(both.ts + 1);
    both.finish();
    const auto* bs = find_obs(both.observations, RecordKind::kSession);
    CHECK(bs != nullptr);
    CHECK(get_str(*bs, "redis.connection_outcome", s) && s == "incomplete");
    CHECK(bs->visibility == xbits::db::Visibility::kCaptureLoss);
    CHECK(is_reason(*bs, "redis.error_phase", "R_CAPTURE_LOSS"));
    CHECK(std::find(bs->record_reason_codes.begin(),
                    bs->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          bs->record_reason_codes.end());

    Harness early;
    early.feed(Direction::kClientToServer,
               tls_record(0x16, tls_handshake(1, minimal_client_hello_body()), 0x01));
    early.feed(Direction::kClientToServer,
               tls_record(0x14, std::string(1, '\x01'), 0x03));
    early.feed(Direction::kServerToClient,
               tls_record(0x16, tls_handshake(2, minimal_server_hello_body()), 0x03));
    early.finish();
    const auto* es = find_obs(early.observations, RecordKind::kSession);
    CHECK(es != nullptr);
    CHECK(get_str(*es, "redis.connection_outcome", s) && s == "incomplete");
    CHECK(!is_reason(*es, "redis.tls_detected", "R_ENCRYPTED_CONTENT"));
    CHECK(is_reason(*es, "redis.tls_detected", "R_REASSEMBLY_INCOMPLETE"));
    CHECK(std::find(es->record_reason_codes.begin(),
                    es->record_reason_codes.end(),
                    xbits::db::ReasonCode::kMalformedRecord) !=
          es->record_reason_codes.end());
    // Invalid UTF-8 in ACL username: field fails closed, never present.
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
                      command({"HELLO", "3", "AUTH", "bad" + suffix,
                               "secret"}));
        bad_utf8.feed(Direction::kServerToClient, simple("OK"));
        bad_utf8.finish();
        const auto* bu =
            find_obs(bad_utf8.observations, RecordKind::kSession);
        CHECK(bu != nullptr);
        CHECK(is_reason(*bu, "redis.username", "R_MALFORMED_RECORD"));
        CHECK(get_str(*bu, "redis.connection_outcome", s) &&
              s == "incomplete");
        CHECK(all_observation_text_valid(bad_utf8.observations));
        for (const auto& o : bad_utf8.observations) {
            CHECK(xbits::db::ValidateObservation(o).empty());
        }
    }

}
} // namespace

int main() {
    const std::vector<std::pair<std::string, std::function<void()>>> tests = {
        {"golden_vectors", test_redis_golden_vectors},
        {"cleartext_pipeline_resp2", test_redis_cleartext_pipeline_resp2},
        {"resp3_hello_auth_and_reply_types",
         test_redis_resp3_hello_auth_and_reply_types},
        {"auth_failure_and_no_auth", test_redis_auth_failure_and_no_auth},
        {"binary_key_and_evalsha", test_redis_binary_key_and_evalsha},
        {"truncation_malformed_tls_enums",
         test_redis_truncation_malformed_tls_enums},
        {"error_hash_multi_and_empty", test_redis_error_hash_multi_and_empty},
        {"fragmentation", test_redis_fragmentation},
        {"capture_loss_b7", test_redis_capture_loss_b7},
        {"fault_preservation_and_multi_error",
         test_redis_fault_preservation_and_multi_error},
        {"registry_and_external_faults",
         test_redis_registry_and_external_faults},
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
    std::cout << "Redis decoder tests: " << (tests.size() - failures) << "/"
              << tests.size() << " passed\n";
    return failures == 0 ? 0 : 1;
}
