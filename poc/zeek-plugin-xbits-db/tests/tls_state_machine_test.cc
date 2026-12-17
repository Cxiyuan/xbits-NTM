#include <array>
#include <cstdint>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "common/observation.h"
#include "common/tls_state_machine.h"

namespace {

using namespace xbits::db;

int failures = 0;

void Expect(bool condition, std::string_view message) {
    if (!condition) {
        ++failures;
        std::cerr << "FAIL: " << message << "\n";
    }
}

void AppendBe16(std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>(value >> 8));
    out.push_back(static_cast<std::uint8_t>(value & 0xff));
}

void AppendBe24(std::vector<std::uint8_t>& out, std::uint32_t value) {
    out.push_back(static_cast<std::uint8_t>((value >> 16) & 0xff));
    out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xff));
    out.push_back(static_cast<std::uint8_t>(value & 0xff));
}

std::vector<std::uint8_t> RandomBytes(std::size_t size,
                                      std::uint8_t seed = 0x41) {
    std::vector<std::uint8_t> out(size);
    for (std::size_t i = 0; i < size; ++i) {
        out[i] = static_cast<std::uint8_t>(seed + (i * 17u));
    }
    return out;
}

std::vector<std::uint8_t> Record(std::uint8_t type,
                                 std::uint16_t version,
                                 const std::vector<std::uint8_t>& payload) {
    std::vector<std::uint8_t> out;
    out.reserve(5 + payload.size());
    out.push_back(type);
    AppendBe16(out, version);
    AppendBe16(out, static_cast<std::uint16_t>(payload.size()));
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

std::vector<std::uint8_t> Handshake(std::uint8_t type,
                                    const std::vector<std::uint8_t>& body) {
    std::vector<std::uint8_t> out;
    out.reserve(4 + body.size());
    out.push_back(type);
    AppendBe24(out, static_cast<std::uint32_t>(body.size()));
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

std::vector<std::uint8_t> Extension(std::uint16_t type,
                                    const std::vector<std::uint8_t>& data) {
    std::vector<std::uint8_t> out;
    AppendBe16(out, type);
    AppendBe16(out, static_cast<std::uint16_t>(data.size()));
    out.insert(out.end(), data.begin(), data.end());
    return out;
}

std::vector<std::uint8_t> ClientHelloBody(
    std::uint16_t legacy_version,
    const std::vector<std::uint16_t>& ciphers,
    const std::vector<std::uint16_t>& supported_versions = {}) {
    std::vector<std::uint8_t> body;
    AppendBe16(body, legacy_version);
    const auto random = RandomBytes(32, 0x11);
    body.insert(body.end(), random.begin(), random.end());
    body.push_back(0); // session_id
    AppendBe16(body, static_cast<std::uint16_t>(ciphers.size() * 2));
    for (const auto suite : ciphers) {
        AppendBe16(body, suite);
    }
    body.push_back(1);
    body.push_back(0); // null compression
    if (!supported_versions.empty()) {
        std::vector<std::uint8_t> value;
        value.push_back(
            static_cast<std::uint8_t>(supported_versions.size() * 2));
        for (const auto version : supported_versions) {
            AppendBe16(value, version);
        }
        std::vector<std::uint8_t> extensions;
        const auto ext = Extension(0x002b, value);
        extensions.insert(extensions.end(), ext.begin(), ext.end());
        AppendBe16(body, static_cast<std::uint16_t>(extensions.size()));
        body.insert(body.end(), extensions.begin(), extensions.end());
    }
    return body;
}

std::vector<std::uint8_t> ServerHelloBody(
    std::uint16_t legacy_version,
    std::uint16_t cipher,
    std::optional<std::uint16_t> supported_version = std::nullopt,
    bool hello_retry = false) {
    std::vector<std::uint8_t> body;
    AppendBe16(body, legacy_version);
    if (hello_retry) {
        static constexpr std::array<std::uint8_t, 32> kHrrRandom{{
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
            0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
            0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
            0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
        }};
        body.insert(body.end(), kHrrRandom.begin(), kHrrRandom.end());
    } else {
        const auto random = RandomBytes(32, 0x71);
        body.insert(body.end(), random.begin(), random.end());
    }
    body.push_back(0); // session_id
    AppendBe16(body, cipher);
    body.push_back(0); // null compression
    if (supported_version.has_value()) {
        std::vector<std::uint8_t> value;
        AppendBe16(value, *supported_version);
        const auto ext = Extension(0x002b, value);
        AppendBe16(body, static_cast<std::uint16_t>(ext.size()));
        body.insert(body.end(), ext.begin(), ext.end());
    }
    return body;
}

std::vector<std::uint8_t> ClientHelloRecord(
    std::uint16_t record_version,
    std::uint16_t legacy_version,
    const std::vector<std::uint16_t>& ciphers,
    const std::vector<std::uint16_t>& supported_versions = {}) {
    return Record(0x16, record_version,
                  Handshake(
                      1, ClientHelloBody(legacy_version, ciphers,
                                         supported_versions)));
}

std::vector<std::uint8_t> ServerHelloRecord(
    std::uint16_t record_version,
    std::uint16_t legacy_version,
    std::uint16_t cipher,
    std::optional<std::uint16_t> supported_version = std::nullopt,
    bool hello_retry = false) {
    return Record(0x16, record_version,
                  Handshake(
                      2, ServerHelloBody(legacy_version, cipher,
                                         supported_version, hello_retry)));
}

std::vector<std::uint8_t> Ccs() {
    return Record(0x14, 0x0303, {0x01});
}

std::vector<std::uint8_t> Outer(std::uint8_t type, std::size_t length,
                                std::uint8_t seed = 0x51) {
    return Record(type, 0x0303, RandomBytes(length, seed));
}

void FeedChunked(TlsStateMachine& tls,
                 Direction direction,
                 const std::vector<std::uint8_t>& bytes,
                 std::size_t chunk_size = 7) {
    for (std::size_t offset = 0; offset < bytes.size(); offset += chunk_size) {
        const std::size_t end = std::min(bytes.size(), offset + chunk_size);
        tls.Feed(direction, std::span<const std::uint8_t>(bytes).subspan(
                                offset, end - offset),
                 100 + offset);
    }
}

void CompleteTls12(TlsStateMachine& tls,
                   std::uint16_t cipher,
                   std::uint16_t first_record_version = 0x0303) {
    FeedChunked(tls, Direction::kClientToServer,
                ClientHelloRecord(first_record_version, 0x0303,
                                  {cipher, 0xc030, 0xc02f}));
    FeedChunked(tls, Direction::kServerToClient,
                ServerHelloRecord(0x0303, 0x0303, cipher));
    FeedChunked(tls, Direction::kClientToServer, Ccs());
    FeedChunked(tls, Direction::kClientToServer, Outer(0x16, 40, 0x21));
    FeedChunked(tls, Direction::kServerToClient, Ccs());
    FeedChunked(tls, Direction::kServerToClient, Outer(0x16, 40, 0x31));
    FeedChunked(tls, Direction::kClientToServer, Outer(0x17, 98, 0x41));
}

void CompleteTls13(TlsStateMachine& tls, std::uint16_t cipher) {
    FeedChunked(tls, Direction::kClientToServer,
                ClientHelloRecord(0x0301, 0x0303,
                                  {0x1301, 0x1302, 0x1303, 0x1304, 0x1305},
                                  {0x0304, 0x0303}));
    FeedChunked(tls, Direction::kServerToClient,
                ServerHelloRecord(0x0303, 0x0303, cipher, 0x0304));
    FeedChunked(tls, Direction::kServerToClient, Ccs());
    std::size_t finished = 53;
    if (cipher == 0x1302) {
        finished = 69;
    } else if (cipher == 0x1305) {
        finished = 45;
    }
    FeedChunked(tls, Direction::kServerToClient, Outer(0x17, 23, 0x10));
    FeedChunked(tls, Direction::kServerToClient,
                Outer(0x17, finished, 0x20));
    FeedChunked(tls, Direction::kClientToServer, Ccs());
    FeedChunked(tls, Direction::kClientToServer,
                Outer(0x17, finished, 0x30));
    FeedChunked(tls, Direction::kServerToClient, Outer(0x17, 60, 0x40));
}

void TestTls12Positive() {
    TlsStateMachine tls;
    CompleteTls12(tls, 0xc030, 0x0303);
    const auto snapshot = tls.Snapshot();
    Expect(snapshot.looks_like_tls, "TLS 1.2 not detected");
    Expect(snapshot.encrypted, "TLS 1.2 C030 not encrypted");
    Expect(snapshot.tls_negotiated, "TLS 1.2 not negotiated");
    Expect(snapshot.ever_encrypted, "TLS 1.2 ever_encrypted false");
    Expect(!snapshot.renegotiating, "TLS 1.2 marked renegotiating");
    Expect(!snapshot.tls13, "TLS 1.2 marked TLS 1.3");
    Expect(snapshot.negotiated_version == 0x0303,
           "TLS 1.2 version mismatch");
    Expect(snapshot.cipher_suite == 0xc030, "TLS 1.2 cipher mismatch");
    Expect(snapshot.generation == 1, "TLS 1.2 generation mismatch");
    Expect(!snapshot.faulted(), "valid TLS 1.2 has fault");
    tls.Finish(999);
    Expect(!tls.Snapshot().faulted(), "valid TLS 1.2 failed at Finish");

    // RFC 8446/OpenSSL initial ClientHello compatibility record version.
    TlsStateMachine compat;
    CompleteTls12(compat, 0xc030, 0x0301);
    Expect(compat.Snapshot().encrypted,
           "initial CH record version 0x0301 rejected");

    // Bidirectional CCS + Finished are required, but only one direction needs
    // to emit a post-Finished protected record to establish encryption.
    TlsStateMachine one_sided;
    FeedChunked(one_sided, Direction::kClientToServer,
                ClientHelloRecord(0x0303, 0x0303, {0xc030}));
    FeedChunked(one_sided, Direction::kServerToClient,
                ServerHelloRecord(0x0303, 0x0303, 0xc030));
    FeedChunked(one_sided, Direction::kClientToServer, Ccs());
    FeedChunked(one_sided, Direction::kClientToServer, Outer(0x16, 40, 0x21));
    FeedChunked(one_sided, Direction::kServerToClient, Ccs());
    FeedChunked(one_sided, Direction::kServerToClient, Outer(0x16, 40, 0x31));
    const auto before_protected = one_sided.Snapshot();
    Expect(!before_protected.encrypted && !before_protected.faulted(),
           "handshake without protected record already claimed encryption");
    FeedChunked(one_sided, Direction::kServerToClient, Outer(0x17, 98, 0x42));
    const auto after_protected = one_sided.Snapshot();
    Expect(after_protected.encrypted && after_protected.tls_negotiated &&
               !after_protected.faulted(),
           "one-sided post-Finished protected record did not establish encryption");
}

void TestClientCcsBeforeServerHello() {
    // A client CCS before a TLS 1.2 ServerHello is invalid and must never
    // promote the handshake to encrypted/negotiated.
    TlsStateMachine tls12;
    FeedChunked(tls12, Direction::kClientToServer,
                ClientHelloRecord(0x0303, 0x0303, {0xc030, 0xc02f}));
    FeedChunked(tls12, Direction::kClientToServer, Ccs());
    FeedChunked(tls12, Direction::kServerToClient,
                ServerHelloRecord(0x0303, 0x0303, 0xc030));
    FeedChunked(tls12, Direction::kClientToServer, Outer(0x16, 40, 0x21));
    FeedChunked(tls12, Direction::kServerToClient, Ccs());
    FeedChunked(tls12, Direction::kServerToClient, Outer(0x16, 40, 0x31));
    FeedChunked(tls12, Direction::kClientToServer, Outer(0x17, 98, 0x41));
    const auto invalid_tls12 = tls12.Snapshot();
    Expect(!invalid_tls12.encrypted,
           "early client CCS with TLS 1.2 ServerHello presented encrypted");
    Expect(!invalid_tls12.tls_negotiated,
           "early client CCS with TLS 1.2 ServerHello presented negotiated");
    Expect(!invalid_tls12.ever_encrypted,
           "early client CCS with TLS 1.2 ServerHello set ever_encrypted");
    Expect(invalid_tls12.negotiated_version == 0 &&
               invalid_tls12.cipher_suite == 0,
           "rejected TLS 1.2 early-CCS ServerHello leaked negotiation state");
    Expect(invalid_tls12.primary_fault == TlsFault::kMalformed,
           "early client CCS with TLS 1.2 ServerHello must be malformed");
    tls12.Finish(1200);
    const auto invalid_tls12_finished = tls12.Snapshot();
    Expect(invalid_tls12_finished.faults ==
               std::vector<TlsFault>{TlsFault::kReassemblyIncomplete,
                                     TlsFault::kMalformed},
           "malformed early CCS at Finish lost ranked reassembly+malformed faults");
    Expect(invalid_tls12_finished.primary_fault ==
               TlsFault::kReassemblyIncomplete,
           "malformed early CCS at Finish did not use the highest-ranked primary fault");

    // The same client CCS order is legal for TLS 1.3 middlebox
    // compatibility when the final ServerHello selects TLS 1.3.
    TlsStateMachine tls13;
    FeedChunked(tls13, Direction::kClientToServer,
                ClientHelloRecord(0x0301, 0x0303, {0x1301}, {0x0304}));
    FeedChunked(tls13, Direction::kClientToServer, Ccs());
    FeedChunked(tls13, Direction::kServerToClient,
                ServerHelloRecord(0x0303, 0x0303, 0x1301, 0x0304));
    FeedChunked(tls13, Direction::kServerToClient, Ccs());
    FeedChunked(tls13, Direction::kServerToClient, Outer(0x17, 53, 0x10));
    FeedChunked(tls13, Direction::kClientToServer, Outer(0x17, 53, 0x20));
    FeedChunked(tls13, Direction::kServerToClient, Outer(0x17, 60, 0x30));
    const auto valid_tls13 = tls13.Snapshot();
    Expect(valid_tls13.encrypted && valid_tls13.tls_negotiated &&
               valid_tls13.tls13,
           "TLS 1.3 compatibility client CCS before ServerHello was rejected");
    Expect(!valid_tls13.faulted(),
           "valid TLS 1.3 compatibility client CCS produced a fault");

    // A renegotiation generation resets the per-generation CCS tracking.  An
    // early client CCS in the new TLS 1.2 generation is still malformed.
    TlsStateMachine renegotiation;
    CompleteTls12(renegotiation, 0xc030);
    FeedChunked(renegotiation, Direction::kClientToServer,
                ClientHelloRecord(0x0303, 0x0303, {0xc030}));
    FeedChunked(renegotiation, Direction::kClientToServer, Ccs());
    FeedChunked(renegotiation, Direction::kServerToClient,
                ServerHelloRecord(0x0303, 0x0303, 0xc030));
    const auto bad_renegotiation = renegotiation.Snapshot();
    Expect(!bad_renegotiation.encrypted &&
               !bad_renegotiation.tls_negotiated,
           "early client CCS in TLS 1.2 renegotiation promoted encryption");
    Expect(bad_renegotiation.primary_fault == TlsFault::kMalformed,
           "early client CCS in TLS 1.2 renegotiation must be malformed");
    Expect(bad_renegotiation.generation == 2,
           "early client CCS renegotiation generation mismatch");
}

void TestTls12Renegotiation() {
    TlsStateMachine complete;
    CompleteTls12(complete, 0xc030);
    FeedChunked(complete, Direction::kClientToServer,
                ClientHelloRecord(0x0303, 0x0303, {0xc030, 0xc02f}));
    auto mid = complete.Snapshot();
    Expect(mid.generation == 2, "renegotiation generation not incremented");
    Expect(mid.renegotiating, "renegotiation flag not set");
    Expect(!mid.encrypted, "old generation kept encrypted during renegotiation");
    Expect(!mid.tls_negotiated,
           "old generation satisfied TLS negotiation during renegotiation");
    FeedChunked(complete, Direction::kServerToClient,
                ServerHelloRecord(0x0303, 0x0303, 0xc02f));
    FeedChunked(complete, Direction::kClientToServer, Ccs());
    FeedChunked(complete, Direction::kClientToServer, Outer(0x16, 40, 0x12));
    FeedChunked(complete, Direction::kServerToClient, Ccs());
    FeedChunked(complete, Direction::kServerToClient, Outer(0x16, 40, 0x13));
    FeedChunked(complete, Direction::kClientToServer, Outer(0x17, 42, 0x14));
    const auto restored = complete.Snapshot();
    Expect(restored.encrypted, "renegotiation did not restore encryption");
    Expect(restored.tls_negotiated, "renegotiation did not restore negotiation");
    Expect(!restored.renegotiating, "renegotiation flag stayed set");
    Expect(restored.cipher_suite == 0xc02f,
           "renegotiated cipher mismatch");
    Expect(restored.generation == 2, "renegotiated generation mismatch");
    Expect(!restored.faulted(), "complete renegotiation faulted");

    // A fragmented TLS 1.2 renegotiation ClientHello is valid when reassembled
    // from multiple plaintext handshake records.
    TlsStateMachine fragmented;
    CompleteTls12(fragmented, 0xc030);
    const auto renegotiation_hello = Handshake(
        1, ClientHelloBody(0x0303, {0xc030, 0xc02f}));
    constexpr std::size_t kHelloSplit = 12;
    FeedChunked(fragmented, Direction::kClientToServer,
                Record(0x16, 0x0303,
                       std::vector<std::uint8_t>(
                           renegotiation_hello.begin(),
                           renegotiation_hello.begin() + kHelloSplit)));
    auto fragmented_mid = fragmented.Snapshot();
    Expect(fragmented_mid.generation == 2,
           "fragmented renegotiation generation not incremented");
    Expect(fragmented_mid.renegotiating,
           "fragmented renegotiation not marked in progress");
    Expect(!fragmented_mid.encrypted,
           "partial renegotiation ClientHello kept encrypted");
    FeedChunked(fragmented, Direction::kClientToServer,
                Record(0x16, 0x0303,
                       std::vector<std::uint8_t>(
                           renegotiation_hello.begin() + kHelloSplit,
                           renegotiation_hello.end())));
    FeedChunked(fragmented, Direction::kServerToClient,
                ServerHelloRecord(0x0303, 0x0303, 0xc02f));
    FeedChunked(fragmented, Direction::kClientToServer, Ccs());
    FeedChunked(fragmented, Direction::kClientToServer,
                Outer(0x16, 40, 0x15));
    FeedChunked(fragmented, Direction::kServerToClient, Ccs());
    FeedChunked(fragmented, Direction::kServerToClient,
                Outer(0x16, 40, 0x16));
    FeedChunked(fragmented, Direction::kClientToServer,
                Outer(0x17, 44, 0x17));
    const auto fragmented_done = fragmented.Snapshot();
    Expect(fragmented_done.encrypted,
           "fragmented renegotiation did not restore encryption");
    Expect(fragmented_done.generation == 2,
           "fragmented renegotiation generation mismatch");
    Expect(!fragmented_done.renegotiating,
           "fragmented renegotiation stayed in progress");
    Expect(!fragmented_done.faulted(),
           "complete fragmented renegotiation faulted");

    TlsStateMachine fragmented_tail;
    CompleteTls12(fragmented_tail, 0xc030);
    FeedChunked(fragmented_tail, Direction::kClientToServer,
                Record(0x16, 0x0303,
                       std::vector<std::uint8_t>(
                           renegotiation_hello.begin(),
                           renegotiation_hello.begin() + kHelloSplit)));
    fragmented_tail.Finish(450);
    const auto fragmented_tail_snapshot = fragmented_tail.Snapshot();
    Expect(!fragmented_tail_snapshot.encrypted,
           "partial renegotiation ClientHello presented encrypted");
    Expect(fragmented_tail_snapshot.primary_fault ==
               TlsFault::kReassemblyIncomplete,
           "partial renegotiation ClientHello fault mismatch");

    // Missing second ServerHello: old CCS/Finished/AppData cannot satisfy the
    // new generation and must not present encrypted.
    TlsStateMachine half;
    CompleteTls12(half, 0xc030);
    FeedChunked(half, Direction::kClientToServer,
                ClientHelloRecord(0x0303, 0x0303, {0xc030}));
    FeedChunked(half, Direction::kClientToServer, Ccs());
    FeedChunked(half, Direction::kClientToServer, Outer(0x16, 40, 0x77));
    half.Finish(500);
    const auto half_snapshot = half.Snapshot();
    Expect(!half_snapshot.encrypted,
           "half renegotiation presented encrypted");
    Expect(!half_snapshot.tls_negotiated,
           "half renegotiation presented negotiated");
    Expect(half_snapshot.renegotiating,
           "half renegotiation lost renegotiating state");
    Expect(half_snapshot.primary_fault == TlsFault::kReassemblyIncomplete,
           "half renegotiation must be reassembly incomplete");

    TlsStateMachine ch_only;
    CompleteTls12(ch_only, 0xc030);
    FeedChunked(ch_only, Direction::kClientToServer,
                ClientHelloRecord(0x0303, 0x0303, {0xc030}));
    ch_only.Finish(600);
    Expect(!ch_only.Snapshot().encrypted,
           "CH-only renegotiation presented encrypted");
    Expect(ch_only.Snapshot().primary_fault ==
               TlsFault::kReassemblyIncomplete,
           "CH-only renegotiation fault mismatch");

    // TLS 1.3 explicitly forbids renegotiation.
    TlsStateMachine tls13;
    CompleteTls13(tls13, 0x1301);
    FeedChunked(tls13, Direction::kClientToServer,
                ClientHelloRecord(0x0303, 0x0303, {0x1301}, {0x0304}));
    const auto reneg13 = tls13.Snapshot();
    Expect(!reneg13.encrypted, "TLS 1.3 renegotiation presented encrypted");
    Expect(reneg13.primary_fault == TlsFault::kMalformed,
           "TLS 1.3 renegotiation must fail malformed");
}

void TestTls13WireShapes() {
    for (const std::uint16_t cipher : {std::uint16_t{0x1301},
                                       std::uint16_t{0x1302},
                                       std::uint16_t{0x1303},
                                       std::uint16_t{0x1304},
                                       std::uint16_t{0x1305}}) {
        TlsStateMachine tls;
        CompleteTls13(tls, cipher);
        const auto snapshot = tls.Snapshot();
        Expect(snapshot.encrypted, "TLS 1.3 wire shape not encrypted");
        Expect(snapshot.tls_negotiated, "TLS 1.3 not negotiated");
        Expect(snapshot.tls13, "TLS 1.3 flag false");
        Expect(snapshot.negotiated_version == 0x0304,
               "TLS 1.3 version mismatch");
        Expect(snapshot.cipher_suite == cipher, "TLS 1.3 cipher mismatch");
        Expect(!snapshot.hello_retry_seen, "spurious HRR");
        Expect(!snapshot.faulted(), "valid TLS 1.3 has fault");
        tls.Finish(700);
        Expect(!tls.Snapshot().faulted(), "TLS 1.3 failed at Finish");
    }

    // Non-decrypting TLS 1.3 observation validates the exact suite-bound
    // outer 0x17 Finished shape, not the Finished MAC.  Once one direction
    // shows that exact shape, a later normal-length protected record must
    // not erase the evidence before the opposite direction finishes.
    {
        TlsStateMachine retained;
        FeedChunked(retained, Direction::kClientToServer,
                    ClientHelloRecord(0x0301, 0x0303, {0x1301},
                                      {0x0304}));
        FeedChunked(retained, Direction::kServerToClient,
                    ServerHelloRecord(0x0303, 0x0303, 0x1301, 0x0304));
        FeedChunked(retained, Direction::kServerToClient, Ccs());
        FeedChunked(retained, Direction::kServerToClient,
                    Outer(0x17, 53, 0x71));
        FeedChunked(retained, Direction::kServerToClient,
                    Outer(0x17, 60, 0x72));
        FeedChunked(retained, Direction::kClientToServer, Ccs());
        FeedChunked(retained, Direction::kClientToServer,
                    Outer(0x17, 53, 0x73));
        FeedChunked(retained, Direction::kServerToClient,
                    Outer(0x17, 60, 0x74));
        retained.Finish(710);
        const auto result = retained.Snapshot();
        Expect(result.encrypted,
               "later TLS 1.3 protected record erased Finished shape evidence");
        Expect(!result.faulted(),
               "valid TLS 1.3 trailing protected records faulted");
    }
    {
        TlsStateMachine one_short;
        FeedChunked(one_short, Direction::kClientToServer,
                    ClientHelloRecord(0x0301, 0x0303, {0x1301},
                                      {0x0304}));
        FeedChunked(one_short, Direction::kServerToClient,
                    ServerHelloRecord(0x0303, 0x0303, 0x1301, 0x0304));
        FeedChunked(one_short, Direction::kServerToClient, Ccs());
        FeedChunked(one_short, Direction::kServerToClient,
                    Outer(0x17, 16, 0x75));
        FeedChunked(one_short, Direction::kServerToClient,
                    Outer(0x17, 60, 0x76));
        FeedChunked(one_short, Direction::kClientToServer, Ccs());
        FeedChunked(one_short, Direction::kClientToServer,
                    Outer(0x17, 53, 0x77));
        FeedChunked(one_short, Direction::kServerToClient,
                    Outer(0x17, 60, 0x78));
        one_short.Finish(720);
        const auto result = one_short.Snapshot();
        Expect(!result.encrypted,
               "TLS 1.3 with no exact Finished in one direction encrypted");
        Expect(result.primary_fault == TlsFault::kReassemblyIncomplete,
               "TLS 1.3 missing one exact Finished shape fault mismatch");
    }

    // Real PostgreSQL capture shape: CH1 -> HelloRetryRequest -> server CCS
    // -> client CCS -> CH2 -> SH2 -> server CCS -> encrypted flights -> appdata.
    TlsStateMachine hrr;
    const std::vector<std::uint16_t> ciphers{0x1302, 0x1303, 0x1301};
    const std::vector<std::uint16_t> versions{0x0304, 0x0303};
    FeedChunked(hrr, Direction::kClientToServer,
                ClientHelloRecord(0x0301, 0x0303, ciphers, versions));
    FeedChunked(hrr, Direction::kServerToClient,
                ServerHelloRecord(0x0303, 0x0303, 0x1302, 0x0304, true));
    FeedChunked(hrr, Direction::kServerToClient, Ccs());
    FeedChunked(hrr, Direction::kClientToServer, Ccs());
    FeedChunked(hrr, Direction::kClientToServer,
                ClientHelloRecord(0x0303, 0x0303, ciphers, versions));
    FeedChunked(hrr, Direction::kServerToClient,
                ServerHelloRecord(0x0303, 0x0303, 0x1302, 0x0304));
    for (const std::size_t length : {23u, 839u, 281u, 69u}) {
        FeedChunked(hrr, Direction::kServerToClient,
                    Outer(0x17, length, 0x61));
    }
    FeedChunked(hrr, Direction::kClientToServer, Outer(0x17, 69, 0x62));
    FeedChunked(hrr, Direction::kServerToClient, Outer(0x17, 60, 0x63));
    const auto snapshot = hrr.Snapshot();
    Expect(snapshot.encrypted, "TLS 1.3 HRR flow not encrypted");
    Expect(snapshot.hello_retry_seen, "TLS 1.3 HRR not recorded");
    Expect(snapshot.cipher_suite == 0x1302, "TLS 1.3 HRR cipher mismatch");
    Expect(snapshot.generation == 1,
           "HRR incorrectly incremented handshake generation");
    Expect(!snapshot.faulted(), "valid TLS 1.3 HRR faulted");

    // The post-HRR ClientHello may span multiple TLS handshake records.  The
    // continuation record starts with body bytes rather than handshake type 1.
    {
        TlsStateMachine fragmented_hrr;
        FeedChunked(fragmented_hrr, Direction::kClientToServer,
                    ClientHelloRecord(0x0301, 0x0303, ciphers, versions));
        FeedChunked(fragmented_hrr, Direction::kServerToClient,
                    ServerHelloRecord(0x0303, 0x0303, 0x1302, 0x0304, true));
        FeedChunked(fragmented_hrr, Direction::kServerToClient, Ccs());
        FeedChunked(fragmented_hrr, Direction::kClientToServer, Ccs());
        const auto second_hello = Handshake(
            1, ClientHelloBody(0x0303, ciphers, versions));
        constexpr std::size_t kSplit = 12;
        const std::vector<std::uint8_t> first(
            second_hello.begin(), second_hello.begin() + kSplit);
        const std::vector<std::uint8_t> second(
            second_hello.begin() + kSplit, second_hello.end());
        FeedChunked(fragmented_hrr, Direction::kClientToServer,
                    Record(0x16, 0x0303, first));
        FeedChunked(fragmented_hrr, Direction::kClientToServer,
                    Record(0x16, 0x0303, second));
        FeedChunked(fragmented_hrr, Direction::kServerToClient,
                    ServerHelloRecord(0x0303, 0x0303, 0x1302, 0x0304));
        FeedChunked(fragmented_hrr, Direction::kServerToClient,
                    Outer(0x17, 69, 0x64));
        FeedChunked(fragmented_hrr, Direction::kClientToServer,
                    Outer(0x17, 69, 0x65));
        FeedChunked(fragmented_hrr, Direction::kServerToClient,
                    Outer(0x17, 60, 0x66));
        const auto fragmented_snapshot = fragmented_hrr.Snapshot();
        Expect(fragmented_snapshot.encrypted,
               "fragmented HRR ClientHello did not establish encryption");
        Expect(!fragmented_snapshot.faulted(),
               "fragmented HRR ClientHello faulted");
    }

    // A fresh post-HRR client handshake record must still start with a
    // ClientHello, not an arbitrary handshake type.
    {
        TlsStateMachine bad_hrr;
        FeedChunked(bad_hrr, Direction::kClientToServer,
                    ClientHelloRecord(0x0301, 0x0303, ciphers, versions));
        FeedChunked(bad_hrr, Direction::kServerToClient,
                    ServerHelloRecord(0x0303, 0x0303, 0x1302, 0x0304, true));
        FeedChunked(bad_hrr, Direction::kClientToServer,
                    ServerHelloRecord(0x0303, 0x0303, 0x1302, 0x0304));
        Expect(bad_hrr.Snapshot().primary_fault == TlsFault::kMalformed,
               "non-ClientHello post-HRR client record accepted");
    }

    // Opaque TLS 1.3 records shorter than the suite-bound Finished length are
    // never accepted as Finished.
    for (const std::uint16_t cipher : {std::uint16_t{0x1301},
                                       std::uint16_t{0x1302},
                                       std::uint16_t{0x1305}}) {
        TlsStateMachine short_records;
        FeedChunked(short_records, Direction::kClientToServer,
                    ClientHelloRecord(0x0301, 0x0303, {cipher},
                                      {0x0304}));
        FeedChunked(short_records, Direction::kServerToClient,
                    ServerHelloRecord(0x0303, 0x0303, cipher, 0x0304));
        FeedChunked(short_records, Direction::kServerToClient, Ccs());
        FeedChunked(short_records, Direction::kServerToClient,
                    Outer(0x17, 16, 0x31));
        FeedChunked(short_records, Direction::kClientToServer, Ccs());
        FeedChunked(short_records, Direction::kClientToServer,
                    Outer(0x17, 32, 0x32));
        short_records.Finish(800);
        const auto result = short_records.Snapshot();
        Expect(!result.encrypted,
               "short TLS 1.3 opaque records presented encrypted");
        Expect(result.primary_fault == TlsFault::kReassemblyIncomplete,
               "short TLS 1.3 records fault mismatch");
    }

    // CCM_8 uses an 8-byte authentication tag: its suite-bound Finished
    // ciphertext is 4 + 32 + 1 + 8 = 45 bytes, never the 53-byte CCM/GCM shape.
    {
        TlsStateMachine ccm8;
        FeedChunked(ccm8, Direction::kClientToServer,
                    ClientHelloRecord(0x0301, 0x0303, {0x1305},
                                      {0x0304}));
        FeedChunked(ccm8, Direction::kServerToClient,
                    ServerHelloRecord(0x0303, 0x0303, 0x1305, 0x0304));
        FeedChunked(ccm8, Direction::kServerToClient, Ccs());
        FeedChunked(ccm8, Direction::kServerToClient,
                    Outer(0x17, 53, 0x33));
        FeedChunked(ccm8, Direction::kClientToServer, Ccs());
        FeedChunked(ccm8, Direction::kClientToServer,
                    Outer(0x17, 45, 0x34));
        ccm8.Finish(820);
        Expect(!ccm8.Snapshot().encrypted,
               "TLS 1.3 CCM_8 accepted 53-byte Finished");
        Expect(ccm8.Snapshot().primary_fault ==
                   TlsFault::kReassemblyIncomplete,
               "TLS 1.3 CCM_8 wrong Finished length fault mismatch");
    }
}

TlsStateMachine Tls12FinishedFixture(std::uint16_t cipher,
                                     std::size_t client_length,
                                     std::size_t server_length) {
    TlsStateMachine tls;
    FeedChunked(tls, Direction::kClientToServer,
                ClientHelloRecord(0x0303, 0x0303, {cipher}));
    FeedChunked(tls, Direction::kServerToClient,
                ServerHelloRecord(0x0303, 0x0303, cipher));
    FeedChunked(tls, Direction::kClientToServer, Ccs());
    FeedChunked(tls, Direction::kClientToServer,
                Outer(0x16, client_length, 0x41));
    FeedChunked(tls, Direction::kServerToClient, Ccs());
    FeedChunked(tls, Direction::kServerToClient,
                Outer(0x16, server_length, 0x42));
    return tls;
}

void TestTls12CipherSuiteFinishedBounds() {
    struct SuiteCase {
        std::uint16_t suite;
        std::vector<std::size_t> valid_lengths;
        std::vector<std::size_t> invalid_lengths;
    };
    const std::vector<SuiteCase> cases{
        {0xcca8, {32}, {40}},
        {0x002f, {64, 304}, {48, 320, 336}},
        {0xc013, {64, 304}, {48, 320, 336}},
        {0x006b, {80, 320}, {64, 336}},
        {0xc028, {96, 336}, {80, 352}},
    };
    for (const SuiteCase& test : cases) {
        for (const std::size_t length : test.valid_lengths) {
            TlsStateMachine tls =
                Tls12FinishedFixture(test.suite, length, length);
            FeedChunked(tls, Direction::kClientToServer,
                        Outer(0x17, 98, 0x43));
            const auto snapshot = tls.Snapshot();
            Expect(snapshot.encrypted,
                   "suite-bound TLS 1.2 Finished length rejected");
            Expect(!snapshot.faulted(),
                   "valid TLS 1.2 Finished length faulted");
        }
        for (const std::size_t length : test.invalid_lengths) {
            TlsStateMachine tls =
                Tls12FinishedFixture(test.suite, length, length);
            tls.Finish(850);
            const auto snapshot = tls.Snapshot();
            Expect(!snapshot.encrypted,
                   "out-of-bounds TLS 1.2 Finished length accepted");
            Expect(snapshot.primary_fault == TlsFault::kReassemblyIncomplete,
                   "TLS 1.2 Finished length fault mismatch");
        }
    }
}

void TestTls12CertificateStatus() {
    TlsStateMachine tls;
    FeedChunked(tls, Direction::kClientToServer,
                ClientHelloRecord(0x0303, 0x0303, {0xc030}));
    FeedChunked(tls, Direction::kServerToClient,
                ServerHelloRecord(0x0303, 0x0303, 0xc030));
    FeedChunked(tls, Direction::kServerToClient,
                Record(0x16, 0x0303, Handshake(22, {0x01, 0x00})));
    FeedChunked(tls, Direction::kClientToServer, Ccs());
    FeedChunked(tls, Direction::kClientToServer, Outer(0x16, 40, 0x44));
    FeedChunked(tls, Direction::kServerToClient, Ccs());
    FeedChunked(tls, Direction::kServerToClient, Outer(0x16, 40, 0x45));
    FeedChunked(tls, Direction::kClientToServer, Outer(0x17, 98, 0x46));
    Expect(tls.Snapshot().encrypted,
           "TLS 1.2 CertificateStatus chain rejected");
    Expect(!tls.Snapshot().faulted(),
           "TLS 1.2 CertificateStatus chain faulted");

    TlsStateMachine plaintext_after_ccs;
    FeedChunked(plaintext_after_ccs, Direction::kClientToServer,
                ClientHelloRecord(0x0303, 0x0303, {0xc030}));
    FeedChunked(plaintext_after_ccs, Direction::kServerToClient,
                ServerHelloRecord(0x0303, 0x0303, 0xc030));
    FeedChunked(plaintext_after_ccs, Direction::kServerToClient, Ccs());
    FeedChunked(plaintext_after_ccs, Direction::kServerToClient,
                Record(0x16, 0x0303, Handshake(22, {0x01, 0x00})));
    Expect(plaintext_after_ccs.Snapshot().primary_fault ==
               TlsFault::kMalformed,
           "plaintext CertificateStatus after CCS accepted");
}

void TestDuplicateChangeCipherSpec() {
    TlsStateMachine tls;
    FeedChunked(tls, Direction::kClientToServer,
                ClientHelloRecord(0x0303, 0x0303, {0xc030}));
    FeedChunked(tls, Direction::kServerToClient,
                ServerHelloRecord(0x0303, 0x0303, 0xc030));
    FeedChunked(tls, Direction::kClientToServer, Ccs());
    FeedChunked(tls, Direction::kClientToServer, Ccs());
    const auto snapshot = tls.Snapshot();
    Expect(!snapshot.encrypted,
           "duplicate client CCS presented encrypted");
    Expect(snapshot.primary_fault == TlsFault::kMalformed,
           "duplicate client CCS fault mismatch");

    TlsStateMachine server;
    FeedChunked(server, Direction::kClientToServer,
                ClientHelloRecord(0x0303, 0x0303, {0xc030}));
    FeedChunked(server, Direction::kServerToClient,
                ServerHelloRecord(0x0303, 0x0303, 0xc030));
    FeedChunked(server, Direction::kServerToClient, Ccs());
    FeedChunked(server, Direction::kServerToClient, Ccs());
    Expect(server.Snapshot().primary_fault == TlsFault::kMalformed,
           "duplicate server CCS fault mismatch");
}

void TestRecordVersionsAndCipherBinding() {
    {
        TlsStateMachine tls;
        FeedChunked(tls, Direction::kClientToServer,
                    ClientHelloRecord(0x0304, 0x0303, {0xc030}));
        Expect(tls.Snapshot().primary_fault == TlsFault::kMalformed,
               "record version 0x0304 accepted");
    }
    {
        TlsStateMachine tls;
        FeedChunked(tls, Direction::kClientToServer,
                    ClientHelloRecord(0x0301, 0x0303, {0x1301}, {0x0304}));
        FeedChunked(tls, Direction::kServerToClient,
                    ServerHelloRecord(0x0304, 0x0303, 0x1301, 0x0304));
        Expect(tls.Snapshot().primary_fault == TlsFault::kMalformed,
               "TLS 1.3 record version 0x0304 accepted");
    }
    {
        TlsStateMachine tls;
        FeedChunked(tls, Direction::kClientToServer,
                    ClientHelloRecord(0x0301, 0x0303, {0x1301}, {0x0304}));
        FeedChunked(tls, Direction::kServerToClient,
                    ServerHelloRecord(0x0303, 0x0304, 0x1301, 0x0304));
        Expect(tls.Snapshot().primary_fault == TlsFault::kMalformed,
               "TLS 1.3 legacy_version 0x0304 accepted");
    }
    {
        TlsStateMachine tls;
        FeedChunked(tls, Direction::kClientToServer,
                    ClientHelloRecord(0x0301, 0x0301, {0xc030}));
        Expect(tls.Snapshot().primary_fault == TlsFault::kMalformed,
               "TLS 1.0 ClientHello accepted");
    }
    {
        TlsStateMachine tls;
        FeedChunked(tls, Direction::kClientToServer,
                    ClientHelloRecord(0x0303, 0x0303, {0xc030}));
        FeedChunked(tls, Direction::kServerToClient,
                    ServerHelloRecord(0x0303, 0x0301, 0xc030));
        Expect(tls.Snapshot().primary_fault == TlsFault::kMalformed,
               "TLS 1.0 ServerHello selecting C030 accepted");
    }
    for (const std::uint16_t version : {std::uint16_t{0x0300},
                                        std::uint16_t{0x0302},
                                        std::uint16_t{0x0305}}) {
        TlsStateMachine tls;
        FeedChunked(tls, Direction::kClientToServer,
                    ClientHelloRecord(version, 0x0303, {0xc030}));
        Expect(tls.Snapshot().primary_fault == TlsFault::kMalformed,
               "forbidden record version accepted");
    }
    {
        TlsStateMachine tls;
        FeedChunked(tls, Direction::kClientToServer,
                    ClientHelloRecord(0x0303, 0x0303, {0xc030}));
        FeedChunked(tls, Direction::kServerToClient,
                    ServerHelloRecord(0x0303, 0x0303, 0x1301));
        Expect(tls.Snapshot().primary_fault == TlsFault::kMalformed,
               "TLS 1.2 selected TLS 1.3 cipher");
    }
    {
        TlsStateMachine tls;
        FeedChunked(tls, Direction::kClientToServer,
                    ClientHelloRecord(0x0301, 0x0303, {0xc030, 0x1301},
                                      {0x0304, 0x0303}));
        FeedChunked(tls, Direction::kServerToClient,
                    ServerHelloRecord(0x0303, 0x0303, 0xc030, 0x0304));
        Expect(tls.Snapshot().primary_fault == TlsFault::kMalformed,
               "TLS 1.3 selected TLS 1.2 cipher");
    }
    {
        TlsStateMachine tls;
        FeedChunked(tls, Direction::kClientToServer,
                    ClientHelloRecord(0x0301, 0x0303, {0x1302},
                                      {0x0304}));
        FeedChunked(tls, Direction::kServerToClient,
                    ServerHelloRecord(0x0303, 0x0303, 0x1301, 0x0304));
        Expect(tls.Snapshot().primary_fault == TlsFault::kMalformed,
               "ServerHello selected cipher not offered by ClientHello");
    }
}

void TestFinishedEvidence() {
    {
        TlsStateMachine tls;
        FeedChunked(tls, Direction::kClientToServer,
                    ClientHelloRecord(0x0303, 0x0303, {0xc030}));
        FeedChunked(tls, Direction::kServerToClient,
                    ServerHelloRecord(0x0303, 0x0303, 0xc030));
        FeedChunked(tls, Direction::kClientToServer, Ccs());
        FeedChunked(tls, Direction::kClientToServer,
                    Record(0x16, 0x0303,
                           Handshake(20, RandomBytes(12, 0x01))));
        const auto snapshot = tls.Snapshot();
        Expect(!snapshot.encrypted,
               "plaintext Finished presented encrypted");
        Expect(snapshot.primary_fault == TlsFault::kMalformed,
               "plaintext Finished not rejected");
    }
    for (const std::size_t length : {16u, 32u, 36u, 39u}) {
        TlsStateMachine tls;
        FeedChunked(tls, Direction::kClientToServer,
                    ClientHelloRecord(0x0303, 0x0303, {0xc030}));
        FeedChunked(tls, Direction::kServerToClient,
                    ServerHelloRecord(0x0303, 0x0303, 0xc030));
        FeedChunked(tls, Direction::kClientToServer, Ccs());
        FeedChunked(tls, Direction::kClientToServer,
                    Outer(0x16, length, 0x22));
        tls.Finish(900);
        Expect(!tls.Snapshot().encrypted,
               "wrong-length TLS 1.2 Finished presented encrypted");
        Expect(tls.Snapshot().primary_fault ==
                   TlsFault::kReassemblyIncomplete,
               "wrong-length TLS 1.2 Finished fault mismatch");
    }
    {
        TlsStateMachine tls;
        FeedChunked(tls, Direction::kClientToServer,
                    ClientHelloRecord(0x0303, 0x0303, {0xc030}));
        FeedChunked(tls, Direction::kServerToClient,
                    ServerHelloRecord(0x0303, 0x0303, 0xc030));
        FeedChunked(tls, Direction::kClientToServer, Ccs());
        FeedChunked(tls, Direction::kClientToServer, Outer(0x16, 40, 0x23));
        FeedChunked(tls, Direction::kClientToServer, Outer(0x16, 40, 0x24));
        Expect(tls.Snapshot().primary_fault == TlsFault::kMalformed,
               "duplicate opaque Finished accepted");
    }
    {
        TlsStateMachine tls;
        FeedChunked(tls, Direction::kClientToServer,
                    ClientHelloRecord(0x0303, 0x0303, {0xc030}));
        FeedChunked(tls, Direction::kServerToClient,
                    ServerHelloRecord(0x0303, 0x0303, 0xc030));
        FeedChunked(tls, Direction::kClientToServer, Outer(0x17, 98, 0x25));
        Expect(tls.Snapshot().primary_fault == TlsFault::kMalformed,
               "TLS 1.2 AppData before Finished accepted");
    }
    {
        TlsStateMachine tls;
        FeedChunked(tls, Direction::kClientToServer,
                    ClientHelloRecord(0x0301, 0x0303, {0x1301}, {0x0304}));
        FeedChunked(tls, Direction::kServerToClient,
                    ServerHelloRecord(0x0303, 0x0303, 0x1301, 0x0304));
        FeedChunked(tls, Direction::kServerToClient, Ccs());
        FeedChunked(tls, Direction::kServerToClient, Outer(0x16, 53, 0x26));
        Expect(tls.Snapshot().primary_fault == TlsFault::kMalformed,
               "TLS 1.3 Finished in outer 0x16 accepted");
    }
    {
        TlsStateMachine tls;
        FeedChunked(tls, Direction::kClientToServer,
                    ClientHelloRecord(0x0301, 0x0303, {0x1302}, {0x0304}));
        FeedChunked(tls, Direction::kServerToClient,
                    ServerHelloRecord(0x0303, 0x0303, 0x1302, 0x0304));
        FeedChunked(tls, Direction::kServerToClient, Ccs());
        FeedChunked(tls, Direction::kServerToClient, Outer(0x17, 53, 0x27));
        FeedChunked(tls, Direction::kClientToServer, Ccs());
        FeedChunked(tls, Direction::kClientToServer, Outer(0x17, 69, 0x28));
        tls.Finish(910);
        const auto snapshot = tls.Snapshot();
        Expect(!snapshot.encrypted,
               "TLS 1.3 SHA384 accepted 53-byte Finished");
        Expect(snapshot.primary_fault == TlsFault::kReassemblyIncomplete,
               "TLS 1.3 wrong Finished length fault mismatch");
    }
    {
        TlsStateMachine tls;
        FeedChunked(tls, Direction::kClientToServer,
                    ClientHelloRecord(0x0301, 0x0303, {0x1301}, {0x0304}));
        FeedChunked(tls, Direction::kServerToClient,
                    ServerHelloRecord(0x0303, 0x0303, 0x1301, 0x0304));
        FeedChunked(tls, Direction::kServerToClient, Ccs());
        FeedChunked(tls, Direction::kServerToClient, Outer(0x17, 53, 0x29));
        FeedChunked(tls, Direction::kClientToServer, Ccs());
        FeedChunked(tls, Direction::kClientToServer, Outer(0x17, 53, 0x2a));
        tls.Finish(920);
        Expect(!tls.Snapshot().encrypted,
               "Finished without post-Finished protected record accepted");
    }
}

void TestCaptureLossAndTruncation() {
    TlsStateMachine loss;
    CompleteTls12(loss, 0xc030);
    loss.NotifyCaptureLoss(1000);
    loss.NotifyCaptureLoss(1100);
    loss.Finish(1200);
    const auto snapshot = loss.Snapshot();
    Expect(!snapshot.encrypted, "capture loss kept clean encrypted state");
    Expect(snapshot.tls_negotiated,
           "capture loss discarded established TLS evidence");
    Expect(snapshot.ever_encrypted, "capture loss discarded ever_encrypted");
    Expect(snapshot.primary_fault == TlsFault::kCaptureLoss,
           "capture loss primary fault mismatch");

    TlsStateMachine malformed;
    CompleteTls12(malformed, 0xc030);
    malformed.NotifyMalformed(1250);
    malformed.NotifyMalformed(1260);
    const auto malformed_snapshot = malformed.Snapshot();
    Expect(!malformed_snapshot.encrypted,
           "transport malformed fault kept clean encrypted state");
    Expect(malformed_snapshot.tls_negotiated &&
               malformed_snapshot.ever_encrypted,
           "transport malformed fault discarded established TLS negotiation");
    Expect(malformed_snapshot.primary_fault == TlsFault::kMalformed,
           "transport malformed primary fault mismatch");
    malformed.NotifyCaptureLoss(1270);
    malformed.Finish(1280);
    const auto ranked = malformed.Snapshot();
    Expect(ranked.faults ==
               std::vector<TlsFault>{TlsFault::kCaptureLoss,
                                     TlsFault::kMalformed},
           "combined capture-loss+malformed faults were not rank ordered");
    Expect(ranked.primary_fault == TlsFault::kCaptureLoss,
           "capture loss did not outrank malformed after transport faults");

    TlsStateMachine finished;
    CompleteTls12(finished, 0xc030);
    finished.Finish(1050);
    const auto before_late_loss = finished.Snapshot();
    finished.NotifyCaptureLoss(1150);
    const auto after_late_loss = finished.Snapshot();
    Expect(after_late_loss.encrypted,
           "post-Finish capture loss changed encrypted state");
    Expect(!after_late_loss.faulted(),
           "post-Finish capture loss added a fault");
    Expect(after_late_loss.faults == before_late_loss.faults,
           "post-Finish capture loss changed fault list");

    TlsStateMachine truncated;
    CompleteTls12(truncated, 0xc030);
    const auto partial = Outer(0x17, 98, 0x55);
    truncated.Feed(Direction::kServerToClient,
                   std::span<const std::uint8_t>(partial).first(
                       partial.size() - 1),
                   1300);
    truncated.Finish(1301);
    const auto truncated_snapshot = truncated.Snapshot();
    Expect(!truncated_snapshot.encrypted,
           "tail-truncated TLS stayed clean encrypted");
    Expect(truncated_snapshot.tls_negotiated,
           "tail-truncated TLS discarded established negotiation");
    Expect(truncated_snapshot.primary_fault ==
               TlsFault::kReassemblyIncomplete,
           "tail-truncated TLS fault mismatch");

    TlsStateMachine header_only;
    header_only.Feed(Direction::kClientToServer,
                     std::array<std::uint8_t, 2>{0x16, 0x03}, 1400);
    header_only.Finish(1401);
    Expect(header_only.Snapshot().primary_fault ==
               TlsFault::kReassemblyIncomplete,
           "partial TLS header not classified as incomplete");

    TlsStateMachine plaintext;
    const std::string startup = std::string("\x00\x00\x00\x08", 4) +
                                std::string("\x04\xd2\x16\x2f", 4);
    plaintext.Feed(Direction::kClientToServer,
                   std::span<const std::uint8_t>(
                       reinterpret_cast<const std::uint8_t*>(startup.data()),
                       startup.size()),
                   1500);
    plaintext.Finish(1501);
    Expect(!plaintext.Snapshot().looks_like_tls,
           "plaintext protocol bytes detected as TLS");
    Expect(!plaintext.Snapshot().faulted(),
           "plaintext protocol bytes gained TLS fault");
}

} // namespace

int main() {
    TestTls12Positive();
    TestClientCcsBeforeServerHello();
    TestTls12Renegotiation();
    TestTls13WireShapes();
    TestTls12CipherSuiteFinishedBounds();
    TestTls12CertificateStatus();
    TestDuplicateChangeCipherSpec();
    TestRecordVersionsAndCipherBinding();
    TestFinishedEvidence();
    TestCaptureLossAndTruncation();

    if (failures != 0) {
        std::cerr << failures << " TLS state machine checks failed\n";
        return 1;
    }
    std::cout << "all shared TLS state machine checks passed\n";
    return 0;
}
