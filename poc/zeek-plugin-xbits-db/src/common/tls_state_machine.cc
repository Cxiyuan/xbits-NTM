#include "common/tls_state_machine.h"

#include <algorithm>
#include <array>

namespace xbits::db {
namespace {

constexpr std::uint16_t kTls10 = 0x0301;
constexpr std::uint16_t kTls12 = 0x0303;
constexpr std::uint16_t kTls13 = 0x0304;
constexpr std::uint16_t kTls13Unsupported = 0x0305;
constexpr std::size_t kMaxRecordPayload = 18432;
constexpr std::size_t kMaxHandshakeMessage = 65536;
constexpr std::size_t kMaxFeedBuffer = 4 * 1024 * 1024;

constexpr std::array<std::uint8_t, 32> kHelloRetryRequestRandom{{
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
    0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
    0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}};

std::uint16_t ReadBe16(const std::uint8_t* data) noexcept {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(data[0]) << 8) | data[1]);
}

std::uint32_t ReadBe24(const std::uint8_t* data) noexcept {
    return (static_cast<std::uint32_t>(data[0]) << 16) |
           (static_cast<std::uint32_t>(data[1]) << 8) |
           static_cast<std::uint32_t>(data[2]);
}

std::size_t DirectionIndex(Direction direction) noexcept {
    return direction == Direction::kClientToServer ? 0u : 1u;
}

int FaultRank(TlsFault fault) noexcept {
    switch (fault) {
    case TlsFault::kCaptureLoss: return 6;
    case TlsFault::kReassemblyIncomplete: return 7;
    case TlsFault::kMalformed: return 8;
    case TlsFault::kNone: return 0;
    }
    return 0;
}

} // namespace

std::string_view ToString(TlsFault fault) noexcept {
    switch (fault) {
    case TlsFault::kNone: return "none";
    case TlsFault::kReassemblyIncomplete: return "reassembly_incomplete";
    case TlsFault::kCaptureLoss: return "capture_loss";
    case TlsFault::kMalformed: return "malformed";
    }
    return "";
}

ReasonCode ToReasonCode(TlsFault fault) noexcept {
    switch (fault) {
    case TlsFault::kCaptureLoss: return ReasonCode::kCaptureLoss;
    case TlsFault::kReassemblyIncomplete:
        return ReasonCode::kReassemblyIncomplete;
    case TlsFault::kMalformed: return ReasonCode::kMalformedRecord;
    case TlsFault::kNone: return ReasonCode::kObjectMissing;
    }
    return ReasonCode::kObjectMissing;
}

bool TlsStateMachine::IsTls13CipherSuite(std::uint16_t suite) noexcept {
    switch (suite) {
    case 0x1301: // TLS_AES_128_GCM_SHA256
    case 0x1302: // TLS_AES_256_GCM_SHA384
    case 0x1303: // TLS_CHACHA20_POLY1305_SHA256
    case 0x1304: // TLS_AES_128_CCM_SHA256
    case 0x1305: // TLS_AES_128_CCM_8_SHA256
        return true;
    default:
        return false;
    }
}

std::size_t TlsStateMachine::Tls13FinishedCiphertextLength(
    std::uint16_t suite) noexcept {
    switch (suite) {
    case 0x1301:
    case 0x1303:
    case 0x1304:
        // Handshake header(4) + verify_data(32) + inner content type(1) + AEAD tag(16)
        return 53;
    case 0x1302:
        // Handshake header(4) + verify_data(48) + inner content type(1) + AEAD tag(16)
        return 69;
    case 0x1305:
        // Handshake header(4) + verify_data(32) + inner content type(1) + CCM_8 tag(8)
        return 45;
    default:
        return 0;
    }
}

bool TlsStateMachine::IsTls12CipherSuite(
    std::uint16_t suite,
    std::size_t* finished_ciphertext_length_min,
    std::size_t* finished_ciphertext_length_max) noexcept {
    std::size_t minimum = 0;
    std::size_t maximum = 0;
    switch (suite) {
    // TLS 1.2 AES-GCM: 8-byte explicit nonce + 16-byte Finished ciphertext
    // + 16-byte tag.
    case 0x009c:
    case 0x009d:
    case 0x009e:
    case 0x009f:
    case 0xc02b:
    case 0xc02c:
    case 0xc02f:
    case 0xc030:
        minimum = maximum = 40;
        break;
    // TLS 1.2 ChaCha20-Poly1305: implicit nonce, 16-byte ciphertext +
    // 16-byte tag.
    case 0xcca8:
    case 0xcca9:
    case 0xccaa:
        minimum = maximum = 32;
        break;
    // CBC with SHA-1 MAC (20 bytes): 16-byte explicit IV plus block-aligned
    // encrypted Finished (16) + MAC (20) + padding_length byte (1) + padding
    // (0..255): 16 + largest block multiple in 37..292 = 64..304 bytes.
    case 0x002f:
    case 0x0033:
    case 0x0035:
    case 0x0039:
    case 0xc009:
    case 0xc00a:
    case 0xc013:
    case 0xc014:
        minimum = 64;
        maximum = 304;
        break;
    // CBC with SHA-256 MAC (32 bytes).
    case 0x003c:
    case 0x003d:
    case 0x0067:
    case 0x006b:
    case 0xc023:
    case 0xc027:
        minimum = 80;
        maximum = 320;
        break;
    // CBC with SHA-384 MAC (48 bytes).
    case 0xc024:
    case 0xc028:
        minimum = 96;
        maximum = 336;
        break;
    default:
        return false;
    }
    if (finished_ciphertext_length_min != nullptr) {
        *finished_ciphertext_length_min = minimum;
    }
    if (finished_ciphertext_length_max != nullptr) {
        *finished_ciphertext_length_max = maximum;
    }
    return true;
}

bool TlsStateMachine::IsTls12FinishedCiphertextLength(
    std::uint16_t suite, std::size_t length) noexcept {
    std::size_t minimum = 0;
    std::size_t maximum = 0;
    if (!IsTls12CipherSuite(suite, &minimum, &maximum)) {
        return false;
    }
    if (minimum == maximum) {
        return length == minimum;
    }
    return length >= minimum && length <= maximum && (length % 16) == 0;
}

bool TlsStateMachine::IsKnownPlaintextHandshakeType(
    std::uint8_t type) noexcept {
    switch (type) {
    case 4:  // NewSessionTicket
    case 11: // Certificate
    case 12: // ServerKeyExchange
    case 13: // CertificateRequest
    case 14: // ServerHelloDone
    case 15: // CertificateVerify
    case 16: // ClientKeyExchange
    case 22: // CertificateStatus
        return true;
    default:
        return false;
    }
}

bool TlsStateMachine::LooksLikeCompletePlaintextHandshake(
    std::span<const std::uint8_t> payload) noexcept {
    if (payload.size() < 4) {
        return false;
    }
    const std::uint8_t type = payload[0];
    const std::size_t length = ReadBe24(payload.data() + 1);
    if (type == 1 || type == 2 || type == 20 || type == 4 ||
        IsKnownPlaintextHandshakeType(type)) {
        return length == payload.size() - 4;
    }
    return false;
}

bool TlsStateMachine::ContainsCipher(
    const std::vector<std::uint16_t>& ciphers,
    std::uint16_t suite) noexcept {
    return std::find(ciphers.begin(), ciphers.end(), suite) != ciphers.end();
}

bool TlsStateMachine::IsForbiddenRecordVersion(
    std::uint16_t version) noexcept {
    return version == 0x0300 || version == 0x0302 || version == 0x0304 ||
           version == 0x0305;
}

bool TlsStateMachine::ParseExtensions(
    std::span<const std::uint8_t> data,
    std::vector<std::span<const std::uint8_t>>* ordered,
    std::vector<std::uint16_t>* types) {
    std::size_t offset = 0;
    std::unordered_set<std::uint16_t> seen;
    while (offset < data.size()) {
        if (data.size() - offset < 4) {
            return false;
        }
        const std::uint16_t type = ReadBe16(data.data() + offset);
        const std::size_t length = ReadBe16(data.data() + offset + 2);
        offset += 4;
        if (length > data.size() - offset) {
            return false;
        }
        if (!seen.insert(type).second) {
            return false;
        }
        if (ordered != nullptr) {
            ordered->push_back(data.subspan(offset, length));
        }
        if (types != nullptr) {
            types->push_back(type);
        }
        offset += length;
    }
    return offset == data.size();
}

bool TlsStateMachine::ParseClientHello(std::span<const std::uint8_t> body,
                                       ParsedClientHello& out) {
    out = ParsedClientHello{};
    if (body.size() < 41) {
        return false;
    }
    if (ReadBe16(body.data()) != kTls12) {
        // TLS 1.0/1.1 and a legacy_version of 0x0304 are unsupported.  TLS 1.3
        // expresses 0x0304 through supported_versions while keeping 0x0303
        // in legacy_version.
        return false;
    }
    std::size_t offset = 34; // legacy_version + random
    const std::size_t session_id_len = body[offset++];
    if (session_id_len > 32 || session_id_len > body.size() - offset) {
        return false;
    }
    offset += session_id_len;
    if (body.size() - offset < 2) {
        return false;
    }
    const std::size_t cipher_bytes = ReadBe16(body.data() + offset);
    offset += 2;
    if (cipher_bytes < 2 || (cipher_bytes % 2) != 0 ||
        cipher_bytes > body.size() - offset) {
        return false;
    }
    out.ciphers.reserve(cipher_bytes / 2);
    for (std::size_t i = 0; i < cipher_bytes; i += 2) {
        out.ciphers.push_back(ReadBe16(body.data() + offset + i));
    }
    offset += cipher_bytes;
    if (offset >= body.size()) {
        return false;
    }
    const std::size_t compression_bytes = body[offset++];
    if (compression_bytes < 1 || compression_bytes > body.size() - offset) {
        return false;
    }
    bool has_null_compression = false;
    for (std::size_t i = 0; i < compression_bytes; ++i) {
        if (body[offset + i] == 0) {
            has_null_compression = true;
        }
    }
    if (!has_null_compression) {
        return false;
    }
    const std::size_t compression_start = offset;
    offset += compression_bytes;

    std::vector<std::span<const std::uint8_t>> extensions;
    std::vector<std::uint16_t> extension_types;
    if (offset != body.size()) {
        if (body.size() - offset < 2) {
            return false;
        }
        const std::size_t extension_bytes = ReadBe16(body.data() + offset);
        offset += 2;
        if (extension_bytes != body.size() - offset) {
            return false;
        }
        if (!ParseExtensions(body.subspan(offset), &extensions,
                             &extension_types)) {
            return false;
        }
    }

    bool saw_supported_versions = false;
    for (std::size_t i = 0; i < extensions.size(); ++i) {
        if (extension_types[i] != 0x002b) { // supported_versions
            continue;
        }
        saw_supported_versions = true;
        const auto value = extensions[i];
        if (value.empty()) {
            return false;
        }
        const std::size_t versions_bytes = value[0];
        if (versions_bytes < 2 || (versions_bytes % 2) != 0 ||
            versions_bytes != value.size() - 1) {
            return false;
        }
        std::unordered_set<std::uint16_t> versions;
        for (std::size_t j = 1; j < value.size(); j += 2) {
            const std::uint16_t version = ReadBe16(value.data() + j);
            if ((version != kTls12 && version != kTls13) ||
                !versions.insert(version).second) {
                return false;
            }
            if (version == kTls12) {
                out.offers_tls12 = true;
            } else {
                out.offers_tls13 = true;
            }
        }
    }
    if (!saw_supported_versions) {
        out.offers_tls12 = true;
    }
    if (out.offers_tls13 &&
        !(compression_bytes == 1 && body[compression_start] == 0)) {
        // RFC 8446 requires legacy compression_methods to be exactly [0].
        return false;
    }
    return true;
}

bool TlsStateMachine::ParseServerHello(std::span<const std::uint8_t> body,
                                       ParsedServerHello& out) {
    out = ParsedServerHello{};
    if (body.size() < 38) {
        return false;
    }
    if (ReadBe16(body.data()) != kTls12) {
        return false;
    }
    const auto random = body.subspan(2, 32);
    out.hello_retry = std::equal(kHelloRetryRequestRandom.begin(),
                                 kHelloRetryRequestRandom.end(),
                                 random.begin());
    std::size_t offset = 34;
    const std::size_t session_id_len = body[offset++];
    if (session_id_len > 32 || session_id_len > body.size() - offset) {
        return false;
    }
    offset += session_id_len;
    if (body.size() - offset < 3) {
        return false;
    }
    out.cipher_suite = ReadBe16(body.data() + offset);
    offset += 2;
    if (out.cipher_suite == 0 || body[offset++] != 0) {
        return false;
    }

    std::vector<std::span<const std::uint8_t>> extensions;
    std::vector<std::uint16_t> extension_types;
    if (offset != body.size()) {
        if (body.size() - offset < 2) {
            return false;
        }
        const std::size_t extension_bytes = ReadBe16(body.data() + offset);
        offset += 2;
        if (extension_bytes != body.size() - offset ||
            !ParseExtensions(body.subspan(offset), &extensions,
                             &extension_types)) {
            return false;
        }
    }
    for (std::size_t i = 0; i < extensions.size(); ++i) {
        if (extension_types[i] != 0x002b) {
            continue;
        }
        if (extensions[i].size() != 2) {
            return false;
        }
        const std::uint16_t selected = ReadBe16(extensions[i].data());
        if (selected != kTls13) {
            // TLS 1.2 selection must use legacy_version=0x0303 without a
            // supported_versions extension; 0x0304 is the only legal value
            // carried here under this implementation's TLS 1.2/1.3 profile.
            return false;
        }
        out.tls13 = true;
    }
    if (out.hello_retry && !out.tls13) {
        return false;
    }
    if (out.tls13) {
        if (!IsTls13CipherSuite(out.cipher_suite)) {
            return false;
        }
    } else if (!IsTls12CipherSuite(out.cipher_suite)) {
        return false;
    }
    return true;
}

void TlsStateMachine::Fail(TlsFault fault) noexcept {
    if (fault == TlsFault::kNone) {
        return;
    }
    faults_.insert(static_cast<int>(fault));
}

void TlsStateMachine::ResetGenerationProgress() {
    phase_ = Phase::kIdle;
    ch_seen_ = false;
    sh_seen_ = false;
    hrr_seen_ = false;
    hello_retry_pending_ = false;
    tls13_ = false;
    encrypted_established_ = false;
    both_finished_ = false;
    protected_data_seen_ = false;
    client_offers_tls12_ = false;
    client_offers_tls13_ = false;
    client_ciphers_.clear();
    client_retry_ciphers_.clear();
    hrr_cipher_suite_ = 0;
    negotiated_version_ = 0;
    selected_cipher_suite_ = 0;
    for (auto& direction : directions_) {
        direction.handshake_buffer.clear();
        direction.ccs_seen = false;
        direction.tls12_finished_seen = false;
        direction.tls13_finished_shape_seen = false;
    }
}

void TlsStateMachine::StartRenegotiation() {
    ++generation_;
    ResetGenerationProgress();
    renegotiating_ = true;
    phase_ = Phase::kIdle;
}

bool TlsStateMachine::HandleClientHello(
    Direction direction, std::span<const std::uint8_t> body) {
    if (direction != Direction::kClientToServer) {
        Fail(TlsFault::kMalformed);
        return false;
    }
    ParsedClientHello parsed;
    if (!ParseClientHello(body, parsed)) {
        Fail(TlsFault::kMalformed);
        return false;
    }
    if (hello_retry_pending_) {
        if (!ch_seen_ || !hrr_seen_ || !parsed.offers_tls13 ||
            parsed.offers_tls12 != client_offers_tls12_ ||
            parsed.ciphers != client_ciphers_ ||
            !ContainsCipher(parsed.ciphers, hrr_cipher_suite_)) {
            Fail(TlsFault::kMalformed);
            return false;
        }
        client_retry_ciphers_ = parsed.ciphers;
        hello_retry_pending_ = false;
        phase_ = Phase::kWaitServerHello;
        return true;
    }
    if (ch_seen_) {
        Fail(TlsFault::kMalformed);
        return false;
    }
    if (generation_ == 0) {
        generation_ = 1;
    }
    ch_seen_ = true;
    client_offers_tls12_ = parsed.offers_tls12;
    client_offers_tls13_ = parsed.offers_tls13;
    client_ciphers_ = std::move(parsed.ciphers);
    phase_ = Phase::kWaitServerHello;
    return true;
}

bool TlsStateMachine::HandleServerHello(
    Direction direction, std::span<const std::uint8_t> body) {
    if (direction != Direction::kServerToClient) {
        Fail(TlsFault::kMalformed);
        return false;
    }
    if (!ch_seen_ || sh_seen_ || hello_retry_pending_) {
        Fail(TlsFault::kMalformed);
        return false;
    }
    ParsedServerHello parsed;
    if (!ParseServerHello(body, parsed)) {
        Fail(TlsFault::kMalformed);
        return false;
    }
    if (parsed.hello_retry) {
        if (hrr_seen_ || renegotiating_ || ever_encrypted_ ||
            !client_offers_tls13_ ||
            !ContainsCipher(client_ciphers_, parsed.cipher_suite)) {
            Fail(TlsFault::kMalformed);
            return false;
        }
        hrr_seen_ = true;
        hello_retry_pending_ = true;
        hrr_cipher_suite_ = parsed.cipher_suite;
        selected_cipher_suite_ = parsed.cipher_suite;
        tls13_ = true;
        negotiated_version_ = kTls13;
        phase_ = Phase::kHelloRetryWaitClientHello;
        return true;
    }
    if (hrr_seen_) {
        if (!parsed.tls13 || parsed.cipher_suite != hrr_cipher_suite_ ||
            !ContainsCipher(client_retry_ciphers_, parsed.cipher_suite)) {
            Fail(TlsFault::kMalformed);
            return false;
        }
    } else if (parsed.tls13) {
        if (!client_offers_tls13_ ||
            !ContainsCipher(client_ciphers_, parsed.cipher_suite)) {
            Fail(TlsFault::kMalformed);
            return false;
        }
    } else {
        if (!client_offers_tls12_ ||
            !ContainsCipher(client_ciphers_, parsed.cipher_suite)) {
            Fail(TlsFault::kMalformed);
            return false;
        }
    }
    // TLS 1.3 compatibility CCS may be sent by the client after its first
    // ClientHello and before ServerHello.  A TLS 1.2 ServerHello cannot use
    // that compatibility path: in TLS 1.2 the client CCS must follow the
    // ServerHello.  Reject the earlier client CCS when this ServerHello fixes
    // the generation to TLS 1.2.
    if (!parsed.tls13 && directions_[0].ccs_seen) {
        Fail(TlsFault::kMalformed);
        return false;
    }
    sh_seen_ = true;
    tls13_ = parsed.tls13;
    selected_cipher_suite_ = parsed.cipher_suite;
    negotiated_version_ = parsed.tls13 ? kTls13 : kTls12;
    phase_ = Phase::kHandshake;
    return true;
}

bool TlsStateMachine::HandleHandshakeMessage(
    Direction direction,
    std::uint8_t type,
    std::span<const std::uint8_t> body) {
    if (type == 20) { // Finished
        // Plaintext Finished is never encryption evidence.  TLS 1.2 Finished
        // arrives as opaque ciphertext after CCS; TLS 1.3 Finished is inside
        // outer application_data (0x17).
        Fail(TlsFault::kMalformed);
        return false;
    }
    if (type == 1) {
        return HandleClientHello(direction, body);
    }
    if (type == 2) {
        return HandleServerHello(direction, body);
    }
    if (!sh_seen_ || tls13_ || !IsKnownPlaintextHandshakeType(type)) {
        Fail(TlsFault::kMalformed);
        return false;
    }
    return true;
}

bool TlsStateMachine::ProcessPlaintextHandshake(
    Direction direction, std::span<const std::uint8_t> payload) {
    DirectionState& state = directions_[DirectionIndex(direction)];
    if (state.handshake_buffer.size() + payload.size() >
        kMaxHandshakeMessage + 4) {
        Fail(TlsFault::kMalformed);
        return false;
    }
    state.handshake_buffer.insert(state.handshake_buffer.end(),
                                  payload.begin(), payload.end());
    while (state.handshake_buffer.size() >= 4) {
        const std::uint8_t type = state.handshake_buffer[0];
        const std::size_t message_len =
            ReadBe24(state.handshake_buffer.data() + 1);
        if (message_len > kMaxHandshakeMessage) {
            Fail(TlsFault::kMalformed);
            return false;
        }
        if (state.handshake_buffer.size() < 4 + message_len) {
            return true;
        }
        std::vector<std::uint8_t> body(
            state.handshake_buffer.begin() + 4,
            state.handshake_buffer.begin() +
                static_cast<std::ptrdiff_t>(4 + message_len));
        state.handshake_buffer.erase(
            state.handshake_buffer.begin(),
            state.handshake_buffer.begin() +
                static_cast<std::ptrdiff_t>(4 + message_len));
        if (!HandleHandshakeMessage(direction, type, body)) {
            return false;
        }
    }
    return true;
}

bool TlsStateMachine::ProcessChangeCipherSpec(
    Direction direction, std::span<const std::uint8_t> payload) {
    if (payload.size() != 1 || payload[0] != 0x01) {
        Fail(TlsFault::kMalformed);
        return false;
    }
    if (!ch_seen_ || both_finished_ || encrypted_established_) {
        Fail(TlsFault::kMalformed);
        return false;
    }
    if (direction == Direction::kServerToClient && !sh_seen_ &&
        !hello_retry_pending_) {
        Fail(TlsFault::kMalformed);
        return false;
    }
    DirectionState& state = directions_[DirectionIndex(direction)];
    if (!state.handshake_buffer.empty()) {
        Fail(TlsFault::kMalformed);
        return false;
    }
    if (state.ccs_seen) {
        Fail(TlsFault::kMalformed);
        return false;
    }
    state.ccs_seen = true;
    return true;
}

bool TlsStateMachine::ProcessHandshakeRecord(
    Direction direction, std::span<const std::uint8_t> payload) {
    DirectionState& state = directions_[DirectionIndex(direction)];

    // TLS 1.3 HelloRetryRequest: the compatibility CCS may precede the second
    // ClientHello in real wire captures.  CH2 continues the same generation.
    if (hello_retry_pending_ && direction == Direction::kClientToServer) {
        // A ClientHello can span multiple TLS handshake records.  Once its
        // first fragment is buffered, continuation records do not restart with
        // the handshake type byte.  Only a fresh message must begin with
        // ClientHello (type 1).
        if (!state.handshake_buffer.empty() ||
            (!payload.empty() && payload[0] == 1)) {
            return ProcessPlaintextHandshake(direction, payload);
        }
        Fail(TlsFault::kMalformed);
        return false;
    }

    // A compatibility CCS may also have been sent by the server after the
    // HelloRetryRequest.  The real second ServerHello still arrives as
    // plaintext 0x16 and completes the HRR continuation.
    if (hrr_seen_ && !sh_seen_ && direction == Direction::kServerToClient) {
        return ProcessPlaintextHandshake(direction, payload);
    }

    // TLS 1.2 renegotiation starts with a fresh plaintext ClientHello after an
    // elapsed encrypted generation.  It resets both directions' per-generation
    // handshake evidence before processing the new ClientHello.
    if (direction == Direction::kClientToServer && sh_seen_ &&
        both_finished_ && !payload.empty() && payload[0] == 1) {
        if (tls13_) {
            Fail(TlsFault::kMalformed);
            return false;
        }
        // A TLS 1.2 renegotiation ClientHello may itself span multiple TLS
        // handshake records.  Start the new generation on the first fragment
        // and let ProcessPlaintextHandshake assemble and validate the full
        // ClientHello; Finish() keeps an incomplete fragment as
        // reassembly_incomplete rather than promoting the old generation.
        StartRenegotiation();
        return ProcessPlaintextHandshake(direction, payload);
    }

    if (state.ccs_seen) {
        if (tls13_) {
            // TLS 1.3 post-ServerHello handshake messages are encrypted in
            // outer application_data (0x17), never plaintext 0x16.
            Fail(TlsFault::kMalformed);
            return false;
        }
        if (LooksLikeCompletePlaintextHandshake(payload)) {
            Fail(TlsFault::kMalformed);
            return false;
        }
        if (!sh_seen_ || selected_cipher_suite_ == 0) {
            // Missing ServerHello during a half renegotiation remains an
            // incomplete handshake at Finish rather than being promoted to
            // encryption evidence.
            return true;
        }
        if (state.tls12_finished_seen) {
            Fail(TlsFault::kMalformed);
            return false;
        }
        if (IsTls12FinishedCiphertextLength(selected_cipher_suite_,
                                            payload.size())) {
            state.tls12_finished_seen = true;
            if (directions_[0].ccs_seen &&
                directions_[0].tls12_finished_seen &&
                directions_[1].ccs_seen &&
                directions_[1].tls12_finished_seen) {
                both_finished_ = true;
            }
        }
        return true;
    }
    return ProcessPlaintextHandshake(direction, payload);
}

bool TlsStateMachine::ProcessApplicationData(
    Direction direction, std::size_t payload_len) {
    if (!ch_seen_ || payload_len == 0) {
        Fail(TlsFault::kMalformed);
        return false;
    }
    if (tls13_) {
        if (hello_retry_pending_ || !sh_seen_) {
            Fail(TlsFault::kMalformed);
            return false;
        }
        DirectionState& state = directions_[DirectionIndex(direction)];
        if (!state.ccs_seen) {
            Fail(TlsFault::kMalformed);
            return false;
        }
        if (both_finished_) {
            // Once both CCS/Finished flights are present, a post-Finished
            // protected record from either direction establishes encryption;
            // a reciprocal protected record is not required.
            protected_data_seen_ = true;
            encrypted_established_ = true;
            ever_encrypted_ = true;
            renegotiating_ = false;
            return true;
        }
        const std::size_t expected =
            Tls13FinishedCiphertextLength(selected_cipher_suite_);
        if (expected == 0) {
            Fail(TlsFault::kMalformed);
            return false;
        }
        if (payload_len == expected) {
            // Keep this sticky for the generation: subsequent encrypted
            // flights have other lengths and do not erase Finished shape
            // evidence already observed in this direction.
            state.tls13_finished_shape_seen = true;
        }
        const DirectionState& client = directions_[0];
        const DirectionState& server = directions_[1];
        if (client.ccs_seen && server.ccs_seen &&
            client.tls13_finished_shape_seen &&
            server.tls13_finished_shape_seen) {
            both_finished_ = true;
        }
        return true;
    }

    if (!sh_seen_) {
        Fail(TlsFault::kMalformed);
        return false;
    }
    if (!both_finished_) {
        Fail(TlsFault::kMalformed);
        return false;
    }
    // After bidirectional CCS + Finished, at least one post-Finished protected
    // record in either direction is sufficient to establish encryption.
    protected_data_seen_ = true;
    encrypted_established_ = true;
    ever_encrypted_ = true;
    renegotiating_ = false;
    return true;
}

bool TlsStateMachine::ProcessRecord(
    Direction direction,
    std::uint8_t record_type,
    std::uint16_t record_version,
    std::span<const std::uint8_t> payload) {
    if (record_version != kTls12) {
        const bool initial_client_hello_compat =
            record_version == kTls10 && !saw_any_record_ &&
            direction == Direction::kClientToServer && record_type == 0x16 &&
            !payload.empty() && payload[0] == 1;
        if (!initial_client_hello_compat) {
            Fail(TlsFault::kMalformed);
            return false;
        }
    }
    switch (record_type) {
    case 0x14:
        return ProcessChangeCipherSpec(direction, payload);
    case 0x15:
        // Alerts are structurally valid records but never satisfy handshake or
        // encryption evidence.  A generation that ends on an alert stays
        // incomplete at Finish().
        return true;
    case 0x16:
        return ProcessHandshakeRecord(direction, payload);
    case 0x17:
        return ProcessApplicationData(direction, payload.size());
    default:
        Fail(TlsFault::kMalformed);
        return false;
    }
}

void TlsStateMachine::Feed(Direction direction,
                           std::span<const std::uint8_t> bytes,
                           std::uint64_t capture_ts_ns) {
    (void)capture_ts_ns;
    if (finished_ || non_tls_ || bytes.empty()) {
        return;
    }
    DirectionState& state = directions_[DirectionIndex(direction)];
    if (state.record_buffer.size() + bytes.size() > kMaxFeedBuffer) {
        Fail(TlsFault::kMalformed);
        return;
    }
    state.record_buffer.insert(state.record_buffer.end(),
                               bytes.begin(), bytes.end());

    std::size_t offset = 0;
    while (state.record_buffer.size() - offset >= 5) {
        const std::uint8_t* record = state.record_buffer.data() + offset;
        const std::uint8_t record_type = record[0];
        const std::uint16_t record_version = ReadBe16(record + 1);
        const std::size_t payload_len = ReadBe16(record + 3);

        if (!looks_like_tls_) {
            if (record_type < 0x14 || record_type > 0x17) {
                non_tls_ = true;
                state.record_buffer.clear();
                return;
            }
            if ((record_version & 0xff00u) != 0x0300u) {
                non_tls_ = true;
                state.record_buffer.clear();
                return;
            }
            looks_like_tls_ = true;
        }
        if (IsForbiddenRecordVersion(record_version) ||
            record_version == 0x0300 || record_version == 0x0302) {
            Fail(TlsFault::kMalformed);
            return;
        }
        if (payload_len == 0 || payload_len > kMaxRecordPayload) {
            Fail(TlsFault::kMalformed);
            return;
        }
        if (state.record_buffer.size() - offset < 5 + payload_len) {
            break;
        }
        const auto payload = std::span<const std::uint8_t>(
            record + 5, payload_len);
        const bool ok = ProcessRecord(direction, record_type, record_version,
                                      payload);
        saw_any_record_ = true;
        if (!ok) {
            return;
        }
        offset += 5 + payload_len;
    }
    if (offset > 0) {
        state.record_buffer.erase(
            state.record_buffer.begin(),
            state.record_buffer.begin() + static_cast<std::ptrdiff_t>(offset));
    }
}

void TlsStateMachine::NotifyCaptureLoss(std::uint64_t capture_ts_ns) {
    if (finished_ || non_tls_) {
        return;
    }
    if (first_fault_ts_ns_ == 0) {
        first_fault_ts_ns_ = capture_ts_ns;
    }
    Fail(TlsFault::kCaptureLoss);
}

void TlsStateMachine::NotifyMalformed(std::uint64_t capture_ts_ns) {
    if (finished_ || non_tls_) {
        return;
    }
    if (first_fault_ts_ns_ == 0) {
        first_fault_ts_ns_ = capture_ts_ns;
    }
    Fail(TlsFault::kMalformed);
}

void TlsStateMachine::Finish(std::uint64_t capture_ts_ns) {
    (void)capture_ts_ns;
    if (finished_) {
        return;
    }
    finished_ = true;
    if (!looks_like_tls_ || non_tls_) {
        if (!non_tls_ && !looks_like_tls_) {
            for (const auto& direction : directions_) {
                if (direction.record_buffer.empty()) {
                    continue;
                }
                const auto& buffer = direction.record_buffer;
                if (buffer[0] >= 0x14 && buffer[0] <= 0x17 &&
                    (buffer.size() < 2 || buffer[1] == 0x03)) {
                    looks_like_tls_ = true;
                    Fail(TlsFault::kReassemblyIncomplete);
                    break;
                }
            }
        }
        return;
    }
    bool partial_record = false;
    bool partial_handshake = false;
    for (const auto& direction : directions_) {
        partial_record = partial_record || !direction.record_buffer.empty();
        partial_handshake =
            partial_handshake || !direction.handshake_buffer.empty();
    }
    if (partial_record || partial_handshake) {
        Fail(TlsFault::kReassemblyIncomplete);
    }
    if (!encrypted_established_ && faults_.empty()) {
        Fail(TlsFault::kReassemblyIncomplete);
    } else if (!encrypted_established_ && ch_seen_) {
        // A known incomplete handshake alongside a malformed/capture fault
        // also records the ranked reassembly reason.
        Fail(TlsFault::kReassemblyIncomplete);
    }
}

TlsSnapshot TlsStateMachine::Snapshot() const {
    TlsSnapshot snapshot;
    snapshot.looks_like_tls = looks_like_tls_;
    snapshot.ever_encrypted = ever_encrypted_;
    snapshot.renegotiating = renegotiating_;
    snapshot.tls13 = tls13_;
    snapshot.hello_retry_seen = hrr_seen_;
    snapshot.negotiated_version = negotiated_version_;
    snapshot.cipher_suite = selected_cipher_suite_;
    snapshot.generation = generation_;

    const bool current_clean_encrypted =
        encrypted_established_ && faults_.empty();
    snapshot.encrypted = current_clean_encrypted;
    snapshot.tls_negotiated =
        encrypted_established_ ||
        (ever_encrypted_ && !renegotiating_);

    for (const TlsFault fault :
         {TlsFault::kCaptureLoss, TlsFault::kReassemblyIncomplete,
          TlsFault::kMalformed}) {
        if (faults_.contains(static_cast<int>(fault))) {
            snapshot.faults.push_back(fault);
        }
    }
    std::sort(snapshot.faults.begin(), snapshot.faults.end(),
              [](TlsFault left, TlsFault right) {
                  return FaultRank(left) < FaultRank(right);
              });
    if (!snapshot.faults.empty()) {
        snapshot.primary_fault = snapshot.faults.front();
    }
    return snapshot;
}

} // namespace xbits::db
