// Shared non-decrypting TLS record/handshake state machine.
//
// Protocol decoders feed bytes after removing any protocol-specific TLS
// wrapper (PostgreSQL SSLRequest reply, MySQL SSLRequest, TDS packet framing).
// The state machine validates TLS records, version negotiation, cipher suite
// binding, ciphertext Finished evidence, cross-direction handshake
// generations and TLS 1.2 renegotiation.  It never decrypts or retains keys or
// application plaintext.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <unordered_set>
#include <vector>

#include "common/observation.h"

namespace xbits::db {

enum class TlsFault {
    kNone,
    kReassemblyIncomplete,
    kCaptureLoss,
    kMalformed,
};

std::string_view ToString(TlsFault fault) noexcept;
ReasonCode ToReasonCode(TlsFault fault) noexcept;

struct TlsSnapshot {
    bool looks_like_tls = false;
    // Current generation completed with bidirectional ciphertext Finished and
    // a subsequent post-Finished protected record, with no fault evidence.
    bool encrypted = false;
    // Completed TLS negotiation evidence survives later capture loss/truncation.
    // It is withheld while a TLS 1.2 renegotiation generation is incomplete.
    bool tls_negotiated = false;
    bool ever_encrypted = false;
    bool renegotiating = false;
    bool tls13 = false;
    bool hello_retry_seen = false;
    std::uint16_t negotiated_version = 0;
    std::uint16_t cipher_suite = 0;
    std::uint64_t generation = 0;
    // Ordered by contract reason precedence (capture loss before reassembly
    // incomplete before malformed).
    std::vector<TlsFault> faults;
    TlsFault primary_fault = TlsFault::kNone;

    bool faulted() const noexcept { return primary_fault != TlsFault::kNone; }
};

class TlsStateMachine final {
public:
    TlsStateMachine() = default;

    // Feed causally ordered, already reassembled bytes for one direction.
    // Bytes may span arbitrary TCP chunk and TLS record boundaries.
    void Feed(Direction direction,
              std::span<const std::uint8_t> bytes,
              std::uint64_t capture_ts_ns);

    // Idempotent capture-loss notification from the shared TCP reassembler.
    void NotifyCaptureLoss(std::uint64_t capture_ts_ns);

    // Idempotent transport/header-malformed notification from the shared
    // analyzer fault boundary.  It records R_MALFORMED_RECORD (rank 8)
    // without erasing earlier capture-loss evidence or complete observations.
    void NotifyMalformed(std::uint64_t capture_ts_ns);

    // End-of-flow notification.  Complete-looking partial records or an
    // unfinished handshake generation become R_REASSEMBLY_INCOMPLETE.
    void Finish(std::uint64_t capture_ts_ns);

    TlsSnapshot Snapshot() const;

private:
    enum class Phase {
        kIdle,
        kWaitServerHello,
        kHelloRetryWaitClientHello,
        kHandshake,
    };

    struct DirectionState {
        std::vector<std::uint8_t> record_buffer;
        std::vector<std::uint8_t> handshake_buffer;
        bool ccs_seen = false;
        bool tls12_finished_seen = false;
        // TLS 1.3 hides Finished inside outer application_data.  A non-
        // decrypting observer can only check the suite-bound ciphertext
        // shape, not authenticate the Finished MAC.  Once an exact-length
        // outer 0x17 record is seen after CCS, keep that generation-level
        // shape evidence; later protected records must not overwrite it.
        bool tls13_finished_shape_seen = false;
    };

    struct ParsedClientHello {
        bool offers_tls12 = false;
        bool offers_tls13 = false;
        std::vector<std::uint16_t> ciphers;
    };

    struct ParsedServerHello {
        bool tls13 = false;
        bool hello_retry = false;
        std::uint16_t cipher_suite = 0;
    };

    void Fail(TlsFault fault) noexcept;
    void ResetGenerationProgress();
    void StartRenegotiation();
    bool ProcessRecord(Direction direction,
                       std::uint8_t record_type,
                       std::uint16_t record_version,
                       std::span<const std::uint8_t> payload);
    bool ProcessPlaintextHandshake(Direction direction,
                                   std::span<const std::uint8_t> payload);
    bool HandleHandshakeMessage(Direction direction,
                                std::uint8_t type,
                                std::span<const std::uint8_t> body);
    bool HandleClientHello(Direction direction,
                           std::span<const std::uint8_t> body);
    bool HandleServerHello(Direction direction,
                           std::span<const std::uint8_t> body);
    bool ProcessChangeCipherSpec(Direction direction,
                                 std::span<const std::uint8_t> payload);
    bool ProcessHandshakeRecord(Direction direction,
                                std::span<const std::uint8_t> payload);
    bool ProcessApplicationData(Direction direction,
                                std::size_t payload_len);

    static bool ParseClientHello(std::span<const std::uint8_t> body,
                                 ParsedClientHello& out);
    static bool ParseServerHello(std::span<const std::uint8_t> body,
                                 ParsedServerHello& out);
    static bool ParseExtensions(
        std::span<const std::uint8_t> data,
        std::vector<std::span<const std::uint8_t>>* ordered,
        std::vector<std::uint16_t>* types);
    static bool IsTls13CipherSuite(std::uint16_t suite) noexcept;
    static std::size_t Tls13FinishedCiphertextLength(
        std::uint16_t suite) noexcept;
    static bool IsTls12CipherSuite(
        std::uint16_t suite,
        std::size_t* finished_ciphertext_length_min = nullptr,
        std::size_t* finished_ciphertext_length_max = nullptr) noexcept;
    static bool IsTls12FinishedCiphertextLength(
        std::uint16_t suite, std::size_t length) noexcept;
    static bool IsKnownPlaintextHandshakeType(std::uint8_t type) noexcept;
    static bool LooksLikeCompletePlaintextHandshake(
        std::span<const std::uint8_t> payload) noexcept;
    static bool ContainsCipher(const std::vector<std::uint16_t>& ciphers,
                               std::uint16_t suite) noexcept;
    static bool IsForbiddenRecordVersion(std::uint16_t version) noexcept;

    bool finished_ = false;
    bool non_tls_ = false;
    bool looks_like_tls_ = false;
    bool saw_any_record_ = false;
    std::uint64_t generation_ = 0;
    Phase phase_ = Phase::kIdle;

    bool ch_seen_ = false;
    bool sh_seen_ = false;
    bool hrr_seen_ = false;
    bool hello_retry_pending_ = false;
    bool tls13_ = false;
    bool renegotiating_ = false;
    bool ever_encrypted_ = false;
    bool encrypted_established_ = false;
    bool both_finished_ = false;
    bool protected_data_seen_ = false;

    bool client_offers_tls12_ = false;
    bool client_offers_tls13_ = false;
    std::vector<std::uint16_t> client_ciphers_;
    std::vector<std::uint16_t> client_retry_ciphers_;
    std::uint16_t hrr_cipher_suite_ = 0;
    std::uint16_t negotiated_version_ = 0;
    std::uint16_t selected_cipher_suite_ = 0;

    std::array<DirectionState, 2> directions_;
    std::unordered_set<int> faults_;
    std::uint64_t first_fault_ts_ns_ = 0;
};

} // namespace xbits::db
