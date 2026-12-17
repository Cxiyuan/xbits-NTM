#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "common/observation.h"

namespace xbits::db {

struct FourTuple {
    std::string transport{"tcp"};
    std::string orig_h;
    std::uint32_t orig_p = 0;
    std::string resp_h;
    std::uint32_t resp_p = 0;
};

struct TcpPacket {
    Direction direction = Direction::kClientToServer;
    std::uint32_t sequence = 0;
    bool syn = false;
    bool ack = false;
    bool fin = false;
    bool rst = false;
    std::uint64_t capture_ts_ns = 0;
};

struct ReassembledChunk {
    Direction direction = Direction::kClientToServer;
    std::vector<std::uint8_t> bytes;
    std::uint64_t capture_ts_ns = 0;
};

struct ReassemblyOutput {
    std::vector<ReassembledChunk> chunks;
    bool capture_loss_new = false;
    std::uint64_t capture_loss_ts_ns = 0;
    std::vector<Direction> gap_directions;
};

// Per-4-tuple causal TCP reassembler.  The map key canonicalizes the two
// endpoints while the explicit Direction keeps client/server semantics.
// Only complete, contiguous byte ranges are returned to a decoder.  Out-of-order
// bytes are buffered until the missing range arrives, so a reordered capture
// does not become capture loss when it reassembles cleanly.  If a gap remains
// unresolved at RST/Finish, the first observed gap timestamp is recorded and
// the callback is invoked once per session; repeating gaps and Finish() are
// idempotent.
class TcpCausalReassembler final {
public:
    using CaptureLossCallback = std::function<void(std::uint64_t)>;

    explicit TcpCausalReassembler(CaptureLossCallback callback = {});

    ReassemblyOutput Feed(const FourTuple& tuple,
                          const TcpPacket& packet,
                          std::span<const std::uint8_t> payload);
    ReassemblyOutput Finish(const FourTuple& tuple,
                            std::uint64_t capture_ts_ns);
    ReassemblyOutput FinishAll(std::uint64_t capture_ts_ns);
    void Erase(const FourTuple& tuple);
    std::size_t ActiveFlows() const noexcept;

private:
    struct Endpoint {
        std::string address;
        std::uint32_t port = 0;

        bool operator<(const Endpoint& other) const noexcept {
            if (address != other.address) {
                return address < other.address;
            }
            return port < other.port;
        }
    };

    struct FlowKey {
        std::string transport;
        Endpoint first;
        Endpoint second;

        bool operator<(const FlowKey& other) const noexcept {
            if (transport != other.transport) {
                return transport < other.transport;
            }
            if (first < other.first) {
                return true;
            }
            if (other.first < first) {
                return false;
            }
            return second < other.second;
        }
    };

    struct DirectionState {
        bool initialized = false;
        // Initial SYN sequence observed for this flow generation.  A later SYN
        // with a different value on the same 4-tuple starts a new generation.
        std::optional<std::uint32_t> syn_sequence;
        std::uint32_t expected_sequence = 0;
        std::uint64_t expected_absolute = 0;
        std::map<std::uint64_t, std::vector<std::uint8_t>> pending;
        // FIN consumes one TCP sequence number after all preceding payload
        // bytes have been delivered.  Keep its absolute position until any
        // earlier gap is filled so a later pure ACK is not mistaken for loss.
        std::optional<std::uint64_t> pending_fin_absolute;
        // Absolute sequence position that must be reached before an observed
        // forward gap is known to have been filled.  This catches gaps inferred
        // from a FIN or a pure ACK advancing the sequence space even when no
        // later payload arrived to buffer.
        std::optional<std::uint64_t> first_gap_target_absolute;
        std::optional<std::uint64_t> first_gap_ts_ns;
    };

    struct FlowState {
        DirectionState directions[2];
        bool capture_loss_notified = false;
        std::uint64_t first_gap_ts_ns = 0;
        bool finished = false;
    };

    static FlowKey CanonicalKey(const FourTuple& tuple);
    static std::size_t DirectionIndex(Direction direction) noexcept;
    void CloseFlow(FlowState& flow,
                   std::uint64_t capture_ts_ns,
                   ReassemblyOutput& output);
    void InsertUncovered(DirectionState& state,
                         std::uint64_t start,
                         std::span<const std::uint8_t> bytes);

    CaptureLossCallback callback_;
    std::map<FlowKey, FlowState> flows_;
};

} // namespace xbits::db
