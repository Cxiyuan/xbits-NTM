#include "transport/tcp_causal_reassembler.h"

#include <algorithm>
#include <iterator>
#include <utility>

namespace xbits::db {
namespace {

std::int64_t SequenceDelta(std::uint32_t sequence,
                           std::uint32_t expected) noexcept {
    const std::uint32_t difference = sequence - expected;
    if (difference <= 0x7fffffffu) {
        return static_cast<std::int64_t>(difference);
    }
    return -static_cast<std::int64_t>(0x100000000ull - difference);
}

} // namespace

TcpCausalReassembler::TcpCausalReassembler(CaptureLossCallback callback)
    : callback_(std::move(callback)) {}

TcpCausalReassembler::FlowKey TcpCausalReassembler::CanonicalKey(
    const FourTuple& tuple) {
    Endpoint orig{tuple.orig_h, tuple.orig_p};
    Endpoint resp{tuple.resp_h, tuple.resp_p};
    if (resp < orig) {
        std::swap(orig, resp);
    }
    return FlowKey{tuple.transport, std::move(orig), std::move(resp)};
}

std::size_t TcpCausalReassembler::DirectionIndex(Direction direction) noexcept {
    return direction == Direction::kClientToServer ? 0u : 1u;
}

void TcpCausalReassembler::CloseFlow(FlowState& flow,
                                     std::uint64_t capture_ts_ns,
                                     ReassemblyOutput& output) {
    if (flow.finished) {
        return;
    }
    std::vector<Direction> unresolved_directions;
    std::uint64_t earliest_gap_ts_ns = 0;
    for (std::size_t i = 0; i < 2; ++i) {
        auto& direction = flow.directions[i];
        const bool unresolved_gap =
            direction.first_gap_target_absolute.has_value() ||
            !direction.pending.empty() ||
            (direction.pending_fin_absolute.has_value() &&
             *direction.pending_fin_absolute !=
                 direction.expected_absolute);
        if (unresolved_gap) {
            unresolved_directions.push_back(
                i == 0 ? Direction::kClientToServer
                       : Direction::kServerToClient);
            if (const auto gap_ts_ns = direction.first_gap_ts_ns;
                gap_ts_ns.has_value() && *gap_ts_ns != 0 &&
                (earliest_gap_ts_ns == 0 || *gap_ts_ns < earliest_gap_ts_ns)) {
                earliest_gap_ts_ns = *gap_ts_ns;
            }
        }
        direction.pending.clear();
        direction.pending_fin_absolute.reset();
        direction.first_gap_target_absolute.reset();
        direction.first_gap_ts_ns.reset();
    }
    output.gap_directions.insert(output.gap_directions.end(),
                                 unresolved_directions.begin(),
                                 unresolved_directions.end());
    if (!unresolved_directions.empty() && !flow.capture_loss_notified) {
        const std::uint64_t reported_ts_ns =
            earliest_gap_ts_ns != 0 ? earliest_gap_ts_ns : capture_ts_ns;
        flow.capture_loss_notified = true;
        flow.first_gap_ts_ns = reported_ts_ns;
        output.capture_loss_new = true;
        output.capture_loss_ts_ns = reported_ts_ns;
        if (callback_) {
            callback_(reported_ts_ns);
        }
    }
    flow.finished = true;
}

void TcpCausalReassembler::InsertUncovered(
    DirectionState& state,
    std::uint64_t start,
    std::span<const std::uint8_t> bytes) {
    if (bytes.empty()) {
        return;
    }
    const std::uint64_t end = start + bytes.size();
    std::vector<std::pair<std::uint64_t, std::uint64_t>> covered;
    auto iterator = state.pending.lower_bound(start);
    if (iterator != state.pending.begin()) {
        auto previous = std::prev(iterator);
        if (previous->first + previous->second.size() > start) {
            iterator = previous;
        }
    }
    for (; iterator != state.pending.end() && iterator->first < end;
         ++iterator) {
        const std::uint64_t existing_start = iterator->first;
        const std::uint64_t existing_end =
            existing_start + iterator->second.size();
        if (existing_end <= start || existing_start >= end) {
            continue;
        }
        covered.emplace_back(std::max(start, existing_start),
                             std::min(end, existing_end));
    }

    std::uint64_t cursor = start;
    for (const auto& [covered_start, covered_end] : covered) {
        if (cursor < covered_start) {
            const auto begin = bytes.begin() +
                static_cast<std::ptrdiff_t>(cursor - start);
            const auto finish = bytes.begin() +
                static_cast<std::ptrdiff_t>(covered_start - start);
            state.pending.emplace(cursor,
                                  std::vector<std::uint8_t>(begin, finish));
        }
        cursor = std::max(cursor, covered_end);
    }
    if (cursor < end) {
        const auto begin = bytes.begin() +
            static_cast<std::ptrdiff_t>(cursor - start);
        state.pending.emplace(cursor,
                              std::vector<std::uint8_t>(begin, bytes.end()));
    }
}

ReassemblyOutput TcpCausalReassembler::Feed(
    const FourTuple& tuple,
    const TcpPacket& packet,
    std::span<const std::uint8_t> payload) {
    ReassemblyOutput output;
    const FlowKey key = CanonicalKey(tuple);
    auto& flow = flows_[key];
    const std::size_t direction_index = DirectionIndex(packet.direction);
    if (packet.syn) {
        const auto& prior = flow.directions[direction_index];
        const bool restarted_syn =
            prior.syn_sequence.has_value() &&
            *prior.syn_sequence != packet.sequence;
        if (flow.finished || restarted_syn) {
            CloseFlow(flow, packet.capture_ts_ns, output);
            flow = FlowState{};
        }
    } else if (flow.finished) {
        return output;
    }

    DirectionState& state = flow.directions[direction_index];

    std::uint32_t data_sequence = packet.sequence;
    std::size_t consumed_prefix = 0;
    if (!state.initialized) {
        state.initialized = true;
        if (packet.syn) {
            state.syn_sequence = packet.sequence;
        }
        state.expected_sequence =
            packet.syn ? packet.sequence + 1u : packet.sequence;
        state.expected_absolute = 0;
        data_sequence = state.expected_sequence;
    } else if (packet.syn) {
        data_sequence = packet.sequence + 1u;
    }

    const std::int64_t delta =
        SequenceDelta(data_sequence, state.expected_sequence);
    if (delta < 0) {
        const auto before_expected =
            static_cast<std::uint64_t>(-delta);
        if (before_expected >= payload.size()) {
            // A fully duplicate payload may still carry the FIN that occupies
            // the next expected sequence slot.  A FIN earlier than expected is
            // stale, and a stale RST still closes the flow.
            if (packet.fin && before_expected == payload.size()) {
                consumed_prefix = payload.size();
            } else {
                if (packet.rst) {
                    CloseFlow(flow, packet.capture_ts_ns, output);
                }
                return output;
            }
        } else {
            consumed_prefix = static_cast<std::size_t>(before_expected);
        }
    } else if (delta > 0) {
        const std::uint64_t target =
            state.expected_absolute + static_cast<std::uint64_t>(delta);
        if (!state.first_gap_target_absolute.has_value() ||
            target > *state.first_gap_target_absolute) {
            state.first_gap_target_absolute = target;
        }
        if (!state.first_gap_ts_ns.has_value()) {
            state.first_gap_ts_ns = packet.capture_ts_ns;
        }
    }

    const std::uint64_t start_absolute = delta > 0
        ? state.expected_absolute + static_cast<std::uint64_t>(delta)
        : state.expected_absolute;
    const auto remaining = payload.subspan(consumed_prefix);
    InsertUncovered(state, start_absolute, remaining);
    if (packet.fin) {
        const std::uint64_t fin_absolute =
            start_absolute + static_cast<std::uint64_t>(remaining.size());
        if (!state.pending_fin_absolute.has_value()) {
            state.pending_fin_absolute = fin_absolute;
        }
    }

    std::vector<std::uint8_t> contiguous;
    while (true) {
        auto pending = state.pending.find(state.expected_absolute);
        if (pending == state.pending.end()) {
            break;
        }
        contiguous.insert(contiguous.end(),
                          pending->second.begin(), pending->second.end());
        const auto length = pending->second.size();
        state.expected_absolute += length;
        state.expected_sequence += static_cast<std::uint32_t>(length);
        state.pending.erase(pending);
    }
    if (state.pending_fin_absolute.has_value() &&
        state.expected_absolute == *state.pending_fin_absolute) {
        // FIN is the next item in the ordered stream only after every payload
        // byte before it has been delivered.  Consume its sequence slot now.
        state.expected_absolute += 1;
        state.expected_sequence += 1;
        state.pending_fin_absolute.reset();
    }
    if (state.first_gap_target_absolute.has_value() &&
        state.pending.empty() &&
        state.expected_absolute >= *state.first_gap_target_absolute) {
        // The sequence space caught up to the furthest observed gap target, so
        // the reordered range was completely recovered.
        state.first_gap_target_absolute.reset();
        state.first_gap_ts_ns.reset();
    }
    if (!contiguous.empty()) {
        output.chunks.push_back(ReassembledChunk{
            packet.direction, std::move(contiguous), packet.capture_ts_ns});
    }
    if (packet.rst) {
        // RST closes the flow even when queued, non-contiguous segments were
        // never filled.  Record that unresolved range before closing so the
        // decoder receives the capture-loss signal instead of a clean flow.
        CloseFlow(flow, packet.capture_ts_ns, output);
    }
    return output;
}

ReassemblyOutput TcpCausalReassembler::Finish(const FourTuple& tuple,
                                               std::uint64_t capture_ts_ns) {
    ReassemblyOutput output;
    auto iterator = flows_.find(CanonicalKey(tuple));
    if (iterator == flows_.end()) {
        return output;
    }
    FlowState& flow = iterator->second;
    CloseFlow(flow, capture_ts_ns, output);
    return output;
}

ReassemblyOutput TcpCausalReassembler::FinishAll(
    std::uint64_t capture_ts_ns) {
    ReassemblyOutput aggregate;
    for (auto& [key, flow] : flows_) {
        (void)key;
        ReassemblyOutput current;
        CloseFlow(flow, capture_ts_ns, current);
        if (current.capture_loss_new) {
            aggregate.capture_loss_new = true;
            if (current.capture_loss_ts_ns != 0 &&
                (aggregate.capture_loss_ts_ns == 0 ||
                 current.capture_loss_ts_ns < aggregate.capture_loss_ts_ns)) {
                aggregate.capture_loss_ts_ns = current.capture_loss_ts_ns;
            }
        }
        aggregate.gap_directions.insert(
            aggregate.gap_directions.end(),
            current.gap_directions.begin(), current.gap_directions.end());
    }
    return aggregate;
}

void TcpCausalReassembler::Erase(const FourTuple& tuple) {
    flows_.erase(CanonicalKey(tuple));
}

std::size_t TcpCausalReassembler::ActiveFlows() const noexcept {
    return flows_.size();
}

} // namespace xbits::db
