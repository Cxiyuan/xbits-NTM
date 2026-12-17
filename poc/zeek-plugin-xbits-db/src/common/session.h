#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "common/observation.h"

namespace xbits::db {

struct SessionBuildResult {
    SessionBinding binding;
    std::string diagnostic;

    bool ok() const noexcept { return diagnostic.empty(); }
};

// session-key-v1: compact UTF-8 JSON array using the exact contract order.
// Returns nullopt for invalid inputs; no partial identity is returned.
std::optional<std::string> ComputeSessionKey(
    const SessionBinding& binding, std::string* diagnostic = nullptr);

SessionBuildResult BuildUidSession(std::string engine_id,
                                   std::string capture_scope_id,
                                   std::string analyzer_component,
                                   std::string analyzer_version,
                                   std::string zeek_uid,
                                   std::uint64_t session_start_ts_ns);

SessionBuildResult BuildTupleSession(std::string engine_id,
                                     std::string capture_scope_id,
                                     std::string analyzer_component,
                                     std::string analyzer_version,
                                     std::string transport,
                                     std::string orig_h,
                                     std::uint32_t orig_p,
                                     std::string resp_h,
                                     std::uint32_t resp_p,
                                     std::uint64_t first_packet_ts_ns);

} // namespace xbits::db
