// Shared emission boundary for safe xbits.db-observation/v1 records.
#pragma once

#include <cstdint>
#include <span>
#include <string>

#include "common/observation.h"

namespace xbits::db {

enum class EmitStatus {
    kEmitted,
    kRejectedInvalidSession,
    kRejectedInvalidObservation,
    kRejectedDuplicateRecord,
};

struct EmitResult {
    EmitStatus status = EmitStatus::kRejectedInvalidObservation;
    std::size_t emitted_count = 0;
    std::size_t rejected_count = 0;
    std::string diagnostic_code;
};

class Emitter {
public:
    virtual ~Emitter() = default;

    // The implementation must recompute/verify session_key, enforce the
    // effective catalog and typed-log schema, and reject any invalid batch
    // before writing a single record.
    virtual EmitResult Emit(const SessionBinding& session,
                            std::span<const Observation> observations) = 0;
};

} // namespace xbits::db
