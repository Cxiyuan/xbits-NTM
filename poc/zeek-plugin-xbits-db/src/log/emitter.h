// Shared emission boundary for safe xbits.db-observation/v1 records.
#pragma once

#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <string_view>

#include "common/observation.h"

namespace xbits::db {

enum class EmitStatus {
    kEmitted,
    kRejectedInvalidSession,
    kRejectedInvalidObservation,
    kRejectedDuplicateRecord,
    kSinkFailure,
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

using JsonSink = std::function<bool(Protocol, std::string_view)>;

// Serialize a validated observation as compact deterministic UTF-8 JSON.  The
// caller must provide db_session (ValidatingJsonEmitter binds it before this
// function is reached).
std::string SerializeObservation(const Observation& observation);

// Concrete shared emission boundary.  It verifies session-key-v1 and the full
// 130-field effective catalog, binds one identical db_session to every record,
// checks duplicate record keys, and validates the whole batch before invoking
// the sink for the first record.
class ValidatingJsonEmitter final : public Emitter {
public:
    explicit ValidatingJsonEmitter(JsonSink sink);

    EmitResult Emit(const SessionBinding& session,
                    std::span<const Observation> observations) override;

private:
    JsonSink sink_;
};

} // namespace xbits::db
