#include "log/emitter.h"

#include "common/unicode.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace xbits::db {
namespace {

void AppendEscaped(std::string_view value, std::string* output) {
    // Decoders reject invalid UTF-8 before emitting, but keep the JSON
    // encoder fail-closed as a second boundary: never write a raw invalid
    // byte sequence into the observation stream.
    const bool valid_utf8 = IsValidUtf8(value);
    output->push_back('"');
    for (const unsigned char c : value) {
        switch (c) {
        case '"': output->append("\\\""); break;
        case '\\': output->append("\\\\"); break;
        case '\b': output->append("\\b"); break;
        case '\f': output->append("\\f"); break;
        case '\n': output->append("\\n"); break;
        case '\r': output->append("\\r"); break;
        case '\t': output->append("\\t"); break;
        default:
            if (c < 0x20 || (!valid_utf8 && c >= 0x80)) {
                constexpr char kHex[] = "0123456789abcdef";
                output->append("\\u00");
                output->push_back(kHex[(c >> 4) & 0x0f]);
                output->push_back(kHex[c & 0x0f]);
            } else {
                output->push_back(static_cast<char>(c));
            }
            break;
        }
    }
    output->push_back('"');
}

void AppendKey(std::string_view key, std::string* output) {
    AppendEscaped(key, output);
    output->push_back(':');
}

void AppendSeparator(bool* first, std::string* output) {
    if (!*first) {
        output->push_back(',');
    }
    *first = false;
}

void AppendUint(std::uint64_t value, std::string* output) {
    std::array<char, 32> buffer{};
    const auto result = std::to_chars(buffer.data(), buffer.data() + buffer.size(), value);
    output->append(buffer.data(), result.ptr);
}

void AppendInt(std::int64_t value, std::string* output) {
    std::array<char, 32> buffer{};
    const auto result = std::to_chars(buffer.data(), buffer.data() + buffer.size(), value);
    output->append(buffer.data(), result.ptr);
}

void AppendDouble(double value, std::string* output) {
    std::array<char, 64> buffer{};
    const auto result =
        std::to_chars(buffer.data(), buffer.data() + buffer.size(), value,
                      std::chars_format::general);
    output->append(buffer.data(), result.ptr);
}

void AppendOptionalString(const std::optional<std::string>& value,
                          std::string* output) {
    if (value.has_value()) {
        AppendEscaped(*value, output);
    } else {
        output->append("null");
    }
}

void AppendFallback(const TupleFallback& fallback, std::string* output) {
    output->push_back('{');
    bool first = true;
    auto field = [&](std::string_view name, auto append_value) {
        AppendSeparator(&first, output);
        AppendKey(name, output);
        append_value();
    };
    field("transport", [&] { AppendEscaped(fallback.transport, output); });
    field("orig_h", [&] { AppendEscaped(fallback.orig_h, output); });
    field("orig_p", [&] { AppendUint(fallback.orig_p, output); });
    field("resp_h", [&] { AppendEscaped(fallback.resp_h, output); });
    field("resp_p", [&] { AppendUint(fallback.resp_p, output); });
    field("first_packet_ts_ns",
          [&] { AppendUint(fallback.first_packet_ts_ns, output); });
    output->push_back('}');
}

void AppendSession(const SessionBinding& session, std::string* output) {
    output->push_back('{');
    bool first = true;
    auto field = [&](std::string_view name, auto append_value) {
        AppendSeparator(&first, output);
        AppendKey(name, output);
        append_value();
    };
    field("schema", [&] { AppendEscaped(session.schema, output); });
    field("engine_id", [&] { AppendEscaped(session.engine_id, output); });
    field("capture_scope_id",
          [&] { AppendEscaped(session.capture_scope_id, output); });
    field("analyzer_component",
          [&] { AppendEscaped(session.analyzer_component, output); });
    field("analyzer_version",
          [&] { AppendEscaped(session.analyzer_version, output); });
    field("session_start_ts_ns",
          [&] { AppendUint(session.session_start_ts_ns, output); });
    field("method", [&] {
        AppendEscaped(session.method == SessionMethod::kUid ? "uid" : "tuple",
                      output);
    });
    field("zeek_uid", [&] { AppendOptionalString(session.zeek_uid, output); });
    field("fallback", [&] {
        if (session.fallback.has_value()) {
            AppendFallback(*session.fallback, output);
        } else {
            output->append("null");
        }
    });
    field("session_key", [&] { AppendEscaped(session.session_key, output); });
    output->push_back('}');
}

void AppendValue(const FieldValue& value, std::string* output) {
    if (const auto* boolean = std::get_if<bool>(&value)) {
        output->append(*boolean ? "true" : "false");
    } else if (const auto* integer = std::get_if<std::int64_t>(&value)) {
        AppendInt(*integer, output);
    } else if (const auto* unsigned_integer = std::get_if<std::uint64_t>(&value)) {
        AppendUint(*unsigned_integer, output);
    } else {
        AppendEscaped(std::get<std::string>(value), output);
    }
}

void AppendCell(const FieldCell& cell, std::string* output) {
    output->push_back('{');
    bool first = true;
    auto field = [&](std::string_view name, auto append_value) {
        AppendSeparator(&first, output);
        AppendKey(name, output);
        append_value();
    };
    field("state", [&] { AppendEscaped(ToString(cell.state), output); });
    field("value", [&] {
        if (cell.value.has_value()) {
            AppendValue(*cell.value, output);
        } else {
            output->append("null");
        }
    });
    field("reason_code", [&] {
        if (cell.reason_code.has_value()) {
            AppendEscaped(ToString(*cell.reason_code), output);
        } else {
            output->append("null");
        }
    });
    field("witness_type",
          [&] { AppendEscaped(ToString(cell.witness_type), output); });
    if (cell.source_anchor.has_value()) {
        field("source_anchor",
              [&] { AppendEscaped(*cell.source_anchor, output); });
    }
    if (cell.normalization_version.has_value()) {
        field("normalization_version", [&] {
            AppendEscaped(*cell.normalization_version, output);
        });
    }
    output->push_back('}');
}

std::optional<Protocol> ProtocolForComponent(std::string_view component) {
    static constexpr std::array<Protocol, 5> kProtocols{{
        Protocol::kPostgresql,
        Protocol::kMysql,
        Protocol::kRedis,
        Protocol::kMssql,
        Protocol::kOracle,
    }};
    for (const auto protocol : kProtocols) {
        if (AnalyzerComponent(protocol) == component) {
            return protocol;
        }
    }
    return std::nullopt;
}

bool SameBinding(const SessionBinding& left, const SessionBinding& right) {
    if (left.schema != right.schema || left.engine_id != right.engine_id ||
        left.capture_scope_id != right.capture_scope_id ||
        left.analyzer_component != right.analyzer_component ||
        left.analyzer_version != right.analyzer_version ||
        left.session_start_ts_ns != right.session_start_ts_ns ||
        left.method != right.method || left.zeek_uid != right.zeek_uid ||
        left.session_key != right.session_key ||
        left.fallback.has_value() != right.fallback.has_value()) {
        return false;
    }
    if (!left.fallback.has_value()) {
        return true;
    }
    const auto& a = *left.fallback;
    const auto& b = *right.fallback;
    return a.transport == b.transport && a.orig_h == b.orig_h &&
           a.orig_p == b.orig_p && a.resp_h == b.resp_h &&
           a.resp_p == b.resp_p &&
           a.first_packet_ts_ns == b.first_packet_ts_ns;
}

std::optional<std::uint64_t> PresentUintCell(
    const Observation& observation, std::string_view canonical_name) {
    for (const auto& cell : observation.fields) {
        if (cell.canonical_name != canonical_name ||
            cell.state != FieldState::kPresent || !cell.value.has_value()) {
            continue;
        }
        if (const auto* value = std::get_if<std::uint64_t>(&*cell.value)) {
            return *value;
        }
        if (const auto* value = std::get_if<std::int64_t>(&*cell.value);
            value != nullptr && *value >= 0) {
            return static_cast<std::uint64_t>(*value);
        }
    }
    return std::nullopt;
}

std::string RecordKey(const Observation& observation) {
    const std::string protocol(ToString(observation.protocol));
    std::string key = std::string(ToString(observation.record_kind)) + ":";
    auto append_index = [&](std::string_view name) {
        key.append(name);
        key.push_back('=');
        const auto value = PresentUintCell(observation, protocol + "." + std::string(name));
        if (value.has_value()) {
            key.append(std::to_string(*value));
        } else {
            key.append("-");
        }
        key.push_back(';');
    };
    if (observation.protocol == Protocol::kRedis &&
        observation.record_kind != RecordKind::kSession) {
        // Redis command/result child records are keyed by their 1-based
        // pipeline slot; statement_index and resultset_index are not used.
        append_index("pipeline_index");
    } else {
        append_index("statement_index");
        append_index("resultset_index");
    }
    return key;
}

EmitResult Reject(EmitStatus status, std::size_t rejected,
                  std::string diagnostic) {
    EmitResult result;
    result.status = status;
    result.rejected_count = rejected;
    result.diagnostic_code = std::move(diagnostic);
    return result;
}

std::string IssueDiagnostic(std::size_t index,
                            const ValidationIssue& issue) {
    return "observation[" + std::to_string(index) + "]/" + issue.path +
           ": " + issue.message;
}

} // namespace

std::string SerializeObservation(const Observation& observation) {
    std::string output;
    output.reserve(1024);
    output.push_back('{');
    bool first = true;
    auto field = [&](std::string_view name, auto append_value) {
        AppendSeparator(&first, &output);
        AppendKey(name, &output);
        append_value();
    };

    field("schema", [&] { AppendEscaped(observation.schema, &output); });
    field("db_session", [&] {
        if (observation.db_session.has_value()) {
            AppendSession(*observation.db_session, &output);
        } else {
            output.append("null");
        }
    });
    field("protocol", [&] {
        AppendEscaped(ToString(observation.protocol), &output);
    });
    field("record_kind", [&] {
        AppendEscaped(ToString(observation.record_kind), &output);
    });
    field("capture_ts_ns",
          [&] { AppendUint(observation.capture_ts_ns, &output); });
    field("visibility", [&] {
        AppendEscaped(ToString(observation.visibility), &output);
    });
    field("fields", [&] {
        std::vector<const FieldCell*> cells;
        cells.reserve(observation.fields.size());
        for (const auto& cell : observation.fields) {
            cells.push_back(&cell);
        }
        std::sort(cells.begin(), cells.end(), [](const auto* left, const auto* right) {
            return left->canonical_name < right->canonical_name;
        });
        output.push_back('{');
        bool first_cell = true;
        for (const auto* cell : cells) {
            AppendSeparator(&first_cell, &output);
            AppendKey(cell->canonical_name, &output);
            AppendCell(*cell, &output);
        }
        output.push_back('}');
    });
    field("record_reason_codes", [&] {
        output.push_back('[');
        bool first_reason = true;
        for (const auto reason : observation.record_reason_codes) {
            AppendSeparator(&first_reason, &output);
            AppendEscaped(ToString(reason), &output);
        }
        output.push_back(']');
    });
    field("health", [&] {
        output.push_back('{');
        bool first_health = true;
        auto health_field = [&](std::string_view name, auto append_value) {
            AppendSeparator(&first_health, &output);
            AppendKey(name, &output);
            append_value();
        };
        health_field("primary_reason_code", [&] {
            if (observation.health.primary_reason_code.has_value()) {
                AppendEscaped(ToString(*observation.health.primary_reason_code),
                              &output);
            } else {
                output.append("null");
            }
        });
        health_field("reason_codes", [&] {
            output.push_back('[');
            bool first_reason = true;
            for (const auto reason : observation.health.reason_codes) {
                AppendSeparator(&first_reason, &output);
                AppendEscaped(ToString(reason), &output);
            }
            output.push_back(']');
        });
        health_field("capture_loss_pct", [&] {
            if (observation.health.capture_loss_pct.has_value()) {
                AppendDouble(*observation.health.capture_loss_pct, &output);
            } else {
                output.append("null");
            }
        });
        output.push_back('}');
    });
    field("security", [&] {
        output.push_back('{');
        bool first_security = true;
        auto security_field = [&](std::string_view name, auto append_value) {
            AppendSeparator(&first_security, &output);
            AppendKey(name, &output);
            append_value();
        };
        security_field("contains_raw_payload", [&] {
            output.append(observation.security.contains_raw_payload ? "true" : "false");
        });
        security_field("redaction_policy", [&] {
            AppendEscaped(observation.security.redaction_policy, &output);
        });
        output.push_back('}');
    });
    field("normalization_versions", [&] {
        output.push_back('{');
        bool first_version = true;
        for (const auto& [name, version] : observation.normalization_versions) {
            AppendSeparator(&first_version, &output);
            AppendKey(name, &output);
            AppendEscaped(version, &output);
        }
        output.push_back('}');
    });
    output.push_back('}');
    return output;
}

ValidatingJsonEmitter::ValidatingJsonEmitter(JsonSink sink)
    : sink_(std::move(sink)) {}

EmitResult ValidatingJsonEmitter::Emit(
    const SessionBinding& session,
    std::span<const Observation> observations) {
    const auto session_issues = ValidateSessionBinding(session);
    if (!session_issues.empty()) {
        return Reject(EmitStatus::kRejectedInvalidSession, observations.size(),
                      "db_session/" + session_issues.front().path + ": " +
                          session_issues.front().message);
    }
    const auto protocol = ProtocolForComponent(session.analyzer_component);
    if (!protocol.has_value()) {
        return Reject(EmitStatus::kRejectedInvalidSession, observations.size(),
                      "db_session/analyzer_component: unknown database protocol component");
    }

    std::vector<Observation> validated;
    validated.reserve(observations.size());
    std::set<std::string> record_keys;
    for (std::size_t i = 0; i < observations.size(); ++i) {
        Observation copy = observations[i];
        if (copy.protocol != *protocol) {
            return Reject(EmitStatus::kRejectedInvalidObservation,
                          observations.size(),
                          "observation[" + std::to_string(i) +
                              "]/protocol: does not match db_session analyzer component");
        }
        if (copy.analyzer_component != session.analyzer_component ||
            copy.analyzer_version != session.analyzer_version) {
            return Reject(EmitStatus::kRejectedInvalidObservation,
                          observations.size(),
                          "observation[" + std::to_string(i) +
                              "]: analyzer identity does not match db_session");
        }
        if (copy.db_session.has_value() &&
            !SameBinding(*copy.db_session, session)) {
            return Reject(EmitStatus::kRejectedInvalidSession, observations.size(),
                          "observation[" + std::to_string(i) +
                              "]/db_session: differs from the batch session binding");
        }
        copy.db_session = session;

        const auto issues = ValidateObservation(copy);
        if (!issues.empty()) {
            return Reject(EmitStatus::kRejectedInvalidObservation,
                          observations.size(), IssueDiagnostic(i, issues.front()));
        }
        if (!record_keys.insert(RecordKey(copy)).second) {
            return Reject(EmitStatus::kRejectedDuplicateRecord,
                          observations.size(),
                          "observation[" + std::to_string(i) +
                              "]: duplicate record key in batch");
        }
        validated.push_back(std::move(copy));
    }

    std::vector<std::string> serialized;
    serialized.reserve(validated.size());
    for (const auto& observation : validated) {
        serialized.push_back(SerializeObservation(observation));
    }
    EmitResult result;
    result.status = EmitStatus::kEmitted;
    if (serialized.empty()) {
        return result;
    }
    if (!sink_) {
        result.status = EmitStatus::kSinkFailure;
        result.emitted_count = 0;
        result.rejected_count = serialized.size();
        result.diagnostic_code = "json sink is not configured";
        return result;
    }
    for (const auto& record : serialized) {
        if (!sink_(*protocol, record)) {
            result.status = EmitStatus::kSinkFailure;
            result.rejected_count = serialized.size() - result.emitted_count;
            result.diagnostic_code = "json sink rejected a validated record";
            return result;
        }
        ++result.emitted_count;
    }
    return result;
}

} // namespace xbits::db
