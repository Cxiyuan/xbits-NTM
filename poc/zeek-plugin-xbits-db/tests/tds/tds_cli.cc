// Standalone CLI driver used only by the protocol-level unit tests.
// It feeds raw TDS byte streams / algorithm inputs to the C++ decoder and
// prints JSON for independent assertions.  Not part of the runtime plugin.
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "analyzer/decoder.h"
#include "analyzer/registry.h"
#include "common/algorithms.h"
#include "common/field_catalog.h"
#include "common/observation.h"
#include "common/unicode.h"
#include "tds/tds_decoder.h"

using namespace xbits::db;
using namespace xbits::db::tds;

namespace {

std::string JsonEscape(const std::string& s) {
    std::string out;
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

std::string RecordKindName(RecordKind k) {
    switch (k) {
        case RecordKind::kSession: return "session";
        case RecordKind::kStatement: return "statement";
        case RecordKind::kResultSet: return "result_set";
        case RecordKind::kCommand: return "command";
    }
    return "unknown";
}

std::string CellToJson(const FieldCell& cell) {
    std::ostringstream os;
    os << "{";
    if (!cell.value.has_value()) {
        os << "\"kind\":\"null\",\"value\":null";
    } else if (const auto* v = std::get_if<std::string>(&*cell.value)) {
        os << "\"kind\":\"string\",\"value\":\"" << JsonEscape(*v) << "\"";
    } else if (const auto* v = std::get_if<bool>(&*cell.value)) {
        os << "\"kind\":\"bool\",\"value\":" << (*v ? "true" : "false");
    } else if (const auto* v = std::get_if<std::int64_t>(&*cell.value)) {
        os << "\"kind\":\"int\",\"value\":" << *v;
    } else if (const auto* v = std::get_if<std::uint64_t>(&*cell.value)) {
        os << "\"kind\":\"uint\",\"value\":" << *v;
    } else {
        os << "\"kind\":\"null\",\"value\":null";
    }
    os << ",\"state\":\"" << ToString(cell.state) << "\",\"reason_code\":";
    if (cell.reason_code.has_value())
        os << "\"" << ToString(*cell.reason_code) << "\"";
    else
        os << "null";
    os << ",\"witness_type\":\"" << ToString(cell.witness_type) << "\"";
    os << "}";
    return os.str();
}

std::string ObservationToJson(const Observation& o) {
    std::ostringstream os;
    os << "{";
    os << "\"schema\":\"" << JsonEscape(std::string(o.schema)) << "\",";
    os << "\"protocol\":\"" << ToString(o.protocol) << "\",";
    os << "\"record_kind\":\"" << RecordKindName(o.record_kind) << "\",";
    os << "\"visibility\":\"" << ToString(o.visibility) << "\",";
    os << "\"capture_ts_ns\":" << o.capture_ts_ns << ",";
    os << "\"session_start_ts_ns\":0,";
    os << "\"statement_index\":" << (o.statement_index.value_or(0)) << ",";
    os << "\"pipeline_index\":" << (o.pipeline_index.value_or(0)) << ",";
    os << "\"resultset_index\":" << (o.resultset_index.value_or(0)) << ",";
    os << "\"analyzer_component\":\"" << JsonEscape(o.analyzer_component) << "\",";
    os << "\"analyzer_version\":\"" << JsonEscape(o.analyzer_version) << "\",";
    os << "\"capture_witness\":\"\",";
    os << "\"session_reason_codes\":[";
    for (size_t i = 0; i < o.health.reason_codes.size(); ++i) {
        if (i) os << ",";
        os << "\"" << ToString(o.health.reason_codes[i]) << "\"";
    }
    os << "],\"fields\":{";
    bool first = true;
    for (const auto& cell : o.fields) {
        if (!first) os << ",";
        first = false;
        os << "\"" << JsonEscape(cell.canonical_name) << "\":" << CellToJson(cell);
    }
    os << "},\"field_reasons\":{";
    first = true;
    for (const auto& cell : o.fields) {
        if (cell.state == FieldState::kPresent || !cell.reason_code.has_value()) continue;
        if (!first) os << ",";
        first = false;
        os << "\"" << JsonEscape(cell.canonical_name) << "\":\""
           << ToString(*cell.reason_code) << "\"";
    }
    os << "},\"validation_issues\":[";
    const auto issues = ValidateObservation(o);
    for (size_t i = 0; i < issues.size(); ++i) {
        if (i) os << ",";
        os << "{\"path\":\"" << JsonEscape(issues[i].path)
           << "\",\"message\":\"" << JsonEscape(issues[i].message) << "\"}";
    }
    os << "]}";
    return os.str();
}

std::vector<uint8_t> HexDecode(const std::string& hex) {
    std::vector<uint8_t> out;
    if (hex.size() % 2 != 0) return out;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = nib(hex[i]), lo = nib(hex[i + 1]);
        if (hi < 0 || lo < 0) return {};
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

void PrintAlgoSql(const xbits::db::SqlTemplateResult& r) {
    std::cout << "{\"status\":" << static_cast<int>(r.status)
              << ",\"template\":\"" << JsonEscape(r.sql_template)
              << "\",\"sha256\":\"" << JsonEscape(r.sha256)
              << "\",\"reason\":\""
              << JsonEscape(std::string(xbits::db::AlgorithmReason(r.status)))
              << "\"}\n";
}

void PrintAlgoProc(const xbits::db::ProcNameResult& r) {
    std::cout << "{\"status\":" << static_cast<int>(r.status)
              << ",\"name\":\"" << JsonEscape(r.proc_name)
              << "\",\"sha256\":\"" << JsonEscape(r.sha256)
              << "\",\"reason\":\""
              << JsonEscape(std::string(xbits::db::AlgorithmReason(r.status)))
              << "\"}\n";
}

void PrintBatch(const ObservationBatch& batch) {
    std::cout << "[";
    for (size_t i = 0; i < batch.observations.size(); ++i) {
        if (i) std::cout << ",";
        std::cout << ObservationToJson(batch.observations[i]);
    }
    std::cout << "]\n";
}

}  // namespace

int main() {
    std::ios::sync_with_stdio(false);
    std::string line;
    xbits::db::tds::Decoder decoder;
    while (std::getline(std::cin, line)) {
        if (line.empty()) continue;
        std::istringstream is(line);
        std::string cmd;
        is >> cmd;
        if (cmd == "FEED") {
            std::string dir, hex;
            uint64_t ts = 0;
            is >> dir >> hex >> ts;
            Direction d = dir == "c2s" ? Direction::kClientToServer
                                        : Direction::kServerToClient;
            auto bytes = HexDecode(hex);
            PrintBatch(decoder.Feed(d, bytes, ts));
        } else if (cmd == "CAPTURE_LOSS") {
            uint64_t ts = 0;
            is >> ts;
            decoder.NotifyCaptureLoss(ts);
            std::cout << "[]\n";
        } else if (cmd == "MALFORMED") {
            uint64_t ts = 0;
            is >> ts;
            decoder.NotifyMalformed(ts);
            std::cout << "[]\n";
        } else if (cmd == "FINISH") {
            uint64_t ts = 0;
            is >> ts;
            PrintBatch(decoder.Finish(ts));
        } else if (cmd == "SQL_UTF8") {
            std::string hex;
            is >> hex;
            auto bytes = HexDecode(hex);
            const std::string text(bytes.begin(), bytes.end());
            PrintAlgoSql(xbits::db::NormalizeSqlTemplateUtf8(text));
        } else if (cmd == "SQL_UTF16LE") {
            std::string hex;
            is >> hex;
            auto bytes = HexDecode(hex);
            PrintAlgoSql(xbits::db::NormalizeSqlTemplateUtf16Le(bytes));
        } else if (cmd == "PROC_UTF8") {
            std::string hex;
            is >> hex;
            auto bytes = HexDecode(hex);
            const std::string text(bytes.begin(), bytes.end());
            PrintAlgoProc(xbits::db::NormalizeRpcProcNameUtf8(text));
        } else if (cmd == "PROC_UTF16LE") {
            std::string hex;
            is >> hex;
            auto bytes = HexDecode(hex);
            PrintAlgoProc(xbits::db::NormalizeRpcProcNameUtf16Le(bytes));
        } else if (cmd == "CATALOG_CHECK") {
            std::cout << "{\"source_sha256\":\""
                      << JsonEscape(std::string(xbits::db::kCatalogSourceSha256))
                      << "\",\"mssql_field_count\":"
                      << xbits::db::CatalogFieldCount(Protocol::kMssql)
                      << ",\"mssql_must_count\":"
                      << xbits::db::CatalogMustFieldCount(Protocol::kMssql)
                      << ",\"fields\":[";
            bool first = true;
            for (const auto& field : xbits::db::CatalogFields()) {
                if (field.protocol != Protocol::kMssql) continue;
                if (!first) std::cout << ",";
                first = false;
                std::cout << "{\"name\":\"" << JsonEscape(std::string(field.canonical_name))
                          << "\",\"must\":" << (field.must ? "true" : "false")
                          << ",\"scope\":\"";
                switch (field.scope) {
                    case xbits::db::FieldScope::kSession: std::cout << "session"; break;
                    case xbits::db::FieldScope::kStatement: std::cout << "statement"; break;
                    case xbits::db::FieldScope::kResult: std::cout << "result"; break;
                }
                std::cout << "\",\"witness\":\"" << ToString(field.witness)
                          << "\",\"predicate_op\":\""
                          << (field.predicate_op == xbits::db::PredicateOp::kAlways
                                  ? "always"
                                  : field.predicate_op == xbits::db::PredicateOp::kEq
                                        ? "eq"
                                        : "in")
                          << "\",\"predicate_field\":\""
                          << JsonEscape(std::string(field.predicate_field))
                          << "\",\"predicate_values\":[";
                const auto preds = xbits::db::CatalogPredicateValues(field);
                for (size_t i = 0; i < preds.size(); ++i) {
                    if (i) std::cout << ",";
                    std::cout << "\"" << JsonEscape(std::string(preds[i])) << "\"";
                }
                std::cout << "],\"enum_values\":[";
                const auto enums = xbits::db::CatalogEnumValues(field);
                for (size_t i = 0; i < enums.size(); ++i) {
                    if (i) std::cout << ",";
                    std::cout << "\"" << JsonEscape(std::string(enums[i])) << "\"";
                }
                std::cout << "]}";
            }
            std::cout << "]}\n";
        } else if (cmd == "REGISTRY_CHECK") {
            auto created = DecoderRegistry::Instance().Create(Protocol::kMssql);
            const bool ok = created != nullptr &&
                            created->protocol_name() == "mssql" &&
                            AnalyzerComponent(Protocol::kMssql) == "xbits/db/mssql" &&
                            !created->analyzer_version().empty();
            std::cout << "{\"ok\":" << (ok ? "true" : "false")
                      << ",\"registered\":" << (created ? "true" : "false")
                      << ",\"protocol_name\":\""
                      << (created ? JsonEscape(std::string(created->protocol_name())) : "")
                      << "\",\"analyzer_component\":\"xbits/db/mssql\""
                      << ",\"analyzer_version\":\""
                      << (created ? JsonEscape(std::string(created->analyzer_version())) : "")
                      << "\"}\n";
        } else {
            std::cout << "{\"error\":\"unknown command\"}\n";
        }
    }
    return 0;
}
