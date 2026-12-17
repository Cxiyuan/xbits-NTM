// Zeek Log::Writer backend for xbits-logwriter (length_prefix_u32be frames).
#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "Config.h"
#include "zeek/Desc.h"
#include "zeek/logging/WriterBackend.h"
#include "zeek/threading/Formatter.h"
#include "zeek/threading/formatters/JSON.h"

namespace xbits::logging::writer {

struct SourceCounters {
    uint64_t offered_total = 0;
    uint64_t sent_total = 0;
    uint64_t dropped_total = 0;
    std::map<std::string, uint64_t> dropped_by_reason;
    uint64_t queue_depth = 0;
    uint64_t queue_bytes = 0;

    SourceCounters();
};

inline bool IsStructuredJsonWrapperPath(std::string_view path) noexcept {
    return path == "xbits_http_structured" ||
           path == "xbits-http-structured" ||
           path == "xbits_db_postgresql" ||
           path == "xbits_db_mysql" ||
           path == "xbits_db_redis" ||
           path == "xbits_db_mssql" ||
           path == "xbits_db_oracle" ||
           path == "xbits-db-postgresql" ||
           path == "xbits-db-mysql" ||
           path == "xbits-db-redis" ||
           path == "xbits-db-mssql" ||
           path == "xbits-db-oracle";
}

struct StreamState;

class XbitsLogWriter : public zeek::logging::WriterBackend {
public:
    explicit XbitsLogWriter(zeek::logging::WriterFrontend* frontend);
    ~XbitsLogWriter() override;

    static zeek::logging::WriterBackend* Instantiate(zeek::logging::WriterFrontend* frontend) {
        return new XbitsLogWriter(frontend);
    }

protected:
    bool DoInit(const WriterInfo& info, int num_fields,
                const zeek::threading::Field* const* fields) override;
    bool DoWrite(int num_fields, const zeek::threading::Field* const* fields,
                 zeek::threading::Value** vals) override;
    bool DoSetBuf(bool enabled) override { return true; }
    bool DoRotate(const char* rotated_path, double open, double close,
                  bool terminating) override;
    bool DoFlush(double network_time) override;
    bool DoFinish(double network_time) override;
    bool DoHeartbeat(double network_time, double current_time) override;

private:
    std::shared_ptr<StreamState> stream_;
    std::string stream_name_ = "meta";
    bool structured_json_wrapper_ = false;
    zeek::ODesc desc_;
    zeek::threading::formatter::JSON* formatter_ = nullptr;
};

// Emits one raw record payload (bytes) directly on the raw stream. Used by the
// plugin-level HTTP raw header tap; the gateway base64-encodes the exact bytes.
bool EmitRawPayload(const std::vector<uint8_t>& payload, std::string* error = nullptr);

// Stops the process-wide status server and releases shared stream sockets.
void ShutdownRuntime();

} // namespace xbits::logging::writer
