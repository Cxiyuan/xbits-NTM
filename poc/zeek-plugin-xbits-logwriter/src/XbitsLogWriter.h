// Draft Zeek Log::Writer backend skeleton (xbits-logwriter).
// Shape follows Zeek's logging::WriterBackend interface; NOT compiled yet.
// TODO(r3): verify exact Zeek 9.0.2 WriterBackend/Log::Writer signatures.
#pragma once

#include <cstdint>
#include <deque>
#include <map>
#include <string>
#include <vector>

#include "Config.h"
#include "zeek/Desc.h"
#include "zeek/logging/WriterBackend.h"

namespace xbits::logging::writer {

struct SourceCounters {
    uint64_t offered_total = 0;
    uint64_t sent_total = 0;
    uint64_t dropped_total = 0;
    std::map<std::string, uint64_t> dropped_by_reason;
    uint64_t queue_depth = 0;
    uint64_t queue_bytes = 0;
};

class XbitsLogWriter : public zeek::logging::WriterBackend {
public:
    explicit XbitsLogWriter(zeek::logging::WriterFrontend* frontend)
        : zeek::logging::WriterBackend(frontend, /*send_heartbeats=*/false) {}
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
    std::string SelectStream() const;
    bool ConnectDataSocket();
    void CloseDataSocket();
    bool EnqueueRecord(std::vector<uint8_t> record);
    void FlushNonBlocking();
    void RecordDrop(const std::string& reason);
    bool OpenStatusSocket();
    void CloseStatusSocket();
    std::string SourceStatusJSON() const;
    std::string BuildIngressMetaJSON(uint64_t source_seq) const;

    xbits::logwriter::PluginConfig config_;
    std::string stream_name_ = "meta";
    int data_fd_ = -1;
    int status_fd_ = -1;
    uint64_t source_seq_ = 0;

    // Bounded in-process FIFO of exact raw record bytes. Never spills to disk
    // and never uses a FIFO on the filesystem.
    std::deque<std::vector<uint8_t>> queue_;
    uint64_t queue_bytes_ = 0;
    SourceCounters counters_;

    // TODO(r3): raw record serialization from Zeek fields/vals must match the
    // Zeek 9.0.2 JSON log representation byte-for-byte. The draft uses ODesc
    // and threading formatters as placeholders only.
    zeek::ODesc desc_;
};

} // namespace xbits::logging::writer
