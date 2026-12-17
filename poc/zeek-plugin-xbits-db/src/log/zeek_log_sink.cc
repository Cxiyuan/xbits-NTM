#include "log/zeek_log_sink.h"

#include <string_view>

#include "zeek/Val.h"
#include "xbits_db.bif.h"

namespace xbits::db {

JsonSink MakeZeekLogSink() {
    return [](Protocol protocol, std::string_view record) {
        if (!xbits_db_observation) {
            return false;
        }
        zeek::BifEvent::enqueue_xbits_db_observation(
            nullptr,
            zeek::make_intrusive<zeek::StringVal>(ToString(protocol)),
            zeek::make_intrusive<zeek::StringVal>(record));
        return true;
    };
}

} // namespace xbits::db
