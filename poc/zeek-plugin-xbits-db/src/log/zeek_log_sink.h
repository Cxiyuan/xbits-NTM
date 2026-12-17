#pragma once

#include "log/emitter.h"

namespace xbits::db {

// Bridges a validated observation batch into the five typed Zeek log streams.
// The script module owns stream creation, routing, and upstream-log disabling.
JsonSink MakeZeekLogSink();

} // namespace xbits::db
