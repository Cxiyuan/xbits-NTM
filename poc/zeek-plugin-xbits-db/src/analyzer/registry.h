// Explicit decoder registration used by shared plugin wiring in PR-2.
#pragma once

#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "analyzer/decoder.h"

namespace xbits::db {

using DecoderFactory = std::function<std::unique_ptr<Decoder>()>;

class DecoderRegistry final {
public:
    static DecoderRegistry& Instance();

    bool Register(Protocol protocol,
                  std::string analyzer_component,
                  DecoderFactory factory);
    std::unique_ptr<Decoder> Create(Protocol protocol) const;
    std::vector<Protocol> RegisteredProtocols() const;

private:
    struct Entry {
        std::string analyzer_component;
        DecoderFactory factory;
    };

    mutable std::mutex mutex_;
    std::unordered_map<int, Entry> entries_;
};

} // namespace xbits::db
