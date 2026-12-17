#include "analyzer/registry.h"

#include <algorithm>

namespace xbits::db {

DecoderRegistry& DecoderRegistry::Instance() {
    static DecoderRegistry registry;
    return registry;
}

bool DecoderRegistry::Register(Protocol protocol,
                               std::string analyzer_component,
                               DecoderFactory factory) {
    if (factory == nullptr || analyzer_component != AnalyzerComponent(protocol)) {
        return false;
    }
    std::lock_guard lock(mutex_);
    const auto key = static_cast<int>(protocol);
    if (entries_.contains(key)) {
        return false;
    }
    entries_.emplace(key, Entry{std::move(analyzer_component), std::move(factory)});
    return true;
}

std::unique_ptr<Decoder> DecoderRegistry::Create(Protocol protocol) const {
    DecoderFactory factory;
    {
        std::lock_guard lock(mutex_);
        const auto it = entries_.find(static_cast<int>(protocol));
        if (it == entries_.end()) {
            return nullptr;
        }
        factory = it->second.factory;
    }
    return factory ? factory() : nullptr;
}

std::vector<Protocol> DecoderRegistry::RegisteredProtocols() const {
    std::vector<Protocol> protocols;
    {
        std::lock_guard lock(mutex_);
        protocols.reserve(entries_.size());
        for (const auto& [key, entry] : entries_) {
            (void)entry;
            protocols.push_back(static_cast<Protocol>(key));
        }
    }
    std::sort(protocols.begin(), protocols.end(), [](Protocol left, Protocol right) {
        return static_cast<int>(left) < static_cast<int>(right);
    });
    return protocols;
}

} // namespace xbits::db
