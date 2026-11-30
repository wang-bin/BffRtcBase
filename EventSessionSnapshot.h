#pragma once

#include <cstdint>
#include <optional>
#include <string>

namespace bff {

struct EventSessionSnapshot {
    std::string roomId;
    std::string peerId;
    std::optional<int64_t> clockOffset;
};

} // namespace bff
