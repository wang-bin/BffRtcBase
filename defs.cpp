#include "defs.h"

namespace bff {

Config& Config::Shared() {
    static Config instance;
    return instance;
}

} // namespace bff
