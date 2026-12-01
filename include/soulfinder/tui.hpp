#pragma once

#include "soulfinder/config.hpp"
#include "soulfinder/net.hpp"
#include "soulfinder/storage.hpp"

namespace soulfinder {

class TuiApp {
public:
    TuiApp(const Config& cfg, Storage& storage, const NetClient& net);
    int run();

private:
    Config cfg_;
    Storage& storage_;
    const NetClient& net_;
};

} // namespace soulfinder
