#pragma once

#include "soulfinder/config.hpp"
#include "soulfinder/storage.hpp"

namespace soulfinder {

class TuiApp {
public:
    TuiApp(Config& cfg, Storage& storage);
    int run();

private:
    Config& cfg_;
    Storage& storage_;
};

} // namespace soulfinder
