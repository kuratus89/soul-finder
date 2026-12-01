#include "soulfinder/config.hpp"

#include <cstdlib>
#include <filesystem>
#include <sys/stat.h>

namespace fs = std::filesystem;

namespace soulfinder {

Config Config::load_default() {
    Config cfg;
    const char* xdg = std::getenv("XDG_DATA_HOME");
    const char* home = std::getenv("HOME");
    fs::path base;
    if (xdg && *xdg) {
        base = fs::path(xdg);
    } else if (home && *home) {
        base = fs::path(home) / ".local" / "share";
    } else {
        base = fs::path(".");
    }
    fs::path dir = base / "soulfinder";
    cfg.data_dir = dir.string();
    cfg.db_path = (dir / "soulfinder.db").string();
    return cfg;
}

void Config::ensure_data_dir() const {
    std::error_code ec;
    fs::create_directories(data_dir, ec);
    ::chmod(data_dir.c_str(), 0700);
}

} // namespace soulfinder
