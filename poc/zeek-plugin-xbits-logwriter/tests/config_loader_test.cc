#include <iostream>
#include <string>
#include "Config.h"

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: config_loader_test <config.json>\n";
        return 2;
    }
    xbits::logwriter::PluginConfig cfg;
    std::string error;
    if (!xbits::logwriter::LoadConfig(argv[1], cfg, error)) {
        std::cerr << error << "\n";
        return 1;
    }
    std::cout << "OK instance_id=" << cfg.instance_id
              << " status=" << cfg.status_socket_path << "\n";
    return 0;
}
