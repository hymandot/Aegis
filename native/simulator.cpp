#include <charconv>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <limits>
#include <locale>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {

struct Inputs {
    unsigned devices;
    unsigned rounds;
    unsigned seed;
};

unsigned number(const char* raw, unsigned maximum) {
    const std::string_view text(raw);
    unsigned value{};
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
    if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() || value > maximum) {
        throw std::invalid_argument("invalid numeric argument");
    }
    return value;
}

std::uint32_t mix(std::uint32_t value) {
    value ^= value >> 16;
    value *= 0x7feb352du;
    value ^= value >> 15;
    value *= 0x846ca68bu;
    return value ^ (value >> 16);
}

double noise(unsigned device, unsigned sequence, unsigned seed, unsigned channel) {
    const auto bits = mix(seed ^ (device * 71947u) ^ (sequence * 48109u) ^ (channel * 419u));
    return (static_cast<double>(bits % 2001u) - 1000.0) / 1000.0;
}

void generate(const Inputs inputs) {
    std::vector<double> energy(inputs.devices + 1U);
    std::cout.imbue(std::locale::classic());
    std::cout << std::boolalpha << std::fixed << std::setprecision(5);
    for (unsigned sequence = 1; sequence <= inputs.rounds; ++sequence) {
        for (unsigned device = 1; device <= inputs.devices; ++device) {
            const unsigned position = sequence % 73u;
            const bool spike = sequence > 20u && position == (device % 21u) + 32u;
            const bool wear = device % 10u == 0u && sequence >= 45u && sequence <= 65u;
            const double drift = wear ? static_cast<double>(sequence - 44u) * 0.075 : 0.0;
            const double temperature = 29.0 + static_cast<double>(device % 10u) + noise(device, sequence, inputs.seed, 1) * 0.45 + (spike ? 19.0 : 0.0) + drift;
            const double humidity = 45.0 + static_cast<double>(device % 9u) + noise(device, sequence, inputs.seed, 2) * 0.65;
            const double vibration = 0.77 + static_cast<double>(device % 7u) * 0.045 + noise(device, sequence, inputs.seed, 3) * 0.035 + (spike ? 5.0 : 0.0) + drift;
            const double voltage = 228.0 + noise(device, sequence, inputs.seed, 4) * 1.2;
            const double current = 5.0 + static_cast<double>(device % 13u) * 0.27 + noise(device, sequence, inputs.seed, 5) * 0.13;
            energy[device] += voltage * current / 3600.0;
            std::cout << "{\"device\":\"motor-" << std::setw(4) << std::setfill('0') << device << "\",\"anomaly\":" << (spike || wear)
                      << ",\"wear\":" << wear << ",\"sample\":{\"sequence\":" << sequence
                      << ",\"timestamp_ms\":" << 1'735'689'600'000ULL + static_cast<std::uint64_t>(sequence) * 1000u
                      << ",\"temperature\":" << temperature << ",\"humidity\":" << humidity << ",\"vibration\":" << vibration
                      << ",\"voltage\":" << voltage << ",\"current\":" << current << ",\"energy\":" << energy[device] << "}}\n";
        }
    }
}

}

int main(int argc, char** argv) {
    try {
        if (argc != 4) throw std::invalid_argument("usage: aegis-simulator DEVICES ROUNDS SEED");
        const Inputs inputs{number(argv[1], 10000), number(argv[2], 1000000), number(argv[3], std::numeric_limits<unsigned>::max())};
        if (inputs.devices == 0 || inputs.rounds == 0) throw std::invalid_argument("devices and rounds must be positive");
        std::ios::sync_with_stdio(false);
        generate(inputs);
        return std::cout ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 2;
    }
}
