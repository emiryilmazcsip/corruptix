// A small, safe educational libFuzzer target. It does not contain a known bug.
#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 3 || data[0] != 'C' || data[1] != 'X' || data[2] != ':') {
        return -1;
    }
    std::uint32_t value = 0;
    for (std::size_t i = 3; i < size; ++i) {
        if (data[i] == '\n' && i + 1 == size) {
            break;
        }
        if (data[i] < '0' || data[i] > '9') {
            return -1;
        }
        value = (value * 10u + (data[i] - '0')) % 1000u;
    }
    return value == 42u ? 0 : -1;
}
