#include <cstdint>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <sstream>
#include <string>
#include <vector>

extern "C" {
using csh = std::size_t;
struct cs_insn {
  unsigned int id;
  std::uint64_t address;
  std::uint16_t size;
  std::uint8_t bytes[24];
  char mnemonic[32];
  char op_str[160];
  void *detail;
};
int cs_open(int arch, int mode, csh *handle);
std::size_t cs_disasm(csh handle, const std::uint8_t *code, std::size_t code_size,
                      std::uint64_t address, std::size_t count, cs_insn **insn);
void cs_free(cs_insn *insn, std::size_t count);
int cs_close(csh *handle);
}

static bool parse_hex(const std::string &input, std::vector<std::uint8_t> &bytes) {
  std::istringstream stream(input);
  std::string pair;
  while (stream >> pair) {
    if (pair.size() != 2) return false;
    char *end = nullptr;
    const auto value = std::strtoul(pair.c_str(), &end, 16);
    if (end == pair.c_str() || *end != '\0' || value > 0xff) return false;
    bytes.push_back(static_cast<std::uint8_t>(value));
  }
  return !bytes.empty();
}

int main(int argc, char **argv) {
  if (argc != 3) {
    std::cerr << "usage: kmdo-capstone <x86_64|aarch64> <hex-address> < hex-bytes on stdin >\n";
    return 2;
  }
  char *end = nullptr;
  const auto address = std::strtoull(argv[2], &end, 0);
  if (end == argv[2] || *end != '\0') return 2;
  const std::string input(std::istreambuf_iterator<char>(std::cin), {});
  std::vector<std::uint8_t> bytes;
  if (!parse_hex(input, bytes)) return 2;
  const std::string architecture(argv[1]);
  const int capstone_arch = architecture == "x86_64" ? 3 : architecture == "aarch64" ? 1 : -1;
  const int mode = architecture == "x86_64" ? 8 : 0;
  if (capstone_arch < 0) return 2;
  csh handle = 0;
  if (cs_open(capstone_arch, mode, &handle) != 0) return 3;
  cs_insn *instructions = nullptr;
  const auto count = cs_disasm(handle, bytes.data(), bytes.size(), address, 0, &instructions);
  for (std::size_t index = 0; index < count; ++index) {
    const auto &instruction = instructions[index];
    std::cout << std::hex << instruction.address << '\t' << std::dec << instruction.size
              << '\t' << instruction.mnemonic << '\t' << instruction.op_str << '\n';
  }
  cs_free(instructions, count);
  cs_close(&handle);
  return count == 0 ? 4 : 0;
}
