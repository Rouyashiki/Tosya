// SPDX-License-Identifier: MIT

#include "loader.hpp"
#include "vermagic.hpp"

#include <elf.h>
#include <fcntl.h>
#include <linux/memfd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace lkmloader {
namespace {

constexpr std::size_t kMaximumModuleSize = 128U * 1024U * 1024U;
constexpr std::size_t kMaximumKmsgCapture = 256U * 1024U;
constexpr std::size_t kMaximumKmsgRecords = 256;

enum class FinitResult {
    Success,
    Unavailable,
    Failure,
};

class KmsgReader {
  public:
    KmsgReader() {
        constexpr std::array<const char*, 2> devices = {"/dev/kmsg", "/kmsg"};
        for (const char* device : devices) {
            const int descriptor =
                open(device, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
            if (descriptor < 0) {
                error_ = errno;
                continue;
            }
            if (lseek(descriptor, 0, SEEK_END) < 0) {
                error_ = errno;
                close(descriptor);
                continue;
            }
            descriptor_ = descriptor;
            error_ = 0;
            break;
        }
    }

    ~KmsgReader() {
        if (descriptor_ >= 0)
            close(descriptor_);
    }

    KmsgReader(const KmsgReader&) = delete;
    KmsgReader& operator=(const KmsgReader&) = delete;

    bool is_open() const { return descriptor_ >= 0; }
    int error() const { return error_; }

    std::string read_new(int& read_error) const {
        std::string output;
        std::array<char, 8192> record{};
        read_error = 0;
        std::size_t records_read = 0;

        if (descriptor_ < 0) {
            read_error = EBADF;
            return output;
        }
        for (;;) {
            const ssize_t length =
                read(descriptor_, record.data(), record.size());
            if (length > 0) {
                const std::size_t record_size =
                    static_cast<std::size_t>(length);
                const bool needs_newline = record[record_size - 1] != '\n';
                const std::size_t required =
                    record_size + (needs_newline ? 1U : 0U);
                if (records_read >= kMaximumKmsgRecords ||
                    required > kMaximumKmsgCapture - output.size()) {
                    output.clear();
                    read_error = EOVERFLOW;
                    return output;
                }
                output.append(record.data(), record_size);
                if (needs_newline)
                    output.push_back('\n');
                ++records_read;
                continue;
            }
            if (length == 0 || errno == EAGAIN || errno == EWOULDBLOCK)
                return output;
            if (errno == EINTR)
                continue;
            output.clear();
            read_error = errno == EPIPE ? EOVERFLOW : errno;
            return output;
        }
    }

  private:
    int descriptor_ = -1;
    int error_ = ENOENT;
};

bool checked_add(std::size_t left, std::size_t right, std::size_t& result) {
    if (left > std::numeric_limits<std::size_t>::max() - right)
        return false;
    result = left + right;
    return true;
}

bool checked_multiply(std::size_t left, std::size_t right,
                      std::size_t& result) {
    if (left != 0 && right > std::numeric_limits<std::size_t>::max() / left)
        return false;
    result = left * right;
    return true;
}

template <typename Value> bool to_size(Value value, std::size_t& result) {
    if (static_cast<std::uint64_t>(value) >
        static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max()))
        return false;
    result = static_cast<std::size_t>(value);
    return true;
}

bool range_is_valid(std::size_t offset, std::size_t size, std::size_t total) {
    std::size_t end = 0;
    return checked_add(offset, size, end) && end <= total;
}

std::string_view next_token(std::string_view& rest) {
    constexpr std::string_view whitespace = " \t\r\n\f\v";
    const std::size_t begin = rest.find_first_not_of(whitespace);
    if (begin == std::string_view::npos) {
        rest = {};
        return {};
    }
    const std::size_t end = rest.find_first_of(whitespace, begin);
    const std::string_view token = rest.substr(begin, end - begin);
    rest =
        end == std::string_view::npos ? std::string_view{} : rest.substr(end);
    return token;
}

void normalize_symbol_name(std::string& name) {
    std::size_t suffix = name.find('$');
    if (suffix == std::string::npos)
        suffix = name.find(".llvm.");
    if (suffix != std::string::npos)
        name.resize(suffix);
}

bool read_small_text(const char* path, std::string& output) {
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    std::array<char, 64> buffer{};
    ssize_t count;
    do {
        count = read(fd, buffer.data(), buffer.size() - 1);
    } while (count < 0 && errno == EINTR);
    close(fd);
    if (count <= 0)
        return false;
    output.assign(buffer.data(), static_cast<std::size_t>(count));
    const std::size_t newline = output.find_first_of("\r\n");
    if (newline != std::string::npos)
        output.resize(newline);
    return !output.empty();
}

bool write_text(const char* path, std::string_view value) {
    const int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    std::size_t written = 0;
    while (written < value.size()) {
        const ssize_t count =
            write(fd, value.data() + written, value.size() - written);
        if (count > 0) {
            written += static_cast<std::size_t>(count);
            continue;
        }
        if (count < 0 && errno == EINTR)
            continue;
        close(fd);
        return false;
    }
    close(fd);
    return true;
}

class KptrGuard {
  public:
    KptrGuard() {
        if (read_small_text(kPath, original_value_))
            changed_ = write_text(kPath, "1");
    }

    ~KptrGuard() {
        if (changed_)
            (void)write_text(kPath, original_value_);
    }

    KptrGuard(const KptrGuard&) = delete;
    KptrGuard& operator=(const KptrGuard&) = delete;

  private:
    static constexpr const char* kPath = "/proc/sys/kernel/kptr_restrict";
    std::string original_value_;
    bool changed_ = false;
};

bool read_module(const char* path, std::vector<std::uint8_t>& image) {
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        std::fprintf(stderr, "loader: open %s: %s\n", path,
                     std::strerror(errno));
        return false;
    }

    struct stat status{};
    if (fstat(fd, &status) != 0 || status.st_size <= 0 ||
        static_cast<std::uint64_t>(status.st_size) > kMaximumModuleSize) {
        std::fprintf(stderr, "loader: invalid module size for %s\n", path);
        close(fd);
        return false;
    }

    image.resize(static_cast<std::size_t>(status.st_size));
    std::size_t filled = 0;
    while (filled < image.size()) {
        const ssize_t count =
            read(fd, image.data() + filled, image.size() - filled);
        if (count > 0) {
            filled += static_cast<std::size_t>(count);
            continue;
        }
        if (count < 0 && errno == EINTR)
            continue;
        std::fprintf(stderr, "loader: read %s: %s\n", path,
                     std::strerror(errno));
        close(fd);
        return false;
    }
    close(fd);
    return true;
}

bool write_all(int fd, const std::vector<std::uint8_t>& image) {
    std::size_t written = 0;
    while (written < image.size()) {
        const ssize_t count =
            write(fd, image.data() + written, image.size() - written);
        if (count > 0) {
            written += static_cast<std::size_t>(count);
            continue;
        }
        if (count < 0 && errno == EINTR)
            continue;
        return false;
    }
    return true;
}

bool finit_fallback_errno(int error) {
    return error == ENOSYS || error == EOPNOTSUPP || error == EPERM ||
           error == EACCES || error == ETXTBSY || error == EBADF;
}

FinitResult finit_module_from_image(const std::vector<std::uint8_t>& image,
                                    const std::string& parameters,
                                    int& load_error) {
    load_error = 0;
    const int write_fd = static_cast<int>(syscall(
        __NR_memfd_create, "lkmloader", MFD_CLOEXEC | MFD_ALLOW_SEALING));
    if (write_fd < 0) {
        load_error = errno;
        std::fprintf(stderr, "loader: memfd_create: %s; using init_module\n",
                     std::strerror(errno));
        return FinitResult::Unavailable;
    }

    if (!write_all(write_fd, image)) {
        const int saved_errno = errno;
        load_error = saved_errno;
        close(write_fd);
        std::fprintf(stderr, "loader: write memfd: %s; using init_module\n",
                     std::strerror(saved_errno));
        return FinitResult::Unavailable;
    }

    constexpr int seals =
        F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;
    if (fcntl(write_fd, F_ADD_SEALS, seals) != 0) {
        const int saved_errno = errno;
        load_error = saved_errno;
        close(write_fd);
        std::fprintf(stderr, "loader: seal memfd: %s; using init_module\n",
                     std::strerror(saved_errno));
        return FinitResult::Unavailable;
    }

    std::array<char, 64> fd_path{};
    const int length = std::snprintf(fd_path.data(), fd_path.size(),
                                     "/proc/self/fd/%d", write_fd);
    if (length <= 0 || static_cast<std::size_t>(length) >= fd_path.size()) {
        load_error = EOVERFLOW;
        close(write_fd);
        std::fprintf(stderr,
                     "loader: cannot format memfd path; using init_module\n");
        return FinitResult::Unavailable;
    }

    const int read_fd = open(fd_path.data(), O_RDONLY | O_CLOEXEC);
    const int open_errno = errno;
    close(write_fd);
    if (read_fd < 0) {
        load_error = open_errno;
        std::fprintf(stderr, "loader: reopen memfd: %s; using init_module\n",
                     std::strerror(open_errno));
        return FinitResult::Unavailable;
    }

    const int result = static_cast<int>(
        syscall(__NR_finit_module, read_fd, parameters.c_str(), 0));
    const int load_errno = errno;
    load_error = load_errno;
    close(read_fd);
    if (result == 0)
        return FinitResult::Success;

    std::fprintf(stderr, "loader: finit_module(memfd): %s\n",
                 std::strerror(load_errno));
    return finit_fallback_errno(load_errno) ? FinitResult::Unavailable
                                            : FinitResult::Failure;
}

template <typename Callback>
bool for_each_line(const char* path, Callback callback) {
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;

    std::array<char, 65536> buffer{};
    std::string pending;
    bool keep_reading = true;
    while (keep_reading) {
        const ssize_t count = read(fd, buffer.data(), buffer.size());
        if (count < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return false;
        }
        if (count == 0)
            break;
        pending.append(buffer.data(), static_cast<std::size_t>(count));
        std::size_t begin = 0;
        for (;;) {
            const std::size_t newline = pending.find('\n', begin);
            if (newline == std::string::npos)
                break;
            keep_reading = callback(
                std::string_view(pending.data() + begin, newline - begin));
            begin = newline + 1;
            if (!keep_reading)
                break;
        }
        pending.erase(0, begin);
    }
    if (keep_reading && !pending.empty())
        (void)callback(pending);
    close(fd);
    return true;
}

template <typename Ehdr, typename Shdr, typename Sym>
bool patch_undefined_symbols(std::vector<std::uint8_t>& image) {
    if (image.size() < sizeof(Ehdr)) {
        std::fprintf(stderr, "loader: ELF header is truncated\n");
        return false;
    }

    auto* header = reinterpret_cast<Ehdr*>(image.data());
    if (std::memcmp(header->e_ident, ELFMAG, SELFMAG) != 0 ||
        header->e_ident[EI_DATA] != ELFDATA2LSB ||
        header->e_ident[EI_VERSION] != EV_CURRENT ||
        header->e_version != EV_CURRENT || header->e_type != ET_REL ||
        header->e_ehsize != sizeof(Ehdr) ||
        header->e_shentsize != sizeof(Shdr) || header->e_shnum == 0) {
        std::fprintf(stderr, "loader: unsupported ELF image\n");
        return false;
    }

    std::size_t section_offset = 0;
    std::size_t section_size = 0;
    if (!to_size(header->e_shoff, section_offset) ||
        !checked_multiply(header->e_shnum, sizeof(Shdr), section_size) ||
        !range_is_valid(section_offset, section_size, image.size()) ||
        section_offset % alignof(Shdr) != 0) {
        std::fprintf(stderr, "loader: invalid ELF section table\n");
        return false;
    }
    auto* sections = reinterpret_cast<Shdr*>(image.data() + section_offset);

    Shdr* symbol_section = nullptr;
    Shdr* string_section = nullptr;
    for (std::size_t index = 0; index < header->e_shnum; ++index) {
        if (sections[index].sh_type != SHT_SYMTAB)
            continue;
        if (symbol_section != nullptr ||
            sections[index].sh_link >= header->e_shnum) {
            std::fprintf(stderr, "loader: ambiguous or invalid symbol table\n");
            return false;
        }
        symbol_section = &sections[index];
        string_section = &sections[sections[index].sh_link];
    }
    if (symbol_section == nullptr || string_section == nullptr ||
        string_section->sh_type != SHT_STRTAB ||
        symbol_section->sh_entsize != sizeof(Sym) ||
        symbol_section->sh_size % sizeof(Sym) != 0) {
        std::fprintf(stderr, "loader: missing or invalid symbol table\n");
        return false;
    }

    std::size_t symbol_offset = 0;
    std::size_t symbol_size = 0;
    std::size_t string_offset = 0;
    std::size_t string_size = 0;
    if (!to_size(symbol_section->sh_offset, symbol_offset) ||
        !to_size(symbol_section->sh_size, symbol_size) ||
        !to_size(string_section->sh_offset, string_offset) ||
        !to_size(string_section->sh_size, string_size) ||
        !range_is_valid(symbol_offset, symbol_size, image.size()) ||
        !range_is_valid(string_offset, string_size, image.size()) ||
        symbol_offset % alignof(Sym) != 0) {
        std::fprintf(stderr, "loader: symbol data is outside the ELF image\n");
        return false;
    }

    auto* symbols = reinterpret_cast<Sym*>(image.data() + symbol_offset);
    const char* strings =
        reinterpret_cast<const char*>(image.data() + string_offset);
    const std::size_t symbol_count = symbol_size / sizeof(Sym);
    std::unordered_map<std::string, std::vector<std::size_t>> unresolved;
    for (std::size_t index = 1; index < symbol_count; ++index) {
        const Sym& symbol = symbols[index];
        if (symbol.st_shndx != SHN_UNDEF)
            continue;
        const std::size_t name_offset =
            static_cast<std::size_t>(symbol.st_name);
        if (name_offset >= string_size ||
            std::memchr(strings + name_offset, '\0',
                        string_size - name_offset) == nullptr) {
            std::fprintf(stderr, "loader: invalid symbol name\n");
            return false;
        }
        if (strings[name_offset] != '\0')
            unresolved[strings + name_offset].push_back(index);
    }
    if (unresolved.empty())
        return true;

    const KptrGuard guard;
    std::string normalized_name;
    const bool opened =
        for_each_line("/proc/kallsyms", [&](std::string_view line) {
            if (unresolved.empty())
                return false;
            std::string_view rest = line;
            const std::string_view address_token = next_token(rest);
            (void)next_token(rest);
            const std::string_view name_token = next_token(rest);
            if (address_token.empty() || name_token.empty())
                return true;
            if (!next_token(rest).empty())
                return false;

            std::uint64_t address = 0;
            const auto [end, error] = std::from_chars(
                address_token.data(),
                address_token.data() + address_token.size(), address, 16);
            if (error != std::errc{} ||
                end != address_token.data() + address_token.size() ||
                address == 0)
                return true;

            normalized_name.assign(name_token);
            normalize_symbol_name(normalized_name);
            const auto found = unresolved.find(normalized_name);
            if (found == unresolved.end())
                return true;
            if (address >
                static_cast<std::uint64_t>(
                    std::numeric_limits<decltype(Sym::st_value)>::max()))
                return true;
            for (const std::size_t index : found->second) {
                symbols[index].st_shndx = SHN_ABS;
                symbols[index].st_value =
                    static_cast<decltype(Sym::st_value)>(address);
            }
            unresolved.erase(found);
            return true;
        });
    if (!opened) {
        std::fprintf(stderr, "loader: cannot read /proc/kallsyms: %s\n",
                     std::strerror(errno));
        return false;
    }

    for (const auto& [name, indices] : unresolved) {
        (void)indices;
        std::fprintf(stderr, "loader: unresolved symbol: %s\n", name.c_str());
    }
    return true;
}

bool patch_vermagic_after_enoexec(std::vector<std::uint8_t>& image,
                                  const KmsgReader& reader) {
    if (!reader.is_open()) {
        std::fprintf(stderr, "loader: cannot read new kernel log records: %s\n",
                     std::strerror(reader.error()));
        return false;
    }

    int read_error = 0;
    const std::string kmsg = reader.read_new(read_error);
    if (read_error != 0) {
        std::fprintf(stderr, "loader: cannot read new kernel log records: %s\n",
                     std::strerror(read_error));
        return false;
    }

    VermagicMismatch mismatch;
    if (!extract_vermagic_mismatch(kmsg, mismatch)) {
        std::fprintf(
            stderr,
            "loader: ENOEXEC without an exact vermagic mismatch record\n");
        return false;
    }

    std::string replacement_error;
    if (!replace_module_vermagic(image, mismatch.module_vermagic,
                                 mismatch.required_vermagic,
                                 replacement_error)) {
        std::fprintf(stderr, "loader: cannot replace vermagic: %s\n",
                     replacement_error.c_str());
        return false;
    }

    std::fprintf(stderr, "loader: retrying with kernel-required vermagic: %s\n",
                 mismatch.required_vermagic.c_str());
    return true;
}

} // namespace

bool load_module(const char* path, const std::string& parameters) {
    std::vector<std::uint8_t> image;
    if (!read_module(path, image))
        return false;
    if (image.size() < EI_NIDENT ||
        std::memcmp(image.data(), ELFMAG, SELFMAG) != 0) {
        std::fprintf(stderr, "loader: invalid ELF image\n");
        return false;
    }

    bool patched = false;
    if (image[EI_CLASS] == ELFCLASS64)
        patched =
            patch_undefined_symbols<Elf64_Ehdr, Elf64_Shdr, Elf64_Sym>(image);
    else if (image[EI_CLASS] == ELFCLASS32)
        patched =
            patch_undefined_symbols<Elf32_Ehdr, Elf32_Shdr, Elf32_Sym>(image);
    else
        std::fprintf(stderr, "loader: unsupported ELF class %u\n",
                     image[EI_CLASS]);
    if (!patched)
        return false;

    const KmsgReader kmsg_reader;
    bool vermagic_retried = false;
    int finit_error = 0;
    FinitResult finit_result =
        finit_module_from_image(image, parameters, finit_error);
    if (finit_result == FinitResult::Success)
        return true;
    if (finit_result == FinitResult::Failure) {
        if (finit_error != ENOEXEC ||
            !patch_vermagic_after_enoexec(image, kmsg_reader))
            return false;
        vermagic_retried = true;
        finit_result = finit_module_from_image(image, parameters, finit_error);
        if (finit_result == FinitResult::Success)
            return true;
        if (finit_result == FinitResult::Failure)
            return false;
    }

    int init_result = static_cast<int>(syscall(
        __NR_init_module, image.data(), image.size(), parameters.c_str()));
    int init_error = errno;
    if (init_result == 0)
        return true;
    std::fprintf(stderr, "loader: init_module: %s\n",
                 std::strerror(init_error));
    if (init_error != ENOEXEC || vermagic_retried ||
        !patch_vermagic_after_enoexec(image, kmsg_reader))
        return false;

    init_result = static_cast<int>(syscall(__NR_init_module, image.data(),
                                           image.size(), parameters.c_str()));
    init_error = errno;
    if (init_result == 0)
        return true;
    std::fprintf(stderr, "loader: init_module retry: %s\n",
                 std::strerror(init_error));
    return false;
}

} // namespace lkmloader
