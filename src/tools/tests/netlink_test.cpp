// SPDX-License-Identifier: GPL-2.0
#include "netlink.hpp"

#include <fcntl.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <array>
#include <cassert>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <map>
#include <vector>

using namespace tosya_sync;

namespace {
std::vector<std::uint8_t> reply;
std::vector<PolicyPair> received_uids;
std::vector<std::string> received_names;
std::vector<std::uint16_t> received_flags;
std::vector<NamePair> received_pairs;
kaux_rule_counts declared{};
std::uint32_t kind = KAUX_KIND_RULES;
std::size_t requests = 0, batches = 0, commits = 0;
int fail_command = -1, fail_errno = EINVAL;
long active_rcvtimeo_sec = -1;
bool lose_end_ack = false, pending_loss = false, wrong_ack = false;

std::map<unsigned, std::span<const std::uint8_t>> attributes(const nlmsghdr& header,
                                                             const std::uint8_t* bytes) {
    std::map<unsigned, std::span<const std::uint8_t>> result;
    for (std::size_t off = NLMSG_HDRLEN + GENL_HDRLEN; off < header.nlmsg_len;) {
        nlattr attr{};
        assert(off + sizeof(attr) <= header.nlmsg_len);
        std::memcpy(&attr, bytes + off, sizeof(attr));
        assert(attr.nla_len >= NLA_HDRLEN && off + attr.nla_len <= header.nlmsg_len);
        result.emplace(attr.nla_type,
                       std::span(bytes + off + NLA_HDRLEN, attr.nla_len - NLA_HDRLEN));
        off += NLA_ALIGN(attr.nla_len);
    }
    return result;
}

template <typename T>
T read(std::span<const std::uint8_t> bytes) {
    assert(bytes.size() == sizeof(T));
    T value{};
    std::memcpy(&value, bytes.data(), sizeof(value));
    return value;
}

void accept(const nlmsghdr& header, const std::uint8_t* bytes) {
    const auto gh = read<genlmsghdr>(std::span(bytes + NLMSG_HDRLEN, sizeof(genlmsghdr)));
    assert(gh.version == 12);
    const auto attrs = attributes(header, bytes);
    if (gh.cmd == KAUX_CMD_BEGIN) {
        kind = read<std::uint32_t>(attrs.at(KAUX_ATTR_KIND));
        if (kind == KAUX_KIND_RULES) {
            declared = read<kaux_rule_counts>(attrs.at(KAUX_ATTR_COUNTS));
            received_uids.clear();
            received_names.clear();
            received_flags.clear();
            received_pairs.clear();
            batches = 0;
        }
    } else if (gh.cmd == KAUX_CMD_BATCH) {
        const auto count = read<std::uint32_t>(attrs.at(KAUX_ATTR_COUNT));
        auto payload = attrs.at(KAUX_ATTR_RECORDS);
        assert(payload.size() <= KAUX_BATCH_BYTES);
        if (kind == KAUX_KIND_APKS) {
            assert(attrs.count(KAUX_ATTR_SECTION) == 0);
            assert(payload.size() == count * sizeof(kaux_apk_rec));
            return;
        }
        ++batches;
        const auto section = read<std::uint32_t>(attrs.at(KAUX_ATTR_SECTION));
        for (std::uint32_t i = 0; i < count; ++i) {
            if (section == KAUX_SECTION_NAMES) {
                assert(payload.size() >= sizeof(kaux_name_rec));
                const auto rec = read<kaux_name_rec>(payload.first(sizeof(kaux_name_rec)));
                payload = payload.subspan(sizeof(rec));
                assert(rec.name_id == received_names.size() + 1);
                assert((rec.flags & ~KAUX_NAME_F_VALID) == 0u);
                const auto padded =
                    (static_cast<std::size_t>(rec.name_len) + 3u) & ~std::size_t{3u};
                assert(payload.size() >= padded);
                received_names.emplace_back(reinterpret_cast<const char*>(payload.data()),
                                            rec.name_len);
                received_flags.push_back(rec.flags);
                for (std::size_t p = rec.name_len; p < padded; ++p)
                    assert(payload[p] == 0);
                payload = payload.subspan(padded);
            } else if (section == KAUX_SECTION_UIDS) {
                received_uids.push_back(read<PolicyPair>(payload.first(sizeof(PolicyPair))));
                payload = payload.subspan(sizeof(PolicyPair));
            } else {
                assert(section == KAUX_SECTION_RELATIONS);
                received_pairs.push_back(read<NamePair>(payload.first(sizeof(NamePair))));
                payload = payload.subspan(sizeof(NamePair));
            }
        }
        assert(payload.empty());
    } else if (gh.cmd == KAUX_CMD_END) {
        assert(attrs.empty());
        if (kind == KAUX_KIND_RULES) {
            assert(declared.uid_pairs == received_uids.size());
            assert(declared.names == received_names.size());
            assert(declared.package_pairs == received_pairs.size());
            ++commits;
        }
    }
}
}  // namespace

extern "C" int __wrap_socket(int domain, int, int protocol) {
    assert(domain == AF_NETLINK && protocol == NETLINK_GENERIC);
    return ::open("/dev/null", O_RDWR);
}
extern "C" int __wrap_bind(int, const sockaddr*, socklen_t) {
    return 0;
}
extern "C" int __wrap_setsockopt(int, int level, int optname, const void* optval,
                                 socklen_t optlen) {
    if (level == SOL_SOCKET && optname == SO_RCVTIMEO && optlen == sizeof(timeval)) {
        timeval tv{};
        std::memcpy(&tv, optval, sizeof(tv));
        active_rcvtimeo_sec = tv.tv_sec;
    }
    return 0;
}
extern "C" ssize_t __wrap_send(int, const void* buffer, std::size_t length, int) {
    ++requests;
    const auto* bytes = static_cast<const std::uint8_t*>(buffer);
    nlmsghdr request{};
    std::memcpy(&request, bytes, sizeof(request));
    assert(request.nlmsg_len == length);
    nlmsghdr response{};
    response.nlmsg_seq = request.nlmsg_seq;
    if (request.nlmsg_type == GENL_ID_CTRL) {
        response.nlmsg_type = GENL_ID_CTRL;
        response.nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN + NLA_ALIGN(NLA_HDRLEN + 2);
        reply.assign(response.nlmsg_len, 0);
        nlattr attr{};
        attr.nla_type = CTRL_ATTR_FAMILY_ID;
        attr.nla_len = NLA_HDRLEN + 2;
        const std::uint16_t id = 42;
        std::memcpy(reply.data() + NLMSG_HDRLEN + GENL_HDRLEN, &attr, sizeof(attr));
        std::memcpy(reply.data() + NLMSG_HDRLEN + GENL_HDRLEN + NLA_HDRLEN, &id, sizeof(id));
    } else {
        assert(request.nlmsg_type == 42);
        const auto command = bytes[NLMSG_HDRLEN];
        assert(active_rcvtimeo_sec == (command == KAUX_CMD_END ? 30 : 3));
        nlmsgerr ack{};
        if (command == fail_command)
            ack.error = -fail_errno;
        else
            accept(request, bytes);
        response.nlmsg_type = wrong_ack ? 42 : NLMSG_ERROR;
        response.nlmsg_len = NLMSG_HDRLEN + sizeof(ack);
        reply.assign(response.nlmsg_len, 0);
        std::memcpy(reply.data() + NLMSG_HDRLEN, &ack, sizeof(ack));
        if (command == KAUX_CMD_END && lose_end_ack)
            pending_loss = true;
    }
    std::memcpy(reply.data(), &response, sizeof(response));
    return length;
}
extern "C" ssize_t __wrap_recv(int, void* buffer, std::size_t length, int) {
    if (pending_loss) {
        pending_loss = false;
        errno = EAGAIN;
        return -1;
    }
    assert(length >= reply.size());
    std::memcpy(buffer, reply.data(), reply.size());
    return reply.size();
}

int main() {
    NetlinkClient client;
    ExpandedPolicy rules;
    for (unsigned i = 0; i < 4000; ++i) {
        rules.names.push_back("test.package" + std::to_string(i));
        rules.name_flags.push_back((i & 1u) != 0u ? KAUX_NAME_F_DATA_APP : 0u);
        rules.name_pairs.push_back(NamePair{.caller = 10000, .name_id = i + 1});
        rules.uid_pairs.push_back(PolicyPair{.caller = 10000, .target = 110000 + i});
    }
    assert(client.push_rules(rules));
    assert(received_uids == rules.uid_pairs && received_names == rules.names &&
           received_flags == rules.name_flags && received_pairs == rules.name_pairs &&
           batches > 3 && commits == 1);
    const auto before = requests;
    rules.name_flags[0] = 0x2u;
    assert(!client.push_rules(rules) && client.last_errno() == EINVAL && requests == before);
    rules.name_flags[0] = 0u;
    rules.name_flags.pop_back();
    assert(!client.push_rules(rules) && client.last_errno() == EINVAL && requests == before);
    rules.name_flags.push_back(KAUX_NAME_F_DATA_APP);
    rules.name_pairs[0].name_id = 0;
    assert(!client.push_rules(rules) && client.last_errno() == EINVAL && requests == before);
    rules.name_pairs[0].name_id = 1;
    fail_command = KAUX_CMD_BATCH;
    fail_errno = ENOMEM;
    assert(!client.push_rules(rules) && client.last_errno() == ENOMEM && commits == 1);
    fail_command = -1;
    lose_end_ack = true;
    assert(!client.push_rules(rules) && client.last_errno() == EAGAIN && commits == 2);
    lose_end_ack = false;
    assert(client.push_rules(rules) && commits == 3);
    assert(client.push_rules(ExpandedPolicy{}) && received_names.empty() && commits == 4);
    fail_command = KAUX_CMD_BEGIN;
    fail_errno = EPROTONOSUPPORT;
    assert(!client.push_rules(rules) && client.last_errno() == EPROTONOSUPPORT);
    fail_command = -1;
    wrong_ack = true;
    assert(!client.ping() && client.last_errno() == EPROTO);
    wrong_ack = false;
    const std::array<ApkEntry, 1> apks{ApkEntry{.ino = 1, .uid = 10000, .dev = 1}};
    assert(client.push_apks(apks));
    assert(active_rcvtimeo_sec == 3);
    assert(client.ping());
    std::puts("PASS v12 production serialization, name flags, bounded batches, END timeout, "
              "preflight, errno, lost ACK, empty rules and APK compatibility");
}
