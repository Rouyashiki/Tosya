// SPDX-License-Identifier: GPL-2.0
#include "netlink.hpp"

#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <type_traits>
#include <utility>
#include <vector>

namespace tosya_sync {
namespace {

constexpr int kRecvTimeoutSec = 3;
constexpr int kEndRecvTimeoutSec = 30;

static_assert(sizeof(PolicyPair) == sizeof(kaux_policy_rec));
static_assert(offsetof(PolicyPair, caller) == offsetof(kaux_policy_rec, caller));
static_assert(offsetof(PolicyPair, target) == offsetof(kaux_policy_rec, target));
static_assert(std::is_trivially_copyable_v<PolicyPair>);
static_assert(NetlinkClient::kMaxBatchPayload <= KAUX_BATCH_BYTES);

[[nodiscard]] bool send_all_nl(int fd, const void* buf, std::size_t len, int& err_out) {
    for (;;) {
        const ssize_t n = ::send(fd, buf, len, 0);
        if (std::cmp_equal(n, len))
            return true;
        if (n < 0 && errno == EINTR)
            continue;
        err_out = n < 0 ? errno : EIO;
        return false;
    }
}

[[nodiscard]] ssize_t recv_nl_seq(int fd, void* buf, std::size_t cap, std::uint32_t want_seq,
                                  int& err_out) {
    for (int tries = 0; tries < 8; ++tries) {
        const ssize_t n = ::recv(fd, buf, cap, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            err_out = errno;
            return -1;
        }
        if (static_cast<std::size_t>(n) < NLMSG_HDRLEN) {
            err_out = EIO;
            return -1;
        }
        const auto* nlh = static_cast<const nlmsghdr*>(buf);
        if (nlh->nlmsg_len < NLMSG_HDRLEN || std::cmp_greater(nlh->nlmsg_len, n)) {
            err_out = EPROTO;
            return -1;
        }
        if (nlh->nlmsg_seq == want_seq)
            return n;
    }
    err_out = EPROTO;
    return -1;
}

}  // namespace

NetlinkClient::~NetlinkClient() {
    close_socket();
}

void NetlinkClient::close_socket() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    family_id_ = 0;
    recv_timeout_sec_ = 0;
}

void NetlinkClient::set_recv_timeout(int seconds) {
    if (fd_ < 0 || recv_timeout_sec_ == seconds)
        return;
    timeval tv{};
    tv.tv_sec = seconds;
    if (::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0)
        recv_timeout_sec_ = seconds;
}

bool NetlinkClient::ensure_connected() {
    if (fd_ >= 0 && family_id_ != 0)
        return true;
    close_socket();

    fd_ = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (fd_ < 0) {
        last_err_ = errno;
        return false;
    }

    sockaddr_nl sa{};
    sa.nl_family = AF_NETLINK;
    if (::bind(fd_, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) < 0) {
        last_err_ = errno;
        close_socket();
        return false;
    }

    set_recv_timeout(kRecvTimeoutSec);
#ifdef NETLINK_CAP_ACK
    const int cap_ack = 1;
    (void)::setsockopt(fd_, SOL_NETLINK, NETLINK_CAP_ACK, &cap_ack, sizeof(cap_ack));
#endif

    std::vector<std::uint8_t> buf(4096, 0);
    auto* nlh = reinterpret_cast<nlmsghdr*>(buf.data());
    auto* gh = reinterpret_cast<genlmsghdr*>(NLMSG_DATA(nlh));
    const std::uint32_t seq = seq_++;

    nlh->nlmsg_type = GENL_ID_CTRL;
    nlh->nlmsg_flags = NLM_F_REQUEST;
    nlh->nlmsg_seq = seq;
    gh->cmd = CTRL_CMD_GETFAMILY;
    gh->version = 1;

    const char fam[] = KAUX_FAMILY_NAME;
    std::size_t total = NLMSG_HDRLEN + GENL_HDRLEN;
    auto* attr = reinterpret_cast<nlattr*>(buf.data() + total);
    attr->nla_type = CTRL_ATTR_FAMILY_NAME;
    attr->nla_len = static_cast<std::uint16_t>(NLA_HDRLEN + sizeof(fam));
    std::memcpy(buf.data() + total + NLA_HDRLEN, fam, sizeof(fam));
    total += NLA_ALIGN(attr->nla_len);
    nlh->nlmsg_len = static_cast<std::uint32_t>(total);

    if (!send_all_nl(fd_, buf.data(), total, last_err_)) {
        close_socket();
        return false;
    }

    const ssize_t n = recv_nl_seq(fd_, buf.data(), buf.size(), seq, last_err_);
    if (n < 0) {
        close_socket();
        return false;
    }
    if (nlh->nlmsg_type == NLMSG_ERROR) {
        if (static_cast<std::size_t>(n) < NLMSG_HDRLEN + sizeof(nlmsgerr) ||
            nlh->nlmsg_len < NLMSG_HDRLEN + sizeof(nlmsgerr)) {
            last_err_ = EPROTO;
            close_socket();
            return false;
        }
        const auto* err = reinterpret_cast<const nlmsgerr*>(NLMSG_DATA(nlh));
        last_err_ = err->error < 0 ? -err->error : ENOENT;
        close_socket();
        return false;
    }

    const std::size_t msg_len = nlh->nlmsg_len;
    if (std::cmp_greater(msg_len, n) || msg_len < NLMSG_HDRLEN + GENL_HDRLEN) {
        last_err_ = EPROTO;
        close_socket();
        return false;
    }

    std::size_t off = NLMSG_HDRLEN + GENL_HDRLEN;
    while (msg_len - off >= NLA_HDRLEN) {
        nlattr ra{};
        std::memcpy(&ra, buf.data() + off, sizeof(ra));
        if (ra.nla_len < NLA_HDRLEN || ra.nla_len > msg_len - off)
            break;
        if ((ra.nla_type & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID &&
            ra.nla_len >= NLA_HDRLEN + sizeof(std::uint16_t)) {
            std::uint16_t id = 0;
            std::memcpy(&id, buf.data() + off + NLA_HDRLEN, sizeof(id));
            if (id != 0) {
                family_id_ = id;
                last_err_ = 0;
                return true;
            }
        }
        const std::size_t step = NLA_ALIGN(ra.nla_len);
        if (step > msg_len - off)
            break;
        off += step;
    }

    last_err_ = ENOENT;
    close_socket();
    return false;
}

bool NetlinkClient::send_cmd_ack(std::uint8_t cmd, std::span<const AttrSpec> attrs,
                                 int timeout_sec) {
    if (!ensure_connected())
        return false;

    std::size_t attrs_bytes = 0;
    for (const auto& a : attrs) {
        if (a.len > kMaxBatchPayload) {
            last_err_ = E2BIG;
            return false;
        }
        attrs_bytes += NLA_ALIGN(NLA_HDRLEN + a.len);
    }

    std::vector<std::uint8_t> buf(NLMSG_HDRLEN + GENL_HDRLEN + attrs_bytes + 64, 0);
    auto* nlh = reinterpret_cast<nlmsghdr*>(buf.data());
    auto* gh = reinterpret_cast<genlmsghdr*>(NLMSG_DATA(nlh));
    const std::uint32_t seq = seq_++;

    nlh->nlmsg_type = family_id_;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = seq;
    gh->cmd = cmd;
    gh->version = KAUX_FAMILY_VERSION;

    std::size_t total = NLMSG_HDRLEN + GENL_HDRLEN;
    for (const auto& a : attrs) {
        auto* na = reinterpret_cast<nlattr*>(buf.data() + total);
        na->nla_type = a.type;
        na->nla_len = static_cast<std::uint16_t>(NLA_HDRLEN + a.len);
        if (a.data != nullptr && a.len > 0)
            std::memcpy(buf.data() + total + NLA_HDRLEN, a.data, a.len);
        total += NLA_ALIGN(na->nla_len);
    }
    nlh->nlmsg_len = static_cast<std::uint32_t>(total);

    const bool override_timeout = timeout_sec > 0 && timeout_sec != kRecvTimeoutSec;
    if (override_timeout)
        set_recv_timeout(timeout_sec);
    const bool ok = [&]() -> bool {
        if (!send_all_nl(fd_, buf.data(), total, last_err_)) {
            close_socket();
            return false;
        }

        std::uint8_t rep[512];
        const ssize_t n = recv_nl_seq(fd_, rep, sizeof(rep), seq, last_err_);
        if (n < 0) {
            close_socket();
            return false;
        }

        const auto* rh = reinterpret_cast<const nlmsghdr*>(rep);
        if (rh->nlmsg_type == NLMSG_ERROR) {
            if (static_cast<std::size_t>(n) < NLMSG_HDRLEN + sizeof(nlmsgerr) ||
                rh->nlmsg_len < NLMSG_HDRLEN + sizeof(nlmsgerr)) {
                last_err_ = EPROTO;
                close_socket();
                return false;
            }
            const auto* err = reinterpret_cast<const nlmsgerr*>(NLMSG_DATA(rh));
            if (err->error == 0) {
                last_err_ = 0;
                return true;
            }
            last_err_ = err->error < 0 ? -err->error : EIO;
            if (last_err_ == ENOENT || last_err_ == EPROTONOSUPPORT)
                close_socket();
            return false;
        }

        last_err_ = EPROTO;
        close_socket();
        return false;
    }();
    if (override_timeout)
        set_recv_timeout(kRecvTimeoutSec);
    return ok;
}

bool NetlinkClient::send_begin(std::uint32_t kind, const kaux_rule_counts* counts) {
    const AttrSpec attrs[] = {
        {.type = KAUX_ATTR_KIND, .data = &kind, .len = sizeof(kind)},
        {.type = KAUX_ATTR_COUNTS, .data = counts, .len = sizeof(kaux_rule_counts)},
    };
    for (int attempt = 0; attempt < 4; ++attempt) {
        if (send_cmd_ack(KAUX_CMD_BEGIN, std::span(attrs).first(counts ? 2 : 1)))
            return true;
        if (last_err_ != EBUSY)
            return false;
        ::usleep(200000);
    }
    return false;
}

bool NetlinkClient::send_batch(std::uint32_t count, const void* records, std::size_t len,
                               std::optional<std::uint32_t> section) {
    const AttrSpec attrs[] = {
        {.type = KAUX_ATTR_COUNT, .data = &count, .len = sizeof(count)},
        {.type = KAUX_ATTR_RECORDS, .data = records, .len = len},
        {.type = KAUX_ATTR_SECTION,
         .data = section ? &*section : nullptr,
         .len = sizeof(std::uint32_t)},
    };
    return send_cmd_ack(KAUX_CMD_BATCH, std::span(attrs).first(section ? 3 : 2));
}

bool NetlinkClient::send_end() {
    return send_cmd_ack(KAUX_CMD_END, {}, kEndRecvTimeoutSec);
}

bool NetlinkClient::ping() {
    return send_cmd_ack(KAUX_CMD_PING, {});
}

bool NetlinkClient::refresh() {
    return send_cmd_ack(KAUX_CMD_REFRESH, {});
}

std::optional<kaux_status> NetlinkClient::status() {
    if (!ensure_connected())
        return std::nullopt;

    std::vector<std::uint8_t> buf(4096, 0);
    auto* nlh = reinterpret_cast<nlmsghdr*>(buf.data());
    auto* gh = reinterpret_cast<genlmsghdr*>(NLMSG_DATA(nlh));
    const std::uint32_t seq = seq_++;

    nlh->nlmsg_type = family_id_;
    nlh->nlmsg_flags = NLM_F_REQUEST;
    nlh->nlmsg_seq = seq;
    gh->cmd = KAUX_CMD_STATUS;
    gh->version = KAUX_FAMILY_VERSION;
    nlh->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;

    if (!send_all_nl(fd_, buf.data(), nlh->nlmsg_len, last_err_)) {
        close_socket();
        return std::nullopt;
    }

    const ssize_t n = recv_nl_seq(fd_, buf.data(), buf.size(), seq, last_err_);
    if (n < 0) {
        close_socket();
        return std::nullopt;
    }
    if (nlh->nlmsg_type == NLMSG_ERROR) {
        if (static_cast<std::size_t>(n) < NLMSG_HDRLEN + sizeof(nlmsgerr) ||
            nlh->nlmsg_len < NLMSG_HDRLEN + sizeof(nlmsgerr)) {
            last_err_ = EPROTO;
            close_socket();
            return std::nullopt;
        }
        const auto* err = reinterpret_cast<const nlmsgerr*>(NLMSG_DATA(nlh));
        last_err_ = err->error < 0 ? -err->error : EPROTO;
        if (last_err_ == EPROTONOSUPPORT)
            close_socket();
        return std::nullopt;
    }

    const std::size_t msg_len = nlh->nlmsg_len;
    if (std::cmp_greater(msg_len, n) || msg_len < NLMSG_HDRLEN + GENL_HDRLEN) {
        last_err_ = EPROTO;
        close_socket();
        return std::nullopt;
    }

    std::size_t off = NLMSG_HDRLEN + GENL_HDRLEN;
    while (msg_len - off >= NLA_HDRLEN) {
        nlattr ra{};
        std::memcpy(&ra, buf.data() + off, sizeof(ra));
        if (ra.nla_len < NLA_HDRLEN || ra.nla_len > msg_len - off)
            break;
        if ((ra.nla_type & NLA_TYPE_MASK) == KAUX_ATTR_STATUS &&
            ra.nla_len >= NLA_HDRLEN + sizeof(kaux_status)) {
            kaux_status st{};
            std::memcpy(&st, buf.data() + off + NLA_HDRLEN, sizeof(st));
            if (st.magic != KAUX_STATUS_MAGIC || st.size != sizeof(st) ||
                st.version != KAUX_FAMILY_VERSION) {
                last_err_ = EBADMSG;
                return std::nullopt;
            }
            last_err_ = 0;
            return st;
        }
        const std::size_t step = NLA_ALIGN(ra.nla_len);
        if (step > msg_len - off)
            break;
        off += step;
    }

    last_err_ = ENOENT;
    return std::nullopt;
}

bool NetlinkClient::push_rules(const ExpandedPolicy& rules) {
    if (rules.error || rules.uid_pairs.size() > KAUX_MAX_UID_PAIRS ||
        rules.names.size() > KAUX_MAX_NAMES || rules.name_pairs.size() > KAUX_MAX_PACKAGE_PAIRS) {
        last_err_ = rules.error ? rules.error : E2BIG;
        return false;
    }
    if (!rules.name_flags.empty() && rules.name_flags.size() != rules.names.size()) {
        last_err_ = EINVAL;
        return false;
    }
    for (const auto flags : rules.name_flags) {
        if ((flags & ~KAUX_NAME_F_VALID) != 0u) {
            last_err_ = EINVAL;
            return false;
        }
    }
    for (const auto& name : rules.names) {
        if (name.empty() || name.size() > KAUX_MAX_NAME_LEN || !is_valid_package_name(name)) {
            last_err_ = EINVAL;
            return false;
        }
    }
    for (const auto& pair : rules.name_pairs) {
        if (pair.name_id == 0 || pair.name_id > rules.names.size()) {
            last_err_ = EINVAL;
            return false;
        }
    }
    const kaux_rule_counts counts{
        .uid_pairs = static_cast<std::uint32_t>(rules.uid_pairs.size()),
        .names = static_cast<std::uint32_t>(rules.names.size()),
        .package_pairs = static_cast<std::uint32_t>(rules.name_pairs.size()),
    };
    if (!send_begin(KAUX_KIND_RULES, &counts))
        return false;

    const auto fixed = [&](const auto& records, std::uint32_t section) {
        using Record = typename std::remove_cvref_t<decltype(records)>::value_type;
        const auto per_batch = kMaxBatchPayload / sizeof(Record);
        for (std::size_t off = 0; off < records.size(); off += per_batch) {
            const auto n = std::min(per_batch, records.size() - off);
            if (!send_batch(static_cast<std::uint32_t>(n), records.data() + off, n * sizeof(Record),
                            section))
                return false;
        }
        return true;
    };
    static_assert(sizeof(NamePair) == sizeof(kaux_name_pair));
    static_assert(offsetof(NamePair, name_id) == offsetof(kaux_name_pair, name_id));
    static_assert(std::is_trivially_copyable_v<NamePair>);
    if (!fixed(rules.uid_pairs, KAUX_SECTION_UIDS))
        return false;

    std::vector<std::uint8_t> records;
    records.reserve(kMaxBatchPayload);
    std::size_t idx = 0;
    while (idx < rules.names.size()) {
        records.clear();
        std::uint32_t count = 0;
        while (idx < rules.names.size()) {
            const auto& name = rules.names[idx];
            const auto padded = (name.size() + 3u) & ~std::size_t{3u};
            const auto bytes = sizeof(kaux_name_rec) + padded;
            if (records.size() + bytes > kMaxBatchPayload)
                break;
            const auto at = records.size();
            records.resize(at + bytes, 0);
            const std::uint16_t flags = rules.name_flags.empty() ? 0u : rules.name_flags[idx];
            const kaux_name_rec rec{
                .name_id = static_cast<std::uint32_t>(idx + 1),
                .name_len = static_cast<std::uint16_t>(name.size()),
                .flags = flags,
            };
            std::memcpy(records.data() + at, &rec, sizeof(rec));
            std::memcpy(records.data() + at + sizeof(rec), name.data(), name.size());
            ++idx;
            ++count;
        }
        if (!send_batch(count, records.data(), records.size(), KAUX_SECTION_NAMES))
            return false;
    }
    return fixed(rules.name_pairs, KAUX_SECTION_RELATIONS) && send_end();
}

bool NetlinkClient::push_apks(std::span<const ApkEntry> entries) {
    if (entries.size() > kMaxApks) {
        last_err_ = E2BIG;
        return false;
    }
    if (!send_begin(KAUX_KIND_APKS))
        return false;

    const std::size_t per_batch = kMaxBatchPayload / sizeof(kaux_apk_rec);
    std::vector<kaux_apk_rec> batch;
    batch.reserve(std::min(entries.size(), per_batch));

    for (std::size_t off = 0; off < entries.size(); off += per_batch) {
        const std::size_t chunk = std::min(per_batch, entries.size() - off);
        batch.clear();
        for (std::size_t i = 0; i < chunk; ++i) {
            const auto& e = entries[off + i];
            batch.push_back(kaux_apk_rec{
                .ino = e.ino,
                .op = e.op,
                .uid = e.uid,
                .dev = e.dev,
                .pad = 0u,
            });
        }
        if (!send_batch(static_cast<std::uint32_t>(chunk), batch.data(),
                        batch.size() * sizeof(kaux_apk_rec)))
            return false;
    }

    return send_end();
}

}  // namespace tosya_sync
