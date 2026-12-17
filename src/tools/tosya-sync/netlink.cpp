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
        if (nlh->nlmsg_len < NLMSG_HDRLEN) {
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

    timeval tv{};
    tv.tv_sec = kRecvTimeoutSec;
    (void)::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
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

bool NetlinkClient::send_cmd_ack(std::uint8_t cmd, std::span<const AttrSpec> attrs) {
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

    last_err_ = 0;
    return true;
}

bool NetlinkClient::send_begin(std::uint32_t kind) {
    const AttrSpec attr{.type = KAUX_ATTR_KIND, .data = &kind, .len = sizeof(kind)};
    for (int attempt = 0; attempt < 4; ++attempt) {
        if (send_cmd_ack(KAUX_CMD_BEGIN, std::span<const AttrSpec>(&attr, 1)))
            return true;
        if (last_err_ != EBUSY)
            return false;
        ::usleep(200000);
    }
    return false;
}

bool NetlinkClient::send_batch(std::uint32_t count, const void* records, std::size_t len) {
    if (len == 0) {
        const AttrSpec attr{.type = KAUX_ATTR_COUNT, .data = &count, .len = sizeof(count)};
        return send_cmd_ack(KAUX_CMD_BATCH, std::span<const AttrSpec>(&attr, 1));
    }
    const AttrSpec attrs[2] = {
        {.type = KAUX_ATTR_COUNT, .data = &count, .len = sizeof(count)},
        {.type = KAUX_ATTR_RECORDS, .data = records, .len = len},
    };
    return send_cmd_ack(KAUX_CMD_BATCH, attrs);
}

bool NetlinkClient::send_end(std::uint32_t flags) {
    if (flags == 0u)
        return send_cmd_ack(KAUX_CMD_END, {});
    const AttrSpec attr{.type = KAUX_ATTR_FLAGS, .data = &flags, .len = sizeof(flags)};
    return send_cmd_ack(KAUX_CMD_END, std::span<const AttrSpec>(&attr, 1));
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

bool NetlinkClient::push_policy(std::span<const PolicyPair> pairs, bool defer_dir) {
    if (pairs.size() > kMaxPairs) {
        last_err_ = E2BIG;
        return false;
    }
    if (!send_begin(KAUX_KIND_POLICY))
        return false;

    const std::size_t per_batch = kMaxBatchPayload / sizeof(kaux_policy_rec);
    for (std::size_t off = 0; off < pairs.size(); off += per_batch) {
        const std::size_t chunk = std::min(per_batch, pairs.size() - off);
        if (!send_batch(static_cast<std::uint32_t>(chunk), pairs.data() + off,
                        chunk * sizeof(kaux_policy_rec)))
            return false;
    }

    return send_end(defer_dir ? KAUX_END_F_DEFER_DIR : 0u);
}

bool NetlinkClient::push_names(std::span<const HiddenName> names) {
    for (const auto& item : names) {
        const std::size_t pad = (item.name.size() + 3u) & ~std::size_t{3u};
        if (item.name.size() > kMaxBatchPayload || sizeof(kaux_name_rec) + pad > kMaxBatchPayload) {
            last_err_ = E2BIG;
            return false;
        }
    }
    if (!send_begin(KAUX_KIND_NAMES))
        return false;

    std::vector<std::uint8_t> records;
    records.reserve(kMaxBatchPayload);

    std::size_t idx = 0;
    while (idx < names.size()) {
        records.clear();
        std::uint32_t count = 0;

        while (idx < names.size()) {
            const auto& item = names[idx];
            const std::size_t nlen = item.name.size();
            const std::size_t pad = (nlen + 3u) & ~std::size_t{3u};
            const std::size_t rec_size = sizeof(kaux_name_rec) + pad;
            if (count > 0 && records.size() + rec_size > kMaxBatchPayload)
                break;
            if (records.size() + rec_size > kMaxBatchPayload) {
                last_err_ = E2BIG;
                return false;
            }

            const std::size_t at = records.size();
            records.resize(at + rec_size, 0);
            kaux_name_rec rec{};
            rec.caller = item.caller;
            rec.name_len = static_cast<std::uint32_t>(nlen);
            std::memcpy(records.data() + at, &rec, sizeof(rec));
            std::memcpy(records.data() + at + sizeof(rec), item.name.data(), nlen);
            ++count;
            ++idx;
        }

        if (!send_batch(count, records.data(), records.size()))
            return false;
    }

    return send_end(0u);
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

    return send_end(0u);
}

}  // namespace tosya_sync
