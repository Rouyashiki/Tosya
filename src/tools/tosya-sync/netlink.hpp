// SPDX-License-Identifier: GPL-2.0
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

#include "kaux.h"
#include "rules.hpp"

namespace tosya_sync {

struct ApkEntry {
    std::uint64_t ino = 0;
    std::uint32_t op = KAUX_OP_ADD;
    std::uint32_t uid = 0;
    std::uint32_t dev = 0;
};

class TosyaTransport {
public:
    TosyaTransport() = default;
    virtual ~TosyaTransport() = default;

    TosyaTransport(const TosyaTransport&) = delete;
    TosyaTransport& operator=(const TosyaTransport&) = delete;
    TosyaTransport(TosyaTransport&&) = delete;
    TosyaTransport& operator=(TosyaTransport&&) = delete;

    [[nodiscard]] virtual bool ping() = 0;
    [[nodiscard]] virtual std::optional<kaux_status> status() = 0;
    [[nodiscard]] virtual bool refresh() = 0;
    [[nodiscard]] virtual bool push_rules(const ExpandedPolicy& rules) = 0;
    [[nodiscard]] virtual bool push_apks(std::span<const ApkEntry> entries) = 0;
    [[nodiscard]] virtual int last_errno() const = 0;
};

class NetlinkClient final : public TosyaTransport {
public:
    static constexpr std::size_t kMaxPairs = 65536u;
    static constexpr std::size_t kMaxApks = 65536u;
    static constexpr std::size_t kMaxBatchPayload = 28672u;

    NetlinkClient() = default;
    ~NetlinkClient() override;

    NetlinkClient(const NetlinkClient&) = delete;
    NetlinkClient& operator=(const NetlinkClient&) = delete;
    NetlinkClient(NetlinkClient&&) = delete;
    NetlinkClient& operator=(NetlinkClient&&) = delete;

    [[nodiscard]] bool ping() override;
    [[nodiscard]] std::optional<kaux_status> status() override;
    [[nodiscard]] bool refresh() override;
    [[nodiscard]] bool push_rules(const ExpandedPolicy& rules) override;
    [[nodiscard]] bool push_apks(std::span<const ApkEntry> entries) override;
    [[nodiscard]] int last_errno() const override { return last_err_; }

private:
    struct AttrSpec {
        std::uint16_t type = 0;
        const void* data = nullptr;
        std::size_t len = 0;
    };

    void close_socket();
    void set_recv_timeout(int seconds);
    [[nodiscard]] bool ensure_connected();
    [[nodiscard]] bool send_cmd_ack(std::uint8_t cmd, std::span<const AttrSpec> attrs,
                                    int timeout_sec = 0);
    [[nodiscard]] bool send_begin(std::uint32_t kind, const kaux_rule_counts* counts = nullptr);
    [[nodiscard]] bool send_batch(std::uint32_t count, const void* records, std::size_t len,
                                  std::optional<std::uint32_t> section = std::nullopt);
    [[nodiscard]] bool send_end();

    int fd_ = -1;
    std::uint16_t family_id_ = 0;
    std::uint32_t seq_ = 1;
    int recv_timeout_sec_ = 0;
    int last_err_ = 0;
};

}  // namespace tosya_sync
