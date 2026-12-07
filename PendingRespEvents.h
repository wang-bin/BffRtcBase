#pragma once

#include "EventSessionSnapshot.h"
#include "rtc.pb-c.h"

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace bff {

// 挂起 *_REQ 直至匹配的响应 / 超时 / 关信令。
// JOIN_REQ 等同 id 的 joined；其余等同 id 的 RESPONSE。
// key=SignalRequest.id（即 msg_id）；REQ/RESP 共用 extNum；从 arm（首次成功送出）起算 2s。
// track 时快照 EventLogger 会话，结算不再依赖当时全局身份（stop clearSession 后仍可归属本通）。
class PendingRespEvents {
public:
    static constexpr auto kTimeout = std::chrono::seconds{2};

    // 超时入队后触发；须派到信令队列并弱引用检查，禁止在超时线程上直接 flush/发送
    using DeliverFn = std::function<void()>;

    enum class EmitKind : uint8_t {
        Response, // 非 JOIN_REQ
        Joined,   // 仅 JOIN_REQ
    };

    PendingRespEvents();
    ~PendingRespEvents();

    PendingRespEvents(const PendingRespEvents&) = delete;
    PendingRespEvents& operator=(const PendingRespEvents&) = delete;

    void setDeliverFn(DeliverFn fn);

    // 登记关联；尚未起算超时。eventTimeMs<=0 则取当前墙钟。
    // respType=UNKNOWN：仅补发 REQ（如 JOIN_REQ）；EVENT_JOIN_RESP 仍由 joined 派生上报。
    void track(uint32_t reqId, Rtc__EventType reqType, Rtc__EventType respType, Rtc__Channel channel,
               std::optional<int64_t> extNum = std::nullopt, std::string extJson = {},
               int64_t eventTimeMs = 0, std::optional<EventSessionSnapshot> session = std::nullopt);

    // 首次成功交给传输后起算超时；重复调用忽略。
    void arm(uint32_t reqId);

    // 按 kind 匹配结算；REQ+RESP 一次入队后 flush。过期 REQ 用 trace_id=0。
    // errCode：仅写入 RESP（信令 Response.code）；REQ 仍为 0。joined 结算无 RESP 时可省略。
    void emit(uint32_t reqId, int64_t traceId, EmitKind kind, int32_t errCode = 0);

    // 关信令：未完成 REQ 全部以 trace_id=0 刷出（含从未 arm 的），再 flush。
    void flushAll();

private:
    struct Entry {
        Rtc__EventType reqType = RTC__EVENT_TYPE__EVENT_UNKNOWN;
        Rtc__EventType respType = RTC__EVENT_TYPE__EVENT_UNKNOWN; // UNKNOWN=仅挂 REQ
        Rtc__Channel channel = RTC__CHANNEL__CHANNEL_SFU;
        std::optional<int64_t> extNum; // REQ/RESP 共用
        std::string extJson;           // 仅 REQ
        int64_t eventTimeMs = 0;
        bool reqPending = true;
        std::optional<std::chrono::steady_clock::time_point> deadline;
        // track 时会话快照，覆盖响应 / 超时 / 关闭三条结算路径
        EventSessionSnapshot session;
    };

    void timerMain();
    void requestDeliver();
    void collectExpired(std::vector<std::pair<uint32_t, Entry>>& out);
    void dropReqSnapshot(Entry& e);

    std::mutex mtx_;
    std::condition_variable cv_;
    std::unordered_map<uint32_t, Entry> map_;
    DeliverFn deliver_;
    bool stop_ = false;
    std::thread timer_;
};

} // namespace bff
