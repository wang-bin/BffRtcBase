#pragma once

#include "EventSessionSnapshot.h"
#include "rtc.pb-c.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace bff {

// 通话事件上报：未校时先落 raw 盘，校时后加 offset 发送；发送失败保留积压；flush 按 EventLogs 批量交给信令（channel: 0-SFU, 1-MESH）。
class EventLogger {
public:
    // 返回 true 表示已交给信令发送；false 则落盘等待后续 flush。
    using SendFn = std::function<bool(const Rtc__EventLogs&)>;

    using ScheduleFlushFn = std::function<void()>;

    using SessionSnapshot = EventSessionSnapshot;

    struct LogItem {
        Rtc__EventType type = RTC__EVENT_TYPE__EVENT_UNKNOWN;
        Rtc__Channel channel = RTC__CHANNEL__CHANNEL_SFU;
        std::optional<int64_t> extNum;
        std::string extJson;
        int32_t errCode = 0;
        int64_t eventTimeMs = 0;
        int64_t traceId = 0;
        uint32_t msgId = 0;
        // 显式快照中的空字段也属于原会话。
        std::optional<SessionSnapshot> session;
    };

    static EventLogger& shared();

    void setSendFn(SendFn sendFn);
    void setScheduleFlushFn(ScheduleFlushFn fn);
    void setIdentity(std::string roomId, std::string peerId);
    // 在同一个锁内补齐身份并填入缓存校时，已有校时优先。
    void setIdentity(std::string roomId, std::string peerId, std::optional<int64_t> cachedOffset);
    void clearSession();
    // 原子地取出并清空活跃会话，留给关闭中的信令使用。
    SessionSnapshot clearSessionAndSnapshot();
    SessionSnapshot sessionSnapshot();
    // nodelist 校时完成后调用；会校正排队事件并 flush。
    void onClockOffset(int64_t offsetMs);
    // 安装当前校时值。调用者在释放外部锁后触发 flush。
    void setClockOffset(int64_t offsetMs);
    std::optional<int64_t> clockOffset();
    void flush();
    void scheduleFlush();

    // channel：SFU/Mesh 通道（0-SFU, 1-MESH）；extNum 无约定则不传；errCode 少用；
    // traceId：透传信令 response.trace_id（NOTIFY 等）；msgId：发送信令时对应 SignalRequest.id
    // flushNow=false：只入队，由调用方随后 flush（REQ+RESP 同批）
    void log(Rtc__EventType type, Rtc__Channel channel = RTC__CHANNEL__CHANNEL_SFU,
             std::optional<int64_t> extNum = std::nullopt, std::string extJson = {},
             int32_t errCode = 0, int64_t eventTimeMs = 0, int64_t traceId = 0,
             uint32_t msgId = 0, bool flushNow = true);

    // 同锁一次入队多条（REQ+RESP）；分包时尽量不拆同 msg_id 的一对
    void logMany(std::vector<LogItem> items, bool flushNow = true);

    // 成对入队后立即 flush；无可用 clockOffset 的条目尝试写入 raw 积压。
    void logAndFlush(std::vector<LogItem> items);

    void invite();
    void ringing();
    void accept();
    void accepted();
    void hangup(Rtc__HangupReason reason);

private:
    EventLogger();
    ~EventLogger();
    EventLogger(const EventLogger&) = delete;
    EventLogger& operator=(const EventLogger&) = delete;

    enum class FlushPolicy : uint8_t { Defer, Schedule, Immediate };
    void enqueue(std::vector<LogItem> items, FlushPolicy policy);

    struct Private;
    std::unique_ptr<Private> d;
};

} // namespace bff
