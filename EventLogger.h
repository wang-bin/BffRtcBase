#pragma once

#include "rtc.pb-c.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>

namespace bff {

// 通话事件上报：校时前进内存队列，发送失败落盘，下次带 room_id 再发；flush 按 EventLogs 批量交给信令（channel: 0-SFU, 1-MESH）。
class EventLogger {
public:
    // 返回 true 表示已交给信令发送；false 则落盘等待后续 flush。
    using SendFn = std::function<bool(const Rtc__EventLogs&)>;

    static EventLogger& shared();

    void setSendFn(SendFn sendFn);
    void setIdentity(std::string roomId, std::string peerId);
    // 在同一个锁内补齐身份并填入缓存校时，已有校时优先。
    void setIdentity(std::string roomId, std::string peerId, std::optional<int64_t> cachedOffset);
    // 通话结束（flush 之后）调用：清 room/peer 与校时，避免下一通前置事件串旧身份。
    // 同时清 clockOffset，使 invite/INIT 等先入队，等 setIdentity 补空字段后再发。
    void clearSession();
    // nodelist 校时完成后调用；会校正排队事件并 flush。
    void onClockOffset(int64_t offsetMs);
    // 安装当前校时值。调用者在释放外部锁后触发 flush。
    void setClockOffset(int64_t offsetMs);
    std::optional<int64_t> clockOffset();
    void flush();

    // channel：SFU/Mesh 通道（0-SFU, 1-MESH）；extNum 无约定则不传；errCode 少用；
    // traceId：透传信令 response.trace_id（NOTIFY 等）；msgId：发送信令时对应 SignalRequest.id
    void log(Rtc__EventType type, Rtc__Channel channel = RTC__CHANNEL__CHANNEL_SFU,
             std::optional<int64_t> extNum = std::nullopt, std::string extJson = {},
             int32_t errCode = 0, int64_t eventTimeMs = 0, int64_t traceId = 0,
             uint32_t msgId = 0);

    void invite();
    void ringing();
    void accept();
    void hangup(Rtc__HangupReason reason);

private:
    EventLogger();
    ~EventLogger();
    EventLogger(const EventLogger&) = delete;
    EventLogger& operator=(const EventLogger&) = delete;

    struct Private;
    std::unique_ptr<Private> d;
};

} // namespace bff
