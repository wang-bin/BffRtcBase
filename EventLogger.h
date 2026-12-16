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

// 通话事件上报：发送失败只回内存；stop/persistPending 时落盘，下次 flush 再补发。
class EventLogger {
public:
    enum class SendResult : uint8_t { Success, Failed };
    using SendCompletion = std::function<void(SendResult)>;
    // events 仅在调用期间有效。提交失败返回 false；已提交请求由回包或信令关闭结算。
    using SendFn = std::function<bool(const Rtc__EventLogs& events, SendCompletion completion)>;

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
    // 屏障：调用前已入队的事件随下一轮发送结算后回调 done。本轮内存事件全部确认为 true；
    // 发送失败、未校时留存、无发送通道或被 persistPending 打断为 false。done 在工作线程调用。
    using FlushCallback = std::function<void(bool ok)>;
    void flush(FlushCallback done);
    // stop 收尾：在途批次结算后直接落盘，供后续 flush 补发。
    void persistPending();

    // channel：SFU/Mesh 通道（0-SFU, 1-MESH）；extNum 无约定则不传；errCode 少用；
    // traceId：透传信令 response.trace_id（NOTIFY 等）；msgId：发送信令时对应 SignalRequest.id
    // flushNow=false：只入队，由调用方随后 flush（REQ+RESP 同批）
    void log(Rtc__EventType type, Rtc__Channel channel = RTC__CHANNEL__CHANNEL_SFU,
             std::optional<int64_t> extNum = std::nullopt, std::string extJson = {},
             int32_t errCode = 0, int64_t eventTimeMs = 0, int64_t traceId = 0,
             uint32_t msgId = 0, bool flushNow = true);

    // 同锁一次入队多条（REQ+RESP）；分包时尽量不拆同 msg_id 的一对
    void logMany(std::vector<LogItem> items, bool flushNow = true);

    // 成对入队后立即 flush（失败仍只回内存，不落盘）。
    void logAndFlush(std::vector<LogItem> items);

    // extJson：与 EVENT_INIT 相同的 os/osver/appver/role（可空）
    void invite(std::string extJson = {});
    void ringing(std::string extJson = {});
    void accept();
    void accepted();
    // extJson：与 LEAVE_REQ 相同，选中连接最近一次统计的 EventLog JSON（可空）
    void hangup(Rtc__HangupReason reason, std::string extJson = {});

private:
    EventLogger();
    ~EventLogger();
    EventLogger(const EventLogger&) = delete;
    EventLogger& operator=(const EventLogger&) = delete;

    friend class PendingRespEvents;
    static void traceLogItems(const std::vector<LogItem>& items);

    enum class FlushPolicy : uint8_t { Defer, Schedule, Immediate };
    void enqueue(std::vector<LogItem>&& items, FlushPolicy policy);

    struct Private;
    std::unique_ptr<Private> d;
};

} // namespace bff
