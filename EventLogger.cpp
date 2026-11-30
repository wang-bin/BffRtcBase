#include "EventLogger.h"

#include "FileLogger.hpp"
#include "Log.hpp"
#include "defs.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <deque>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <optional>
#include <utility>
#include <vector>

#define TAG "rtc.event"

using namespace std;
namespace fs = std::filesystem;

namespace bff {

namespace {

constexpr const char* kPendingFileName = "event_log_pending.bin";
// 单次信令 EventLogs 条数上限（硬顶）；同 msg_id 的 REQ/RESP 在切点前截断，整对留给下一批
constexpr size_t kMaxBatchEvents = 50;

int64_t WallNowMs() {
    return chrono::duration_cast<chrono::milliseconds>(
               chrono::system_clock::now().time_since_epoch())
        / 1ms;
}

struct PendingEvent {
    Rtc__EventType type = RTC__EVENT_TYPE__EVENT_UNKNOWN;
    int32_t errCode = 0;
    optional<int64_t> extNum; // 无约定则空，与语义 0 区分
    string extJson;
    Rtc__Channel channel = RTC__CHANNEL__CHANNEL_SFU;
    int64_t rawTimeMs = 0; // 未加 clockOffset 的墙钟
    int64_t traceId = 0;   // 信令 response.trace_id，NOTIFY 等透传
    uint32_t msgId = 0;    // 发送信令时对应 SignalRequest.id
    string roomId;
    string peerId;
    optional<int64_t> clockOffset; // 显式快照未校时时使用原始墙钟
    bool hasSessionSnapshot = false;
};

Rtc__EventLog MakeEventLog(PendingEvent& e, int64_t offset) {
    Rtc__EventLog msg = RTC__EVENT_LOG__INIT;
    msg.source = RTC__SOURCE__SOURCE_CLIENT;
    msg.channel = e.channel;
    msg.event_type = e.type;
    msg.event_time = e.rawTimeMs + e.clockOffset.value_or(offset);
    msg.err_code = e.errCode;
    msg.trace_id = e.traceId;
    msg.msg_id = e.msgId;
    if (e.extNum) {
        msg.ext_num = *e.extNum;
    }
    if (!e.roomId.empty()) {
        msg.room_id = e.roomId.data();
    }
    if (!e.peerId.empty()) {
        msg.peer_id = e.peerId.data();
    }
    if (!e.extJson.empty()) {
        msg.ext_json = e.extJson.data();
    }
    return msg;
}

string PendingPath(const string& dir) {
    if (dir.empty()) {
        return {};
    }
    return (fs::path(dir) / kPendingFileName).string();
}

bool AppendPacked(const string& path, const uint8_t* data, size_t len) {
    if (path.empty() || !data || len == 0) {
        return false;
    }
    error_code ec;
    fs::create_directories(fs::path(path).parent_path(), ec);
    ofstream out(path, ios::binary | ios::app);
    if (!out) {
        return false;
    }
    const uint32_t n = static_cast<uint32_t>(len);
    out.write(reinterpret_cast<const char*>(&n), sizeof(n));
    out.write(reinterpret_cast<const char*>(data), static_cast<streamsize>(len));
    out.close();
    return static_cast<bool>(out);
}

vector<vector<uint8_t>> LoadPacked(const string& path) {
    vector<vector<uint8_t>> out;
    if (path.empty() || !fs::exists(path)) {
        return out;
    }
    ifstream in(path, ios::binary);
    if (!in) {
        return out;
    }
    while (in) {
        uint32_t n = 0;
        in.read(reinterpret_cast<char*>(&n), sizeof(n));
        if (!in || n == 0 || n > 1024 * 1024) {
            break;
        }
        vector<uint8_t> buf(n);
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<streamsize>(n));
        if (!in) {
            break;
        }
        out.push_back(std::move(buf));
    }
    return out;
}

bool PackAndAppend(const string& path, const Rtc__EventLog& msg) {
    const size_t sz = rtc__event_log__get_packed_size(&msg);
    vector<uint8_t> buf(sz);
    rtc__event_log__pack(&msg, buf.data());
    return AppendPacked(path, buf.data(), buf.size());
}

// 在同目录原子替换积压文件；写入或重命名失败时保留旧文件。
bool ReplacePendingFile(const string& path, const vector<vector<uint8_t>>& packed) {
    if (path.empty()) {
        return false;
    }
    error_code ec;
    if (packed.empty()) {
        fs::remove(path, ec);
        return !ec;
    }
    const string tmp = path + ".tmp";
    fs::remove(tmp, ec);
    if (ec) {
        return false;
    }
    for (const auto& buf : packed) {
        if (!AppendPacked(tmp, buf.data(), buf.size())) {
            fs::remove(tmp, ec);
            return false; // 旧 pending 未动，下次仍从原文件重试
        }
    }
    fs::rename(tmp, path, ec);
    if (ec) {
        fs::remove(tmp, ec);
        return false;
    }
    return true;
}

} // namespace

struct EventLogger::Private {
    mutex mtx;
    // 串行化 flush 的发送与落盘，避免并发读同一 pending / 删文件误伤
    mutex flush_mtx;
    SendFn sendFn;
    string roomId;
    string peerId;
    optional<int64_t> clockOffset; // 未设置前事件只入队不发送
    deque<PendingEvent> queue;
};

EventLogger& EventLogger::shared() {
    static EventLogger inst;
    return inst;
}

EventLogger::EventLogger()
    : d(make_unique<Private>()) {}

EventLogger::~EventLogger() = default;

void EventLogger::setSendFn(SendFn sendFn) {
    const scoped_lock lock(d->mtx);
    d->sendFn = std::move(sendFn);
}

void EventLogger::setIdentity(string roomId, string peerId) {
    setIdentity(std::move(roomId), std::move(peerId), nullopt);
}

void EventLogger::setIdentity(string roomId, string peerId, optional<int64_t> cachedOffset) {
    {
        const scoped_lock lock(d->mtx);
        if (!d->clockOffset && cachedOffset) {
            d->clockOffset = cachedOffset;
        }
        d->roomId = std::move(roomId);
        d->peerId = std::move(peerId);
        for (auto& e : d->queue) {
            if (e.hasSessionSnapshot) {
                continue;
            }
            if (e.roomId.empty()) {
                e.roomId = d->roomId;
            }
            if (e.peerId.empty()) {
                e.peerId = d->peerId;
            }
        }
    }
    flush();
}

void EventLogger::clearSession() {
    clearSessionAndSnapshot();
}

EventLogger::SessionSnapshot EventLogger::clearSessionAndSnapshot() {
    const scoped_lock lock(d->mtx);
    return {exchange(d->roomId, {}), exchange(d->peerId, {}), exchange(d->clockOffset, nullopt)};
}

EventLogger::SessionSnapshot EventLogger::sessionSnapshot() {
    const scoped_lock lock(d->mtx);
    return {d->roomId, d->peerId, d->clockOffset};
}

void EventLogger::onClockOffset(int64_t offsetMs) {
    setClockOffset(offsetMs);
    flush();
}

void EventLogger::setClockOffset(int64_t offsetMs) {
    const scoped_lock lock(d->mtx);
    d->clockOffset = offsetMs;
}

optional<int64_t> EventLogger::clockOffset() {
    const scoped_lock lock(d->mtx);
    return d->clockOffset;
}

void EventLogger::invite() {
    log(RTC__EVENT_TYPE__EVENT_INVITE);
}

void EventLogger::ringing() {
    log(RTC__EVENT_TYPE__EVENT_RINGING);
}

void EventLogger::accept() {
    log(RTC__EVENT_TYPE__EVENT_ACCEPT);
}

void EventLogger::hangup(Rtc__HangupReason reason) {
    log(RTC__EVENT_TYPE__EVENT_HANGUP, RTC__CHANNEL__CHANNEL_SFU, static_cast<int64_t>(reason));
}

void EventLogger::log(Rtc__EventType type, Rtc__Channel channel, optional<int64_t> extNum, string extJson,
                      int32_t errCode, int64_t eventTimeMs, int64_t traceId, uint32_t msgId, bool flushNow) {
    logMany({{type, channel, extNum, std::move(extJson), errCode, eventTimeMs, traceId, msgId}}, flushNow);
}

void EventLogger::logMany(vector<LogItem> items, bool flushNow) {
    if (items.empty()) {
        return;
    }
    bool shouldFlush = false;
    {
        const scoped_lock lock(d->mtx);
        bool anyItemSession = false;
        for (auto& item : items) {
            if (item.session) {
                anyItemSession = true;
            }
            PendingEvent e{
                .type = item.type,
                .errCode = item.errCode,
                .extNum = item.extNum,
                .extJson = std::move(item.extJson),
                .channel = item.channel,
                .rawTimeMs = item.eventTimeMs > 0 ? item.eventTimeMs : WallNowMs(),
                .traceId = item.traceId,
                .msgId = item.msgId,
                .roomId = item.session ? std::move(item.session->roomId) : d->roomId,
                .peerId = item.session ? std::move(item.session->peerId) : d->peerId,
                .clockOffset = item.session ? optional{item.session->clockOffset.value_or(0)} : nullopt,
                .hasSessionSnapshot = item.session.has_value(),
            };
            d->queue.push_back(std::move(e));
        }
        // 显式会话快照即使未校时，也可按原始墙钟立即发送。
        shouldFlush = flushNow && (d->clockOffset.has_value() || anyItemSession);
    }
    if (shouldFlush) {
        flush();
    }
}

void EventLogger::flush() {
    const scoped_lock flushLock(d->flush_mtx);
    deque<PendingEvent> local;
    SendFn sendFn;
    string storageDir;
    int64_t offset = 0;
    deque<PendingEvent> remain;

    {
        const scoped_lock lock(d->mtx);
        sendFn = d->sendFn;
        storageDir = Config::Shared().cacheDir;
        // 显式 flush 时，未绑定快照的事件可使用 FileLogger 校时。
        offset = d->clockOffset.value_or(FileLogger::shared().clockOffset());
        local.swap(d->queue);
    }

    const auto path = PendingPath(storageDir);

    // 调用方保证 ptrs 有效且 n > 0；空批由发送入口校验
    auto trySend = [&](Rtc__EventLog** ptrs, size_t n) -> bool {
        if (!sendFn) {
            return false;
        }
        Rtc__EventLogs logs = RTC__EVENT_LOGS__INIT;
        logs.n_events = n;
        logs.events = ptrs;
        return sendFn(logs);
    };

    // 落盘历史：逐批解码（≤50），切点前多看一条做配对，硬顶 50，避免一次解压全部积压
    if (sendFn && !path.empty()) {
        auto packed = LoadPacked(path);
        if (!packed.empty()) {
            vector<vector<uint8_t>> failed;
            size_t i = 0;
            while (i < packed.size()) {
                vector<Rtc__EventLog*> batch;
                vector<size_t> batchIdx;
                batch.reserve(kMaxBatchEvents);
                batchIdx.reserve(kMaxBatchEvents);
                while (i < packed.size() && batch.size() < kMaxBatchEvents) {
                    auto* msg = rtc__event_log__unpack(nullptr, packed[i].size(), packed[i].data());
                    if (!msg) {
                        failed.push_back(std::move(packed[i]));
                        ++i;
                        continue;
                    }
                    // 即将占满本批末位：若与下一条同 msg_id，本条留给下一批与之成对
                    if (batch.size() + 1 == kMaxBatchEvents && i + 1 < packed.size()) {
                        auto* peek = rtc__event_log__unpack(nullptr, packed[i + 1].size(), packed[i + 1].data());
                        const bool pairWithNext =
                            peek && msg->msg_id != 0 && msg->msg_id == peek->msg_id;
                        if (peek) {
                            rtc__event_log__free_unpacked(peek, nullptr);
                        }
                        if (pairWithNext) {
                            rtc__event_log__free_unpacked(msg, nullptr);
                            break; // 不推进 i，下轮从本条开始带走整对
                        }
                    }
                    batch.push_back(msg);
                    batchIdx.push_back(i);
                    ++i;
                }
                if (batch.empty()) {
                    continue;
                }
                const bool ok = trySend(batch.data(), batch.size());
                for (size_t j = 0; j < batch.size(); ++j) {
                    if (!ok) {
                        failed.push_back(std::move(packed[batchIdx[j]]));
                    }
                    rtc__event_log__free_unpacked(batch[j], nullptr);
                }
            }
            if (!ReplacePendingFile(path, failed)) {
                // 归属仍在旧 pending 文件；勿再入内存，以免与盘上记录重复发送
                ERROR("event pending replace failed, keep old file (%zu to retry)", failed.size());
            }
        }
    }

    // 内存队列：就地用 local 组批；切包规则与落盘重试一致（硬顶 50）
    array<Rtc__EventLog, kMaxBatchEvents> built{};
    array<Rtc__EventLog*, kMaxBatchEvents> ptrs{};
    while (!local.empty()) {
        size_t n = min(kMaxBatchEvents, local.size());
        if (n < local.size() && local[n - 1].msgId != 0 && local[n - 1].msgId == local[n].msgId) {
            --n;
        }
        size_t j = 0;
        for (auto it = local.begin(); j < n; ++it, ++j) {
            built[j] = MakeEventLog(*it, offset);
            ptrs[j] = &built[j];
        }
        const bool ok = trySend(ptrs.data(), n);
        for (j = 0; j < n; ++j) {
            // 发送/落盘完成后再移除，保证序列化期间字符串指针有效
            if (!ok && !PackAndAppend(path, built[j])) {
                remain.push_back(std::move(local.front()));
            }
            local.pop_front();
        }
    }

    if (!remain.empty()) {
        const scoped_lock lock(d->mtx);
        while (!remain.empty()) {
            d->queue.push_front(std::move(remain.back()));
            remain.pop_back();
        }
    }
}

} // namespace bff
