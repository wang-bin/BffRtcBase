#include "EventLogger.h"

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
// 未校时积压：event_time 为原始墙钟，校时后加 offset 再发
constexpr const char* kPendingRawFileName = "event_log_pending_raw.bin";
// 单次信令 EventLogs 条数上限（硬顶）；同 msg_id 的 REQ/RESP 在切点前截断，整对留给下一批
constexpr size_t kMaxBatchEvents = 50;
constexpr size_t kMaxRecordBytes = 1024 * 1024;
constexpr size_t kMaxPendingBytes = 8 * kMaxRecordBytes;
constexpr size_t kMaxQueuedEvents = 2048;

bool SameMessage(uint32_t first, uint32_t second) noexcept {
    return first != 0 && first == second;
}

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
    optional<int64_t> clockOffset; // 会话快照的校时偏移
    bool hasSessionSnapshot = false;

    size_t bytes() const {
        return sizeof(*this) + extJson.size() + roomId.size() + peerId.size();
    }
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

string PendingRawPath(const string& dir) {
    if (dir.empty()) {
        return {};
    }
    return (fs::path(dir) / kPendingRawFileName).string();
}

enum class AppendResult : uint8_t { Written, Full, Failed, InvalidTail };

AppendResult AppendPacked(const string& path, const uint8_t* data, size_t len) {
    if (path.empty()) {
        return AppendResult::Failed;
    }
    if (len == 0 || len > kMaxRecordBytes) {
        return AppendResult::Full;
    }
    error_code ec;
    auto originalSize = fs::file_size(path, ec);
    if (ec == errc::no_such_file_or_directory) {
        originalSize = 0;
    } else if (ec) {
        return AppendResult::Failed;
    }
    if (originalSize + sizeof(uint32_t) + len > kMaxPendingBytes) {
        return AppendResult::Full;
    }
    fs::create_directories(fs::path(path).parent_path(), ec);
    ofstream out(path, ios::binary | ios::app);
    if (!out) {
        return AppendResult::Failed;
    }
    const auto n = static_cast<uint32_t>(len);
    out.write(reinterpret_cast<const char*>(&n), sizeof(n));
    out.write(reinterpret_cast<const char*>(data), static_cast<streamsize>(len));
    out.close();
    if (!out) {
        fs::resize_file(path, originalSize, ec);
        if (ec) {
            ERROR("event pending rollback failed (%d)", ec.value());
            return AppendResult::InvalidTail;
        }
        return AppendResult::Failed;
    }
    return AppendResult::Written;
}

struct PackedEvents {
    vector<vector<uint8_t>> records;
    bool invalidTail = false;
    bool readFailed = false;
};

PackedEvents LoadPacked(const string& path) {
    PackedEvents out;
    ifstream in(path, ios::binary);
    if (!in) {
        error_code ec;
        out.readFailed = fs::exists(path, ec) || bool(ec);
        return out;
    }
    size_t bytes = 0;
    for (;;) {
        uint32_t n = 0;
        in.read(reinterpret_cast<char*>(&n), sizeof(n));
        if (in.eof() && in.gcount() == 0) {
            break;
        }
        if (!in || n == 0 || n > kMaxRecordBytes || bytes + sizeof(n) + n > kMaxPendingBytes) {
            out.invalidTail = true;
            break;
        }
        vector<uint8_t> buf(n);
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<streamsize>(n));
        if (!in) {
            out.invalidTail = true;
            break;
        }
        bytes += sizeof(n) + n;
        out.records.push_back(std::move(buf));
    }
    out.readFailed = in.bad();
    return out;
}

AppendResult PackAndAppend(const string& path, const Rtc__EventLog& msg) {
    const size_t sz = rtc__event_log__get_packed_size(&msg);
    if (sz > kMaxRecordBytes) {
        return AppendResult::Full;
    }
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
    ofstream out(tmp, ios::binary | ios::trunc);
    for (const auto& buf : packed) {
        const auto n = static_cast<uint32_t>(buf.size());
        out.write(reinterpret_cast<const char*>(&n), sizeof(n));
        out.write(reinterpret_cast<const char*>(buf.data()), static_cast<streamsize>(buf.size()));
        if (!out) {
            break;
        }
    }
    out.close();
    if (!out) {
        fs::remove(tmp, ec);
        return false;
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
    ScheduleFlushFn scheduleFlush;
    string roomId;
    string peerId;
    optional<int64_t> clockOffset; // 未设置前事件只入队不发送
    deque<PendingEvent> queue;
    size_t queuedBytes = 0;

    void makeQueueRoom(size_t bytes = 0, size_t count = 0) {
        while (queue.size() + count > kMaxQueuedEvents || queuedBytes + bytes > kMaxPendingBytes) {
            queuedBytes -= queue.front().bytes();
            queue.pop_front();
        }
    }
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

void EventLogger::setScheduleFlushFn(ScheduleFlushFn fn) {
    const scoped_lock lock(d->mtx);
    d->scheduleFlush = std::move(fn);
}

void EventLogger::scheduleFlush() {
    ScheduleFlushFn fn;
    {
        const scoped_lock lock(d->mtx);
        fn = d->scheduleFlush;
    }
    if (fn) {
        fn();
    } else {
        flush();
    }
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
                d->queuedBytes += e.roomId.size();
            }
            if (e.peerId.empty()) {
                e.peerId = d->peerId;
                d->queuedBytes += e.peerId.size();
            }
        }
        d->makeQueueRoom();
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
    DBG("event invite()");
    log(RTC__EVENT_TYPE__EVENT_INVITE);
}

void EventLogger::ringing() {
    DBG("event ringing()");
    log(RTC__EVENT_TYPE__EVENT_RINGING);
}

void EventLogger::accept() {
    DBG("event accept()");
    log(RTC__EVENT_TYPE__EVENT_ACCEPT);
}

void EventLogger::accepted() {
    DBG("event accepted()");
    log(RTC__EVENT_TYPE__EVENT_ACCEPTED);
}

void EventLogger::hangup(Rtc__HangupReason reason) {
    DBG("event hangup(reason=%d)", static_cast<int>(reason));
    log(RTC__EVENT_TYPE__EVENT_HANGUP, RTC__CHANNEL__CHANNEL_SFU, static_cast<int64_t>(reason));
}

void EventLogger::log(Rtc__EventType type, Rtc__Channel channel, optional<int64_t> extNum, string extJson,
                      int32_t errCode, int64_t eventTimeMs, int64_t traceId, uint32_t msgId, bool flushNow) {
    logMany({{type, channel, extNum, std::move(extJson), errCode, eventTimeMs, traceId, msgId}}, flushNow);
}

void EventLogger::logMany(vector<LogItem> items, bool flushNow) {
    enqueue(std::move(items), flushNow ? FlushPolicy::Schedule : FlushPolicy::Defer);
}

void EventLogger::logAndFlush(vector<LogItem> items) {
    enqueue(std::move(items), FlushPolicy::Immediate);
}

void EventLogger::enqueue(vector<LogItem> items, FlushPolicy policy) {
    if (items.empty() && policy != FlushPolicy::Immediate) {
        return;
    }
    bool shouldFlush = false;
    {
        const scoped_lock lock(d->mtx);
        bool anyItemClockOffset = false;
        for (auto& item : items) {
            if (item.extJson.size() > kMaxRecordBytes) {
                continue;
            }
            // 会话快照未校时保留 nullopt，等全局校时后再发；不再用 0 兜底。
            const auto itemOffset = item.session ? item.session->clockOffset : nullopt;
            anyItemClockOffset = anyItemClockOffset || itemOffset.has_value();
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
                .clockOffset = itemOffset,
                .hasSessionSnapshot = item.session.has_value(),
            };
            const auto bytes = e.bytes();
            if (bytes > kMaxPendingBytes) {
                continue;
            }
            d->makeQueueRoom(bytes, 1);
            d->queuedBytes += bytes;
            d->queue.push_back(std::move(e));
        }
        // 可发送（有 clockOffset）或可落 raw 盘时调度 flush。
        shouldFlush = policy == FlushPolicy::Schedule
            && (d->clockOffset.has_value() || anyItemClockOffset || !Config::Shared().cacheDir.empty());
    }
    if (policy == FlushPolicy::Immediate) {
        flush();
    } else if (shouldFlush) {
        scheduleFlush();
    }
}

void EventLogger::flush() {
    const scoped_lock flushLock(d->flush_mtx);
    deque<PendingEvent> local;
    SendFn sendFn;
    string storageDir;
    optional<int64_t> offset;
    deque<PendingEvent> remain;

    {
        const scoped_lock lock(d->mtx);
        sendFn = d->sendFn;
        storageDir = Config::Shared().cacheDir;
        offset = d->clockOffset;
        local.swap(d->queue);
        d->queuedBytes = 0;
    }

    const auto path = PendingPath(storageDir);
    const auto rawPath = PendingRawPath(storageDir);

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

    // raw 和已校时积压使用同一套分包逻辑；发送失败保留原始记录。
    const auto retryPending = [&](const string& path, int64_t timeOffset) {
        if (path.empty()) {
            return false;
        }
        auto [packed, invalidTail, readFailed] = LoadPacked(path);
        if (readFailed) {
            return false;
        }
        bool canAppend = true;
        if (!packed.empty() && sendFn) {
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
                        ++i;
                        continue;
                    }
                    // 即将占满本批末位：若与下一条同 msg_id，本条留给下一批与之成对
                    if (batch.size() + 1 == kMaxBatchEvents && i + 1 < packed.size()) {
                        auto* peek = rtc__event_log__unpack(nullptr, packed[i + 1].size(), packed[i + 1].data());
                        const bool pairWithNext =
                            peek && SameMessage(msg->msg_id, peek->msg_id);
                        if (peek) {
                            rtc__event_log__free_unpacked(peek, nullptr);
                        }
                        if (pairWithNext) {
                            rtc__event_log__free_unpacked(msg, nullptr);
                            break; // 不推进 i，下轮从本条开始带走整对
                        }
                    }
                    msg->event_time += timeOffset;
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
            if ((invalidTail || failed.size() != packed.size()) && !ReplacePendingFile(path, failed)) {
                canAppend = !invalidTail;
                // 归属仍在旧 pending 文件；勿再入内存，以免与盘上记录重复发送
                ERROR("event pending replace failed, keep old file (%zu to retry)", failed.size());
            }
        } else if (invalidTail) {
            canAppend = ReplacePendingFile(path, packed);
        }
        return canAppend;
    };

    bool canAppendRaw = !offset || !sendFn || retryPending(rawPath, *offset);
    bool canAppend = retryPending(path, 0);
    size_t dropped = 0;
    // 内存队列：可校时则发送；否则落 raw 盘，避免只留内存
    auto canResolveOffset = [&offset](const PendingEvent& e) {
        return e.clockOffset.has_value() || offset.has_value();
    };
    auto spillRaw = [&](PendingEvent& e) {
        if (!canAppendRaw) {
            remain.push_back(std::move(e));
            return;
        }
        const auto msg = MakeEventLog(e, 0);
        const auto result = PackAndAppend(rawPath, msg);
        if (result == AppendResult::Failed || result == AppendResult::InvalidTail) {
            remain.push_back(std::move(e));
            canAppendRaw = result != AppendResult::InvalidTail && canAppendRaw;
        } else if (result == AppendResult::Full) {
            ++dropped;
        }
    };
    array<Rtc__EventLog, kMaxBatchEvents> built{};
    array<Rtc__EventLog*, kMaxBatchEvents> ptrs{};
    while (!local.empty()) {
        while (!local.empty() && !canResolveOffset(local.front())) {
            spillRaw(local.front());
            local.pop_front();
        }
        if (local.empty()) {
            break;
        }
        size_t n = 0;
        for (auto it = local.begin(); n < kMaxBatchEvents && it != local.end(); ++it) {
            if (!canResolveOffset(*it)) {
                break;
            }
            if (n + 1 == kMaxBatchEvents) {
                const auto nxt = std::next(it);
                if (nxt != local.end() && canResolveOffset(*nxt) && SameMessage(it->msgId, nxt->msgId)) {
                    break;
                }
            }
            ++n;
        }
        size_t j = 0;
        for (auto it = local.begin(); j < n; ++it, ++j) {
            built[j] = MakeEventLog(*it, offset.value_or(0));
            ptrs[j] = &built[j];
        }
        const bool ok = trySend(ptrs.data(), n);
        for (j = 0; j < n; ++j) {
            // 发送/落盘完成后再移除，保证序列化期间字符串指针有效
            if (!ok) {
                const auto result = canAppend ? PackAndAppend(path, built[j]) : AppendResult::Failed;
                if (result == AppendResult::Failed || result == AppendResult::InvalidTail) {
                    remain.push_back(std::move(local.front()));
                    canAppend = result != AppendResult::InvalidTail && canAppend;
                } else if (result == AppendResult::Full) {
                    ++dropped;
                }
            }
            local.pop_front();
        }
    }

    if (dropped != 0) {
        ERROR("event pending limit reached, dropped %zu events", dropped);
    }
    if (!remain.empty()) {
        const scoped_lock lock(d->mtx);
        while (!remain.empty() && d->queue.size() < kMaxQueuedEvents) {
            const auto bytes = remain.back().bytes();
            if (d->queuedBytes + bytes > kMaxPendingBytes) {
                break;
            }
            d->queuedBytes += bytes;
            d->queue.push_front(std::move(remain.back()));
            remain.pop_back();
        }
    }
}

} // namespace bff
