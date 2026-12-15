#include "EventLogger.h"

#include "Log.hpp"
#include "defs.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <optional>
#include <thread>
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

const char* EventTypeName(Rtc__EventType type) noexcept {
    const auto* value = protobuf_c_enum_descriptor_get_value(&rtc__event_type__descriptor, type);
    return value ? value->name : "UNKNOWN";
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

struct PendingFile {
    explicit PendingFile(string path) : path(std::move(path)) {}

    string path;
    PackedEvents data;
    size_t next = 0;
    size_t acknowledged = 0;
    bool loaded = false;

    void load() {
        if (!loaded && !path.empty()) {
            data = LoadPacked(path);
            loaded = true;
        }
    }

    bool finish() {
        load();
        if (path.empty() || data.readFailed) {
            return false;
        }
        if (acknowledged == 0 && !data.invalidTail) {
            return true;
        }
        data.records.erase(data.records.begin(), data.records.begin() + acknowledged);
        if (ReplacePendingFile(path, data.records)) {
            return true;
        }
        ERROR("event pending replace failed, keep old file (%zu to retry)", data.records.size());
        return !data.invalidTail;
    }
};

} // namespace

struct EventLogger::Private {
    mutex mtx;
    struct Work {
        mutex mtx;
        condition_variable cv;
        bool stopping = false;
        bool flushRequested = false;
        uint64_t batchId = 0;
        optional<SendResult> result;
    };
    // 回调只接触 Work，晚回包不访问 EventLogger 或文件状态。
    shared_ptr<Work> work = make_shared<Work>();
    thread worker;
    SendFn sendFn;

    struct Flush {
        PendingFile raw;
        PendingFile corrected;
        optional<int64_t> offset;
        deque<PendingEvent> local;
        SendFn send;
        bool canAppendRaw = false;
        bool canAppendCorrected = false;
        PendingFile* sendingFile = nullptr;
        size_t sendingCount = 0;
        enum class Phase : uint8_t { Raw, Corrected, Memory };
        Phase phase = Phase::Raw;
    };

    void run();
    bool sendNext(Flush& flush, optional<SendResult> result);
    void sendBatch(const SendFn& send, Rtc__EventLog** events, size_t count);
    void preserve(Flush& flush, deque<PendingEvent>& events);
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
    : d(make_unique<Private>()) {
    // 确保共享配置的生命周期覆盖工作线程。
    Config::Shared();
    d->worker = thread([state = d.get()] { state->run(); });
}

EventLogger::~EventLogger() {
    {
        const scoped_lock lock(d->work->mtx);
        d->work->stopping = true;
    }
    d->work->cv.notify_one();
    d->worker.join();
}

void EventLogger::setSendFn(SendFn sendFn) {
    const scoped_lock lock(d->mtx);
    d->sendFn = std::move(sendFn);
}

void EventLogger::setIdentity(string roomId, string peerId) {
    setIdentity(std::move(roomId), std::move(peerId), nullopt);
}

void EventLogger::setIdentity(string roomId, string peerId, optional<int64_t> cachedOffset) {
    bool changed = false;
    {
        const scoped_lock lock(d->mtx);
        // 身份变化，或首次用 cachedOffset 写入有效校时。
        changed = roomId != d->roomId || peerId != d->peerId || (!d->clockOffset && cachedOffset);
        if (!d->clockOffset && cachedOffset) {
            d->clockOffset = cachedOffset;
        }
        d->roomId = roomId;
        d->peerId = peerId;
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
    // 解锁后再打日志，避免 onLog 同步重入 setIdentity 死锁。
    if (changed) {
        DBG("event setIdentity(roomId=%s, peerId=%s, cachedOffset=%s)", roomId.c_str(), peerId.c_str(),
            cachedOffset ? to_string(*cachedOffset).c_str() : "null");
    }
    flush();
}

void EventLogger::clearSession() {
    clearSessionAndSnapshot();
}

EventLogger::SessionSnapshot EventLogger::clearSessionAndSnapshot() {
    const scoped_lock lock(d->mtx);
    // stop 后 flush 在后台继续，已入队条目应沿用本通校时。
    for (auto& event : d->queue) {
        if (!event.clockOffset) {
            event.clockOffset = d->clockOffset;
        }
    }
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

void EventLogger::hangup(Rtc__HangupReason reason, string extJson) {
    DBG("event hangup(reason=%d)", static_cast<int>(reason));
    log(RTC__EVENT_TYPE__EVENT_HANGUP, RTC__CHANNEL__CHANNEL_SFU, static_cast<int64_t>(reason),
        std::move(extJson));
}

void EventLogger::log(Rtc__EventType type, Rtc__Channel channel, optional<int64_t> extNum, string extJson,
                      int32_t errCode, int64_t eventTimeMs, int64_t traceId, uint32_t msgId, bool flushNow) {
    logMany({{type, channel, extNum, std::move(extJson), errCode, eventTimeMs, traceId, msgId}}, flushNow);
}

void EventLogger::logMany(vector<LogItem> items, bool flushNow) {
    traceLogItems(items);
    enqueue(std::move(items), flushNow ? FlushPolicy::Schedule : FlushPolicy::Defer);
}

void EventLogger::logAndFlush(vector<LogItem> items) {
    traceLogItems(items);
    enqueue(std::move(items), FlushPolicy::Immediate);
}

void EventLogger::traceLogItems(const vector<LogItem>& items) {
    for (const auto& item : items) {
        DBG("event log(%s, ms=%lld)", EventTypeName(item.type), static_cast<long long>(item.eventTimeMs));
    }
}

void EventLogger::enqueue(vector<LogItem>&& items, FlushPolicy policy) {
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
    if (policy == FlushPolicy::Immediate || shouldFlush) {
        flush();
    }
}

void EventLogger::flush() {
    {
        const scoped_lock lock(d->work->mtx);
        d->work->flushRequested = true;
    }
    d->work->cv.notify_one();
}

void EventLogger::Private::run() {
    optional<Flush> flush;
    unique_lock lock(work->mtx);
    for (;;) {
        optional<SendResult> result;
        if (flush) {
            work->cv.wait(lock, [&] { return work->stopping || work->result.has_value(); });
            result = work->result;
            ++work->batchId;
            work->result.reset();
        } else {
            work->cv.wait(lock, [&] { return work->stopping || work->flushRequested; });
            work->flushRequested = false;
        }
        if (work->stopping) {
            return;
        }

        lock.unlock();
        if (!flush) {
            const scoped_lock queueLock(mtx);
            const auto& dir = Config::Shared().cacheDir;
            flush.emplace(Flush{
                .raw = PendingFile(PendingRawPath(dir)),
                .corrected = PendingFile(PendingPath(dir)),
                .offset = clockOffset,
                .local = std::move(queue),
                .send = sendFn,
            });
            queue.clear();
            queuedBytes = 0;
        }
        if (!sendNext(*flush, result)) {
            flush.reset();
        }
        lock.lock();
    }
}

void EventLogger::Private::sendBatch(const SendFn& send, Rtc__EventLog** events, size_t count) {
    Rtc__EventLogs logs = RTC__EVENT_LOGS__INIT;
    logs.n_events = count;
    logs.events = events;
    uint64_t batchId;
    {
        const scoped_lock lock(work->mtx);
        batchId = ++work->batchId;
    }
    const SendCompletion complete = [weak = weak_ptr(work), batchId](SendResult result) {
        if (auto work = weak.lock()) {
            {
                const scoped_lock lock(work->mtx);
                if (work->stopping || work->batchId != batchId || work->result) {
                    return;
                }
                work->result = result;
            }
            work->cv.notify_one();
        }
    };
    if (!send(logs, complete)) {
        complete(SendResult::Failed);
    }
}

bool EventLogger::Private::sendNext(Flush& flush, optional<SendResult> result) {
    using Phase = Flush::Phase;
    if (result && *result != SendResult::Success) {
        if (flush.phase == Phase::Raw) {
            flush.canAppendRaw = flush.raw.finish();
        }
        if (flush.phase != Phase::Memory) {
            flush.canAppendCorrected = flush.corrected.finish();
        }
        preserve(flush, flush.local);
        return false;
    }
    if (flush.sendingFile) {
        flush.sendingFile->acknowledged = flush.sendingFile->next;
        flush.sendingFile = nullptr;
    }
    while (flush.sendingCount > 0) {
        flush.local.pop_front();
        --flush.sendingCount;
    }

    while (flush.phase != Phase::Memory) {
        const bool raw = flush.phase == Phase::Raw;
        auto& file = raw ? flush.raw : flush.corrected;
        file.load();
        if (flush.send && (!raw || flush.offset) && !file.data.readFailed) {
            auto& records = file.data.records;
            array<Rtc__EventLog*, kMaxBatchEvents> batch{};
            size_t count = 0;
            while (file.next < records.size() && count < kMaxBatchEvents) {
                const auto& bytes = records[file.next];
                auto* event = rtc__event_log__unpack(nullptr, bytes.size(), bytes.data());
                if (!event) {
                    ++file.next;
                    continue;
                }
                if (count + 1 == kMaxBatchEvents && file.next + 1 < records.size()) {
                    const auto& next = records[file.next + 1];
                    auto* peek = rtc__event_log__unpack(nullptr, next.size(), next.data());
                    const bool paired = peek && SameMessage(event->msg_id, peek->msg_id);
                    if (peek) {
                        rtc__event_log__free_unpacked(peek, nullptr);
                    }
                    if (paired) {
                        rtc__event_log__free_unpacked(event, nullptr);
                        break;
                    }
                }
                event->event_time += raw ? *flush.offset : 0;
                batch[count++] = event;
                ++file.next;
            }
            if (count > 0) {
                flush.sendingFile = &file;
                sendBatch(flush.send, batch.data(), count);
                for (size_t i = 0; i < count; ++i) {
                    rtc__event_log__free_unpacked(batch[i], nullptr);
                }
                return true;
            }
            file.acknowledged = file.next;
        }
        if (raw) {
            flush.canAppendRaw = file.finish();
            flush.phase = Phase::Corrected;
        } else {
            flush.canAppendCorrected = file.finish();
            flush.phase = Phase::Memory;
        }
    }

    // 先处理队首未校时条目，保持已校时条目的原有顺序。
    deque<PendingEvent> unclocked;
    while (!flush.local.empty() && !flush.local.front().clockOffset && !flush.offset) {
        unclocked.push_back(std::move(flush.local.front()));
        flush.local.pop_front();
    }
    preserve(flush, unclocked);
    if (flush.local.empty()) {
        return false;
    }
    if (!flush.send) {
        preserve(flush, flush.local);
        return false;
    }

    array<Rtc__EventLog, kMaxBatchEvents> built{};
    array<Rtc__EventLog*, kMaxBatchEvents> batch{};
    size_t count = 0;
    for (auto it = flush.local.begin(); count < kMaxBatchEvents && it != flush.local.end() && (it->clockOffset || flush.offset); ++it) {
        const auto next = std::next(it);
        if (count + 1 == kMaxBatchEvents && next != flush.local.end()
            && (next->clockOffset || flush.offset) && SameMessage(it->msgId, next->msgId)) {
            break;
        }
        built[count] = MakeEventLog(*it, flush.offset.value_or(0));
        batch[count] = &built[count];
        ++count;
    }
    flush.sendingCount = count;
    sendBatch(flush.send, batch.data(), count);
    return true;
}

void EventLogger::Private::preserve(Flush& flush, deque<PendingEvent>& events) {
    size_t dropped = 0;
    deque<PendingEvent> remain;
    for (auto& event : events) {
        if (!event.clockOffset) {
            event.clockOffset = flush.offset;
        }
        const bool corrected = event.clockOffset.has_value();
        auto& file = corrected ? flush.corrected : flush.raw;
        auto& canAppend = corrected ? flush.canAppendCorrected : flush.canAppendRaw;
        const auto msg = MakeEventLog(event, 0);
        const auto result = canAppend ? PackAndAppend(file.path, msg) : AppendResult::Failed;
        if (result == AppendResult::Written) {
            DBG("event persisted file=%s type=%s time=%lld channel=%u msg_id=%u trace_id=%lld err_code=%d",
                corrected ? kPendingFileName : kPendingRawFileName, EventTypeName(msg.event_type),
                static_cast<long long>(msg.event_time), static_cast<unsigned>(msg.channel), msg.msg_id,
                static_cast<long long>(msg.trace_id), msg.err_code);
        } else if (result == AppendResult::Full) {
            ++dropped;
        } else {
            canAppend = canAppend && result != AppendResult::InvalidTail;
            remain.push_back(std::move(event));
        }
    }
    events.clear();
    if (!remain.empty()) {
        const scoped_lock lock(mtx);
        while (!remain.empty() && queue.size() < kMaxQueuedEvents) {
            const auto bytes = remain.back().bytes();
            if (queuedBytes + bytes > kMaxPendingBytes) {
                break;
            }
            queuedBytes += bytes;
            queue.push_front(std::move(remain.back()));
            remain.pop_back();
        }
        dropped += remain.size();
    }
    if (dropped != 0) {
        ERROR("event pending limit reached, dropped %zu events", dropped);
    }
}

} // namespace bff
