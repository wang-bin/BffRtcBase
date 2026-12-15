#include "PendingRespEvents.h"

#include "EventLogger.h"

#include <algorithm>
#include <utility>
#include <vector>

using namespace std;
using namespace std::chrono;

namespace bff {
namespace {

constexpr auto kLateResponseRetention = 60s;

int64_t WallNowMs() {
    return system_clock::now().time_since_epoch() / 1ms;
}

EventLogger::LogItem MakeLogItem(Rtc__EventType type, Rtc__Channel channel, optional<int64_t> extNum, string extJson,
                                 int64_t eventTimeMs, int64_t traceId, uint32_t msgId,
                                 EventSessionSnapshot session, int32_t errCode = 0) {
    return {
        .type = type,
        .channel = channel,
        .extNum = extNum,
        .extJson = std::move(extJson),
        .errCode = errCode,
        .eventTimeMs = eventTimeMs,
        .traceId = traceId,
        .msgId = msgId,
        .session = std::move(session),
    };
}

} // namespace

PendingRespEvents::PendingRespEvents() {
    timer_ = thread([this] { timerMain(); });
}

PendingRespEvents::~PendingRespEvents() {
    {
        const lock_guard lock(mtx_);
        stop_ = true;
        deliver_ = nullptr;
    }
    cv_.notify_all();
    if (timer_.joinable()) {
        timer_.join();
    }
}

void PendingRespEvents::setDeliverFn(DeliverFn fn) {
    const lock_guard lock(mtx_);
    deliver_ = std::move(fn);
}

void PendingRespEvents::dropReqSnapshot(Entry& e) {
    e.reqPending = false;
    e.extJson.clear();
}

void PendingRespEvents::track(uint32_t reqId, Rtc__EventType reqType, Rtc__EventType respType, Rtc__Channel channel,
                              optional<int64_t> extNum, string extJson, int64_t eventTimeMs,
                              optional<EventSessionSnapshot> session) {
    if (reqId == 0 || reqType == RTC__EVENT_TYPE__EVENT_UNKNOWN) {
        return;
    }
    if (!session) {
        session = EventLogger::shared().sessionSnapshot();
    }
    {
        const lock_guard lock(mtx_);
        map_[reqId] = {
            .reqType = reqType,
            .respType = respType,
            .channel = channel,
            .extNum = extNum,
            .extJson = std::move(extJson),
            .eventTimeMs = eventTimeMs > 0 ? eventTimeMs : WallNowMs(),
            .reqPending = true,
            .deadline = {},
            .session = std::move(*session),
        };
    }
}

void PendingRespEvents::arm(uint32_t reqId) {
    if (reqId == 0) {
        return;
    }
    {
        const lock_guard lock(mtx_);
        const auto it = map_.find(reqId);
        if (it == map_.end() || it->second.deadline || !it->second.reqPending) {
            return;
        }
        it->second.deadline = steady_clock::now() + kTimeout;
    }
    cv_.notify_one();
}

void PendingRespEvents::collectExpired(vector<pair<uint32_t, Entry>>& out) {
    const auto now = steady_clock::now();
    for (auto it = map_.begin(); it != map_.end();) {
        auto& e = it->second;
        if (!e.reqPending && e.deadline && now >= *e.deadline + kLateResponseRetention) {
            it = map_.erase(it);
            continue;
        }
        if (!e.reqPending || !e.deadline || now < *e.deadline) {
            ++it;
            continue;
        }
        out.emplace_back(it->first, e);
        dropReqSnapshot(e);
        if (e.respType == RTC__EVENT_TYPE__EVENT_UNKNOWN) {
            it = map_.erase(it);
        } else {
            ++it;
        }
    }
}

void PendingRespEvents::emit(uint32_t reqId, int64_t traceId, EmitKind kind, int32_t errCode) {
    Entry ev;
    {
        const lock_guard lock(mtx_);
        const auto it = map_.find(reqId);
        if (it == map_.end()) {
            return;
        }
        const bool isJoin = it->second.reqType == RTC__EVENT_TYPE__EVENT_JOIN_REQ;
        if ((kind == EmitKind::Joined) != isJoin) {
            return;
        }
        if (!it->second.reqPending && it->second.deadline &&
            steady_clock::now() >= *it->second.deadline + kLateResponseRetention) {
            map_.erase(it);
            return;
        }
        ev = std::move(it->second);
        map_.erase(it);
    }

    vector<EventLogger::LogItem> items;
    items.reserve(2);
    if (ev.reqPending) {
        // 以 deadline 为准，避免定时器唤醒延迟改变超时结果
        const int64_t reqTrace =
            (ev.deadline && steady_clock::now() >= *ev.deadline) ? 0 : traceId;
        items.push_back(MakeLogItem(ev.reqType, ev.channel, ev.extNum, ev.extJson, ev.eventTimeMs, reqTrace,
                                    reqId, ev.session));
    }
    if (ev.respType != RTC__EVENT_TYPE__EVENT_UNKNOWN) {
        // RESP.err_code = 信令 Response.code（成功多为 200）
        items.push_back(MakeLogItem(ev.respType, ev.channel, ev.extNum, {}, 0, traceId, reqId,
                                    std::move(ev.session), errCode));
    }
    if (!items.empty()) {
        EventLogger::shared().logMany(std::move(items), /*flushNow=*/true);
    }
    cv_.notify_one();
}

void PendingRespEvents::flushAll() {
    unordered_map<uint32_t, Entry> pending;
    {
        const lock_guard lock(mtx_);
        pending.swap(map_);
    }
    vector<EventLogger::LogItem> items;
    items.reserve(pending.size());
    for (auto& [id, e] : pending) {
        if (!e.reqPending) {
            continue;
        }
        items.push_back(MakeLogItem(e.reqType, e.channel, e.extNum, std::move(e.extJson), e.eventTimeMs, 0, id,
                                    std::move(e.session)));
    }
    // 关信令仍尽量冲刷已入队 EventLogs。
    EventLogger::shared().logAndFlush(std::move(items));
    cv_.notify_one();
}

void PendingRespEvents::requestDeliver() {
    DeliverFn deliver;
    {
        const lock_guard lock(mtx_);
        deliver = deliver_;
    }
    if (deliver) {
        deliver();
    }
}

void PendingRespEvents::timerMain() {
    vector<pair<uint32_t, Entry>> expired;
    for (;;) {
        expired.clear();
        vector<EventLogger::LogItem> items;
        {
            unique_lock lock(mtx_);
            for (;;) {
                if (stop_) {
                    return;
                }
                optional<steady_clock::time_point> nearest;
                for (const auto& [id, e] : map_) {
                    if (e.deadline) {
                        const auto deadline = e.reqPending ? *e.deadline : *e.deadline + kLateResponseRetention;
                        nearest = nearest ? min(*nearest, deadline) : deadline;
                    }
                }
                if (!nearest) {
                    cv_.wait(lock);
                    continue;
                }
                if (cv_.wait_until(lock, *nearest) == cv_status::timeout) {
                    break;
                }
            }
            if (stop_) {
                return;
            }
            collectExpired(expired);
            if (expired.empty()) {
                continue;
            }
            items.reserve(expired.size());
            for (auto& [id, e] : expired) {
                items.push_back(MakeLogItem(e.reqType, e.channel, e.extNum, std::move(e.extJson),
                                            e.eventTimeMs, 0, id, std::move(e.session)));
            }
            // 先入队再让响应或 flushAll 获得锁，确保 REQ 已进入上报队列。
            EventLogger::shared().enqueue(std::move(items), EventLogger::FlushPolicy::Defer);
        }
        // 仅 payload 和会话被移入队列；日志所需字段留到解锁后读取。
        EventLogger::traceLogItems(items);
        requestDeliver();
    }
}

} // namespace bff
