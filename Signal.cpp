#include "Signal.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include "EventLogger.h"
#include "PendingRespEvents.h"
#include "NodeSelector.h"
#include "PbCJson.h"
#include "HttpClient.h"
#include "QuicSocket.h"
#include "SniUrl.h"
#include "WebSocket.h"
#include "ZstdCodec.hpp"
#include "json.hpp"
#include "Log.hpp"
#define TAG "Signal"

using namespace std;
using namespace std::chrono;
using namespace std::chrono_literals;

#if __has_include(<curl/curl.h>)
#include <curl/curl.h>
#endif


namespace {

// SignalRequest.channel / listener key：0=SFU，1=MESH
static bool isMeshChannel(int channel) {
    return channel == static_cast<int>(RTC__CHANNEL__CHANNEL_MESH);
}

static Rtc__Channel eventChannel(int channel) {
    return isMeshChannel(channel) ? RTC__CHANNEL__CHANNEL_MESH : RTC__CHANNEL__CHANNEL_SFU;
}

// SELECT_CHANNEL_* / SELECTED_CHANNEL 约定 ext_num：0=SFU，1=Mesh
static int64_t channelExtNum(Rtc__Channel channel) {
    return channel == RTC__CHANNEL__CHANNEL_MESH ? 1 : 0;
}

static string fromExtJson(const char* from) {
    return (from && from[0]) ? nlohmann::json{{"from", from}}.dump() : string{};
}

// Extract host part from a URL or "host:port" string.
static std::string hostFromUrl(const std::string& url) {
    auto s = url;
    auto scheme = s.find("://");
    if (scheme != std::string::npos) {
        s = s.substr(scheme + 3);
    }
    auto slash = s.find('/');
    if (slash != std::string::npos) {
        s = s.substr(0, slash);
    }
    if (!s.empty() && s.front() == '[') {
        auto rb = s.find(']');
        if (rb != std::string::npos) {
            return s.substr(1, rb - 1);
        }
        return s;
    }
    auto colon = s.find(':');
    if (colon != std::string::npos) {
        return s.substr(0, colon);
    }
    return s;
}

// Extract port from a URL, defaulting to 443 if absent.
static uint32_t portFromUrl(const std::string& url) {
    auto s = url;
    auto scheme = s.find("://");
    if (scheme != std::string::npos) {
        s = s.substr(scheme + 3);
    }
    auto slash = s.find('/');
    if (slash != std::string::npos) {
        s = s.substr(0, slash);
    }
    if (!s.empty() && s.front() == '[') {
        auto rb = s.find(']');
        if (rb == std::string::npos) return 443;
        auto colon = s.find(':', rb);
        if (colon == std::string::npos) return 443;
        return static_cast<uint32_t>(std::stoul(s.substr(colon + 1)));
    }
    auto colon = s.rfind(':');
    if (colon == std::string::npos) return 443;
    // Make sure it's not an IPv6 separator (no '[' implies IPv4 or hostname).
    if (s.find(':') == colon) {
        return static_cast<uint32_t>(std::stoul(s.substr(colon + 1)));
    }
    return 443;
}

static std::string sniHostForUrl(const std::string& url,
                                 const bff::NodeSelector::Hosts& hosts) {
    if (!bff::Config::Shared().sni) {
        return {};
    }
    const auto host = hostFromUrl(url);
    if (host.empty()) {
        return {};
    }

    if (const auto it = hosts.find(host); it != hosts.end()) {
        return it->second;
    }

    const auto hostWithPort = host + ":" + std::to_string(portFromUrl(url));
    if (const auto it = hosts.find(hostWithPort); it != hosts.end()) {
        return it->second;
    }

    return {};
}

static std::map<std::string, int> nodeRttsByIp(const bff::NodeSelector::Rtts& rtts) {
    std::map<std::string, int> byIp;
    for (const auto& kv : rtts) {
        byIp[kv.first] = kv.second;
    }
    return byIp;
}

static int64_t steadyNowMs() {
    return steady_clock::now().time_since_epoch() / 1ms;
}

static bool packSignalRequest(const Rtc__SignalRequest& req, string* out) {
    const size_t n = rtc__signal_request__get_packed_size(&req);
    if (n == 0) {
        return false;
    }
    out->assign(n, '\0');
    return rtc__signal_request__pack(&req, reinterpret_cast<uint8_t*>(out->data())) == n;
}

static Rtc__IcePolicy toPbIcePolicy(bff::RtcIcePolicy p) {
    switch (p) {
        case bff::RtcIcePolicy::None: return RTC__ICE_POLICY__ICE_POLICY_NONE;
        case bff::RtcIcePolicy::All: return RTC__ICE_POLICY__ICE_POLICY_ALL;
        case bff::RtcIcePolicy::NoHost: return RTC__ICE_POLICY__ICE_POLICY_NO_HOST;
        case bff::RtcIcePolicy::Relay: return RTC__ICE_POLICY__ICE_POLICY_RELAY;
        case bff::RtcIcePolicy::UDP: return RTC__ICE_POLICY__ICE_POLICY_RELAY_UDP;
        case bff::RtcIcePolicy::TCP: return RTC__ICE_POLICY__ICE_POLICY_RELAY_TCP;
        case bff::RtcIcePolicy::TLS: return RTC__ICE_POLICY__ICE_POLICY_RELAY_TLS;
    }
    return RTC__ICE_POLICY__ICE_POLICY_ALL;
}

// 对齐 ObjC to_string / FileLogger：嵌套消息用 JSON；offer/answer 打未压缩 SDP。
static string pbJson(const ProtobufCMessage* msg) {
    if (!msg) {
        return "null";
    }
    string out;
    if (!bff::messageToJsonString(msg, &out)) {
        return "?";
    }
    return out;
}

static string resolveDescSdp(const Rtc__SessionDescription* desc) {
    if (!desc) {
        return {};
    }
    const string plain = desc->sdp ? desc->sdp : "";
    span<const uint8_t> z;
    if (desc->sdp_z.len > 0 && desc->sdp_z.data) {
        z = {desc->sdp_z.data, desc->sdp_z.len};
    }
    return bff::Zstd::resolveSdp(plain, z);
}

enum class SdpLogKind : uint8_t { SendOffer, SendAnswer, RecvOffer, RecvAnswer, Count };

static string signalRequestToString(const Rtc__SignalRequest& msg) {
    switch (msg.message_case) {
        case RTC__SIGNAL_REQUEST__MESSAGE__NOT_SET:
            return "Unset";
        case RTC__SIGNAL_REQUEST__MESSAGE_JOIN:
            return "Join: " + pbJson(msg.join ? &msg.join->base : nullptr);
        case RTC__SIGNAL_REQUEST__MESSAGE_CANDIDATE:
            return string("Candidate: ") + (msg.candidate ? msg.candidate : "");
        case RTC__SIGNAL_REQUEST__MESSAGE_NEGOTIATE:
            return string("Negotiate: ") + (msg.negotiate ? "1" : "0");
        case RTC__SIGNAL_REQUEST__MESSAGE_SUBSCRIBE:
            return "Subscribe: " + pbJson(msg.subscribe ? &msg.subscribe->base : nullptr);
        case RTC__SIGNAL_REQUEST__MESSAGE_RECREATE:
            return "Recreate: " + pbJson(msg.recreate ? &msg.recreate->base : nullptr);
        case RTC__SIGNAL_REQUEST__MESSAGE_LEAVE:
            return "Leave: " + pbJson(msg.leave ? &msg.leave->base : nullptr);
        case RTC__SIGNAL_REQUEST__MESSAGE_PING:
            return "Ping: " + pbJson(msg.ping ? &msg.ping->base : nullptr);
        case RTC__SIGNAL_REQUEST__MESSAGE_STATS:
            return string("Stats: ") + (msg.stats ? msg.stats : "");
        case RTC__SIGNAL_REQUEST__MESSAGE_BROADCAST:
            return "Broadcast: " + pbJson(msg.broadcast ? &msg.broadcast->base : nullptr);
        case RTC__SIGNAL_REQUEST__MESSAGE_ADDR:
            return string("Addr: ") + (msg.addr ? msg.addr : "");
        case RTC__SIGNAL_REQUEST__MESSAGE_SRTP_KEY:
            return "SrtpKey: " + pbJson(msg.srtp_key ? &msg.srtp_key->base : nullptr);
        case RTC__SIGNAL_REQUEST__MESSAGE_NODE_RTTS:
            return "NodeRtts: " + pbJson(msg.node_rtts ? &msg.node_rtts->base : nullptr);
        case RTC__SIGNAL_REQUEST__MESSAGE_MUTED:
            return "Muted: " + pbJson(msg.muted ? &msg.muted->base : nullptr);
        case RTC__SIGNAL_REQUEST__MESSAGE_STATS_LOG:
            return "StatsLog: " + pbJson(msg.stats_log ? &msg.stats_log->base : nullptr);
        case RTC__SIGNAL_REQUEST__MESSAGE_SELECT_CHANNEL:
            return "SelectChannel: " + pbJson(msg.select_channel ? &msg.select_channel->base : nullptr);
        case RTC__SIGNAL_REQUEST__MESSAGE_UPLOAD: {
            const auto* u = msg.upload;
            const char* name = (u && u->filename) ? u->filename : "";
            const size_t n = (u && u->content.data) ? u->content.len : 0;
            return string("Upload: filename=") + name + " content=" + std::to_string(n);
        }
        case RTC__SIGNAL_REQUEST__MESSAGE_EVENT_LOG: {
            // 对齐 iOS/Android：只打关键字段；channel/ext_num/trace_id/msg_id 为 0、ext_json 为空时不打印
            const auto* logs = msg.event_log;
            const size_t n = logs ? logs->n_events : 0;
            string s = "EventLogs: count=" + std::to_string(n);
            for (size_t i = 0; i < n; ++i) {
                const auto* e = logs->events[i];
                if (!e) {
                    continue;
                }
                s += " [" + std::to_string(static_cast<int>(e->event_type))
                    + " time=" + std::to_string(e->event_time);
                if (e->channel != RTC__CHANNEL__CHANNEL_SFU) {
                    s += " channel=" + std::to_string(static_cast<int>(e->channel));
                }
                if (e->trace_id != 0) {
                    s += " trace_id=" + std::to_string(e->trace_id);
                }
                if (e->msg_id != 0) {
                    s += " msg_id=" + std::to_string(e->msg_id);
                }
                if (e->ext_num != 0) {
                    s += " ext_num=" + std::to_string(e->ext_num);
                }
                if (e->ext_json && e->ext_json[0]) {
                    s += " ext_json=";
                    s += e->ext_json;
                }
                s += ']';
            }
            return s;
        }
        case RTC__SIGNAL_REQUEST__MESSAGE_VAD:
            return "Vad: " + pbJson(msg.vad ? &msg.vad->base : nullptr);
        default:
            return "?";
    }
}

} // anonymous namespace

namespace bff {

class Signal::Private : public std::enable_shared_from_this<Private> {
public:
    enum class Leg { Curl, Quic };

    explicit Private(Signal* owner_ptr) : owner(owner_ptr) {
        websocket.setOnOpen([this] { onTransportOpen(Leg::Curl); });
        websocket.setOnClose([this](WebSocket::CloseCode code, std::string, bool remote) {
            onTransportClose(Leg::Curl, static_cast<int>(code), remote);
        });
        websocket.setOnError([this](WebSocket::Error err) { onCurlError(err); });
        websocket.setOnRecv([this](std::string data, bool binary) {
            onTransportRecv(Leg::Curl, std::move(data), binary);
        });

        quic.setOnOpen([this] { onTransportOpen(Leg::Quic); });
        quic.setOnClose([this](int code, std::string, bool remote) {
            onTransportClose(Leg::Quic, code, remote);
        });
        quic.setOnError([this](QuicSocket::Error err) { onQuicError(err); });
        quic.setOnRecv([this](std::string data, bool binary) {
            onTransportRecv(Leg::Quic, std::move(data), binary);
        });
    }

    static bool mixedMode() {
        return Config::Shared().signal.implementation == SignalImplementation::Mixed;
    }

    static bool isTokenCode(int code) { return code == 602 || code == 603; }

    bool isAlt(Leg leg) const {
        return has_alt && leg == Leg::Curl && primary_leg == Leg::Quic;
    }

    bool isCandidate(Leg leg) const {
        return leg == primary_leg || isAlt(leg);
    }

    void cancelMixedDelayOnly() {
        mixed_delay_gen.fetch_add(1, memory_order::relaxed);
        mixed_delay_pending = false;
    }

    // join=true only from the app thread (close() joins the worker / QUIC loop).
    void cancelMixedRace(bool join) {
        bool close_alt = false;
        {
            std::lock_guard lock(race_mtx);
            cancelMixedDelayOnly();
            if (has_alt) {
                has_alt = false;
                close_alt = true;
            }
        }
        if (!close_alt) {
            return;
        }
        if (join) {
            websocket.close();
        } else {
            websocket.closeAsync();
        }
    }

    bool isMixedRacing() const { return has_alt || mixed_delay_pending; }

    void notifyOnQuic(bool quic) {
        if (!owner) {
            return;
        }
        owner->enumerateListeners([quic](int, SignalListener* listener) {
            listener->onQuic(quic);
        });
    }

    void closeLoserAsync(Leg loser) {
        if (loser == Leg::Curl) {
            websocket.closeAsync();
        } else {
            quic.closeAsync();
        }
    }

    // 须已持 race_mtx。切换 primary_leg / 清 has_alt；若有败者返回其 Leg。
    optional<Leg> takeWinnerLocked(Leg winner) {
        cancelMixedDelayOnly();
        if (winner == primary_leg) {
            if (!has_alt) {
                return nullopt;
            }
            has_alt = false;
            return Leg::Curl;
        }
        if (isAlt(winner)) {
            const Leg loser = primary_leg;
            primary_leg = winner;
            has_alt = false;
            return loser;
        }
        return nullopt;
    }

    void scheduleMixedTcpFallback() {
        const int delayMs = Config::Shared().signal.mixedDelay;
        if (delayMs <= 0) {
            startMixedTcpFallback();
            return;
        }
        uint64_t gen = 0;
        {
            std::lock_guard lock(race_mtx);
            cancelMixedDelayOnly();
            mixed_delay_pending = true;
            gen = mixed_delay_gen.load(memory_order::relaxed);
        }
        std::weak_ptr<Private> weak = shared_from_this();
        std::thread([weak, gen, delayMs] {
            std::this_thread::sleep_for(std::chrono::milliseconds(delayMs));
            auto self = weak.lock();
            if (!self) {
                return;
            }
            {
                std::lock_guard lock(self->race_mtx);
                if (self->mixed_delay_gen.load(memory_order::relaxed) != gen) {
                    return;
                }
                self->mixed_delay_pending = false;
            }
            self->startMixedTcpFallback();
        }).detach();
    }

    void startMixedTcpFallback() {
        std::string url;
        std::string sni;
        int timeout = 0;
        {
            std::lock_guard lock(race_mtx);
            if (user_closed.load() || session_open || has_alt) {
                return;
            }
            cancelMixedDelayOnly();
            if (quic.readyState() == QuicSocket::State::Open) {
                return;
            }
            if (pending_url.empty()) {
                return;
            }
            url = pending_url;
            sni = pending_sni;
            timeout = Config::Shared().signal.connectTimeout;
        }
        LOGI("mixed: starting TCP fallback");
        websocket.setConnectTimeout(timeout);
        WebSocket::OpenOptions options{
            .url = url,
            .sni_host = sni,
        };
        if (!websocket.open(options)) {
            return;
        }
        std::lock_guard lock(race_mtx);
        if (user_closed.load() || session_open) {
            websocket.closeAsync();
            return;
        }
        has_alt = true;
    }

    // Returns true if the caller must not reconnect / fan out onError.
    bool handleMixedTransportFailure(Leg leg, bool allowQuicFallback) {
        bool start_tcp = false;
        {
            std::lock_guard lock(race_mtx);
            if (!session_open && mixedMode() && leg == Leg::Quic) {
                cancelMixedDelayOnly();
                if (has_alt) {
                    // TCP already handshaking: promote even on local/clean Quic
                    // close so scheduleReconnect → cancelMixedRace cannot kill it.
                    if (leg == primary_leg) {
                        primary_leg = Leg::Curl;
                    }
                    has_alt = false;
                    return true;
                }
                if (allowQuicFallback) {
                    start_tcp = true;
                }
            } else if (!session_open && mixedMode() && isAlt(leg)) {
                has_alt = false;
                const auto st = quic.readyState();
                if (st == QuicSocket::State::Connecting || st == QuicSocket::State::Open) {
                    return true;
                }
            }
        }
        if (!start_tcp) {
            return false;
        }
        startMixedTcpFallback();
        std::lock_guard lock(race_mtx);
        if (has_alt) {
            primary_leg = Leg::Curl;
            has_alt = false;
            return true;
        }
        return false;
    }

    void onTransportOpen(Leg leg) {
        bool discard_alt = false;
        bool became_open = false;
        bool session_was_open = false;
        bool primary_is_quic = false;
        optional<Leg> loser;
        {
            std::lock_guard lock(race_mtx);
            if (!isCandidate(leg)) {
                LOGW("ignore non-candidate open");
                return;
            }
            if (session_open && isAlt(leg)) {
                has_alt = false;
                discard_alt = true;
            } else if (!session_open) {
                const bool racing = isMixedRacing() || isAlt(leg);
                // 同一临界区：认领 END、session_open、切 primary_leg；锁外再关败者/flush。
                if (claimSigConnEnd()) {
                    session_open = true;
                    became_open = true;
                    if (racing) {
                        loser = takeWinnerLocked(leg);
                    } else {
                        cancelMixedDelayOnly();
                    }
                    primary_is_quic = primary_leg == Leg::Quic;
                }
            }
            session_was_open = session_open;
        }
        if (discard_alt) {
            websocket.closeAsync();
            return;
        }
        if (!became_open) {
            // 整轮尚未打开且 END 已失败结算：关掉迟到腿。主连接已 open 的重复回调不关。
            if (!session_was_open) {
                if (leg == Leg::Quic) {
                    quic.closeAsync();
                } else {
                    websocket.closeAsync();
                }
            }
            return;
        }
        if (loser) {
            LOGI("mixed: %s won",
                 (*loser == Leg::Curl) ? ((leg == Leg::Quic) ? "Quic" : "TCP") : "TCP");
            closeLoserAsync(*loser);
        }
        // 锁外上报：此时 primary_leg 已切到胜者，flush 不会误打未 Open 的 Quic。
        emitSigConnEnd(leg == Leg::Quic, 0);
        notifyOnQuic(primary_is_quic);
        last_code = 0;
        state_string = "open";
        startKeepalive();
    }

    void onTransportClose(Leg leg, int code, bool remote) {
        {
            std::lock_guard lock(race_mtx);
            if (!isCandidate(leg)) {
                return;
            }
        }
        if (isTokenCode(code)) {
            failFatal(leg, RtcError::Token);
            return;
        }
        // Local/clean Quic close must not start a *new* TCP fallback, but TCP
        // already racing is promoted inside handleMixedTransportFailure.
        if (handleMixedTransportFailure(leg, /*allowQuicFallback=*/remote && !user_closed.load())) {
            return;
        }
        {
            std::lock_guard lock(race_mtx);
            session_open = false;
        }
        failPendingEventLogRequests();
        // 用户取消不结算 END；已成功 END 则去重跳过。
        if (!user_closed.load()) {
            reportSigConnEnd(leg == Leg::Quic, kSigErrSignalFailed);
        }
        state_string = "closed";
        // Match ObjC: any non-user close reconnects (not only remote/wasClean).
        scheduleReconnect(Config::Shared().signal.reconnectInterval);
    }

    void onCurlError(const WebSocket::Error& err) {
        {
            std::lock_guard lock(race_mtx);
            if (!isCandidate(Leg::Curl) || !owner) {
                return;
            }
        }
        if (isTokenCode(err.httpCode)) {
            failFatal(Leg::Curl, RtcError::Token);
            return;
        }
        if (IsCurlSecError(err.curlCode)) {
            failFatal(Leg::Curl, RtcError::SSL);
            return;
        }
        if (handleMixedTransportFailure(Leg::Curl, true)) {
            return;
        }
#if defined(LIBCURL_VERSION_MAJOR)
        if (err.curlCode == CURLE_OPERATION_TIMEDOUT) {
            failFatal(Leg::Curl, RtcError::SignalFailed);
            return;
        }
#endif
        if (err.curlCode == to_underlying(WebSocket::CloseCode::NeverConnected)) {
            failFatal(Leg::Curl, RtcError::SignalFailed);
            return;
        }
        {
            std::lock_guard lock(race_mtx);
            session_open = false;
        }
        failPendingEventLogRequests();
        // 已成功 END 则去重跳过。
        reportSigConnEnd(false, kSigErrSignalFailed);
        // Connect/resolve (EHOSTDOWN) and other transport errors: reconnect, no onError.
        scheduleReconnect(Config::Shared().signal.reconnectInterval);
    }

    void onQuicError(const QuicSocket::Error& err) {
        {
            std::lock_guard lock(race_mtx);
            if (!isCandidate(Leg::Quic) || !owner) {
                return;
            }
        }
        if (err.kind == QuicSocket::ErrorKind::Http && isTokenCode(err.httpCode)) {
            failFatal(Leg::Quic, RtcError::Token);
            return;
        }
        if (err.kind == QuicSocket::ErrorKind::Ssl) {
            failFatal(Leg::Quic, RtcError::SSL);
            return;
        }
        if (handleMixedTransportFailure(Leg::Quic, true)) {
            return;
        }
        if (err.kind == QuicSocket::ErrorKind::Timeout ||
            err.kind == QuicSocket::ErrorKind::InvalidUrl) {
            failFatal(Leg::Quic, RtcError::SignalFailed);
            return;
        }
        {
            std::lock_guard lock(race_mtx);
            session_open = false;
        }
        failPendingEventLogRequests();
        reportSigConnEnd(true, kSigErrSignalFailed);
        scheduleReconnect(Config::Shared().signal.reconnectInterval);
    }

    void onTransportRecv(Leg leg, std::string data, bool binary) {
        {
            std::lock_guard lock(race_mtx);
            if (leg != primary_leg || !session_open) {
                return;
            }
        }
        Rtc__SignalResponse* response = nullptr;
        if (binary) {
            response = rtc__signal_response__unpack(
                nullptr,
                data.size(),
                reinterpret_cast<const uint8_t*>(data.data()));
        } else {
            auto* msg = messageFromJsonString(&rtc__signal_response__descriptor, data);
            response = reinterpret_cast<Rtc__SignalResponse*>(msg);
        }
        if (!response) {
            LOGW("signal response unpack failed (binary=%d len=%zu)", binary ? 1 : 0, data.size());
            return;
        }
        if (owner) {
            owner->handleReceiveSignalResponse(response);
        }
        rtc__signal_response__free_unpacked(response, nullptr);
    }

    void closeAllTransports(bool join) {
        // 收尾事件由 EventLogger 异步发送或留存。
        pending_resp.flushAll();
        cancelMixedRace(join);
        if (join) {
            websocket.close();
            quic.close();
        } else {
            websocket.closeAsync();
            quic.closeAsync();
        }
        {
            const std::lock_guard lock(race_mtx);
            session_open = false;
            has_alt = false;
        }
        failPendingEventLogRequests();
    }

    // round 非空时仅关闭该轮；本轮已关闭（如超时）的屏障回调直接忽略
    void closeSocketAfterDisconnect(optional<uint64_t> round = nullopt) {
        {
            const lock_guard lock(disconnect_mtx);
            if (!disconnect_closing || disconnect_close_started || (round && *round != disconnect_round)) {
                return;
            }
            disconnect_close_started = true;
            disconnect_leave_req_id = 0;
            disconnect_waiting_events = false;
            ++disconnect_round;
            disconnect_close_gen.fetch_add(1, memory_order::relaxed);
        }
        closeAllTransports(/*join=*/true);
        vector<function<void()>> completionHandlers;
        {
            const lock_guard lock(disconnect_mtx);
            disconnect_closing = false;
            disconnect_close_started = false;
            completionHandlers.swap(disconnect_completion_handlers);
        }
        for (auto& completionHandler : completionHandlers) {
            if (completionHandler) {
                completionHandler();
            }
        }
    }

    void scheduleDisconnectCloseTimeout() {
        uint64_t gen = 0;
        {
            const lock_guard lock(disconnect_mtx);
            if (!disconnect_closing || disconnect_close_started) {
                return;
            }
            gen = disconnect_close_gen.fetch_add(1, memory_order::relaxed) + 1;
        }
        const int timeout = Config::Shared().signal.pingTimeout;
        weak_ptr weak = shared_from_this();
        thread([weak, gen, timeout] {
            if (timeout > 0) {
                this_thread::sleep_for(timeout * 1ms);
            }
            auto self = weak.lock();
            if (!self || self->disconnect_close_gen.load(memory_order::relaxed) != gen) {
                return;
            }
            uint32_t leaveReqId = 0;
            bool waiting = false;
            {
                const lock_guard lock(self->disconnect_mtx);
                if (!self->disconnect_closing || self->disconnect_close_started) {
                    return;
                }
                leaveReqId = self->disconnect_leave_req_id;
                waiting = self->disconnect_waiting_events;
            }
            LOGW("disconnect close timeout, leave req %u, waiting events %d", leaveReqId, waiting ? 1 : 0);
            self->closeSocketAfterDisconnect();
        }).detach();
    }

    bool isDisconnectClosing() {
        const lock_guard lock(disconnect_mtx);
        return disconnect_closing;
    }

    void maybeCloseAfterDisconnectResponse(uint32_t reqId) {
        uint64_t round = 0;
        {
            const lock_guard lock(disconnect_mtx);
            // 已在等待事件上报则不重复挂屏障；leave id 保留供超时日志
            if (!disconnect_closing || disconnect_close_started || disconnect_waiting_events ||
                disconnect_leave_req_id == 0 || disconnect_leave_req_id != reqId) {
                return;
            }
            disconnect_waiting_events = true;
            round = disconnect_round;
        }
        // LEAVE_REQ/RESP 已在 emitRespEventIfAny 入队：等其随 EventLogs 确认或失败后再关信令，
        // 总时长仍由断开超时兜底。回调在 EventLogger 工作线程，关闭会 join 传输，故另起线程
        weak_ptr weak = shared_from_this();
        EventLogger::shared().flush([weak, round](bool ok) {
            auto self = weak.lock();
            if (!self) {
                return;
            }
            if (ok) {
                LOGD("disconnect leave events flushed");
            } else {
                LOGW("disconnect leave events flush failed");
            }
            thread([self, round] { self->closeSocketAfterDisconnect(round); }).detach();
        });
    }

    bool sendOnPrimary(const std::string& payload, bool binary) {
        std::lock_guard lock(race_mtx);
        if (primary_leg == Leg::Quic) {
            return quic.send(payload, binary);
        }
        return websocket.send(payload, binary);
    }

    bool primaryRunning() const {
        std::lock_guard lock(race_mtx);
        return primary_leg == Leg::Quic ? quic.isRunning() : websocket.isRunning();
    }

    // App thread only: join previous workers, then open per SignalOptions.implementation.
    bool beginConnect(const std::string& url) {
        reconnect_gen.fetch_add(1, memory_order::relaxed);
        mute_state_epoch.fetch_add(1, memory_order::relaxed);
        stopKeepalive();
        if (!token.empty()) {
            HttpClient::setAuthToken(token);
        }
        suppress_reconnect.store(true, memory_order::relaxed);
        closeAllTransports(/*join=*/true);
        {
            const scoped_lock lock(sdp_log_mtx);
            last_logged_sdp = {};
        }
        suppress_reconnect.store(false, memory_order::relaxed);
        user_closed.store(false);

        // ext_num：第几次连接（含首次）；ext_json: {"bizIp": 信令连接 URL 的 host}；与 ObjC/Java 对齐，不在 scheduleReconnect 里重复报
        sig_conn_end_reported.store(false, memory_order::relaxed);
        const auto bizIp = hostFromUrl(url);
        const string startExt = bizIp.empty() ? string{} : nlohmann::json{{"bizIp", bizIp}}.dump();
        EventLogger::shared().log(RTC__EVENT_TYPE__EVENT_SIG_CONN_START, RTC__CHANNEL__CHANNEL_SFU,
                                  reconnect_count.load(memory_order::relaxed) + 1, startExt);

        const auto& opt = Config::Shared().signal;
        const string tokenUrl = HttpClient::urlWithAuthToken(url);
        const string sni = sniHostForUrl(url, hosts_);
        websocket.setConnectTimeout(opt.connectTimeout);
        quic.setConnectTimeout(opt.connectTimeout);

        {
            std::lock_guard lock(race_mtx);
            pending_url = tokenUrl;
            pending_sni = sni;
            session_open = false;
            has_alt = false;
            if (opt.implementation == SignalImplementation::Curl) {
                primary_leg = Leg::Curl;
            } else {
                primary_leg = Leg::Quic;
            }
        }

        if (opt.implementation == SignalImplementation::Curl) {
            // stub/无回调的同步 false 需兜底 END；已同步 onError 上报的保留原 err。
            if (!websocket.open(WebSocket::OpenOptions{
                    .url = tokenUrl,
                    .sni_host = sni,
                })) {
                reportSigConnEnd(false, kSigErrSignalFailed);
                return false;
            }
            return true;
        }

        QuicSocket::OpenOptions options{
            .url = tokenUrl,
            .sni_host = sni,
        };
        if (!quic.open(options)) {
            // 同步 onError 可能已 Mixed 换腿到 TCP；仅整轮确已终止时补报 END。
            bool continue_round = false;
            if (opt.implementation == SignalImplementation::Mixed) {
                std::lock_guard lock(race_mtx);
                if (has_alt) {
                    continue_round = true;
                } else if (primary_leg == Leg::Curl) {
                    const auto st = websocket.readyState();
                    continue_round = st == WebSocket::State::Connecting ||
                                     st == WebSocket::State::Open;
                }
            }
            if (!continue_round) {
                reportSigConnEnd(true, kSigErrSignalFailed);
                return false;
            }
            return true;
        }
        if (opt.implementation == SignalImplementation::Mixed) {
            scheduleMixedTcpFallback();
        }
        return true;
    }

    void stopKeepalive() {
        keepalive_gen.fetch_add(1, memory_order::relaxed);
        last_recv_ms.store(-1, memory_order::relaxed);
    }

    void resetPingTimeout() {
        last_recv_ms.store(steadyNowMs(), memory_order::relaxed);
    }

    // Fire ping immediately, then every pingInterval. pingTimeout starts after the first
    // SignalResponse (same as ObjC resetTimeout).
    void startKeepalive() {
        const int interval = Config::Shared().signal.pingInterval;
        const int timeout = Config::Shared().signal.pingTimeout;
        const uint64_t gen = keepalive_gen.fetch_add(1, memory_order::relaxed) + 1;
        last_recv_ms.store(-1, memory_order::relaxed);
        weak_ptr weak = shared_from_this();
        thread([weak, gen, interval, timeout] {
            auto stillAlive = [&]() -> shared_ptr<Private> {
                auto self = weak.lock();
                if (!self || self->keepalive_gen.load(memory_order::relaxed) != gen ||
                    self->user_closed.load() || !self->owner) {
                    return nullptr;
                }
                return self;
            };
            if (auto self = stillAlive()) {
                self->owner->sendPing();
            } else {
                return;
            }
            auto lastPing = steady_clock::now();
            while (true) {
                this_thread::sleep_for(50ms);
                auto self = stillAlive();
                if (!self) {
                    return;
                }
                const auto now = steady_clock::now();
                if (interval > 0 && now - lastPing >= interval * 1ms) {
                    self.reset();
                    if (auto live = stillAlive()) {
                        live->owner->sendPing();
                        lastPing = now;
                    } else {
                        return;
                    }
                    continue;
                }
                if (timeout > 0) {
                    const auto recvAt = self->last_recv_ms.load(memory_order::relaxed);
                    if (recvAt >= 0 && steadyNowMs() - recvAt >= timeout) {
                        LOGW("ping timeout, reconnect");
                        self->scheduleReconnect(0);
                        return;
                    }
                }
            }
        }).detach();
    }

    // EventLog err_code 对齐 JsppRTCError / HangupReason（非 RtcError 枚举序）。
    static constexpr int32_t kSigErrToken = 11;
    static constexpr int32_t kSigErrSignalFailed = 12;
    static constexpr int32_t kSigErrSSL = 14;

    static int32_t eventErrFromRtc(RtcError err) {
        switch (err) {
        case RtcError::Token:
            return kSigErrToken;
        case RtcError::SSL:
            return kSigErrSSL;
        case RtcError::SignalFailed:
            return kSigErrSignalFailed;
        }
        return kSigErrSignalFailed;
    }

    // 认领本轮 SIG_CONN_END；可在持 race_mtx 时调用。true=本调用抢到。
    bool claimSigConnEnd() {
        return !sig_conn_end_reported.exchange(true, memory_order::relaxed);
    }

    // 锁外发送已认领的 SIG_CONN_END（勿持 race_mtx：flush→sendRequest 会再取该锁）。
    void emitSigConnEnd(bool quic, int32_t errCode) {
        // ext_num: 1=TCP/WS, 2=UDP/QUIC
        EventLogger::shared().log(RTC__EVENT_TYPE__EVENT_SIG_CONN_END, RTC__CHANNEL__CHANNEL_SFU,
                                  quic ? 2 : 1, {}, errCode);
        EventLogger::shared().flush();
    }

    // 上报 SIG_CONN_END；同一轮 beginConnect 只报一次。errCode 0=成功。
    // 返回 true 表示本调用完成上报；false 表示本轮已报过（保留先到的 err）。
    bool reportSigConnEnd(bool quic, int32_t errCode) {
        if (!claimSigConnEnd()) {
            return false;
        }
        emitSigConnEnd(quic, errCode);
        return true;
    }

    // failed_leg：触发致命错误的那条 transport，勿用 primary_leg（Mixed 竞速期仍可能是 Quic）。
    void failFatal(Leg failed_leg, RtcError err) {
        stopKeepalive();
        suppress_reconnect.store(true, memory_order::relaxed);
        {
            std::lock_guard lock(race_mtx);
            session_open = false;
        }
        reportSigConnEnd(failed_leg == Leg::Quic, eventErrFromRtc(err));
        closeAllTransports(/*join=*/false);
        if (owner) {
            owner->onError(err);
        }
    }

    // Ping/transport reconnect must re-join: join_all_requested is only cleared on
    // connectBestUrl, not on scheduleReconnect -> beginConnect.
    void resetJoinStateForReconnect() {
        join_all_requested.store(false);
    }

    // Notify listeners, then beginConnect after delayMs on a worker thread (never join
    // transports from a curl/quic callback).
    void scheduleReconnect(int delayMs) {
        if (user_closed.load() || suppress_reconnect.load(memory_order::relaxed)) {
            return;
        }
        const int maxTimes = Config::Shared().signal.reconnectMaxTimes;
        if (reconnect_count.load(memory_order::relaxed) >= maxTimes) {
            LOGW("reconnections has reached %d times, close client", maxTimes);
            stopKeepalive();
            suppress_reconnect.store(true, memory_order::relaxed);
            closeAllTransports(/*join=*/false);
            {
                std::lock_guard lock(race_mtx);
                session_open = false;
            }
            state_string = "closed";
            if (owner) {
                owner->onError(RtcError::SignalFailed);
            }
            return;
        }
        mute_state_epoch.fetch_add(1, memory_order::relaxed);
        const int n = reconnect_count.fetch_add(1, memory_order::relaxed) + 1;
        LOGI("reconnect %d/%d", n, maxTimes);
        resetJoinStateForReconnect();
        if (owner) {
            owner->enumerateListeners([](int, SignalListener* listener) {
                listener->onReconnect();
            });
        }
        stopKeepalive();
        suppress_reconnect.store(true, memory_order::relaxed);
        closeAllTransports(/*join=*/false);
        suppress_reconnect.store(false, memory_order::relaxed);
        {
            std::lock_guard lock(race_mtx);
            session_open = false;
        }
        if (user_closed.load()) {
            LOGI("signal closed, skip reconnect");
            return;
        }

        const uint64_t gen = reconnect_gen.fetch_add(1, memory_order::relaxed) + 1;
        const string url = server_url_;
        const int delay = delayMs < 0 ? 0 : delayMs;
        weak_ptr weak = shared_from_this();
        thread([weak, gen, delay, url] {
            if (delay > 0) {
                this_thread::sleep_for(delay * 1ms);
            }
            auto self = weak.lock();
            if (!self || self->reconnect_gen.load(memory_order::relaxed) != gen ||
                self->user_closed.load()) {
                LOGI("signal closed, skip reconnect");
                return;
            }
            if (url.empty() || !self->owner) {
                return;
            }
            self->state_string = "connecting";
            self->beginConnect(url);
        }).detach();
    }

    Signal* owner = nullptr;
    mutable std::mutex listeners_mtx;
    std::unordered_map<int, SignalListener*> listeners;
    std::unordered_map<int, uint32_t> rtts;

    // 客户端 SignalRequest.id：[1, kMaxClientMsgId]，到最大值后重置（proto：服务端用更大值）
    static constexpr uint32_t kMaxClientMsgId = 1'000'000'000;
    std::atomic<uint32_t> msg_id{1};

    uint32_t nextMsgId() {
        uint32_t id = msg_id.load(memory_order::relaxed);
        uint32_t next;
        do {
            next = id >= kMaxClientMsgId ? 1u : id + 1;
        } while (!msg_id.compare_exchange_weak(id, next, memory_order::relaxed));
        return id;
    }

    std::atomic<uint64_t> mute_state_epoch{0};
    std::unordered_map<uint32_t, bool> important_reqs;
    // 挂起 *_REQ：同 id RESPONSE / 超时 / 关信令结算
    PendingRespEvents pending_resp;
    mutex pending_mtx;
    vector<string> pending_reqs;

    mutex event_log_response_mtx;
    unordered_map<uint32_t, EventLogger::SendCompletion> event_log_responses;

    void completeEventLogRequest(uint32_t reqId, EventLogger::SendResult result) {
        EventLogger::SendCompletion completion;
        {
            const lock_guard lock(event_log_response_mtx);
            auto pending = event_log_responses.extract(reqId);
            if (pending.empty()) {
                return;
            }
            completion = std::move(pending.mapped());
        }
        completion(result);
    }

    void failPendingEventLogRequests() {
        decltype(event_log_responses) pending;
        {
            const lock_guard lock(event_log_response_mtx);
            pending.swap(event_log_responses);
        }
        for (auto& entry : pending) {
            entry.second(EventLogger::SendResult::Failed);
        }
    }

    Signal::SendRequestFn send_request_fn;
    bff::WebSocket websocket;
    bff::QuicSocket quic;
    mutable std::mutex race_mtx;
    Leg primary_leg = Leg::Curl;
    bool has_alt = false;
    bool session_open = false;
    // 本轮 SIG_CONN_START 是否已对应上报过 SIG_CONN_END（成功或失败互斥一次）。
    atomic<bool> sig_conn_end_reported{false};
    std::atomic<bool> user_closed{false};
    atomic<bool> suppress_reconnect{false};
    atomic<uint64_t> mixed_delay_gen{0};
    atomic<uint64_t> keepalive_gen{0};
    atomic<uint64_t> reconnect_gen{0};
    atomic<int64_t> last_recv_ms{-1};
    bool mixed_delay_pending = false;
    std::string pending_url;
    std::string pending_sni;
    std::string client_ip;
    std::string token;
    std::string last_offer;
    // 按信道、方向和 SDP 类型保存上次日志，独立于信令去重状态。
    mutex sdp_log_mtx;
    array<array<string, static_cast<size_t>(SdpLogKind::Count)>, 2> last_logged_sdp;

    string sdpForLog(const string& sdp, uint32_t channel, SdpLogKind kind) {
        if (channel >= last_logged_sdp.size() || sdp.empty())
            return sdp;
        const scoped_lock lock(sdp_log_mtx);
        auto& previous = last_logged_sdp[channel][static_cast<size_t>(kind)];
        if (previous == sdp)
            return "[duplicate SDP, length=" + to_string(sdp.size()) + "]";
        previous = sdp;
        return sdp;
    }
    std::vector<std::string> vcodecs;
    std::string state_string;
    std::string host;
    uint32_t port = 0;
    atomic<int> reconnect_count{0};
    int last_code = 0;
    NodeSelector::Hosts hosts_;
    std::string server_url_;
    bool orientation = false;
    bool use_json = false;
    struct Location {
        float latitude = 0.f;
        float longitude = 0.f;
    };
    std::optional<Location> location;
    bool recreating = false;
    bool subscribing = false;
    std::atomic<bool> join_all_requested{false};
    mutex disconnect_mtx;
    bool disconnect_closing = false;
    bool disconnect_close_started = false;
    uint32_t disconnect_leave_req_id = 0;
    // leave 响应后已挂 EventLogs 屏障，防止重复挂
    bool disconnect_waiting_events = false;
    // 每次关闭完成递增，屏障回调据此丢弃上一轮的过期结果
    uint64_t disconnect_round = 0;
    vector<function<void()>> disconnect_completion_handlers;
    atomic<uint64_t> disconnect_close_gen{0};

    // Stack-backed Options for join/recreate; pointers are valid until sendRequest returns.
    struct ReqOptions {
        Rtc__Options opts = RTC__OPTIONS__INIT;
        Rtc__Location loc = RTC__LOCATION__INIT;
        std::vector<std::string> codecs;
        std::vector<char*> codec_ptrs;

        ReqOptions(Private& d, bool recreatingFlag) {
            if (d.vcodecs.empty()) {
                codecs.emplace_back("h264");
            } else {
                codecs = d.vcodecs;
            }
            codecs.emplace_back("opus");
            codec_ptrs.reserve(codecs.size());
            for (auto& c : codecs) {
                codec_ptrs.push_back(c.data());
            }
            opts.n_codecs = codec_ptrs.size();
            opts.codecs = codec_ptrs.data();
            opts.auto_subscribe = (Config::Shared().signal.autoSubscribe || d.subscribing) ? 1 : 0;
            opts.publishing_audio = 1;
            opts.publishing_video = 1;
            opts.recreating = recreatingFlag ? 1 : 0;
            opts.ip = const_cast<char*>(d.node_selector.bestNodeNegotiated().c_str());
            opts.ice_policy = toPbIcePolicy(Config::Shared().icePolicy);
            opts.video_orientation = d.orientation ? 1 : 0;
            // TODO: location
            if (d.location) {
                loc.latitude = d.location->latitude;
                loc.longitude = d.location->longitude;
                opts.location = &loc;
            }
        }
    };
    std::mutex node_rtts_mtx;
    NodeSelector::Rtts node_rtts;
    NodeSelector node_selector;

    // 仅依赖 Private 保活对象，不经裸指针 owner（避免与 Signal 析构竞态）
    bool sendRequest(Rtc__SignalRequest& req, bool important = false);
    bool sendEventLogs(const Rtc__EventLogs& events, int channel, EventLogger::SendCompletion completion);
};

bool Signal::Private::sendRequest(Rtc__SignalRequest& req, bool important) {
    if (req.id == 0) {
        req.id = nextMsgId();
    }

    // 对齐 ObjC：非 ping 请求打印摘要；offer/answer 为未压缩 SDP
    if (req.message_case == RTC__SIGNAL_REQUEST__MESSAGE_OFFER) {
        LOGD("<= (%u:%u): Offer: %s", req.id, req.channel,
             sdpForLog(resolveDescSdp(req.offer), req.channel, SdpLogKind::SendOffer).c_str());
    } else if (req.message_case == RTC__SIGNAL_REQUEST__MESSAGE_ANSWER) {
        LOGD("<= (%u:%u): Answer: %s", req.id, req.channel,
             sdpForLog(resolveDescSdp(req.answer), req.channel, SdpLogKind::SendAnswer).c_str());
    } else if (req.message_case != RTC__SIGNAL_REQUEST__MESSAGE_PING) {
        LOGD("<= (%u:%u): %s", req.id, req.channel, signalRequestToString(req).c_str());
    }

    bool ok = false;
    if (primaryRunning()) {
        if (use_json) {
            string payload;
            if (!messageToJsonString(&req.base, &payload)) {
                LOGW("signal request toJson failed id=%u channel=%u", req.id, req.channel);
                return false;
            }
            ok = sendOnPrimary(payload, /*binary=*/false);
        } else {
            string payload;
            if (!packSignalRequest(req, &payload)) {
                return false;
            }
            ok = sendOnPrimary(payload, /*binary=*/true);
        }
    } else if (send_request_fn) {
        ok = send_request_fn(req);
    }

    if (ok && important) {
        important_reqs[req.id] = true;
    }
    if (ok) {
        // 首次成功交给传输后起算 REQ 超时
        pending_resp.arm(req.id);
    }

    // Match ObjC: recreating stays set if Join/Recreate failed to send, so a later join still carries it.
    if (ok && recreating &&
        (req.message_case == RTC__SIGNAL_REQUEST__MESSAGE_JOIN ||
         req.message_case == RTC__SIGNAL_REQUEST__MESSAGE_RECREATE)) {
        recreating = false;
    }
    return ok;
}

bool Signal::Private::sendEventLogs(const Rtc__EventLogs& events, int channel, EventLogger::SendCompletion completion) {
    if (events.n_events == 0) {
        return false;
    }
    Rtc__SignalRequest req = RTC__SIGNAL_REQUEST__INIT;
    req.id = nextMsgId();
    req.channel = static_cast<uint32_t>(channel);
    req.message_case = RTC__SIGNAL_REQUEST__MESSAGE_EVENT_LOG;
    req.event_log = const_cast<Rtc__EventLogs*>(&events);
    {
        const scoped_lock lock(race_mtx, event_log_response_mtx);
        if (!(session_open || send_request_fn)
            || !event_log_responses.try_emplace(req.id, std::move(completion)).second) {
            return false;
        }
    }
    if (sendRequest(req)) {
        return true;
    }
    const lock_guard lock(event_log_response_mtx);
    event_log_responses.erase(req.id);
    return false;
}

Signal::Signal() : d(std::make_shared<Private>(this)) {
    d->node_selector.setUpdateRttsCallback([d = d](const NodeSelector::Rtts& result) {
        if (!d->owner) return;
        d->owner->sendNodeRttsToChannels(result);
    });
    // EventLogs 发送只保活 Private，不碰 Signal* owner
    weak_ptr weak = d;
    EventLogger::shared().setSendFn([weak](const Rtc__EventLogs& logs, EventLogger::SendCompletion completion) {
        if (auto self = weak.lock()) {
            return self->sendEventLogs(logs, 0, std::move(completion));
        }
        return false;
    });
    d->pending_resp.setDeliverFn([] { EventLogger::shared().flush(); });
}

Signal::~Signal() {
    d->user_closed.store(true);
    d->reconnect_gen.fetch_add(1, memory_order::relaxed);
    d->stopKeepalive();
    d->cancelMixedDelayOnly();
    d->failPendingEventLogRequests();
    d->owner = nullptr;
}

void Signal::setSendRequestFn(SendRequestFn sendFn) {
    d->send_request_fn = std::move(sendFn);
}

bool Signal::connect(const std::string& url) {
    d->server_url_ = url;
    d->state_string = "connecting";
    return d->beginConnect(url);
}

void Signal::disconnect() {
    disconnect({});
}

void Signal::disconnect(function<void()> completionHandler) {
    disconnect(std::move(completionHandler), EventLogger::shared().sessionSnapshot());
}

void Signal::disconnect(function<void()> completionHandler, EventSessionSnapshot eventSession) {
    {
        const lock_guard lock(d->disconnect_mtx);
        if (d->disconnect_closing) {
            if (completionHandler) {
                d->disconnect_completion_handlers.push_back(std::move(completionHandler));
            }
            return;
        }
        d->disconnect_closing = true;
        d->disconnect_close_started = false;
        if (completionHandler) {
            d->disconnect_completion_handlers.push_back(std::move(completionHandler));
        }
    }
    d->user_closed.store(true);
    d->reconnect_gen.fetch_add(1, memory_order::relaxed);
    d->mute_state_epoch.fetch_add(1, memory_order::relaxed);
    d->stopKeepalive();
    d->state_string = "closing";
    {
        const lock_guard lock(d->pending_mtx);
        d->pending_reqs.clear();
    }
    // sendLeave 在发送前登记 leave id，避免 RESPONSE 早于登记到达被忽略
    const uint32_t leaveReqId = sendLeave(std::move(eventSession));
    if (leaveReqId != 0) {
        d->scheduleDisconnectCloseTimeout();
    } else {
        d->closeSocketAfterDisconnect();
    }
}

bool Signal::isConnected() const {
    return d->primaryRunning();
}

void Signal::setListener(int channel, SignalListener* listener) {
    std::lock_guard<std::mutex> lock(d->listeners_mtx);
    if (listener) {
        d->listeners[channel] = listener;
    } else {
        d->listeners.erase(channel);
    }
}

void Signal::removeListener(SignalListener* listener) {
    if (!listener) return;
    std::lock_guard<std::mutex> lock(d->listeners_mtx);
    for (auto it = d->listeners.begin(); it != d->listeners.end(); ++it) {
        if (it->second == listener) {
            d->listeners.erase(it);
            return;
        }
    }
}

uint32_t Signal::rttForChannel(int channel) const {
    auto it = d->rtts.find(channel);
    return it == d->rtts.end() ? 0 : it->second;
}

void Signal::setStateString(std::string state) {
    d->state_string = std::move(state);
}

const std::string& Signal::stateString() const {
    return d->state_string;
}

void Signal::setHostPort(std::string host, uint32_t port) {
    d->host = std::move(host);
    d->port = port;
}

const std::string& Signal::host() const {
    return d->host;
}

uint32_t Signal::port() const {
    return d->port;
}

void Signal::setVcodecs(std::vector<std::string> vcodecs) {
    d->vcodecs = std::move(vcodecs);
}

const std::vector<std::string>& Signal::vcodecs() const {
    return d->vcodecs;
}

void Signal::setOrientation(bool orientation) {
    d->orientation = orientation;
}

bool Signal::orientation() const {
    return d->orientation;
}

void Signal::setLocation(float latitude, float longitude) {
    d->location = {.latitude = latitude, .longitude = longitude};
}

void Signal::clearLocation() {
    d->location.reset();
}

void Signal::setUseJson(bool useJson) {
    d->use_json = useJson;
}

bool Signal::useJson() const {
    return d->use_json;
}

void Signal::updateNodes(const std::vector<std::string>& servers,
                         const std::string* token,
                         NodeSelector::CompletionCallback completionHandler) {
    d->node_selector.updateNodes(servers, token, std::move(completionHandler));
}

void Signal::updateNodes(const std::string& server,
                         NodeSelector::CompletionCallback completionHandler) {
    d->node_selector.updateNodes(server, std::move(completionHandler));
}

void Signal::connectBestUrl(const std::string& serverUrl,
                            NodeSelector::BestUrlCallback completionHandler) {
    d->node_selector.getBestUrl(serverUrl,
        [d = d, completionHandler = std::move(completionHandler)](const std::string& bestUrl, const NodeSelector::Hosts* hosts) mutable {
            if (!d->owner) return;
            d->hosts_.clear();
            if (hosts) {
                d->hosts_ = *hosts;
            }
            d->server_url_ = bestUrl;
            d->host = hostFromUrl(bestUrl);
            d->port = portFromUrl(bestUrl);

            // Reset connection state, mirroring JsppWebSocket connectServerUrl.
            d->important_reqs.clear();
            // 重连前冲刷上一轮挂起 REQ
            d->pending_resp.flushAll();
            d->rtts.clear();
            {
                std::lock_guard<std::mutex> lock(d->node_rtts_mtx);
                d->node_rtts.clear();
            }
            d->last_offer.clear();
            d->subscribing = false;
            d->join_all_requested.store(false);
            d->reconnect_count.store(0);
            d->last_code = 0;

            d->state_string = "connecting";
            d->beginConnect(bestUrl);

            if (completionHandler) {
                completionHandler(bestUrl, hosts);
            }
        });
}

void Signal::sendNodeRttsToChannels(const NodeSelector::Rtts& result) {
    {
        const std::scoped_lock lock(d->node_rtts_mtx);
        if (nodeRttsByIp(d->node_rtts) == nodeRttsByIp(result)) {
            LOGD("nodeRtts not changed");
            return;
        }
        d->node_rtts = result;
    }
    if (result.empty()) {
        return;
    }

    std::vector<int> channels;
    {
        const std::scoped_lock lock(d->listeners_mtx);
        channels.reserve(d->listeners.size());
        for (const auto& [channel, listener] : d->listeners) {
            channels.push_back(channel);
        }
    }
    // 对端可能只注册了 Mesh 或 SFU，两个通道都需要上报 RTT。
    for (int channel : channels) {
        nodeRtts(result, channel);
    }
}

void Signal::applyNodeRtts(const std::vector<std::pair<std::string, int>>& rtts, bool isSelf) {
    d->node_selector.applyNodeRtts(rtts, isSelf);
}

bool Signal::nodeSelected() const {
    return !d->node_selector.bestNodeNegotiated().empty();
}

void Signal::join(int channel) {
    if (channel < 0) {
        joinAllChannelsIfNeeded();
    } else {
        sendJoin(channel);
    }
}

bool Signal::joinAllChannelsIfNeeded() {
    bool expected = false;
    if (!d->join_all_requested.compare_exchange_strong(expected, true)) {
        return false;
    }
    std::vector<int> channels;
    {
        std::lock_guard<std::mutex> lock(d->listeners_mtx);
        channels.reserve(d->listeners.size());
        for (const auto& kv : d->listeners) {
            channels.push_back(kv.first);
        }
    }
    for (int ch : channels) {
        sendJoin(ch);
    }
    return true;
}

void Signal::sendJoin(int channel) {
    Private::ReqOptions join(*d, d->recreating);
    Rtc__SignalRequest req = RTC__SIGNAL_REQUEST__INIT;
    req.channel = static_cast<uint32_t>(channel);
    req.message_case = RTC__SIGNAL_REQUEST__MESSAGE_JOIN;
    req.join = &join.opts;
    if (req.id == 0) {
        req.id = d->nextMsgId();
    }
    // JOIN_REQ 等同 id joined 取 trace_id；EVENT_JOIN_RESP 仍由 joined 派生上报
    trackPendingReq(req.id, RTC__EVENT_TYPE__EVENT_JOIN_REQ, RTC__EVENT_TYPE__EVENT_UNKNOWN,
                    eventChannel(channel));
    sendRequest(req, true);
}

void Signal::srtpKey(const std::string& key, Rtc__SrtpProfile profile, int channel) {
    Rtc__SrtpKey srtpKey = RTC__SRTP_KEY__INIT;
    srtpKey.profile = profile;
    srtpKey.key.len = key.size();
    srtpKey.key.data = reinterpret_cast<uint8_t*>(const_cast<char*>(key.data()));

    Rtc__SignalRequest req = RTC__SIGNAL_REQUEST__INIT;
    req.channel = static_cast<uint32_t>(channel);
    req.message_case = RTC__SIGNAL_REQUEST__MESSAGE_SRTP_KEY;
    req.srtp_key = &srtpKey;
    sendRequest(req);
}

void Signal::recreate(int channel) {
    Private::ReqOptions recreate(*d, /*recreatingFlag=*/true);
    d->recreating = true;

    Rtc__SignalRequest req = RTC__SIGNAL_REQUEST__INIT;
    req.channel = static_cast<uint32_t>(channel);
    req.message_case = RTC__SIGNAL_REQUEST__MESSAGE_RECREATE;
    req.recreate = &recreate.opts;
    sendRequest(req);
}

void Signal::offer(const std::string& sdp, int channel) {
    Rtc__SessionDescription offer = RTC__SESSION_DESCRIPTION__INIT;
    offer.type = RTC__SDP_TYPE__SDP_TYPE_OFFER;
    vector<uint8_t> sdp_z;
    if (Config::Shared().compression) {
        sdp_z = Zstd::shared().encode(sdp);
        if (!sdp_z.empty()) {
            // 与 JS 一致：压缩成功则只发 sdp_z
            offer.sdp_z = {.len = sdp_z.size(), .data = sdp_z.data()};
            INFO("encode offer, compressed=%zu uncompressed=%zu", sdp_z.size(), sdp.size());
        } else {
            offer.sdp = const_cast<char*>(sdp.c_str());
            ERROR("encode offer failed, fallback to plain sdp");
        }
    } else {
        offer.sdp = const_cast<char*>(sdp.c_str());
    }

    Rtc__SignalRequest req = RTC__SIGNAL_REQUEST__INIT;
    req.channel = static_cast<uint32_t>(channel);
    req.message_case = RTC__SIGNAL_REQUEST__MESSAGE_OFFER;
    req.offer = &offer;
    const auto ch = eventChannel(channel);
    // ext_num: 明文 SDP 长度（压缩前后语义一致，便于分析）
    const int64_t sdpLen = static_cast<int64_t>(sdp.size());
    // 先分配 id 并挂起 REQ+RESP，再发送；RESPONSE 到达后用 trace_id 一并上报
    if (req.id == 0) {
        req.id = d->nextMsgId();
    }
    trackPendingReq(req.id, RTC__EVENT_TYPE__EVENT_OFFER_REQ, RTC__EVENT_TYPE__EVENT_OFFER_RESP, ch, sdpLen);
    // Mesh publish/subscribe may offer before the peer has joined (814 no selected node).
    sendRequest(req);
}

void Signal::answer(const std::string& sdp, int channel) {
    Rtc__SessionDescription answer = RTC__SESSION_DESCRIPTION__INIT;
    answer.type = RTC__SDP_TYPE__SDP_TYPE_ANSWER;
    vector<uint8_t> sdp_z;
    if (Config::Shared().compression) {
        sdp_z = Zstd::shared().encode(sdp);
        if (!sdp_z.empty()) {
            answer.sdp_z = {.len = sdp_z.size(), .data = sdp_z.data()};
            INFO("encode answer, compressed=%zu uncompressed=%zu", sdp_z.size(), sdp.size());
        } else {
            answer.sdp = const_cast<char*>(sdp.c_str());
            ERROR("encode answer failed, fallback to plain sdp");
        }
    } else {
        answer.sdp = const_cast<char*>(sdp.c_str());
    }

    Rtc__SignalRequest req = RTC__SIGNAL_REQUEST__INIT;
    req.channel = static_cast<uint32_t>(channel);
    req.message_case = RTC__SIGNAL_REQUEST__MESSAGE_ANSWER;
    req.answer = &answer;
    const auto ch = eventChannel(channel);
    const int64_t sdpLen = static_cast<int64_t>(sdp.size());
    if (req.id == 0) {
        req.id = d->nextMsgId();
    }
    trackPendingReq(req.id, RTC__EVENT_TYPE__EVENT_ANSWER_REQ, RTC__EVENT_TYPE__EVENT_ANSWER_RESP, ch, sdpLen);
    // Peer 须已 join 媒体节点后再 answer；信令重连后服务端默认不重发已发过的 offer，须由 Peer 挂起至 join 后 flush；
    // 814(no selected node) 仍为 important，失败走 SIGNAL_FAILED
    sendRequest(req, true);
}

void Signal::negotiation(bool negotiation, int channel) {
    Rtc__SignalRequest req = RTC__SIGNAL_REQUEST__INIT;
    req.channel = static_cast<uint32_t>(channel);
    req.message_case = RTC__SIGNAL_REQUEST__MESSAGE_NEGOTIATE;
    req.negotiate = negotiation ? 1 : 0;
    const auto ch = eventChannel(channel);
    const int64_t extNum = negotiation ? 1 : 0;
    if (req.id == 0) {
        req.id = d->nextMsgId();
    }
    trackPendingReq(req.id, RTC__EVENT_TYPE__EVENT_NEGOTIATE_REQ, RTC__EVENT_TYPE__EVENT_NEGOTIATE_RESP, ch, extNum);
    requestOrAgain(req);
}

void Signal::subscribe(bool audio, bool video, int channel) {
    Rtc__Subscribe subscribe = RTC__SUBSCRIBE__INIT;
    Rtc__Subscribe__Media audioMedia = RTC__SUBSCRIBE__MEDIA__INIT;
    Rtc__Subscribe__Media videoMedia = RTC__SUBSCRIBE__MEDIA__INIT;
    audioMedia.subscribe = audio ? 1 : 0;
    videoMedia.subscribe = video ? 1 : 0;
    subscribe.audio = &audioMedia;
    subscribe.video = &videoMedia;

    Rtc__SignalRequest req = RTC__SIGNAL_REQUEST__INIT;
    req.channel = static_cast<uint32_t>(channel);
    req.message_case = RTC__SIGNAL_REQUEST__MESSAGE_SUBSCRIBE;
    req.subscribe = &subscribe;
    if (req.id == 0) {
        req.id = d->nextMsgId();
    }
    trackPendingReq(req.id, RTC__EVENT_TYPE__EVENT_SUBSCRIBE_REQ, RTC__EVENT_TYPE__EVENT_SUBSCRIBE_RESP,
                    eventChannel(channel));
    sendRequest(req);
    // ws 可能未连接，则 join 时用 autoSubscribe 补上.
    d->subscribing = audio || video;
}

void Signal::candidate(const std::string& candidate, int channel) {
    Rtc__SignalRequest req = RTC__SIGNAL_REQUEST__INIT;
    req.channel = static_cast<uint32_t>(channel);
    req.message_case = RTC__SIGNAL_REQUEST__MESSAGE_CANDIDATE;
    req.candidate = const_cast<char*>(candidate.c_str());
    sendRequest(req);
}

void Signal::nodeRtts(const std::vector<std::pair<std::string, int>>& rtts, int channel) {
    Rtc__NodeRtts nodeRtts = RTC__NODE_RTTS__INIT;
    std::vector<Rtc__NodeRtt> nodeRttValues(rtts.size(), RTC__NODE_RTT__INIT);
    std::vector<Rtc__NodeRtt*> nodeRttPtrs;
    std::vector<std::string> ips;

    nodeRttPtrs.reserve(rtts.size());
    ips.reserve(rtts.size());
    for (size_t i = 0; i < rtts.size(); ++i) {
        ips.push_back(rtts[i].first);
        nodeRttValues[i].ip = const_cast<char*>(ips.back().c_str());
        nodeRttValues[i].rtt = static_cast<uint32_t>(rtts[i].second < 0 ? 0 : rtts[i].second);
        nodeRttPtrs.push_back(&nodeRttValues[i]);
    }
    nodeRtts.n_node_rtts = nodeRttPtrs.size();
    nodeRtts.node_rtts = nodeRttPtrs.empty() ? nullptr : nodeRttPtrs.data();

    Rtc__SignalRequest req = RTC__SIGNAL_REQUEST__INIT;
    req.channel = static_cast<uint32_t>(channel);
    req.message_case = RTC__SIGNAL_REQUEST__MESSAGE_NODE_RTTS;
    req.node_rtts = &nodeRtts;
    // 请求与应答分开记：先占 id 再发送，避免 RESPONSE 先到漏报 NODE_RTTS_RESP
    // ext_json：节点 RTTs 数组 [{"ip","rtt"},…]，与协议注释 / iOS 对齐
    const auto ch = eventChannel(channel);
    const int64_t nRtts = static_cast<int64_t>(rtts.size());
    nlohmann::json rttsArr = nlohmann::json::array();
    for (const auto& [ip, rtt] : rtts) {
        rttsArr.push_back({{"ip", ip}, {"rtt", rtt < 0 ? 0 : rtt}});
    }
    if (req.id == 0) {
        req.id = d->nextMsgId();
    }
    trackPendingReq(req.id, RTC__EVENT_TYPE__EVENT_NODE_RTTS_REQ, RTC__EVENT_TYPE__EVENT_NODE_RTTS_RESP, ch, nRtts,
                    rttsArr.dump());
    sendRequest(req);
}

void Signal::mute(bool on, uint32_t rtpTime, bool video, int channel) {
    Rtc__Muted muted = RTC__MUTED__INIT;
    Rtc__Muted__Media media = RTC__MUTED__MEDIA__INIT;
    media.muted = on ? 1 : 0;
    media.timestamp = rtpTime;
    if (video) {
        muted.video = &media;
    } else {
        muted.audio = &media;
    }

    Rtc__SignalRequest req = RTC__SIGNAL_REQUEST__INIT;
    req.channel = static_cast<uint32_t>(channel);
    req.message_case = RTC__SIGNAL_REQUEST__MESSAGE_MUTED;
    req.muted = &muted;
    // recreate 重连会在 publish 里发送静音；先占 id 再挂起，避免 RESPONSE 先到漏报
    if (req.id == 0) {
        req.id = d->nextMsgId();
    }
    trackPendingReq(req.id, RTC__EVENT_TYPE__EVENT_MUTED_REQ, RTC__EVENT_TYPE__EVENT_MUTED_RESP,
                    eventChannel(channel));
    requestOrAgain(req);
}

void Signal::selectChannel(int select, int channel) {
    Rtc__SelectChannel selectChannel = RTC__SELECT_CHANNEL__INIT;
    selectChannel.channel = select == 1 ? RTC__CHANNEL__CHANNEL_MESH : RTC__CHANNEL__CHANNEL_SFU;

    Rtc__SignalRequest req = RTC__SIGNAL_REQUEST__INIT;
    req.channel = static_cast<uint32_t>(channel);
    req.message_case = RTC__SIGNAL_REQUEST__MESSAGE_SELECT_CHANNEL;
    req.select_channel = &selectChannel;
    const auto selected = eventChannel(select);
    if (req.id == 0) {
        req.id = d->nextMsgId();
    }
    trackPendingReq(req.id, RTC__EVENT_TYPE__EVENT_SELECT_CHANNEL_REQ, RTC__EVENT_TYPE__EVENT_SELECT_CHANNEL_RESP,
                    selected, channelExtNum(selected));
    requestOrAgain(req);
}

void Signal::report(const Rtc__StatsLog* stats, int64_t /*startTimeSinceEpoch*/, int channel) {
    if (!stats) return;
    Rtc__SignalRequest req = RTC__SIGNAL_REQUEST__INIT;
    req.channel = static_cast<uint32_t>(channel);
    req.message_case = RTC__SIGNAL_REQUEST__MESSAGE_STATS_LOG;
    req.stats_log = const_cast<Rtc__StatsLog*>(stats);
    sendRequest(req);
}

void Signal::upload(const std::string& filename, span<const uint8_t> content, int channel) {
    Rtc__Upload upload = RTC__UPLOAD__INIT;
    upload.filename = const_cast<char*>(filename.c_str());
    if (!content.empty()) {
        upload.content = {.len = content.size(), .data = const_cast<uint8_t*>(content.data())};
    }

    Rtc__SignalRequest req = RTC__SIGNAL_REQUEST__INIT;
    req.channel = static_cast<uint32_t>(channel);
    req.message_case = RTC__SIGNAL_REQUEST__MESSAGE_UPLOAD;
    req.upload = &upload;
    sendRequest(req);
}

void Signal::handleReceiveSignalResponse(const Rtc__SignalResponse* signalResponse) {
    if (!signalResponse) return;
    d->resetPingTimeout();

    bool resetReconn = true;
    SignalListener* listener = listenerForChannel(static_cast<int>(signalResponse->channel));
    // 对齐 ObjC：from trace_id => (id:channel): <type>: ...
    char prefixBuf[96];
    snprintf(prefixBuf, sizeof(prefixBuf), "%lld => (%u:%u):",
             static_cast<long long>(signalResponse->trace_id),
             signalResponse->id, signalResponse->channel);
    const string prefix = string(signalResponse->from ? signalResponse->from : "") + " " + prefixBuf;

    switch (signalResponse->message_case) {
        case RTC__SIGNAL_RESPONSE__MESSAGE_JOINED: {
            // JOIN_REQ 等同 id joined 结算（不用通用 RESPONSE）
            emitRespEventIfAny(signalResponse->id, signalResponse->trace_id, /*joined=*/true);
            LOGD("%s joined: %s", prefix.c_str(), pbJson(signalResponse->joined ? &signalResponse->joined->base : nullptr).c_str());
            if (listener && signalResponse->joined) {
                listener->onJoined(signalResponse->joined, signalResponse->trace_id);
            }
            flushPendingReqs();
            break;
        }
        case RTC__SIGNAL_RESPONSE__MESSAGE_CONFIG:
            LOGD("%s config: %s", prefix.c_str(), pbJson(signalResponse->config ? &signalResponse->config->base : nullptr).c_str());
            if (listener && signalResponse->config) {
                listener->onConfig(signalResponse->config);
            }
            break;
        case RTC__SIGNAL_RESPONSE__MESSAGE_SUBSCRIBE: {
            LOGD("%s subscribe: %s", prefix.c_str(), pbJson(signalResponse->subscribe ? &signalResponse->subscribe->base : nullptr).c_str());
            // 对端/服务端推送的 Subscribe，与本端 SUBSCRIBE_RESP 分开
            EventLogger::shared().log(RTC__EVENT_TYPE__EVENT_REMOTE_SUBSCRIBE,
                                      eventChannel(static_cast<int>(signalResponse->channel)),
                                      nullopt, fromExtJson(signalResponse->from), 0, 0, signalResponse->trace_id);
            bool audio = false;
            bool video = false;
            if (signalResponse->subscribe) {
                if (signalResponse->subscribe->audio) {
                    audio = signalResponse->subscribe->audio->subscribe;
                }
                if (signalResponse->subscribe->video) {
                    video = signalResponse->subscribe->video->subscribe;
                }
            }
            if (listener) {
                listener->onSubscribe(audio, video);
            }
            break;
        }
        case RTC__SIGNAL_RESPONSE__MESSAGE_ADDR: {
            d->client_ip = signalResponse->addr ? signalResponse->addr : "";
            LOGD("%s addr: %s", prefix.c_str(), d->client_ip.c_str());
            enumerateListeners([&](int, SignalListener* l) {
                l->onChangedAddress(d->client_ip);
            });
            break;
        }
        case RTC__SIGNAL_RESPONSE__MESSAGE_OFFER: {
            const auto* desc = signalResponse->offer;
            const auto sdp = resolveDescSdp(desc);
            LOGD("%s offer: %s", prefix.c_str(), d->sdpForLog(sdp, signalResponse->channel, SdpLogKind::RecvOffer).c_str());
            // 收到响应即记录，不依赖 sdp 是否为空/重复；透传信令 response.trace_id，便于与服务端链路对齐
            EventLogger::shared().log(RTC__EVENT_TYPE__EVENT_REMOTE_OFFER,
                                     eventChannel(static_cast<int>(signalResponse->channel)),
                                     static_cast<int64_t>(sdp.size()), fromExtJson(signalResponse->from), 0, 0,
                                     signalResponse->trace_id);
            if (sdp.empty()) {
                ERROR("offer sdp empty after resolve");
                break;
            }
            if (sdp == d->last_offer) {
                LOGW("offer sdp not changed, ignore");
            } else {
                if (listener) {
                    listener->onOffer(sdp);
                }
                d->last_offer = sdp;
            }
            break;
        }
        case RTC__SIGNAL_RESPONSE__MESSAGE_ANSWER: {
            const auto* desc = signalResponse->answer;
            const auto sdp = resolveDescSdp(desc);
            LOGD("%s answer: %s", prefix.c_str(), d->sdpForLog(sdp, signalResponse->channel, SdpLogKind::RecvAnswer).c_str());
            // 收到响应即记录，不依赖 listener/desc/sdp 是否有效
            EventLogger::shared().log(RTC__EVENT_TYPE__EVENT_REMOTE_ANSWER,
                                     eventChannel(static_cast<int>(signalResponse->channel)),
                                     static_cast<int64_t>(sdp.size()), fromExtJson(signalResponse->from), 0, 0,
                                     signalResponse->trace_id);
            if (!listener || !desc) {
                break;
            }
            if (!sdp.empty()) {
                listener->onAnswer(sdp);
            } else {
                ERROR("answer sdp empty after resolve");
            }
            break;
        }
        case RTC__SIGNAL_RESPONSE__MESSAGE_CANDIDATE: {
            LOGD("%s candidate: %s", prefix.c_str(), signalResponse->candidate ? signalResponse->candidate : "");
            if (listener && signalResponse->candidate) {
                IceCandidate c;
                if (parseIceCandidateJson(signalResponse->candidate, &c)) {
                    listener->onCandidate(c);
                }
            }
            break;
        }
        case RTC__SIGNAL_RESPONSE__MESSAGE_NODE_LIST: {
            const auto listJson = pbJson(signalResponse->node_list ? &signalResponse->node_list->base : nullptr);
            LOGD("%s nodeList: %s", prefix.c_str(), listJson.c_str());
            // ext_json：节点 IP 数组，与协议注释 / iOS 对齐（日志仍用完整 NodeList pbJson）
            nlohmann::json ipsArr = nlohmann::json::array();
            if (signalResponse->node_list) {
                for (size_t i = 0; i < signalResponse->node_list->n_ips; ++i) {
                    if (signalResponse->node_list->ips[i]) {
                        ipsArr.push_back(signalResponse->node_list->ips[i]);
                    }
                }
            }
            const int64_t nIps = static_cast<int64_t>(ipsArr.size());
            EventLogger::shared().log(RTC__EVENT_TYPE__EVENT_NODELIST_RECV, RTC__CHANNEL__CHANNEL_SFU,
                                      nIps, ipsArr.dump(), 0, 0, signalResponse->trace_id);
            if (signalResponse->node_list) {
                std::vector<std::string> nodes;
                nodes.reserve(signalResponse->node_list->n_ips);
                for (size_t i = 0; i < signalResponse->node_list->n_ips; ++i) {
                    if (signalResponse->node_list->ips[i]) {
                        nodes.emplace_back(signalResponse->node_list->ips[i]);
                    }
                }
                std::string clientIpOwned;
                if (signalResponse->node_list->client_ip && signalResponse->node_list->client_ip[0]) {
                    clientIpOwned = signalResponse->node_list->client_ip;
                    d->client_ip = clientIpOwned;
                } else if (!d->client_ip.empty()) {
                    clientIpOwned = d->client_ip;
                }
                const std::string* clientIp = clientIpOwned.empty() ? nullptr : &clientIpOwned;
                // NodeSelector stores the selected node internally for all channels.
                d->node_selector.onNodeList(nodes,
                                             static_cast<uint16_t>(signalResponse->node_list->stun_port),
                                             clientIp);
            }
            break;
        }
        case RTC__SIGNAL_RESPONSE__MESSAGE_PONG:
            if (signalResponse->pong) {
                d->rtts[static_cast<int>(signalResponse->channel)] = timestampMs32() - signalResponse->pong->timestamp;
            }
            break;
        case RTC__SIGNAL_RESPONSE__MESSAGE_ADDED_TRACK:
            LOGD("%s addedTrack: %s", prefix.c_str(), pbJson(signalResponse->added_track ? &signalResponse->added_track->base : nullptr).c_str());
            // 收到响应即记录，payload 为空时按 0 计
            EventLogger::shared().log(RTC__EVENT_TYPE__EVENT_REMOTE_ADDED_TRACK,
                                      eventChannel(static_cast<int>(signalResponse->channel)),
                                      signalResponse->added_track ? static_cast<int64_t>(signalResponse->added_track->n_tracks) : 0,
                                      fromExtJson(signalResponse->from), 0, 0, signalResponse->trace_id);
            if (signalResponse->added_track) {
                if (listener) {
                    listener->onAddTrack(signalResponse->added_track);
                    for (size_t i = 0; i < signalResponse->added_track->n_tracks; ++i) {
                        auto* track = signalResponse->added_track->tracks[i];
                        if (track) {
                            listener->onAddStream(track);
                        }
                    }
                }
            }
            break;
        case RTC__SIGNAL_RESPONSE__MESSAGE_REMOVED_TRACK:
            LOGD("%s removedTrack: %s", prefix.c_str(), pbJson(signalResponse->removed_track ? &signalResponse->removed_track->base : nullptr).c_str());
            EventLogger::shared().log(RTC__EVENT_TYPE__EVENT_REMOTE_REMOVED_TRACK,
                                      eventChannel(static_cast<int>(signalResponse->channel)),
                                      signalResponse->removed_track ? static_cast<int64_t>(signalResponse->removed_track->n_tracks) : 0,
                                      fromExtJson(signalResponse->from), 0, 0, signalResponse->trace_id);
            if (signalResponse->removed_track) {
                if (listener) {
                    listener->onRemoveTracks(signalResponse->removed_track);
                }
            }
            break;
        case RTC__SIGNAL_RESPONSE__MESSAGE_LEFT:
            LOGD("%s left: %s", prefix.c_str(), pbJson(signalResponse->left ? &signalResponse->left->base : nullptr).c_str());
            EventLogger::shared().log(RTC__EVENT_TYPE__EVENT_REMOTE_LEFT,
                                      eventChannel(static_cast<int>(signalResponse->channel)),
                                      signalResponse->left ? static_cast<int64_t>(signalResponse->left->reason) : 0,
                                      fromExtJson(signalResponse->from), 0, 0, signalResponse->trace_id);
            if (signalResponse->left) {
                if (listener) {
                    listener->onLeaved(signalResponse->left);
                }
            }
            break;
        case RTC__SIGNAL_RESPONSE__MESSAGE_PC_STATE:
            LOGD("%s pcState: %d", prefix.c_str(), static_cast<int>(signalResponse->pc_state));
            if (listener) {
                listener->onChangedPeerState(signalResponse->pc_state);
            }
            break;
        case RTC__SIGNAL_RESPONSE__MESSAGE_STATS:
            LOGD("%s stats: %s", prefix.c_str(), signalResponse->stats ? signalResponse->stats : "");
            break;
        case RTC__SIGNAL_RESPONSE__MESSAGE_RESPONSE:
            LOGD("%s response: %s", prefix.c_str(), pbJson(signalResponse->response ? &signalResponse->response->base : nullptr).c_str());
            // 非 JOIN 的挂起 REQ/RESP；JOIN_REQ 由 joined 结算；先读 code 再 emit
            {
                const int32_t respCode =
                    signalResponse->response ? static_cast<int32_t>(signalResponse->response->code) : 0;
                if (signalResponse->response) {
                    d->last_code = static_cast<int>(respCode);
                }
                if (signalResponse->id != 0) {
                    using Result = EventLogger::SendResult;
                    d->completeEventLogRequest(signalResponse->id, respCode == 200 ? Result::Success : Result::Failed);
                }
                emitRespEventIfAny(signalResponse->id, signalResponse->trace_id, /*joined=*/false, respCode);
            }
            if (signalResponse->response) {
                if (d->last_code != 200) {
                    // Match ObjC: notify only this channel's listener (not fan-out).
                    if (d->last_code == 602 || d->last_code == 603) {
                        if (d->isDisconnectClosing()) {
                            d->closeSocketAfterDisconnect();
                        } else {
                            d->closeAllTransports(/*join=*/false);
                        }
                        if (listener) {
                            listener->onError(RtcError::Token);
                        }
                        return;
                    }
                    if (d->important_reqs.erase(signalResponse->id) > 0) {
                        if (d->isDisconnectClosing()) {
                            d->closeSocketAfterDisconnect();
                        } else {
                            d->closeAllTransports(/*join=*/false);
                        }
                        if (listener) {
                            listener->onError(RtcError::SignalFailed);
                        }
                        return;
                    }
                    resetReconn = false;
                }
            }
            break;
        case RTC__SIGNAL_RESPONSE__MESSAGE_BROADCAST:
            LOGD("%s broadcast: %s", prefix.c_str(), pbJson(signalResponse->broadcast ? &signalResponse->broadcast->base : nullptr).c_str());
            break;
        case RTC__SIGNAL_RESPONSE__MESSAGE_NEGOTIATE:
            LOGD("%s negotiate: %d", prefix.c_str(), signalResponse->negotiate != 0);
            // 对端推送的协商通知，与本端请求的 NEGOTIATE_RESP 分开
            EventLogger::shared().log(RTC__EVENT_TYPE__EVENT_REMOTE_NEGOTIATE,
                                      eventChannel(static_cast<int>(signalResponse->channel)),
                                      signalResponse->negotiate ? 1 : 0, fromExtJson(signalResponse->from), 0, 0,
                                      signalResponse->trace_id);
            if (listener) {
                listener->onNegotiation(signalResponse->negotiate != 0);
            }
            break;
        case RTC__SIGNAL_RESPONSE__MESSAGE_TOKEN:
            LOGD("%s token: %s", prefix.c_str(), signalResponse->token ? signalResponse->token : "");
            // Match ObjC: store token and push to HTTP client for subsequent requests.
            d->token = signalResponse->token ? signalResponse->token : "";
            HttpClient::setAuthToken(d->token);
            break;
        case RTC__SIGNAL_RESPONSE__MESSAGE_COMPRESSION: {
            // 服务端下发 zstd 字典：setDict 成功后自动落盘，供下次 start 填 zd=
            const auto* compression = signalResponse->compression;
            if (!compression) {
                break;
            }
            // no_dict：服务端要求本会话不使用字典
            if (compression->no_dict) {
                INFO("%s compression: no_dict", prefix.c_str());
                Zstd::shared().clearDict();
                break;
            }
            const auto& bin = compression->dict;
            LOGD("%s compression: len=%zu", prefix.c_str(), bin.len);
            span<const uint8_t> dict{reinterpret_cast<const uint8_t*>(bin.data), bin.len};
            if (Zstd::shared().setDict(dict)) {
                const auto md5 = Zstd::shared().dictMd5();
                INFO("%s compression dict set, size=%zu md5=%s", prefix.c_str(), bin.len, md5.c_str());
            } else {
                ERROR("%s compression dict rejected, size=%zu", prefix.c_str(), bin.len);
            }
            break;
        }
        default:
            break;
    }

    d->important_reqs.erase(signalResponse->id);
    d->maybeCloseAfterDisconnectResponse(signalResponse->id);
    if (resetReconn) {
        d->reconnect_count.store(0);
    }
}

void Signal::onReconnect() {
    d->scheduleReconnect(Config::Shared().signal.reconnectInterval);
}

uint64_t Signal::muteStateGeneration() const {
    return d->mute_state_epoch.load(memory_order::relaxed);
}

void Signal::sendPing() {
    vector<int> channels;
    {
        lock_guard lock(d->listeners_mtx);
        channels.reserve(d->listeners.size());
        for (const auto& kv : d->listeners) {
            channels.push_back(kv.first);
        }
    }
    for (int channel : channels) {
        Rtc__Ping ping = RTC__PING__INIT;
        ping.timestamp = timestampMs32();
        ping.rtt = rttForChannel(channel);

        Rtc__SignalRequest req = RTC__SIGNAL_REQUEST__INIT;
        req.channel = static_cast<uint32_t>(channel);
        req.message_case = RTC__SIGNAL_REQUEST__MESSAGE_PING;
        req.ping = &ping;
        sendRequest(req);
    }
}

void Signal::onError(RtcError error) {
    // Connection-level errors: fan-out to all channels.
    enumerateListeners([&](int, SignalListener* listener) {
        listener->onError(error);
    });
}

SignalListener* Signal::listenerForChannel(int channel) const {
    std::lock_guard<std::mutex> lock(d->listeners_mtx);
    auto it = d->listeners.find(channel);
    return it == d->listeners.end() ? nullptr : it->second;
}

void Signal::enumerateListeners(const std::function<void(int channel, SignalListener*)>& fn) const {
    std::vector<std::pair<int, SignalListener*>> snapshot;
    {
        std::lock_guard<std::mutex> lock(d->listeners_mtx);
        snapshot.reserve(d->listeners.size());
        for (const auto& kv : d->listeners) {
            if (kv.second) {
                snapshot.push_back(kv);
            }
        }
    }
    for (const auto& kv : snapshot) {
        fn(kv.first, kv.second);
    }
}

bool Signal::sendRequest(Rtc__SignalRequest& req, bool important) {
    return d->sendRequest(req, important);
}

uint32_t Signal::requestOrAgain(Rtc__SignalRequest& req) {
    if (!sendRequest(req)) {
        LOGW("Failed to send (%u:%u), try again later", req.id, req.channel);
        string packed;
        if (packSignalRequest(req, &packed)) {
            lock_guard lock(d->pending_mtx);
            d->pending_reqs.push_back(std::move(packed));
        }
    }
    return req.id;
}

void Signal::trackPendingReq(uint32_t reqId, Rtc__EventType reqType, Rtc__EventType respType, Rtc__Channel channel,
                             optional<int64_t> extNum, string extJson) {
    d->pending_resp.track(reqId, reqType, respType, channel, extNum, std::move(extJson));
}

void Signal::emitRespEventIfAny(uint32_t reqId, int64_t traceId, bool joined, int32_t errCode) {
    d->pending_resp.emit(reqId, traceId,
                         joined ? PendingRespEvents::EmitKind::Joined : PendingRespEvents::EmitKind::Response,
                         errCode);
}

uint32_t Signal::sendLeave(EventSessionSnapshot eventSession) {
    Rtc__Leave leave = RTC__LEAVE__INIT;
    Rtc__SignalRequest req = RTC__SIGNAL_REQUEST__INIT;
    req.channel = 0;
    req.message_case = RTC__SIGNAL_REQUEST__MESSAGE_LEAVE;
    req.leave = &leave;
    // 离开只走 SFU；先挂起再发，RESPONSE 用其 trace_id 上报
    if (req.id == 0) {
        req.id = d->nextMsgId();
    }
    d->pending_resp.track(req.id, RTC__EVENT_TYPE__EVENT_LEAVE_REQ, RTC__EVENT_TYPE__EVENT_LEAVE_RESP,
                          RTC__CHANNEL__CHANNEL_SFU, nullopt, {}, 0, std::move(eventSession));
    {
        // 关闭中先登记再发送，避免 RESPONSE 早于登记到达被忽略
        const lock_guard lock(d->disconnect_mtx);
        if (d->disconnect_closing && !d->disconnect_close_started) {
            d->disconnect_leave_req_id = req.id;
        }
    }
    if (sendRequest(req)) {
        return req.id;
    }
    {
        const lock_guard lock(d->disconnect_mtx);
        if (d->disconnect_leave_req_id == req.id) {
            d->disconnect_leave_req_id = 0;
        }
    }
    return 0;
}

void Signal::flushPendingReqs() {
    vector<string> pending;
    {
        lock_guard lock(d->pending_mtx);
        pending.swap(d->pending_reqs);
    }
    for (const auto& bytes : pending) {
        auto* req = rtc__signal_request__unpack(
            nullptr,
            bytes.size(),
            reinterpret_cast<const uint8_t*>(bytes.data()));
        if (!req) {
            continue;
        }
        LOGD("resend request <= (%u:%u)", req->id, req->channel);
        requestOrAgain(*req);
        rtc__signal_request__free_unpacked(req, nullptr);
    }
}

uint32_t Signal::timestampMs32() {
    return static_cast<uint32_t>(system_clock::now().time_since_epoch() / 1ms);
}

bool Signal::parseIceCandidateJson(const std::string& json, IceCandidate* out) {
    if (!out) return false;
    const auto j = nlohmann::json::parse(json, nullptr, false);
    if (j.is_discarded()) {
        return false;
    }
    if (!j.contains("candidate") || !j.contains("sdpMid") || !j.contains("sdpMLineIndex")) {
        return false;
    }
    if (!j["candidate"].is_string() || !j["sdpMid"].is_string() || !j["sdpMLineIndex"].is_number_integer()) {
        return false;
    }

    IceCandidate c;
    c.sdp = j["candidate"].get<std::string>();
    c.sdpMid = j["sdpMid"].get<std::string>();
    c.sdpMLineIndex = j["sdpMLineIndex"].get<int>();
    *out = std::move(c);
    return true;
}

} // namespace bff
