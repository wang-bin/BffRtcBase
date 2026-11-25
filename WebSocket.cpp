#include "WebSocket.h"
#include "SniUrl.h"
#include "ConnectionTiming.h"
#include <cinttypes>

#if __has_include(<curl/curl.h>)

#include <atomic>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

#include <curl/curl.h>
#include <curl/easy.h>
#include <curl/multi.h>
#include <curl/websockets.h>

#include <fcntl.h>
#include <unistd.h>

#include "Log.hpp"
#define TAG "curl.ws"

namespace {

// bff::WebSocket always speaks WebSocket; map http(s) so libcurl takes the
// UPGR101_WS path (non-101 → CURLE_HTTP_RETURNED_ERROR) instead of plain HTTP.
//
// Signal nodes on :7202 are TLS-only. Plain ws:// with Host:<domain> is WAF-blocked
// (HTTP 403 非法阻断); plain ws:// with Host:<ip> gets "HTTP request to an HTTPS
// server". Java-WebSocket "ws://" still works because JsppWebSocket always installs
// an SSLSocketFactory, so connect() performs TLS even for the ws scheme. Upgrade
// ws→wss here so libcurl matches that behavior.
std::string normalize_ws_url(std::string url) {
    if (url.compare(0, 8, "https://") == 0) {
        url.replace(0, 5, "wss");
    } else if (url.compare(0, 7, "http://") == 0) {
        url.replace(0, 4, "ws");
    }
    if (url.compare(0, 5, "ws://") == 0) {
        url.replace(0, 2, "wss");
    }
    return url;
}

thread_local int g_in_curl_callback = 0;

struct CurlCallbackGuard {
    CurlCallbackGuard() { ++g_in_curl_callback; }
    ~CurlCallbackGuard() { --g_in_curl_callback; }
};

} // namespace

namespace bff {

using namespace std;
class WakePipe {
public:
    WakePipe() {
        if (pipe(pipefd_) != 0) {
            pipefd_[0] = pipefd_[1] = -1;
            return;
        }
        for (int fd : pipefd_) {
            const int flags = fcntl(fd, F_GETFL, 0);
            if (flags >= 0) {
                fcntl(fd, F_SETFL, flags | O_NONBLOCK);
            }
        }
    }

    ~WakePipe() {
        if (pipefd_[0] >= 0) {
            close(pipefd_[0]);
        }
        if (pipefd_[1] >= 0) {
            close(pipefd_[1]);
        }
    }

    bool valid() const { return pipefd_[0] >= 0 && pipefd_[1] >= 0; }

    int readFd() const { return pipefd_[0]; }

    void signal() const {
        if (pipefd_[1] < 0) {
            return;
        }
        const char byte = 0;
        (void)write(pipefd_[1], &byte, 1);
    }

    void drain() const {
        if (pipefd_[0] < 0) {
            return;
        }
        char buf[64];
        while (read(pipefd_[0], buf, sizeof(buf)) > 0) {
        }
    }

private:
    int pipefd_[2] = {-1, -1};
};

class WebSocket::Private {
public:
    struct SendItem {
        std::vector<char> payload;
        bool binary = false;
        bool close_frame = false;
        on_send_done_fn_t done;
    };

    static void invokeSendDone(SendItem& item, bool ok) {
        if (item.done) {
            auto cb = std::move(item.done);
            cb(ok);
        }
    }

    // 停接发送并移出队列；调用方须在 send_mutex / lifecycle_mutex 外调 failSends。
    deque<SendItem> takePendingSends() {
        lock_guard lock(send_mutex);
        send_accepting = false;
        deque<SendItem> pending;
        pending.swap(sendq);
        return pending;
    }

    static void failSends(deque<SendItem>& pending) {
        for (auto& item : pending) {
            invokeSendDone(item, false);
        }
    }

    struct UserData {
        WebSocket::Private *self;
        CURL *easy;
    };

    std::atomic<bool> abort{false};
    std::atomic<bool> running{false};
    std::atomic<CURL *> easy{nullptr};
    std::atomic<CURLM *> multi{nullptr};
    std::atomic<WebSocket::State> state{WebSocket::State::Closed};
    std::thread thread;

    uint64_t attempt_id = 0;
    chrono::steady_clock::time_point open_started;
    bool tls_logged = false;

    // curl 计时口径：open_ms 从 open() 入口到 WebSocket Upgrade 成功；
    // tls_ms = APPCONNECT_TIME_T - CONNECT_TIME_T，表示 TCP 建立后的 TLS 阶段。
    // libcurl 记录真实阶段边界，读取只能发生在工作线程。
    static bool tlsTimes(CURL *handle, curl_off_t &connect, curl_off_t &appconnect) {
        return handle &&
            curl_easy_getinfo(handle, CURLINFO_CONNECT_TIME_T, &connect) == CURLE_OK &&
            curl_easy_getinfo(handle, CURLINFO_APPCONNECT_TIME_T, &appconnect) == CURLE_OK &&
            connect >= 0 && appconnect > 0 && appconnect >= connect;
    }

    void logTls(CURL *handle) {
        if (tls_logged) {
            return;
        }
        curl_off_t connect = 0, appconnect = 0;
        if (tlsTimes(handle, connect, appconnect)) {
            tls_logged = true;
            DBG("tlsDone. attempt_id=%" PRIu64 " connect_ms=%.3f appconnect_ms=%.3f tls_ms=%.3f", attempt_id, connect / 1000.0, appconnect / 1000.0, (appconnect - connect) / 1000.0);
        }
    }

    std::string url;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string last_error;
    int last_error_code = 0;

    // inbound buffering (deliver only complete frames to on_recv)
    std::string rx_buf;
    bool rx_is_binary = false;
    size_t rx_expected_offset = 0;

    // close frame buffering (control frames can interleave with data fragments)
    std::string close_buf;
    size_t close_expected_offset = 0;

    // outbound queue for read callback (libcurl >= 8.16)
    std::mutex send_mutex;
    std::mutex lifecycle_mutex;
    std::deque<SendItem> sendq;
    // 由 send_mutex 保护：close/停机后拒绝用户 send 入队，与清队同锁避免漏回调。
    bool send_accepting = false;
    WakePipe wake_pipe;

    // 同一次同步 close：抢到 worker 的 leader join 并收尾，其余 waiter 等到 finished。
    // 由 lifecycle_mutex 保护指针；job 内部用 mu/cv。允许 worker 上 closeAsync。
    struct SyncCloseJob {
        std::mutex mu;
        std::condition_variable cv;
        bool finished = false;
        std::thread::id closer_id;
        std::thread::id worker_id;
        std::thread worker;
    };
    std::shared_ptr<SyncCloseJob> sync_close_job;

    on_open_fn_t on_open;
    on_close_fn_t on_close;
    on_error_fn_t on_error;
    on_recv_fn_t on_recv;
    on_cert_verify_fn_t on_cert_verify;

    bool close_called = false;
    bool local_close_requested = false;
    WebSocket::CloseCode local_close_code = WebSocket::CloseCode::Normal;
    std::string local_close_reason;
    std::atomic<bool> open_notified{false};
    std::atomic<bool> error_reported{false};
    int connect_timeout = 0;

    static CURLcode ssl_ctx_callback(CURL* curl, void* ssl_ctx, void* userdata) {
        (void)curl;
        auto *self = static_cast<WebSocket::Private *>(userdata);
        if (!self || !self->on_cert_verify) {
            return CURLE_OK;
        }
        if (!self->on_cert_verify(ssl_ctx)) {
            return CURLE_ABORTED_BY_CALLBACK;
        }
        return CURLE_OK;
    }

    void applySslOptions(CURL* easy, bool verify_host) {
        curl_easy_setopt(easy, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_easy_setopt(easy, CURLOPT_SSL_VERIFYHOST, 0L);  // SSL: no alternative certificate subject name matches target ipv4 address '123.60.148.205'
        //curl_easy_setopt(easy, CURLOPT_SSL_VERIFYHOST, verify_host ? 2L : 0L);
        curl_easy_setopt(easy, CURLOPT_TCP_NODELAY, 1L);
        curl_easy_setopt(easy, CURLOPT_VERBOSE, 0L);
        if (on_cert_verify) {
            curl_easy_setopt(easy, CURLOPT_SSL_CTX_FUNCTION, &ssl_ctx_callback);
            curl_easy_setopt(easy, CURLOPT_SSL_CTX_DATA, this);
        }
    }

    void notifyOpen(CURL *handle) {
        bool expected = false;
        if (!open_notified.compare_exchange_strong(expected, true)) {
            return;
        }
        const double open_ms = (chrono::steady_clock::now() - open_started) / chrono::duration<double, milli>(1);
        curl_off_t connect = 0, appconnect = 0;
        if (tlsTimes(handle, connect, appconnect)) {
            DBG("onOpen. attempt_id=%" PRIu64 " open_ms=%.3f tls_ms=%.3f", attempt_id, open_ms, (appconnect - connect) / 1000.0);
        } else {
            DBG("onOpen. attempt_id=%" PRIu64 " open_ms=%.3f tls_ms=unavailable", attempt_id, open_ms);
        }
        state.store(WebSocket::State::Open);
        if (on_open) {
            on_open();
        }
    }

    ~Private() {
        std::lock_guard<std::mutex> lock(lifecycle_mutex);
        joinThreadLocked();
    }

    void joinThreadLocked() {
        if (thread.joinable()) {
            thread.join();
        }
    }

    void wakeWorker() {
        wake_pipe.signal();
        // Keep curl_easy_* calls on the worker thread. curl_multi_wakeup() is
        // the only libcurl operation needed here and is safe cross-thread.
        if (g_in_curl_callback > 0) {
            return;
        }
#if LIBCURL_VERSION_NUM >= 0x074400
        if (auto *m = multi.load(std::memory_order_acquire)) {
            curl_multi_wakeup(m);
        }
#endif
    }

    static bool isWsUpgraded(CURL *e) {
        if (!e) {
            return false;
        }
        long http_code = 0;
        if (curl_easy_getinfo(e, CURLINFO_RESPONSE_CODE, &http_code) != CURLE_OK) {
            return false;
        }
        // HTTP 101 Switching Protocols — WebSocket handshake accepted.
        return http_code == 101;
    }

    static int xferinfo_cb(void *clientp,
                           curl_off_t /*dltotal*/, curl_off_t /*dlnow*/,
                           curl_off_t /*ultotal*/, curl_off_t /*ulnow*/) {
        CurlCallbackGuard guard;
        auto *ud = reinterpret_cast<UserData *>(clientp);
        if (!ud || !ud->self) {
            return 0;
        }
        // RESPONSE_CODE becomes 101 only after successful WS upgrade — not during TCP/TLS/HTTP.
        if (ud->easy && isWsUpgraded(ud->easy)) {
            ud->self->notifyOpen(ud->easy);
        }
        return ud->self->abort.load() ? 1 : 0;
    }

    static size_t write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
        const auto bytes = size * nmemb;
        if (!userdata || !bytes) {
            return bytes;
        }

        CurlCallbackGuard guard;
        auto *ud = reinterpret_cast<UserData *>(userdata);
        if (!ud || !ud->self || !ud->easy) {
            return bytes;
        }

        const struct curl_ws_frame *meta = curl_ws_meta(ud->easy);
        if (!meta) {
            return bytes;
        }

        // Fallback if xferinfo did not see 101 yet (first inbound frame implies upgrade).
        ud->self->notifyOpen(ud->easy);

        // ignore ping/pong here (autopong by default)
        if ((meta->flags & CURLWS_PING) || (meta->flags & CURLWS_PONG)) {
            return bytes;
        }

        // CLOSE frames: buffer and parse (2-byte code + optional reason).
        if (meta->flags & CURLWS_CLOSE) {
            if (meta->offset == 0) {
                ud->self->close_buf.clear();
                ud->self->close_expected_offset = 0;
            }

            if (meta->offset != static_cast<curl_off_t>(ud->self->close_expected_offset)) {
                ud->self->close_buf.clear();
                ud->self->close_expected_offset = 0;
            }

            ud->self->close_buf.append(ptr, bytes);
            ud->self->close_expected_offset += bytes;

            if (meta->bytesleft == 0) {
                WebSocket::CloseCode code = WebSocket::CloseCode::NoCode;
                std::string reason;
                if (ud->self->close_buf.size() >= 2) {
                    const unsigned char b0 = static_cast<unsigned char>(ud->self->close_buf[0]);
                    const unsigned char b1 = static_cast<unsigned char>(ud->self->close_buf[1]);
                    code = static_cast<WebSocket::CloseCode>((static_cast<int>(b0) << 8) | static_cast<int>(b1));
                    if (ud->self->close_buf.size() > 2) {
                        reason.assign(ud->self->close_buf.data() + 2,
                                      ud->self->close_buf.data() + ud->self->close_buf.size());
                    }
                }
                ud->self->fireClose(code, reason, true);
                ud->self->abort.store(true);
                ud->self->close_buf.clear();
                ud->self->close_expected_offset = 0;
            }

            return bytes;
        }

        // Data frames: buffer until complete frame; call on_recv only when bytesleft == 0.
        const bool is_binary = (meta->flags & CURLWS_BINARY) != 0;
        if (meta->offset == 0) {
            ud->self->rx_buf.clear();
            ud->self->rx_is_binary = is_binary;
            ud->self->rx_expected_offset = 0;
        }

        if (meta->offset != static_cast<curl_off_t>(ud->self->rx_expected_offset)) {
            ud->self->rx_buf.clear();
            ud->self->rx_is_binary = is_binary;
            ud->self->rx_expected_offset = 0;
        }

        ud->self->rx_buf.append(ptr, bytes);
        ud->self->rx_expected_offset += bytes;

        if (meta->bytesleft == 0) {
            if (ud->self->on_recv) {
                ud->self->on_recv(std::move(ud->self->rx_buf), ud->self->rx_is_binary);
            } else {
                ud->self->rx_buf.clear();
            }
            ud->self->rx_expected_offset = 0;
        }

        return bytes;
    }

    void fireError(Error err) {
        DBG("onError. curl=%d http=%d detail=%s", err.curlCode, err.httpCode, err.detail.c_str());
        bool expected = false;
        if (!error_reported.compare_exchange_strong(expected, true)) {
            return;
        }
        // SRWebSocket: didFailWithError and didCloseWithCode are mutually exclusive.
        close_called = true;
        last_error_code = err.curlCode;
        last_error = err.detail;
        if (on_error) {
            on_error(std::move(err));
        }
    }

    // Only meaningful before WS upgrade; after open this is stale (usually 101).
    int handshakeHttpCode(CURL *e) const {
        if (!e || open_notified.load(std::memory_order_acquire)) {
            return 0;
        }
        long http_code = 0;
        if (curl_easy_getinfo(e, CURLINFO_RESPONSE_CODE, &http_code) != CURLE_OK) {
            return 0;
        }
        return static_cast<int>(http_code);
    }

    void fireClose(WebSocket::CloseCode code, const std::string& reason, bool remote) {
        DBG("onClose. code=%d, reason=%s, remote=%d", std::to_underlying(code), reason.c_str(), remote);
        if (close_called || error_reported.load(std::memory_order_acquire)) {
            return;
        }
        close_called = true;
        if (on_close) {
            on_close(code, reason, remote);
        }
    }

    // Returns true when the item is fully sent. On false, *fatal indicates whether
    // the connection should be torn down; transient send failures are retried.
    bool sendDirect(CURL *e, SendItem& item, bool& fatal) {
        fatal = false;
        if (!e) {
            return false;
        }

        const unsigned int flags = item.close_frame
            ? CURLWS_CLOSE
            : (item.binary ? CURLWS_BINARY : CURLWS_TEXT);

        // 空 payload 也发一帧（合法空 text/binary/close），避免未写网却回报成功。
        auto writeOnce = [&](const char *ptr, size_t len, size_t& sent) {
            return curl_ws_send(e, ptr, len, &sent, 0, flags);
        };

        if (item.payload.empty()) {
            size_t sent = 0;
            const auto rc = writeOnce("", 0, sent);
            if (rc == CURLE_OK) {
                return true;
            }
            if (rc == CURLE_AGAIN || rc == CURLE_SEND_ERROR) {
                return false;
            }
            fireError(Error{
                .curlCode = static_cast<int>(rc),
                .httpCode = handshakeHttpCode(e),
                .detail = curl_easy_strerror(rc),
            });
            fatal = true;
            return false;
        }

        while (!item.payload.empty()) {
            size_t sent = 0;
            const auto rc = writeOnce(item.payload.data(), item.payload.size(), sent);
            if (sent > 0) {
                item.payload.erase(item.payload.begin(),
                                   item.payload.begin() + static_cast<std::ptrdiff_t>(sent));
            }

            if (rc == CURLE_OK) {
                continue;
            }
            if (rc == CURLE_AGAIN || rc == CURLE_SEND_ERROR) {
                return false;
            }

            fireError(Error{
                .curlCode = static_cast<int>(rc),
                .httpCode = handshakeHttpCode(e),
                .detail = curl_easy_strerror(rc),
            });
            fatal = true;
            return false;
        }

        return true;
    }

    void flushSendQueue(CURL *e) {
        if (!e || !open_notified.load(std::memory_order_acquire)) {
            return;
        }
        while (true) {
            SendItem item;
            {
                lock_guard lock(send_mutex);
                if (sendq.empty()) {
                    break;
                }
                item = std::move(sendq.front());
                sendq.pop_front();
            }
            bool fatal = false;
            if (!sendDirect(e, item, fatal)) {
                if (fatal) {
                    // fatal：回调失败后丢弃，不再入队，避免退出前二次误发。
                    invokeSendDone(item, false);
                    abort.store(true);
                    wakeWorker();
                    break;
                }
                // 瞬时失败不回调，随 item 重入队后再等最终结果。
                {
                    lock_guard lock(send_mutex);
                    sendq.push_front(std::move(item));
                }
                wakeWorker();
                break;
            }
            invokeSendDone(item, true);
        }
    }

    void queueCloseFrame(WebSocket::CloseCode code, const std::string& reason) {
        unsigned char payload[2 + 123];
        const int normalized = std::to_underlying(code);
        payload[0] = static_cast<unsigned char>((normalized >> 8) & 0xff);
        payload[1] = static_cast<unsigned char>(normalized & 0xff);
        size_t payload_len = 2;
        if (!reason.empty()) {
            const size_t max_reason = sizeof(payload) - 2;
            const size_t n = std::min(reason.size(), max_reason);
            memcpy(payload + 2, reason.data(), n);
            payload_len += n;
        }

        SendItem item;
        item.close_frame = true;
        item.payload.assign(reinterpret_cast<char *>(payload),
                            reinterpret_cast<char *>(payload) + payload_len);
        std::lock_guard<std::mutex> lock(send_mutex);
        sendq.push_back(std::move(item));
    }

    // 须持 lifecycle_mutex：首次关闭请求固定 code/reason，后续 close/closeAsync 不改写。
    void requestClose(WebSocket::CloseCode code, const std::string& reason) {
        if (!local_close_requested) {
            local_close_code = code;
            local_close_reason = reason;
            local_close_requested = true;
        }

        const auto current = state.load();
        if (current == WebSocket::State::Closed) {
            return;
        }
        if (current != WebSocket::State::Closing && thread.joinable()) {
            state.store(WebSocket::State::Closing);
            if (running.load()) {
                queueCloseFrame(local_close_code, local_close_reason);
            }
        }
        // 先停接用户 send（close frame 已入队），再 abort worker。
        {
            lock_guard lock(send_mutex);
            send_accepting = false;
        }
        abort.store(true, memory_order::release);
        wakeWorker();
    }

    // 在同一临界区读取退出标志和首次关闭参数。
    bool copyLocalClose(WebSocket::CloseCode& code, std::string& reason, bool& aborted) {
        lock_guard lock(lifecycle_mutex);
        aborted = abort.load(memory_order::acquire);
        if (!local_close_requested) {
            return false;
        }
        code = local_close_code;
        reason = local_close_reason;
        return true;
    }

    void closeAsync(WebSocket::CloseCode code, const std::string& reason) {
        lock_guard lock(lifecycle_mutex);
        requestClose(code, reason);
    }

    void close(WebSocket::CloseCode code, const std::string& reason) {
        unique_lock life_lock(lifecycle_mutex);

        requestClose(code, reason);

        const auto caller_id = this_thread::get_id();
        auto job = sync_close_job;
        if (job) {
            // 回调重入时不能等待自身收尾，也不能让 worker 等待 join 它的线程。
            if (caller_id == job->closer_id || caller_id == job->worker_id) {
                return;
            }
            life_lock.unlock();
            unique_lock job_lock(job->mu);
            job->cv.wait(job_lock, [&] { return job->finished; });
            return;
        }
        if (caller_id == thread.get_id()) {
            return;
        }

        job = make_shared<SyncCloseJob>();
        job->closer_id = caller_id;
        job->worker_id = thread.get_id();
        job->worker = std::move(thread);
        sync_close_job = job;
        const auto close_code = local_close_code;
        const auto close_reason = local_close_reason;
        life_lock.unlock();

        if (job->worker.joinable()) {
            job->worker.join();
        }
        auto pending = takePendingSends();
        failSends(pending);
        easy.store(nullptr, memory_order::release);
        running.store(false);
        state.store(WebSocket::State::Closed);

        // 回调可重入关闭；保留 job，直到通知完成再让其他调用方返回。
        if (!close_called && !error_reported.load(memory_order::acquire)) {
            fireClose(close_code, close_reason, false);
        }

        life_lock.lock();
        {
            lock_guard job_lock(job->mu);
            job->finished = true;
        }
        sync_close_job.reset();
        life_lock.unlock();
        job->cv.notify_all();
    }
};

WebSocket::WebSocket()
    : d(std::make_unique<Private>()) {}

WebSocket::~WebSocket() {
    close();
}

bool WebSocket::open(const std::string& url) {
    OpenOptions options;
    options.url = url;
    return open(options);
}

bool WebSocket::open(const OpenOptions& options) {
    d->open_started = chrono::steady_clock::now();
    d->attempt_id = NextConnectionAttemptId();
    d->tls_logged = false;
    d->url = normalize_ws_url(options.url);
    DBG("open. sni_host=%s url=%s", options.sni_host.c_str(), d->url.c_str());
    d->headers = options.headers;
    d->last_error.clear();
    d->last_error_code = 0;
    d->abort.store(false);
    d->close_called = false;
    d->local_close_requested = false;
    d->local_close_code = CloseCode::Normal;
    d->local_close_reason.clear();
    d->open_notified.store(false);
    d->error_reported.store(false);
    // 上一轮残留发送项先失败回调，再重新接受入队（勿 clear 吞掉 done）。
    {
        auto pending = d->takePendingSends();
        Private::failSends(pending);
        lock_guard lock(d->send_mutex);
        d->send_accepting = true;
    }
    d->running.store(true);
    d->state.store(WebSocket::State::Connecting);

    auto sni_host = options.sni_host;
    d->thread = std::thread([this, sni_host] {
        auto failExitPending = [this] {
            auto pending = d->takePendingSends();
            Private::failSends(pending);
        };
        CURL *easy = curl_easy_init();
        if (!easy) {
            failExitPending();
            d->running.store(false);
            d->state.store(WebSocket::State::Closed);
            d->fireError(Error{
                .curlCode = std::to_underlying(CloseCode::NeverConnected),
                .detail = "curl_easy_init failed",
            });
            return;
        }

        Private::UserData ud{d.get(), easy};

        const auto prepared = prepare_url_for_sni(d->url, sni_host);
        curl_slist *resolve_list = nullptr;
        if (!prepared.resolve.empty()) {
            resolve_list = curl_slist_append(nullptr, prepared.resolve.c_str());
            curl_easy_setopt(easy, CURLOPT_RESOLVE, resolve_list);
        }

        curl_easy_setopt(easy, CURLOPT_URL, prepared.url.c_str());
        if (d->connect_timeout > 0) {
            curl_easy_setopt(easy, CURLOPT_CONNECTTIMEOUT_MS, (long)d->connect_timeout);
        }
        curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, &Private::write_cb);
        curl_easy_setopt(easy, CURLOPT_WRITEDATA, &ud);

        curl_easy_setopt(easy, CURLOPT_NOPROGRESS, 0L);
        curl_easy_setopt(easy, CURLOPT_XFERINFOFUNCTION, &Private::xferinfo_cb);
        curl_easy_setopt(easy, CURLOPT_XFERINFODATA, &ud);

        curl_slist *header_list = nullptr;
        for (const auto& [key, value] : d->headers) {
            const auto line = key + ": " + value;
            header_list = curl_slist_append(header_list, line.c_str());
        }
        if (header_list) {
            curl_easy_setopt(easy, CURLOPT_HTTPHEADER, header_list);
        }

        d->applySslOptions(easy, !sni_host.empty());

        d->easy.store(easy, std::memory_order_release);

        CURLM *multi = curl_multi_init();
        if (!multi) {
            failExitPending();
            d->running.store(false);
            d->state.store(WebSocket::State::Closed);
            d->easy.store(nullptr, std::memory_order_release);
            d->fireError(Error{
                .curlCode = std::to_underlying(CloseCode::NeverConnected),
                .detail = "curl_multi_init failed",
            });
            curl_easy_cleanup(easy);
            if (header_list) {
                curl_slist_free_all(header_list);
            }
            if (resolve_list) {
                curl_slist_free_all(resolve_list);
            }
            return;
        }
        d->multi.store(multi, std::memory_order_release);

        CURLMcode mc = curl_multi_add_handle(multi, easy);
        if (mc != CURLM_OK) {
            d->multi.store(nullptr, std::memory_order_release);
            curl_multi_cleanup(multi);
            failExitPending();
            d->running.store(false);
            d->state.store(WebSocket::State::Closed);
            d->easy.store(nullptr, std::memory_order_release);
            d->fireError(Error{
                .curlCode = static_cast<int>(mc),
                .detail = curl_multi_strerror(mc),
            });
            curl_easy_cleanup(easy);
            if (header_list) {
                curl_slist_free_all(header_list);
            }
            if (resolve_list) {
                curl_slist_free_all(resolve_list);
            }
            return;
        }

        CURLcode rc = CURLE_OK;
        int http_code = 0;
        int still_running = 1;
        while (!d->abort.load() && still_running) {
            mc = curl_multi_perform(multi, &still_running);
            d->logTls(easy);
            if (mc != CURLM_OK) {
                d->fireError(Error{
                    .curlCode = static_cast<int>(mc),
                    .httpCode = d->handshakeHttpCode(easy),
                    .detail = curl_multi_strerror(mc),
                });
                break;
            }

            d->flushSendQueue(easy);

            int msgs_left = 0;
            while (CURLMsg *msg = curl_multi_info_read(multi, &msgs_left)) {
                if (msg->msg == CURLMSG_DONE && msg->easy_handle == easy) {
                    rc = msg->data.result;
                    http_code = d->handshakeHttpCode(easy);
                    still_running = 0;
                    break;
                }
            }

            if (!still_running || d->abort.load()) {
                break;
            }

            long timeout_ms = 1000;
            curl_multi_timeout(multi, &timeout_ms);
            if (timeout_ms < 0) {
                timeout_ms = 100;
            }
            bool pending_send = false;
            {
                std::lock_guard<std::mutex> lock(d->send_mutex);
                pending_send = !d->sendq.empty();
                if (pending_send) {
                    timeout_ms = 0;
                }
            }

            struct curl_waitfd extra {};
            const bool use_wake_pipe = d->wake_pipe.valid();
            if (use_wake_pipe) {
                extra.fd = d->wake_pipe.readFd();
                extra.events = CURL_WAIT_POLLIN;
            }

            int numfds = 0;
            mc = curl_multi_poll(multi, use_wake_pipe ? &extra : nullptr,
                                 use_wake_pipe ? 1u : 0u, timeout_ms, &numfds);
            if (mc != CURLM_OK) {
                d->fireError(Error{
                    .curlCode = static_cast<int>(mc),
                    .httpCode = d->handshakeHttpCode(easy),
                    .detail = curl_multi_strerror(mc),
                });
                break;
            }
            if (use_wake_pipe && (extra.revents & CURL_WAIT_POLLIN)) {
                d->wake_pipe.drain();
                d->flushSendQueue(easy);
            }
        }

        d->flushSendQueue(easy);
        // 所有退出路径统一：停接收入队、移出残留项并在锁外失败回调。
        failExitPending();

        if (http_code == 0) {
            http_code = d->handshakeHttpCode(easy);
        }

        curl_multi_remove_handle(multi, easy);
        d->multi.store(nullptr, std::memory_order_release);
        curl_multi_cleanup(multi);

        d->easy.store(nullptr, std::memory_order_release);
        d->running.store(false);

        bool aborted = false;
        CloseCode local_code = CloseCode::Normal;
        string local_reason;
        const bool local_req = d->copyLocalClose(local_code, local_reason, aborted);

        if (!local_req && !aborted && rc != CURLE_OK) {
            d->fireError(Error{
                .curlCode = static_cast<int>(rc),
                .httpCode = http_code,
                .detail = curl_easy_strerror(rc),
            });
        } else if (!d->close_called && !d->error_reported.load()) {
            if (local_req) {
                d->fireClose(local_code, local_reason, false);
            } else if (!d->open_notified.load(std::memory_order_acquire)) {
                // Never reached WebSocket open (e.g. transfer ended without 101).
                // Defensive: do not misreport as Normal close.
                d->fireError(Error{
                    .curlCode = http_code > 0
                        ? static_cast<int>(CURLE_HTTP_RETURNED_ERROR)
                        : static_cast<int>(CURLE_WEIRD_SERVER_REPLY),
                    .httpCode = http_code,
                    .detail = http_code > 0 ? curl_easy_strerror(CURLE_HTTP_RETURNED_ERROR)
                                            : "WebSocket handshake failed",
                });
            } else {
                // Peer closed without a WS CLOSE frame; sync close() reports local close after join.
                d->fireClose(CloseCode::Normal, {}, true);
            }
        }
        d->state.store(WebSocket::State::Closed);

        if (header_list) {
            curl_slist_free_all(header_list);
        }
        if (resolve_list) {
            curl_slist_free_all(resolve_list);
        }
        curl_easy_cleanup(easy);
    });

    return true;
}

void WebSocket::close() {
    DBG("close");
    close(CloseCode::Normal);
}

void WebSocket::close(CloseCode code, const std::string& reason) {
    DBG("close. code=%d, reason=%s", std::to_underlying(code), reason.c_str());
    if (d) {
        d->close(code, reason);
    }
}

void WebSocket::closeAsync(CloseCode code, const std::string& reason) {
    DBG("closeAsync. code=%d, reason=%s", std::to_underlying(code), reason.c_str());
    if (d) {
        d->closeAsync(code, reason);
    }
}

bool WebSocket::send(const void *data, size_t len, bool binary,
                     on_send_done_fn_t&& done) {
    if (!data && len) {
        if (done) {
            done(false);
        }
        return false;
    }

    {
        lock_guard lock(d->send_mutex);
        // running 与 send_accepting 同锁检查并入队，避免 close 清队后仍入队漏回调。
        if (!d->running.load(memory_order::acquire) || !d->send_accepting) {
            // 放锁后再调 done。
        } else {
            Private::SendItem item;
            item.binary = binary;
            item.payload.assign(reinterpret_cast<const char *>(data),
                                reinterpret_cast<const char *>(data) + len);
            item.done = std::move(done);
            d->sendq.push_back(std::move(item));
            d->wakeWorker();
            return true;
        }
    }

    if (done) {
        done(false);
    }
    return false;
}

void WebSocket::setOnOpen(on_open_fn_t&& cb) { d->on_open = std::move(cb); }
void WebSocket::setOnClose(on_close_fn_t&& cb) { d->on_close = std::move(cb); }
void WebSocket::setOnError(on_error_fn_t&& cb) { d->on_error = std::move(cb); }
void WebSocket::setOnRecv(on_recv_fn_t&& cb) { d->on_recv = std::move(cb); }
void WebSocket::onCertVerify(on_cert_verify_fn_t&& cb) { d->on_cert_verify = std::move(cb); }

bool WebSocket::isRunning() const noexcept {
    return d->running.load();
}

WebSocket::State WebSocket::readyState() const noexcept {
    return d->state.load();
}

const std::string& WebSocket::lastError() const noexcept {
    return d->last_error;
}

int WebSocket::lastErrorCode() const noexcept {
    return d->last_error_code;
}

void WebSocket::setConnectTimeout(int ms) {
    d->connect_timeout = ms;
}

} // namespace bff

#else
namespace bff {

class WebSocket::Private {};

WebSocket::WebSocket()
{
}

WebSocket::~WebSocket()
{
}

bool WebSocket::open(const std::string& url)
{
    return false;
}

bool WebSocket::open(const OpenOptions& options)
{
    return false;
}

void WebSocket::close()
{
}

void WebSocket::close(CloseCode code, const std::string& reason)
{
}

void WebSocket::closeAsync(CloseCode code, const std::string& reason)
{
}

bool WebSocket::send(const void *data, size_t len, bool binary,
                     on_send_done_fn_t&& done)
{
    if (done) {
        done(false);
    }
    return false;
}

void WebSocket::setOnOpen(on_open_fn_t&& cb)
{
}

void WebSocket::setOnClose(on_close_fn_t&& cb)
{
}

void WebSocket::setOnError(on_error_fn_t&& cb)
{
}

void WebSocket::setOnRecv(on_recv_fn_t&& cb)
{
}

void WebSocket::onCertVerify(on_cert_verify_fn_t&& cb)
{
}

void WebSocket::setConnectTimeout(int ms)
{
}

bool WebSocket::isRunning() const noexcept
{
    return false;
}

WebSocket::State WebSocket::readyState() const noexcept
{
    return WebSocket::State::Closed;
}

const std::string& WebSocket::lastError() const noexcept
{
    return "";
}

int WebSocket::lastErrorCode() const noexcept
{
    return 0;
}
} // namespace bff
#endif // __has_include(<curl/curl.h>)
