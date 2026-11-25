#pragma once

#include <cstddef>
#include <functional>
#include <memory>
#include <string>

namespace bff {

// Laser-framed signaling transport over quic::Socket.
class QuicSocket {
public:
    struct OpenOptions {
        std::string url;
        std::string sni_host;
    };

    enum class State {
        Connecting = 0,
        Open = 1,
        Closing = 2,
        Closed = 3,
    };

    enum class ErrorKind {
        Ssl,
        Timeout,
        Resolve,
        Connect,
        Http,
        InvalidUrl,
        Other,
    };

    struct Error {
        ErrorKind kind = ErrorKind::Other;
        int httpCode = 0;
        std::string detail;
    };

    using on_open_fn_t = std::function<void()>;
    using on_close_fn_t = std::function<void(int code, std::string reason, bool remote)>;
    using on_error_fn_t = std::function<void(Error error)>;
    using on_recv_fn_t = std::function<void(std::string data, bool binary)>;
    using on_cert_verify_fn_t = std::function<bool(void *ssl_ctx)>;
    // send 异步完成：ok=true 表示含该次全部数据的数据报均已通过 sendmsg() 交给本机内核。
    // 若传入则恰好调用一次；可能在 QUIC loop 线程，同步拒绝时在调用线程。
    using on_send_done_fn_t = std::function<void(bool ok)>;

    QuicSocket();
    ~QuicSocket();

    QuicSocket(const QuicSocket&) = delete;
    QuicSocket& operator=(const QuicSocket&) = delete;

    void setOnOpen(on_open_fn_t&& cb);
    void setOnClose(on_close_fn_t&& cb);
    void setOnError(on_error_fn_t&& cb);
    void setOnRecv(on_recv_fn_t&& cb);
    void onCertVerify(on_cert_verify_fn_t&& cb);

    // Handshake deadline in milliseconds. <=0 disables (quic::Options default).
    void setConnectTimeout(int ms);

    bool open(const std::string& url);
    bool open(const OpenOptions& options);
    // 回调内优先调用 closeAsync；事件循环线程调用本方法只请求停机并立即返回。
    // 其他线程调用会等待循环线程退出并完成清理。
    void close();
    void close(int code, const std::string& reason = {});
    // Cooperative shutdown without joining the QUIC loop thread (safe from
    // that thread). Destruction from a callback transfers final cleanup to an
    // off-loop thread.
    void closeAsync(int code = 0, const std::string& reason = {});

    bool isLoopThread() const noexcept;

    bool send(const std::string& data, bool binary,
              on_send_done_fn_t&& done = {}) {
        return send(data.data(), data.size(), binary, std::move(done));
    }
    bool send(const void *data, size_t len, bool binary,
              on_send_done_fn_t&& done = {});

    bool isRunning() const noexcept;
    State readyState() const noexcept;
    const std::string& lastError() const noexcept;
    int lastErrorCode() const noexcept;

private:
    class Private;
    std::unique_ptr<Private> d;
};

} // namespace bff
