# MIXED 信令连接：QUIC 优先，TCP 后备

一次 `connect` 是一轮信令握手。QUIC 和 TCP（Curl WebSocket）是同一轮的两个候选，先 `open` 的连接胜出。这里选择的是信令传输方式，与媒体层的 SFU/Mesh 选路无关。

## 先看一个例子：TCP 后启动，也能先连上

假设 `mixedDelay = 200 ms`，QUIC 握手较慢，TCP 从启动到成功只需 80 ms。下图时间仅用于说明，不是 SDK 默认配置或实测数据。

```mermaid
sequenceDiagram
    participant Q as QUIC
    participant S as 信令管理器
    participant T as TCP
    S->>Q: 0 ms：启动 QUIC
    Note over S,T: 前 200 ms 不启动 TCP
    S->>T: 200 ms：QUIC 尚未打开，启动 TCP
    T-->>S: 280 ms：握手成功
    Note over S: 先选定 TCP，移除 QUIC 候选
    S->>Q: 关闭败者
    Q-->>S: 迟到的关闭回调（若有）
    Note over S: 忽略旧回调，TCP 继续通信
```

`mixedDelay` 是给 QUIC 的先发时间，并非握手超时。若 QUIC 在 120 ms 就成功，本轮根本不会启动 TCP；若此时收到允许回退的握手错误，TCP 会在 120 ms 立即启动。

## 一轮连接如何结束

先启动 QUIC。若 `mixedDelay` 毫秒后仍未打开，则并行启动 TCP；`mixedDelay <= 0` 表示不等待。若 QUIC 在等待期间握手报错且允许回退，立即启动 TCP，不必等定时器到期。

```mermaid
flowchart TD
    Q[仅 QUIC 握手中] -->|QUIC 成功| WQ[使用 QUIC]
    Q -->|延迟到期| B[QUIC 与 TCP 并行握手]
    Q -->|QUIC 报错且允许回退| T[仅等待 TCP]
    B -->|QUIC 先成功| WQ
    B -->|TCP 先成功| WT[使用 TCP]
    B -->|QUIC 先失败| T
    B -->|TCP 先失败| R[仅等待 QUIC，TCP 已尝试]
    T -->|成功| WT
    R -->|成功| WQ
    T -->|失败| F[按最后一次失败决定重连或上报错误]
    R -->|失败| F
```

图中只展示普通握手路径。胜出时取消后备定时器、移除仍在竞速的败者并关闭它。已移除候选的迟到回调不再参与判定。重连是新一轮，仍从 QUIC 开始。

- **Token 错误（602/603）**：当前有效候选收到认证拒绝，直接终止整轮，不尝试另一种传输。
- **SSL 错误或连接超时**：先判断另一候选能否继续。没有可用候选时才按最终错误处理；例如最后收到 SSL 错误则上报 SSL。不会把先前某一路的 SSL 错误强制作为整轮结果。
- **主动停止**：取消竞速，不因关闭回调触发重连。普通关闭与握手报错不同：iOS 的 `wasClean` 关闭和 C++ 的非远端关闭不会新开 TCP，但可以继续使用已启动的 TCP；Android 在握手期间按候选状态处理关闭。

## 为什么要记录 TCP 是否尝试过

没有 TCP 候选有两种含义：尚未启动，或已经失败。仅检查后备 socket 是否为空，会在第二种情况下重复握手。

```mermaid
sequenceDiagram
    participant Q as QUIC
    participant S as 信令管理器
    participant T as TCP
    S->>Q: 启动本轮握手
    S->>T: 延迟到期，标记已尝试并启动 TCP
    T-->>S: SSL 失败
    Note over S: 移除 TCP，保留已尝试标记
    alt QUIC 随后成功
        Q-->>S: open
        Note over S: 使用 QUIC，不上报 TCP 的 SSL 错误
    else QUIC 随后失败
        Q-->>S: 握手失败
        Note over S: 本轮失败，不再启动第二条 TCP
    end
```

反过来，若 QUIC 先失败而 TCP 已在握手，直接把现有 TCP 提升为主候选。若 TCP 先失败，即使底层 QUIC 状态已经变为关闭，也等 QUIC 自己的回调决定结果，避免把尚未送达的回调当成已处理。

## 两路回调几乎同时到达时，谁决定结果？

以 QUIC 成功、TCP 报 SSL 错误为例。即使只有一个客户端，也不能假定两路回调的到达顺序。下面两条路径应得到相同结果。

```mermaid
flowchart TD
    A{先处理哪个回调？}
    A -->|QUIC 成功| B[选定 QUIC，移除 TCP 候选]
    A -->|TCP 报 SSL 错误| C[移除 TCP 候选，继续等待 QUIC]
    B --> D[收到 TCP 错误，因已不是候选而忽略]
    C --> E[收到 QUIC 成功，选定 QUIC]
    D --> F[使用 QUIC，不上报 SSL，不重连]
    E --> F
```

关键是先确定回调是否来自当前候选，再决定它能否结束本轮。这个例子不代表所有失败顺序都等价：若两路都失败，最后一个有效错误仍可能影响是否重连。

## 实现入口

- Android `JsppWebSocket.java`：`createMixedTcpLocked` 统一两种后备启动路径，在 `mixedRaceLock` 内登记候选、锁外启动；`handleTransportFailure` 与 `handleSocketOpen` 在同一把锁内判断候选归属。
- iOS `JsppWebSocket.mm`：`scheduleMixedTcpFallback:` 在主队列安排后备，延迟任务同时检查定时器代次和原 QUIC 对象；`handleMixedTransportFailure:allowQuicFallback:` 决定提升、启动或等待。
- C++ [Signal.cpp](../Signal.cpp)：在 `race_mtx` 内由 `startMixedTcpFallbackLocked` 启动后备，`handleTransportFailure` 处理失败，`takeWinnerLocked` 选出胜者。关闭败者和通知监听器在锁外执行。

`mixedTcpAttempted`（C++ 为 `tcp_attempted`）只在新一轮开始时重置。排查重复握手时，应按轮次统计 TCP 启动次数，不把下一轮重连算作本轮重试。
