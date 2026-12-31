//! SplitHTTP 请求处理器。
//!
//! 对应 Go `hub.go` 的 `requestHandler.ServeHTTP`。
//! 三种模式分发：packet-up (POST+seq)、stream-up (POST 无 seq)、stream-down (GET)。
//!
//! 请求体不钉死 hyper `Incoming`：h1/h2 路径用 `Incoming`（`Error = hyper::Error`），
//! H3 路径用 transport 层桥接体（`Error = io::Error`）。泛型 bound 只要求
//! `Data = Bytes` + 错误可转 `BoxError`（`collect` 等消费端需要）。

use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use futures_util::Stream;
use http::{HeaderMap, HeaderValue};
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::{Method, Request, Response, StatusCode, body::Frame};
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};

use super::{
    HttpSession, HubConnHandler, ServerConn, ServerConnCloseSignal, SessionMap,
    dl_stream::{DownlinkFrameStream, MpscDownlinkWriter},
    meta::extract_meta,
    session::{SessionUpsertError, is_valid_session_id},
};
use crate::{
    config::{
        Config, PLACEMENT_AUTO, PLACEMENT_BODY, PLACEMENT_COOKIE, PLACEMENT_HEADER,
        PLACEMENT_QUERY_IN_HEADER,
    },
    upload_queue::Packet,
    xpadding::{PADDING_METHOD_REPEAT_X, generate_padding, is_padding_valid},
};

/// 处理器上下文（每个 listener 实例一份，Arc 共享给所有连接）。
pub struct HandlerContext {
    pub config: Arc<Config>,
    /// 服务端 h2 参数（`h2Params` = Go `http.HTTP2Config`）。`None` = 未配置/`null`
    /// ⇒ 连接级 builder **零 setter**（默认行为逐字节不变）。listener 启动期解析一次，
    /// 不进连接热路径（Go hub.go:559-565 同层）。
    pub(crate) h2_params: Option<Arc<crate::h2_params::H2Params>>,
    pub host: String,
    pub base_path: String,
    pub local_addr: SocketAddr,
    pub sessions: Arc<SessionMap>,
    pub conn_handler: Arc<dyn HubConnHandler>,
    pub max_buffered_posts: usize,
    pub sc_max_each_post_bytes: usize,
}

pub(super) const DUPLEX_BUF: usize = 64 * 1024;

/// packet-up 单请求 liveness 兜底：body 收取 / queue push 卡死时超时回错误状态，
/// 避免整条 h2 连接静默挂死（r2lq）。
const PACKET_UP_TIMEOUT: Duration = Duration::from_secs(15);

/// 主请求入口。对应 Go `requestHandler.ServeHTTP`。
///
/// 提取 CORS header（对应 Go `WriteResponseHeader`，在每个响应上调用），
/// 再委托 `dispatch_request`，最后把 CORS header 追加到最终响应。
pub async fn handle_request<B>(
    req: Request<B>,
    peer_addr: SocketAddr,
    ctx: &HandlerContext,
) -> Response<BoxBody<Bytes, io::Error>>
where
    B: hyper::body::Body<Data = Bytes> + Send + Unpin + BodyExt + 'static,
    B::Error: Send + Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let cors = ctx.config.write_response_header(req.method().as_str(), req.headers());
    let resp = dispatch_request(req, peer_addr, ctx).await;
    apply_cors_headers(resp, &cors)
}

/// 把 `(name, value)` header 对追加到响应（对应 Go `writer.Header().Set`）。
fn apply_cors_headers(
    mut resp: Response<BoxBody<Bytes, io::Error>>,
    headers: &[(String, String)],
) -> Response<BoxBody<Bytes, io::Error>> {
    let h = resp.headers_mut();
    for (name, value) in headers {
        if let (Ok(n), Ok(v)) = (name.parse::<http::HeaderName>(), value.parse()) {
            h.insert(n, v);
        }
    }
    resp
}

async fn dispatch_request<B>(
    req: Request<B>,
    peer_addr: SocketAddr,
    ctx: &HandlerContext,
) -> Response<BoxBody<Bytes, io::Error>>
where
    B: hyper::body::Body<Data = Bytes> + Send + Unpin + BodyExt + 'static,
    B::Error: Send + Into<Box<dyn std::error::Error + Send + Sync>>,
{
    // 0. h1 头限（Go `http.Server.MaxHeaderBytes` → 431）：hyper 1.x 的 h1 `max_buf_size`
    //    同时是写缓冲上限，头限不再经它表达（见 transport.rs `h1_max_buf_size`），改在
    //    此判定；h2/h3 仍由各自的 header 限额管，行为不变。
    if matches!(req.version(), http::Version::HTTP_10 | http::Version::HTTP_11)
        && request_head_bytes(&req)
            > ctx.config.normalized_server_max_header_bytes().max(8192) as usize
    {
        return status_response(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }

    // 1. Host 验证（Go internet.IsValidHTTPHost internet.go:8-16——lowercase + 剥端口 +
    //    精确匹配；此前双向 contains 是子串匹配可绕过）。 Host 来源对齐 Go net/http
    //    r.Host（r2lq）：h2 请求没有 Host header， host 在 :authority 伪头（hyper 挂在 URI
    //    authority 上）——旧实现读 header 恒空串，一切 h2 请求 404；h1 origin-form URI 无 host
    //    部分则 回落 Host header。URI host 优先与 Go readRequest（URL host 先于 Host header）一致。
    if !ctx.host.is_empty() {
        let req_host = req
            .uri()
            .host()
            .map(str::to_string)
            .or_else(|| req.headers().get("host").and_then(|v| v.to_str().ok()).map(str::to_string))
            .unwrap_or_default();
        if !xray_common::protocol::http::is_valid_http_host(&req_host, &ctx.host) {
            return status_response(StatusCode::NOT_FOUND);
        }
    }

    // 2. Path 前缀验证
    let req_path = req.uri().path();
    if !req_path.starts_with(&ctx.base_path) {
        return status_response(StatusCode::NOT_FOUND);
    }

    // 3. 校验通过：Go hub.go:110-131 在 CORS 之后、分发之前注入 X-Padding—— 之后所有响应（OPTIONS
    //    200 / padding 400 / 分发结果）都带。
    let resp = dispatch_validated(req, peer_addr, ctx).await;
    apply_xpadding_to_response(resp, ctx)
}

/// 通过 host/path 校验后的分发。对应 Go `ServeHTTP` 的 OPTIONS / padding 校验 /
/// uplink-downlink 分发段。
async fn dispatch_validated<B>(
    req: Request<B>,
    peer_addr: SocketAddr,
    ctx: &HandlerContext,
) -> Response<BoxBody<Bytes, io::Error>>
where
    B: hyper::body::Body<Data = Bytes> + Send + Unpin + BodyExt + 'static,
    B::Error: Send + Into<Box<dyn std::error::Error + Send + Sync>>,
{
    // 只有真 CORS preflight（带 Access-Control-Request-Method）才 200 放行——
    // Go hub.go:129-135；不带该头的 OPTIONS 是 uplinkHTTPMethod:"OPTIONS" 的上行
    // 请求，必须走下面的正常分发（旧实现一律 200 把它吞成空响应）。
    // CORS header 由 handle_request 统一追加；padding 注入已在外层完成。
    if req.method() == Method::OPTIONS
        && req.headers().get("Access-Control-Request-Method").is_some_and(|v| !v.is_empty())
    {
        return status_response(StatusCode::OK);
    }

    // 4. 提取 session + seq
    let meta = extract_meta(&req, &ctx.config, &ctx.base_path);

    // 票 3zbwx：session id 由客户端自选且直接充当会话表键——长度/字符面必须设界，
    // 否则超长 id 让每条请求的键分配跟着对端可控放大（Go 无此门：表也无限大）。
    if !meta.session_id.is_empty() && !is_valid_session_id(&meta.session_id) {
        crate::hot_log!(
            tracing::Level::WARN,
            "len={} rejected malformed session id",
            meta.session_id.len()
        );
        return status_response(StatusCode::BAD_REQUEST);
    }

    // 4b. Go hub.go:152-158 第一道 mode 闸（"stream-one mode is not allowed"）：
    // 无 session id ⇒ 客户端按 stream-one 形态发；配置钉死 packet-up 时其它形态必须 400。
    if meta.session_id.is_empty() && !mode_allows(&ctx.config.mode, &["stream-one", "stream-up"]) {
        return status_response(StatusCode::BAD_REQUEST);
    }

    // 5. Padding 提取 + 校验（Go hub.go:141-148 + xpadding.go IsPaddingValid： 缺失/空/超长一律
    //    400，无豁免分支——H3b 修复）。
    let padding_value = extract_padding_value(&req, ctx);
    let range = ctx.config.get_normalized_x_padding_bytes();
    let method = if ctx.config.x_padding_obfs_mode {
        ctx.config.x_padding_method.as_str()
    } else {
        PADDING_METHOD_REPEAT_X
    };
    if !is_padding_valid(&padding_value, range.from, range.to, method) {
        return status_response(StatusCode::BAD_REQUEST);
    }
    // Go hub.go:217 `obfsPaddingAccepted := h.config.XPaddingObfsMode && paddingValue != ""`
    let obfs_padding_accepted = ctx.config.x_padding_obfs_mode && !padding_value.is_empty();
    let has_referer =
        req.headers().get("Referer").and_then(|v| v.to_str().ok()).is_some_and(|s| !s.is_empty());

    // 6. 分发
    let is_uplink = match *req.method() {
        Method::GET => !meta.seq_str.is_empty(),
        _ => true,
    };

    if is_uplink && !meta.session_id.is_empty() {
        if meta.seq_str.is_empty() {
            // 4c. Go hub.go:198-203 第二道 mode 闸（"stream-up mode is not allowed"）。
            if !mode_allows(&ctx.config.mode, &["stream-up"]) {
                return status_response(StatusCode::BAD_REQUEST);
            }
            handle_stream_up(req, &meta.session_id, ctx, has_referer, obfs_padding_accepted).await
        } else {
            // 4d. Go hub.go:241-245 第三道 mode 闸（"packet-up mode is not allowed"）。
            if !mode_allows(&ctx.config.mode, &["packet-up"]) {
                return status_response(StatusCode::BAD_REQUEST);
            }
            handle_packet_up(req, &meta.session_id, &meta.seq_str, ctx).await
        }
    } else if req.method() == Method::GET || meta.session_id.is_empty() {
        handle_stream_down(req, peer_addr, meta.session_id.as_str(), ctx).await
    } else {
        status_response(StatusCode::METHOD_NOT_ALLOWED)
    }
}

/// 从请求提取 padding 值。对应 Go `Config.ExtractXPaddingFromRequest`
/// （xpadding.go:244-317）：
/// - obfs 模式：cookie(key) → header/queryInHeader → URL query(key)
/// - 非 obfs：Referer 非空取其 query 的 `x_padding`；否则取请求 URL query 的
///   `x_padding`（H3b：此前无 Referer / 无 padding 直接放行，与 Go 相反）。
fn extract_padding_value<B>(req: &Request<B>, ctx: &HandlerContext) -> String
where
    B: hyper::body::Body<Data = Bytes>,
{
    if !ctx.config.x_padding_obfs_mode {
        let referer = req.headers().get("Referer").and_then(|v| v.to_str().ok());
        match referer {
            Some(r) if !r.is_empty() => return extract_query_value(r, "x_padding"),
            _ => {
                let url = req.uri().to_string();
                return extract_query_value(&url, "x_padding");
            },
        }
    }
    extract_obfs_padding(req.headers(), req.uri(), ctx.config.as_ref())
}

/// 响应侧 X-Padding 注入。对应 Go `hub.go:110-131` +
/// `ApplyXPaddingToResponse`（xpadding.go:230-242）：每个通过 host/path 校验的
/// 响应都带（非 obfs 固定 `X-Padding` header placement；obfs 按配置 placement）。
fn apply_xpadding_to_response(
    mut resp: Response<BoxBody<Bytes, io::Error>>,
    ctx: &HandlerContext,
) -> Response<BoxBody<Bytes, io::Error>> {
    let range = ctx.config.get_normalized_x_padding_bytes();
    let length = range.rand();
    let (placement, key, header) = if ctx.config.x_padding_obfs_mode {
        let placement = if ctx.config.x_padding_placement.is_empty() {
            PLACEMENT_QUERY_IN_HEADER
        } else {
            ctx.config.x_padding_placement.as_str()
        };
        let key = if ctx.config.x_padding_key.is_empty() {
            "x_padding"
        } else {
            ctx.config.x_padding_key.as_str()
        };
        let header = if ctx.config.x_padding_header.is_empty() {
            "X-Padding"
        } else {
            ctx.config.x_padding_header.as_str()
        };
        (placement, key, header)
    } else {
        // Go hub.go:124-130 非 obfs 固定 header placement + "X-Padding"。
        (PLACEMENT_HEADER, "x_padding", "X-Padding")
    };
    let method = if ctx.config.x_padding_obfs_mode {
        ctx.config.x_padding_method.as_str()
    } else {
        PADDING_METHOD_REPEAT_X
    };
    let padding = generate_padding(method, length);
    if length <= 0 || padding.is_empty() {
        return resp;
    }
    let h = resp.headers_mut();
    match placement {
        PLACEMENT_HEADER => {
            if let (Ok(name), Ok(val)) = (header.parse::<http::HeaderName>(), padding.parse()) {
                h.insert(name, val);
            }
        },
        // Go ApplyXPaddingToHeader queryInHeader 分支：RawURL 服务端未设置 →
        // url.Parse("") 得空 URL → u.RawQuery=key=padding → u.String() = "?key=padding"。
        PLACEMENT_QUERY_IN_HEADER => {
            let val = format!("?{key}={padding}");
            if let (Ok(name), Ok(val)) = (header.parse::<http::HeaderName>(), val.parse()) {
                h.insert(name, val);
            }
        },
        PLACEMENT_COOKIE => {
            let val = format!("{key}={padding}; Path=/");
            if let Ok(val) = val.parse() {
                h.insert(http::header::SET_COOKIE, val);
            }
        },
        // query placement：Go 响应侧 switch 无该分支（恒无操作）。
        _ => {},
    }
    resp
}

async fn handle_packet_up<B>(
    req: Request<B>,
    session_id: &str,
    seq_str: &str,
    ctx: &HandlerContext,
) -> Response<BoxBody<Bytes, io::Error>>
where
    B: hyper::body::Body<Data = Bytes> + Send + Unpin + BodyExt + 'static,
    B::Error: Send + Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let seq: u64 = match seq_str.parse() {
        Ok(n) => n,
        Err(_) => return status_response(StatusCode::INTERNAL_SERVER_ERROR),
    };

    // GH #48：**先**绑定会话世代再读请求体（Go hub.go:186 的 `upsertSession`
    // 同样在解析 body 之前）。body 读取期间会话可能被 reap/GET 终结并由同 id
    // 的新世代替换——迟到的旧 POST 只会 push 进**捕获的那个**队列；该世代已
    // 关闭 ⇒ push 失败回 409，绝不二次 upsert 挂到新世代上。
    let session = match ctx.sessions.upsert(session_id, ctx.max_buffered_posts).await {
        Ok(s) => s,
        Err(e) => return session_error_response(e),
    };

    let payload = match tokio::time::timeout(
        PACKET_UP_TIMEOUT,
        extract_packet_payload(req, ctx, ctx.sc_max_each_post_bytes),
    )
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(st)) => return status_response(st),
        Err(_) => return status_response(StatusCode::REQUEST_TIMEOUT),
    };

    if payload.len() > ctx.sc_max_each_post_bytes {
        return status_response(StatusCode::PAYLOAD_TOO_LARGE);
    }

    let push = tokio::time::timeout(
        PACKET_UP_TIMEOUT,
        session.upload_queue.push(Packet::new(payload, seq)),
    )
    .await;
    match push {
        Ok(Ok(())) => {},
        // issue #49：push 失败 = 包未被保留（closed 竞态 / 会话已终结）。绝不能回
        // 2xx 伪装成功，也不能回 500（那是服务端内部错误语义）——409 Conflict 让
        // 客户端把该 POST 视为上传失败；重传的迟到重复包由 read 的 stale-seq
        // 路径静默自愈。
        Ok(Err(_)) => return status_response(StatusCode::CONFLICT),
        // push 超时（r2lq liveness 兜底）维持原 500 语义。
        Err(_) => return status_response(StatusCode::INTERNAL_SERVER_ERROR),
    }

    status_response(StatusCode::OK)
}

async fn handle_stream_up<B>(
    req: Request<B>,
    session_id: &str,
    ctx: &HandlerContext,
    has_referer: bool,
    obfs_padding_accepted: bool,
) -> Response<BoxBody<Bytes, io::Error>>
where
    B: hyper::body::Body<Data = Bytes> + Send + Unpin + BodyExt + 'static,
    B::Error: Send + Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let session = match ctx.sessions.upsert(session_id, ctx.max_buffered_posts).await {
        Ok(s) => s,
        Err(e) => return session_error_response(e),
    };
    let queue = Arc::clone(&session.upload_queue);
    // issue #49：push 失败必须上浮（不得静默 break）——pump 经单发 mpsc 通知
    // 响应体包装流注入错误，客户端看到上传 POST 失败而非干净 200。
    let (push_fail_tx, push_fail_rx) = tokio::sync::mpsc::channel::<()>(1);

    // 后台任务：把 request body 切片为有序 packet，push 到 UploadQueue
    #[allow(
        clippy::disallowed_methods,
        reason = "②豁免（bd kwevg · §3.5.6）：数据面逐包泵（坑约束⑫零改动红线）——stream-up body 切片推送任务；随请求 body EOF/连接断开自终，停机不拆在途泵，不迁托管口"
    )]
    tokio::spawn(async move {
        use futures_util::TryStreamExt;
        let mut stream = req.into_body().into_data_stream();
        let mut seq = 0u64;
        loop {
            match stream.try_next().await {
                Ok(Some(chunk)) => {
                    // hyper h2 body chunk 本就是 Bytes：零拷贝所有权直入 Packet
                    if queue.push(Packet::new(chunk, seq)).await.is_err() {
                        crate::hot_log!(
                            tracing::Level::WARN,
                            "seq={} split stream-up push failed (queue closed), surfacing to response body",
                            seq
                        );
                        let _ = push_fail_tx.send(()).await;
                        break;
                    }
                    seq += 1;
                },
                Ok(None) => break,
                Err(e) => {
                    // issue #42：请求体中途读失败 ≠ 正常 EOF。队列记录终止错误
                    // （下游读侧拿到 Err 而非干净 EOF），同一信号让响应体注错，
                    // 客户端看到上传 POST 失败。
                    let e = io::Error::new(io::ErrorKind::ConnectionReset, e);
                    crate::hot_log!(
                        tracing::Level::WARN,
                        "error={e} seq={seq} split stream-up request body failed"
                    );
                    queue.fail(format!("stream-up request body failed: {e}")).await;
                    let _ = push_fail_tx.send(()).await;
                    break;
                },
            }
        }
        queue.close().await;
    });

    // H3c：服务端 X 填充流（Go hub.go:219-232）。条件不满足时为空流（行为同旧实现）。
    //
    // 生命周期绑会话（GH #46）：会话终结 ⇒ padding 生产者停止 ⇒ 响应 body EOF
    // （Go `httpSC.Wait()` 语义）。
    let fill_stream =
        spawn_x_padding_stream(ctx, has_referer, obfs_padding_accepted, session.terminal_signal());
    let body = StreamBody::new(PushFailGuardedStream {
        inner: fill_stream,
        failed: false,
        fail_rx: push_fail_rx,
    })
    .boxed();

    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .body(body)
        .unwrap_or_else(|_| status_response(StatusCode::INTERNAL_SERVER_ERROR));
    resp.headers_mut().insert("X-Accel-Buffering", HeaderValue::from_static("no"));
    resp.headers_mut().insert("Cache-Control", HeaderValue::from_static("no-store"));
    resp
}

async fn handle_stream_down<B>(
    req: Request<B>,
    peer_addr: SocketAddr,
    session_id: &str,
    ctx: &HandlerContext,
) -> Response<BoxBody<Bytes, io::Error>>
where
    B: hyper::body::Body<Data = Bytes> + Send + Unpin + BodyExt + 'static,
    B::Error: Send + Into<Box<dyn std::error::Error + Send + Sync>>,
{
    // E1：`req` 会在 stream-one 分支被 into_body 移走 ⇒ 版本先取（Version 是 Copy）。
    let http_version = req.version();
    // 上行管道：reader → dispatcher
    let (upload_tx, upload_rx) = tokio::io::duplex(DUPLEX_BUF);
    // 上行管道终止错误槽（issue #42）：写端中途失败时记录，读端字节耗尽后呈现 Err。
    let failure: Arc<std::sync::Mutex<Option<io::Error>>> = Arc::new(std::sync::Mutex::new(None));
    // 下行管道：dispatcher → response body（C3：mpsc<Bytes> 直推，删 64 KiB duplex 环
    // ——原形态每字节 3 次拷贝（聚合 + duplex 环 + PoolStream 池化读），现 1 次）。
    let (dl_tx, dl_rx) = tokio::sync::mpsc::channel::<io::Result<Frame<Bytes>>>(
        super::dl_stream::DOWNLINK_QUEUE_CAP,
    );
    let has_session = !session_id.is_empty();
    // stream-one 上传泵归本请求所有（GH #47）：响应 body 在自然 EOF **之前**被 drop
    // （客户端取消下行 / 发送失败 / 连接关闭）⇒ `GuardedStream` 析构时中止泵。响应的
    // 自然 EOF（dispatcher 收尾下行）只是方向性半关闭，不停泵：上行照常走。
    // 残余①：dispatcher 释放 ServerConn（上行读端 `FailureAwareReader` 析构）时上行
    // 已无人消费 ⇒ 同一取消信号让泵退出（否则泵仍阻塞在读请求体，滞留到请求体 EOF）。
    let (claimed_session, pump_abort, pump_cancel): (
        _,
        Option<tokio::task::AbortHandle>,
        Option<tokio::sync::watch::Sender<bool>>,
    ) = if has_session {
        // stream-down: UploadQueue → upload_tx
        let session = match ctx.sessions.upsert(session_id, ctx.max_buffered_posts).await {
            Ok(s) => s,
            Err(e) => return session_error_response(e),
        };
        // GH #45：UploadQueue 是单消费者队列——第二个并发 GET 共享同一队列会
        // 与第一个瓜分字节流（两边都收不到完整有序流）。首个 GET 原子认领，
        // 重复 GET 回 409；拒绝不得摘除/关闭持有者的会话。
        // 重连策略：持有者 GET 终结即删会话，同 id 重连 = 新世代新认领；与旧
        // 持有者拆除竞态的重复 GET 回 409，由客户端重试。
        if !session.try_claim_get() {
            crate::hot_log!(
                tracing::Level::WARN,
                "duplicate GET for split session (upload consumer already claimed), rejecting"
            );
            return status_response(StatusCode::CONFLICT);
        }
        session.mark_fully_connected(); // 禁用 30s reap
        let queue = Arc::clone(&session.upload_queue);
        let sessions = Arc::clone(&ctx.sessions);
        let sid = session_id.to_string();
        let task_session = Arc::clone(&session);
        let failure = Arc::clone(&failure);
        #[allow(
            clippy::disallowed_methods,
            reason = "②豁免（bd kwevg · §3.5.6）：数据面逐包泵（坑约束⑫零改动红线）——stream-down UploadQueue→上行管道转发任务；随队列关闭/连接断开自终，停机不拆在途泵，不迁托管口"
        )]
        tokio::spawn(async move {
            forward_queue_to_writer(queue, upload_tx, failure).await;
            // GH #44：只清本次 GET 认领的那个世代（幂等）。
            sessions.remove_if_current(&sid, &task_session).await;
        });
        (Some(session), None, None)
    } else {
        // stream-one: request body → upload_tx
        let failure = Arc::clone(&failure);
        let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
        #[allow(
            clippy::disallowed_methods,
            reason = "②豁免（bd kwevg · §3.5.6）：数据面逐包泵（坑约束⑫零改动红线）——stream-one body→上行管道任务；正常随 body EOF/连接断开自终，响应被取消时随 body 析构停机（GH #47），停机不拆在途泵，不迁托管口"
        )]
        let pump = tokio::spawn(async move {
            use futures_util::TryStreamExt;
            let mut stream = req.into_body().into_data_stream();
            let mut tx = upload_tx;
            loop {
                let next = tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel_rx) => break,
                    next = stream.try_next() => next,
                };
                match next {
                    Ok(Some(chunk)) => {
                        let written = tokio::select! {
                            biased;
                            _ = wait_cancelled(&mut cancel_rx) => false,
                            r = tx.write_all(&chunk) => r.is_ok(),
                        };
                        if !written {
                            break;
                        }
                    },
                    // 正常请求体 EOF（客户端半关闭）：保持干净 EOF 语义。
                    Ok(None) => break,
                    Err(e) => {
                        // issue #42：请求体中途失败（连接重置/截断）≠ 干净 EOF。
                        // Go 直接以 request.Body 作 Reader，读错原样上浮；这里记录
                        // 终止错误，由 FailureAwareReader 在已收字节耗尽后呈现 Err。
                        let e = io::Error::new(io::ErrorKind::ConnectionReset, e);
                        crate::hot_log!(
                            tracing::Level::WARN,
                            "error={e} split stream-one request body failed"
                        );
                        store_failure(&failure, e);
                        break;
                    },
                }
            }
            let _ = tx.shutdown().await;
        });
        (None, Some(pump.abort_handle()), Some(cancel_tx))
    };

    // 下行 body = mpsc 直推帧（C3）：dispatcher 写半 → ServerConn.writer
    // （MpscDownlinkWriter：池化块拷贝产 Bytes / vectored 批聚单帧 ≤64 KiB）→
    // DownlinkFrameStream（双阈值攒批 ≤256 KiB / MIN 16 KiB / linger 1 ms，单帧直通零拷贝）
    // → hyper h2 DATA（h2 腿）或 h1 chunked（argo 腿——攒批正是为它而设，Fix B）。
    // 对照 Go：dispatcher MultiBuffer 合并写 + httpServerConn.Write 每写即 Flush（1 写
    // 1 Flush 无中转）。
    // guard 随响应 body 存活：GET 响应终结（流结束或 hyper drop body）即触发
    // 会话删除——对齐 Go hub.go:352-353 `defer h.sessions.Delete(sessionId)`。
    // 同时触发 ServerConn 的 close signal：注入上行读 EOF，dispatcher 桥立即
    // 解体（对齐 Go hub.go:399 conn.Close()——conn 关闭即整个 splitConn 终结，
    // 上行 queue 消费链随之退出，不滞留至 ConnectionIdle 超时）。
    let (close_signal, conn_close_signal) = ServerConnCloseSignal::new();
    let guard = claimed_session.map(|session| SessionDropGuard {
        sessions: Arc::clone(&ctx.sessions),
        sid: session_id.to_string(),
        session,
        close_signal: Some(close_signal),
    });
    let body = StreamBody::new(GuardedStream {
        inner: DownlinkFrameStream::new(dl_rx),
        _guard: guard,
        pump_abort,
        pump_cancel: pump_cancel.clone(),
    })
    .boxed();

    // 构造 ServerConn 并交给 dispatcher
    let conn = ServerConn {
        reader: Box::new(FailureAwareReader { inner: upload_rx, failure, cancel: pump_cancel }),
        writer: Box::new(MpscDownlinkWriter::new(dl_tx)),
        remote_addr: peer_addr,
        local_addr: ctx.local_addr,
        close_signal: conn_close_signal,
    };
    // E1 观测缺口：dispatcher 的 access log 在 vless/vmess/ss 路径 `from` 为空（trojan
    // 有值），origin 腿 HTTP 版本与来源地址拿不到 ⇒ 每会话交接 dispatcher 处留一行，
    // 记录形态对齐 trojan 的 `peer={peer}` key=value。
    crate::hot_log!(
        tracing::Level::INFO,
        "xhttp session peer={peer_addr} version={http_version:?}"
    );
    ctx.conn_handler.add_conn(conn);

    // 返回 streaming response（连接持续到 body stream 结束）
    let mut resp = Response::builder().status(StatusCode::OK);
    let headers = resp.headers_mut().expect("builder not yet consumed before body()");
    headers.insert("X-Accel-Buffering", HeaderValue::from_static("no"));
    headers.insert("Cache-Control", HeaderValue::from_static("no-store"));
    if !ctx.config.no_sse_header {
        headers.insert("Content-Type", HeaderValue::from_static("text/event-stream"));
    }
    resp.body(body).expect("fixed status + valid header/body parts")
}

// ===== 辅助函数 =====

/// X 填充 keepalive 流（Go hub.go:219-232）：Referer 非空或 obfs padding 被接受
/// 且 scStreamUpServerSecs 上界 > 0 时，每 `rand()` 秒产出 `rand()` 个 'X'；
/// 条件不满足时 tx 立即 drop → 空流（stream-up 响应 body 专用）。
///
/// # 生命周期（GH #46）
///
/// keepalive 与**上传会话同寿命**：会话终结（`session.terminal_signal()` 置位
/// ——GET 腿结束 / reap / 客户端断开）或响应读端被丢弃 ⇒ 生产者立即退出，
/// 响应 body 随之 EOF。旧实现只靠「读端 drop」兜底，而客户端的
/// `spawn_upload_body_drain` 会**持续消费** padding ⇒ 生产者与 drain 都会
/// 活过实际上传/连接（Go 用 `httpSC.Wait()` 把它绑到会话上）。
fn spawn_x_padding_stream(
    ctx: &HandlerContext,
    has_referer: bool,
    obfs_padding_accepted: bool,
    terminal: tokio::sync::watch::Receiver<bool>,
) -> tokio_stream::wrappers::ReceiverStream<io::Result<Frame<Bytes>>> {
    let sc_secs = ctx.config.normalized_sc_stream_up_server_secs();
    let (tx, rx) = tokio::sync::mpsc::channel::<io::Result<Frame<Bytes>>>(4);
    if (has_referer || obfs_padding_accepted) && sc_secs.to > 0 {
        let range = ctx.config.get_normalized_x_padding_bytes();
        // 读端 drop 的探测句柄（与 `tx` 分开持一份：避免 `send`（&mut）与
        // `closed`（&）的借用冲突）。
        let tx_probe = tx.clone();
        let mut terminal = terminal;
        // §3.5.6 ①类：keepalive 流归 hub 托管口（流本身随 tx drop 退出；停机
        // 关闸即不上新）。拒发分流（预期停机 DEBUG / 容量限频 WARN / NoRuntime
        // ERROR）与计数归持有件（R3/S7 共享件）；拒发 = 空 padding 流（tx 随
        // Err 分支不 spawn ⇒ 下游读 EOF，行为同「无条件不满足」）。
        let _ = ctx.sessions.scope().spawn(async move {
            loop {
                let n = range.rand().max(0) as usize;
                // 会话终结 / 读端已走 ⇒ 立即停止（不等下一帧）。
                tokio::select! {
                    _ = wait_terminated(&mut terminal) => break,
                    _ = tx_probe.closed() => break,
                    res = tx.send(Ok(Frame::data(Bytes::from(vec![b'X'; n])))) => {
                        if res.is_err() {
                            break;
                        }
                    },
                }
                let secs = sc_secs.rand();
                if secs > 0 {
                    // 睡眠也须可取消：会话终结时不得等到下一帧才退出。
                    tokio::select! {
                        _ = wait_terminated(&mut terminal) => break,
                        _ = tx_probe.closed() => break,
                        _ = tokio::time::sleep(std::time::Duration::from_secs(secs as u64)) => {},
                    }
                }
            }
        });
    }
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

/// 等 stream-one 上传泵的取消信号（`true` 或发送端全部析构 = 取消），供 `select!`
/// 使用：取消即丢弃阻塞中的请求体读 future。
async fn wait_cancelled(rx: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// 等会话终结信号（`true` = 会话已删除）。发送端被丢弃时也视为终结。
async fn wait_terminated(rx: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// UploadQueue → AsyncWrite（duplex 管道写端）。
///
/// `failure` 槽：队列在未正常结束时返回的终止错误（issue #42）存入其中，由
/// [`FailureAwareReader`] 在字节耗尽后以 `Err` 交给 dispatcher——不得吞成 EOF。
async fn forward_queue_to_writer(
    queue: Arc<crate::UploadQueue>,
    mut writer: tokio::io::DuplexStream,
    failure: Arc<std::sync::Mutex<Option<io::Error>>>,
) {
    // 64KB：对齐 Go uploadQueue.Read 单 packet 全量读；8KB 会把上行拷贝粒度
    // 钉死（packet-up POST body 达 maxEachPostBytes 量级）。
    let mut buf = vec![0u8; DUPLEX_BUF];
    loop {
        match queue.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if writer.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            },
            Err(e) => {
                // issue #42：队列终止错误（请求体中途失败 / 重组缓冲超限）必须交给
                // dispatcher 读侧；修前 `Err(_) => break` + 干净 shutdown 会让截断
                // 上传伪装成正常半关闭。
                crate::hot_log!(tracing::Level::WARN, "error={e} split upload queue failed");
                store_failure(&failure, io::Error::other(e.to_string()));
                break;
            },
        }
    }
    let _ = writer.shutdown().await;
}

/// 把上行管道的终止错误存入共享槽（锁中毒时取回内部值，不 panic）。
fn store_failure(slot: &std::sync::Mutex<Option<io::Error>>, error: io::Error) {
    match slot.lock() {
        Ok(mut slot) => *slot = Some(error),
        Err(poisoned) => *poisoned.into_inner() = Some(error),
    }
}

/// 服务端上行管道读端（issue #42）：pipe 字节耗尽后，若写端记录了请求体终止
/// 错误，就以 `Err` 呈现而不是干净 EOF——截断上传不得被 dispatcher 当成客户端
/// 半关闭（对齐 Go stream-one 直接把 `request.Body` 当 Reader 的错误语义）。
struct FailureAwareReader {
    inner: tokio::io::DuplexStream,
    failure: Arc<std::sync::Mutex<Option<io::Error>>>,
    /// stream-one 上传泵取消信号（GH #47 残余①）：dispatcher 释放读端 = 上行已无人
    /// 消费，析构时置 `true` 让泵退出并释放请求体接收半。
    cancel: Option<tokio::sync::watch::Sender<bool>>,
}

impl Drop for FailureAwareReader {
    fn drop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send_replace(true);
        }
    }
}

impl FailureAwareReader {
    fn take_failure(&self) -> Option<io::Error> {
        match self.failure.lock() {
            Ok(mut slot) => slot.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        }
    }
}

impl AsyncRead for FailureAwareReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) if buf.filled().len() == before => match this.take_failure() {
                Some(error) => Poll::Ready(Err(error)),
                None => Poll::Ready(Ok(())),
            },
            other => other,
        }
    }
}

/// GET 会话删除 guard：响应 body 终结（流结束 / hyper drop body，即客户端断开）
/// 时删除会话。对齐 Go hub.go:352-353 `defer h.sessions.Delete(sessionId)`——
/// 半开断连不再等 forward task 级联（最坏滞留至 dispatcher bridge 300s idle）。
/// `SessionMap` 是 tokio Mutex，Drop 内 spawn 异步删除。
///
/// GH #44：只清 `session` 这个实例——同 id 的新世代（重连）不得被旧 guard 删掉。
struct SessionDropGuard {
    sessions: Arc<SessionMap>,
    sid: String,
    session: Arc<HttpSession>,
    /// GET 断开时的连接终结信号（ServerConn 上行读注入 EOF）。
    close_signal: Option<ServerConnCloseSignal>,
}

impl Drop for SessionDropGuard {
    fn drop(&mut self) {
        if let Some(sig) = self.close_signal.take() {
            sig.close();
        }
        let sessions = Arc::clone(&self.sessions);
        let sid = std::mem::take(&mut self.sid);
        let session = Arc::clone(&self.session);
        #[allow(
            clippy::disallowed_methods,
            reason = "②豁免（bd kwevg · §3.5.6）：SessionMap 是 tokio Mutex 故 Drop 内只能 spawn 异步删除会话；任务为一次性删除消息（删完自终），Drop 无 await 面可挂托管口，不迁托管口"
        )]
        tokio::spawn(async move {
            sessions.remove_if_current(&sid, &session).await;
        });
    }
}

/// 持有请求级收尾 guard 的下行 body 流包装：body 流被 drop 时 guard 随之 drop——
/// stream-down 触发会话删除（[`SessionDropGuard`]）；stream-one 在响应**被取消**时
/// 中止上传泵。
struct GuardedStream<S> {
    inner: S,
    _guard: Option<SessionDropGuard>,
    /// 待触发的 stream-one 上传泵中止句柄（GH #47）：响应读到自然 EOF 时解除——那是
    /// 方向性半关闭（dispatcher 收尾下行），上行照常走；在此之前被 drop 则是响应被
    /// 取消（客户端 RST_STREAM / STOP_SENDING、发送失败、连接关闭）。
    pump_abort: Option<tokio::task::AbortHandle>,
    /// 同一取消信号的响应侧发送端：与 `pump_abort` 同刻解除/置位。
    pump_cancel: Option<tokio::sync::watch::Sender<bool>>,
}

impl<S: Stream + Unpin> Stream for GuardedStream<S> {
    type Item = S::Item;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_next(cx) {
            Poll::Ready(None) => {
                this.pump_abort = None;
                this.pump_cancel = None;
                Poll::Ready(None)
            },
            other => other,
        }
    }
}

impl<S> Drop for GuardedStream<S> {
    fn drop(&mut self) {
        // 中止上传泵：请求体接收半随之释放、`upload_tx` 关闭 ⇒ dispatcher 读端立即
        // EOF，不再滞留到请求体 EOF 或桥的半关窗。
        if let Some(cancel) = self.pump_cancel.take() {
            let _ = cancel.send_replace(true);
        }
        if let Some(abort) = self.pump_abort.take() {
            abort.abort();
        }
    }
}

/// 提取 packet-up payload（body / header / cookie / auto placement）。
async fn extract_packet_payload<B>(
    req: Request<B>,
    ctx: &HandlerContext,
    max_body: usize,
) -> Result<Bytes, StatusCode>
where
    B: hyper::body::Body<Data = Bytes> + Send + Unpin + BodyExt + 'static,
    B::Error: Send + Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let placement = ctx.config.normalized_uplink_data_placement();
    let key = &ctx.config.uplink_data_key;
    let (parts, body) = req.into_parts();
    let headers = &parts.headers;

    // header/cookie 前缀极短且通常为空：只有非空时才与 body 拼接（常态零拼接）。
    let mut head: Vec<u8> = Vec::new();

    if placement == PLACEMENT_AUTO || placement == PLACEMENT_HEADER {
        head.extend_from_slice(&extract_header_payload(headers, key));
    }
    if placement == PLACEMENT_AUTO || placement == PLACEMENT_COOKIE {
        head.extend_from_slice(&extract_cookie_payload(headers, key));
    }
    if placement == PLACEMENT_AUTO || placement == PLACEMENT_BODY {
        // Go hub.go:288-300：先按 ContentLength 预检，再按上限读（`io.LimitReader`
        // max+1）。旧实现直接 `body.collect()` 再判长——2 GB body 会整读进内存
        // （实测 RSS 2.6 GB），零凭据即可打挂。超限一律 413，绝不先收后判。
        if content_length(headers).is_some_and(|len| len > max_body as u64) {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let body = read_body_limited(body, max_body).await?;
        if head.is_empty() {
            // 常态（placement=body，header/cookie 无载荷）：hyper 的 `Bytes` 所有权
            // 直入 `Packet`，与 stream-up 路径同形（零拷贝，bd lrobv）。
            return Ok(body);
        }
        let mut buf = BytesMut::with_capacity(head.len() + body.len());
        buf.extend_from_slice(&head);
        buf.extend_from_slice(&body);
        return Ok(buf.freeze());
    }

    Ok(Bytes::from(head))
}

/// `Content-Length`（缺失/非法 → `None`；此时一律走限读路径）。
fn content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse().ok())
}

/// 按上限读 body：每次读之前判「本次读会不会越界」，越界即 413。
///
/// 对齐 Go `io.LimitReader(body, max+1)` + 事后 `len(payload) > max` 判长的
/// 结果语义，但峰值驻留 = `max` 字节（不是 `max+1`，更不是对端声明的大小）。
///
/// 单帧（h1 `Content-Length` 整段 / h2 单 DATA 帧）直接交出 hyper 的 `Bytes`
/// 所有权（零拷贝）；多帧只在拼接时拷一次（`BytesMut` 一次分配）。旧实现
/// 「先 extend 进 Vec 再 extend 进 payload」= 每字节两趟拷贝 + Vec 增长重分配
/// （bd lrobv）。
async fn read_body_limited<B>(mut body: B, max: usize) -> Result<Bytes, StatusCode>
where
    B: hyper::body::Body<Data = Bytes> + Send + Unpin + BodyExt,
{
    let mut frames: Vec<Bytes> = Vec::new();
    let mut total = 0usize;
    loop {
        let frame = match body.frame().await {
            None => break,
            Some(Ok(f)) => f,
            // 读腿出错（对端中断/协议错）→ 400，与 Go readErr → BadRequest 一致。
            Some(Err(_)) => return Err(StatusCode::BAD_REQUEST),
        };
        // trailers 不承载 body 数据（`data_ref()` 为 None），跳过。
        let Ok(data) = frame.into_data() else { continue };
        if data.len() > max - total {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        total += data.len();
        frames.push(data);
    }
    match frames.len() {
        0 => Ok(Bytes::new()),
        1 => Ok(frames.swap_remove(0)),
        _ => {
            let mut buf = BytesMut::with_capacity(total);
            for f in &frames {
                buf.extend_from_slice(f);
            }
            Ok(buf.freeze())
        },
    }
}

/// 从 `{key}-{i}` header 序列提取并 base64 解码。
fn extract_header_payload(headers: &HeaderMap, key: &str) -> Vec<u8> {
    let mut chunks = Vec::new();
    for i in 0.. {
        let name = format!("{key}-{i}");
        if let Some(val) = headers.get(name.as_str()) {
            if let Ok(s) = val.to_str() {
                chunks.push(s.to_string());
            }
        } else {
            break;
        }
    }
    let encoded = chunks.concat();
    if encoded.is_empty() { Vec::new() } else { base64url_decode(&encoded).unwrap_or_default() }
}

/// 从 `{key}_{i}` cookie 序列提取并 base64 解码。
fn extract_cookie_payload(headers: &HeaderMap, key: &str) -> Vec<u8> {
    let mut chunks = Vec::new();
    for i in 0.. {
        let name = format!("{key}_{i}");
        let val = cookie_get(headers, &name);
        if val.is_empty() {
            break;
        }
        chunks.push(val);
    }
    let encoded = chunks.concat();
    if encoded.is_empty() { Vec::new() } else { base64url_decode(&encoded).unwrap_or_default() }
}

/// obfs 模式 padding 提取。对应 Go `Config.ExtractXPaddingFromRequest` obfs
/// 路径（xpadding.go:271-304）：cookie(key) → header（placement=header 取整值，
/// 否则按 queryInHeader 语义解析 header 值里的 query 参数）→ URL query(key)。
/// 键名/header 名缺省与客户端构造侧（`build_xpadding_config`）对称。
fn extract_obfs_padding(headers: &HeaderMap, uri: &http::Uri, cfg: &Config) -> String {
    let key = if cfg.x_padding_key.is_empty() { "x_padding" } else { cfg.x_padding_key.as_str() };
    let header =
        if cfg.x_padding_header.is_empty() { "X-Padding" } else { cfg.x_padding_header.as_str() };

    // 1. cookie(key)
    let cookie_val = cookie_get(headers, key);
    if !cookie_val.is_empty() {
        return cookie_val;
    }

    // 2. header / queryInHeader
    if let Some(val) = headers.get(header).and_then(|v| v.to_str().ok()) {
        if !val.is_empty() {
            if cfg.x_padding_placement == PLACEMENT_HEADER {
                return val.to_string();
            }
            // queryInHeader：header 值是 URL，padding 在其 query 参数里。
            let from_url = extract_query_value(val, key);
            if !from_url.is_empty() {
                return from_url;
            }
        }
    }

    // 3. URL query(key)
    if let Some(q) = uri.query() {
        let query_val = extract_query_value(q, key);
        if !query_val.is_empty() {
            return query_val;
        }
    }
    String::new()
}

/// 从 URL 或纯 query string 中提取指定 key 的 value。
/// 兼容两种输入：完整 URL（取 `?` 后段）与裸 query（无 `?` 时整串即 query）。
fn extract_query_value(url: &str, key: &str) -> String {
    let query = url.split_once('?').map(|(_, q)| q).unwrap_or(url);
    for pair in query.split('&') {
        if let Some(eq) = pair.find('=') {
            if &pair[..eq] == key {
                return pair[eq + 1..].to_string();
            }
        }
    }
    String::new()
}

/// 从 Cookie header 中按 name 提取 value。
fn cookie_get(headers: &HeaderMap, name: &str) -> String {
    for value in headers.get_all("cookie").iter() {
        if let Ok(s) = value.to_str() {
            for pair in s.split(';') {
                let pair = pair.trim();
                if let Some(eq) = pair.find('=') {
                    if &pair[..eq] == name {
                        return pair[eq + 1..].to_string();
                    }
                }
            }
        }
    }
    String::new()
}

/// URL-safe base64 解码（无 padding）。对应 Go `base64.RawURLEncoding.DecodeString`。
fn base64url_decode(s: &str) -> Result<Vec<u8>, ()> {
    fn char_val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let vals = [
            char_val(bytes[i]),
            char_val(bytes[i + 1]),
            char_val(bytes[i + 2]),
            char_val(bytes[i + 3]),
        ];
        if vals.iter().any(Option::is_none) {
            return Err(());
        }
        let v: [u8; 4] = [
            vals[0].expect("is_none checked above"),
            vals[1].expect("is_none checked above"),
            vals[2].expect("is_none checked above"),
            vals[3].expect("is_none checked above"),
        ];
        out.push((v[0] << 2) | (v[1] >> 4));
        out.push((v[1] << 4) | (v[2] >> 2));
        out.push((v[2] << 6) | v[3]);
        i += 4;
    }
    let rem = bytes.len() - i;
    if rem >= 2 {
        let v0 = char_val(bytes[i]).ok_or(())?;
        let v1 = char_val(bytes[i + 1]).ok_or(())?;
        out.push((v0 << 2) | (v1 >> 4));
        if rem == 3 {
            let v2 = char_val(bytes[i + 2]).ok_or(())?;
            out.push((v1 << 4) | (v2 >> 2));
        }
    } else if rem == 1 {
        return Err(());
    }
    Ok(out)
}

/// Go hub.go 的三处 mode 闸（bd hjn8x）：
/// `Mode != "" && Mode != "auto" && Mode != <该形态>` ⇒ 400。
///
/// 配置钉死某形态后，其它形态的请求必须 400——这是 GOAWAY 之外的**指纹面**：
/// 同配置下 Go 回 400、Rust 回 200 会被主动探测区分。此前 Rust hub 完全不消费
/// `mode` 配置（零命中），三闸全缺。
fn mode_allows(configured: &str, allowed: &[&str]) -> bool {
    configured.is_empty() || configured == "auto" || allowed.contains(&configured)
}

/// 请求头字节数（Go `MaxHeaderBytes` 口径：请求行 + 各 header 的 `name: value\r\n`）。
fn request_head_bytes<B>(req: &Request<B>) -> usize {
    // "HTTP/1.0" 与 "HTTP/1.1" 同为 8 字节。
    let request_line = req.method().as_str().len()
        + 1
        + req.uri().path_and_query().map_or(0, |pq| pq.as_str().len())
        + 1
        + 8
        + 2;
    req.headers()
        .iter()
        .fold(request_line, |acc, (name, value)| acc + name.as_str().len() + 2 + value.len() + 2)
}

/// 构造空 body 状态响应。
fn status_response(status: StatusCode) -> Response<BoxBody<Bytes, io::Error>> {
    Response::builder().status(status).body(empty_body()).expect("fixed status + empty body")
}

/// 建会话被拒 → fail-visible 响应（票 3zbwx）。
///
/// Go 无会话上限（`sync.Map` 无限增长），故状态码取 429 而非复用 Go 某分支；
/// 关键是「明确回错误 + 日志可见」，绝不静默丢包或假装成功。
fn session_error_response(err: SessionUpsertError) -> Response<BoxBody<Bytes, io::Error>> {
    match err {
        SessionUpsertError::TooManySessions => {
            crate::hot_log!(
                tracing::Level::WARN,
                "session table full (max reached), rejecting new session"
            );
            status_response(StatusCode::TOO_MANY_REQUESTS)
        },
        // GH #30：停机中建会话（reap 任务无法武装，插入已回滚）——503 让客户端
        // 视为可重试的服务端不可用，而非把它当协议错误。
        SessionUpsertError::ShuttingDown => {
            crate::hot_log!(
                tracing::Level::DEBUG,
                "component scope closed at shutdown, rejecting new session"
            );
            status_response(StatusCode::SERVICE_UNAVAILABLE)
        },
    }
}

fn empty_body() -> BoxBody<Bytes, io::Error> {
    Full::new(Bytes::new()).map_err(|e: std::convert::Infallible| match e {}).boxed()
}

/// stream-up 响应体包装（issue #49）：填充流照常出帧；pump push 失败时立即
/// 注入 `ConnectionAborted` 错误终结 body——客户端看到上传失败而非干净 200。
/// 失败标志粘滞（`failed` 置位后恒注错，幂等）。
///
/// 边界：填充流为空流（无 Referer / obfs 条件不满足）时 body 在 push 失败前
/// 即已 EOF——该形态响应已完结，无从注错；失败经 pump 的 WARN 日志上浮。
struct PushFailGuardedStream<S> {
    inner: S,
    failed: bool,
    /// pump push 失败的单发信号（capacity 1；sender 在 pump 结束后 drop →
    /// `poll_recv` 恒 `Ready(None)`/`Pending`，不再可能失败）。
    fail_rx: tokio::sync::mpsc::Receiver<()>,
}

impl<S> Stream for PushFailGuardedStream<S>
where
    S: Stream<Item = io::Result<Frame<Bytes>>> + Unpin,
{
    type Item = io::Result<Frame<Bytes>>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        // 1. 粘滞失败快路径（幂等注错）
        if this.failed {
            return Poll::Ready(Some(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "split stream-up upload queue closed mid-stream",
            ))));
        }
        // 2. 填充帧优先（失败前一帧填充可接受——下一 poll 必注错）
        if let Poll::Ready(item) = Pin::new(&mut this.inner).poll_next(cx) {
            return Poll::Ready(item);
        }
        // 3. 等失败信号（注册 waker）
        match this.fail_rx.poll_recv(cx) {
            Poll::Ready(Some(())) => {
                this.failed = true;
                Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "split stream-up upload queue closed mid-stream",
                ))))
            },
            // sender 已 drop（pump 无失败收尾）或信号未到：填充流已 Pending ⇒ Pending
            _ => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_decode_basic() {
        // "hello" → base64url = "aGVsbG8"
        assert_eq!(base64url_decode("aGVsbG8").unwrap(), b"hello");
        // "world!" → "d29ybGQh"
        assert_eq!(base64url_decode("d29ybGQh").unwrap(), b"world!");
    }

    #[test]
    fn base64url_decode_empty() {
        assert_eq!(base64url_decode("").unwrap(), Vec::<u8>::new());
    }

    fn obfs_cfg(placement: &str, key: &str, header: &str) -> Config {
        Config {
            x_padding_obfs_mode: true,
            x_padding_placement: placement.into(),
            x_padding_key: key.into(),
            x_padding_header: header.into(),
            ..Config::default()
        }
    }

    #[test]
    fn extract_obfs_padding_from_cookie() {
        let cfg = obfs_cfg("cookie", "XPad", "Referer");
        let mut headers = HeaderMap::new();
        headers.insert("cookie", "sid=1; XPad=COOKIE_VAL".parse().unwrap());
        let uri = "http://h/path".parse().unwrap();
        assert_eq!(extract_obfs_padding(&headers, &uri, &cfg), "COOKIE_VAL");
    }

    #[test]
    fn extract_obfs_padding_from_header_whole_value() {
        let cfg = obfs_cfg("header", "x_padding", "X-Padding");
        let mut headers = HeaderMap::new();
        headers.insert("X-Padding", "XXXXX".parse().unwrap());
        let uri = "http://h/path".parse().unwrap();
        assert_eq!(extract_obfs_padding(&headers, &uri, &cfg), "XXXXX");
    }

    #[test]
    fn extract_obfs_padding_query_in_header() {
        // 默认 placement（空 = 非 header 分支）+ 默认 header：Go 缺省 X-Padding
        // （infra/conf/transport_method.go:352-354；bd h49yy 前此处错钉 Referer）。
        // header 值是 URL，padding 在其 query 参数（queryInHeader 语义）。
        let cfg = obfs_cfg("", "", "");
        let mut headers = HeaderMap::new();
        headers.insert("X-Padding", "https://ref.example/page?x_padding=QQ".parse().unwrap());
        let uri = "http://h/path".parse().unwrap();
        assert_eq!(extract_obfs_padding(&headers, &uri, &cfg), "QQ");
    }

    #[test]
    fn extract_obfs_padding_default_ignores_referer_header() {
        // bd h49yy 回归：obfs 模式缺省 header 是 X-Padding，不是 Referer——
        // 从 Referer 取会在 Rust↔Go 间取到不同 header（Go 的
        // ExtractXPaddingFromRequest obfs 路径读 c.XPaddingHeader → X-Padding）。
        let cfg = obfs_cfg("", "", "");
        let mut headers = HeaderMap::new();
        headers.insert("Referer", "https://ref.example/page?x_padding=QQ".parse().unwrap());
        let uri = "http://h/path".parse().unwrap();
        assert_eq!(extract_obfs_padding(&headers, &uri, &cfg), "");
    }

    #[test]
    fn extract_obfs_padding_from_uri_query() {
        let cfg = obfs_cfg("", "", "");
        let headers = HeaderMap::new();
        let uri = "http://h/path?x_padding=QQQ&other=1".parse().unwrap();
        assert_eq!(extract_obfs_padding(&headers, &uri, &cfg), "QQQ");
    }

    #[test]
    fn extract_obfs_padding_missing_returns_empty() {
        let cfg = obfs_cfg("", "", "");
        let headers = HeaderMap::new();
        let uri = "http://h/path".parse().unwrap();
        assert_eq!(extract_obfs_padding(&headers, &uri, &cfg), "");
    }

    #[test]
    fn extract_query_value_accepts_bare_query() {
        assert_eq!(extract_query_value("a=1&x_padding=X&b=2", "x_padding"), "X");
        assert_eq!(extract_query_value("https://h/p?x_padding=Y", "x_padding"), "Y");
    }

    #[test]
    fn obfs_padding_length_rejects_out_of_range() {
        // 服务端 obfs 校验语义：padding 值经 is_padding_valid 长度门。
        let cfg = obfs_cfg("", "", "");
        let range = cfg.get_normalized_x_padding_bytes();
        assert!(is_padding_valid(&"X".repeat(200), range.from, range.to, &cfg.x_padding_method));
        assert!(!is_padding_valid(
            &"X".repeat(10_000),
            range.from,
            range.to,
            &cfg.x_padding_method
        ));
        // 空 padding（无值）→ false → 400（Go hub.go:141-148 无条件校验）。
        assert!(!is_padding_valid("", range.from, range.to, &cfg.x_padding_method));
    }

    #[test]
    fn base64url_decode_url_safe_chars() {
        // "-" and "_" are valid URL-safe chars
        let _data = [0xffu8, 0xff, 0xff];
        let _encoded = "__-w"; // base64url of [0xff, 0xff, 0xff]
        // Let me compute: 0xff = 255
        // 111111 111111 111111 → but 3 bytes = 4 base64 chars
        // Actually 3 bytes → 4 chars. 0xff_0xff_0xff
        // Byte: 11111111 11111111 11111111
        // Groups: 111111 111111 111111 111111 = 63 63 63 63
        // base64url: 63 = '_', so "____"
        assert_eq!(base64url_decode("____").unwrap(), vec![0xffu8, 0xff, 0xff]);
    }

    #[test]
    fn base64url_decode_invalid_char_returns_err() {
        assert!(base64url_decode("abc!def").is_err());
    }

    #[test]
    fn base64url_decode_single_remaining_char_is_error() {
        // 1 remaining char is invalid base64
        assert!(base64url_decode("a").is_err());
    }

    #[test]
    fn extract_query_value_finds_key() {
        assert_eq!(
            extract_query_value("https://example.com/ws?x_padding=XXXX", "x_padding"),
            "XXXX"
        );
        assert_eq!(extract_query_value("https://example.com/ws?a=1&b=2", "b"), "2");
    }

    #[test]
    fn extract_query_value_missing_returns_empty() {
        assert_eq!(extract_query_value("https://example.com/ws", "x_padding"), "");
        assert_eq!(extract_query_value("https://example.com/ws?other=1", "x_padding"), "");
    }

    #[test]
    fn cookie_get_finds_value() {
        let mut headers = HeaderMap::new();
        headers.insert("cookie", "foo=bar; token=abc; baz=qux".parse().unwrap());
        assert_eq!(cookie_get(&headers, "token"), "abc");
        assert_eq!(cookie_get(&headers, "foo"), "bar");
        assert_eq!(cookie_get(&headers, "missing"), "");
    }

    #[test]
    fn extract_header_payload_concatenates_chunks() {
        let mut headers = HeaderMap::new();
        // "hello" → base64url = "aGVsbG8"
        // Split into 2 chunks: "aGVs" and "bG8"
        headers.insert("payload-0", "aGVs".parse().unwrap());
        headers.insert("payload-1", "bG8".parse().unwrap());
        let result = extract_header_payload(&headers, "payload");
        assert_eq!(result, b"hello");
    }

    #[test]
    fn extract_header_payload_empty_key_returns_empty() {
        let headers = HeaderMap::new();
        assert_eq!(extract_header_payload(&headers, "nonexistent"), Vec::<u8>::new());
    }

    #[test]
    fn apply_cors_headers_merges_into_response() {
        let resp = status_response(StatusCode::OK);
        let cors = vec![
            ("Access-Control-Allow-Origin".to_string(), "*".to_string()),
            ("Access-Control-Allow-Methods".to_string(), "POST".to_string()),
        ];
        let merged = apply_cors_headers(resp, &cors);
        assert_eq!(merged.status(), StatusCode::OK);
        assert_eq!(merged.headers().get("Access-Control-Allow-Origin").unwrap(), "*");
        assert_eq!(merged.headers().get("Access-Control-Allow-Methods").unwrap(), "POST");
    }

    #[test]
    fn apply_cors_headers_skips_invalid_header_name() {
        let resp = status_response(StatusCode::OK);
        let cors = vec![("invalid header with space".to_string(), "v".to_string())];
        let merged = apply_cors_headers(resp, &cors);
        // 无效 header name 被跳过，不影响响应
        assert_eq!(merged.status(), StatusCode::OK);
    }

    struct NoopConnHandler;
    impl HubConnHandler for NoopConnHandler {
        fn add_conn(&self, _conn: ServerConn) {}
    }

    /// 测试用 hub 账本 owner：`SessionMap` 只持弱引用句柄（B2 破环），owner 必须与
    /// `HandlerContext` 同寿命乃至更长 ⇒ 本测试模块一份进程级单例（无测试对其
    /// 关闸/排空，故共享无干扰）。
    fn test_owner() -> &'static xray_frame::scope::ComponentScope {
        static OWNER: std::sync::LazyLock<xray_frame::scope::ComponentScope> =
            std::sync::LazyLock::new(|| {
                xray_frame::scope::ComponentScope::new("splithttp-hub-test")
            });
        &OWNER
    }

    fn make_ctx(host: &str) -> HandlerContext {
        HandlerContext {
            config: Arc::new(Config::default()),
            h2_params: None,
            host: host.into(),
            // 生产恒为 `Config::normalized_path()`（首尾都带 `/`，缺省 "/"）。
            // 空串会让 path placement 的首个 split 段变成空串（Go 同样如此），
            // 使 session/seq 错位——测试必须与生产同口径（bd imhvg）。
            base_path: "/".into(),
            local_addr: "127.0.0.1:1".parse().unwrap(),
            sessions: Arc::new(SessionMap::new(test_owner())),
            conn_handler: Arc::new(NoopConnHandler),
            max_buffered_posts: 16,
            sc_max_each_post_bytes: 1024 * 1024,
        }
    }

    fn make_ctx_with_config(config: Config) -> HandlerContext {
        HandlerContext { config: Arc::new(config), ..make_ctx("") }
    }

    fn plain_request(
        method: Method,
        uri: &str,
        host: &str,
        referer: Option<String>,
    ) -> Request<Full<Bytes>> {
        let mut b = Request::builder().method(method).uri(uri).header("Host", host);
        if let Some(r) = referer {
            b = b.header("Referer", r);
        }
        b.body(Full::new(Bytes::new())).unwrap()
    }

    // ===== H2：Host 校验（Go IsValidHTTPHost 精确匹配语义）=====

    /// H2 回归：双向 contains 子串匹配下 `notevil.example.com` 绕过
    /// `evil.example.com` 拦截；精确匹配后必须 404。旧实现此测试失败。
    #[tokio::test]
    async fn h2_substring_host_bypass_blocked() {
        let ctx = make_ctx("evil.example.com");
        let req = plain_request(Method::OPTIONS, "/x", "notevil.example.com", None);
        let resp = dispatch_request(req, "127.0.0.1:2".parse().unwrap(), &ctx).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "substring host must NOT pass");
    }

    /// H2 回归：带端口/大小写 Host 过闸（Go lowercase + SplitHostPort 剥端口）。
    /// 旧实现 `c.host == req_host` 对 `Example.com:8443` 误 404。
    #[tokio::test]
    async fn h2_host_with_port_and_case_passes() {
        let ctx = make_ctx("example.com");
        let req = plain_request(Method::OPTIONS, "/x", "Example.com:8443", None);
        let resp = dispatch_request(req, "127.0.0.1:2".parse().unwrap(), &ctx).await;
        assert_ne!(resp.status(), StatusCode::NOT_FOUND, "port/case variants must pass host gate");
    }

    /// r2lq 回归：h2 请求没有 Host header，host 在 :authority 伪头（hyper
    /// 挂到 URI authority）。旧实现只读 `headers().get("host")` 恒空串 →
    /// 一切 h2 请求 404（interop #25/#26 实锤）。
    #[tokio::test]
    async fn h2_authority_pseudo_header_passes_host_gate() {
        let ctx = make_ctx("localhost");
        let req = Request::builder()
            .method(Method::OPTIONS)
            .uri("http://localhost/xhttp/session-1")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert!(req.headers().get("host").is_none(), "h2 request must carry no Host header");
        let resp = dispatch_request(req, "127.0.0.1:2".parse().unwrap(), &ctx).await;
        // :authority 过关即可（不带 Access-Control-Request-Method 的 OPTIONS 已按上行
        // 请求分发，A-4 后不再是无条件 200——此处只断言 host 门通过）。
        assert_ne!(resp.status(), StatusCode::NOT_FOUND, ":authority must feed the host gate");
    }

    /// r2lq 对照：:authority 不在白名单 → 仍 404（伪头不能绕过 host 门）。
    #[tokio::test]
    async fn h2_authority_mismatch_rejected() {
        let ctx = make_ctx("evil.example.com");
        let req = Request::builder()
            .method(Method::OPTIONS)
            .uri("http://notevil.example.com/xhttp/session-1")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = dispatch_request(req, "127.0.0.1:2".parse().unwrap(), &ctx).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    // ===== H3：X-Padding 三重偏离 =====

    /// H3a 回归：通过 host/path 校验的响应必带 X-Padding（Go hub.go:110-131 每
    /// 响应注入；旧实现响应永无 padding——JA4H 级指纹）。OPTIONS preflight 200 也带。
    #[tokio::test]
    async fn h3a_response_carries_x_padding_header() {
        let ctx = make_ctx("");
        let req = Request::builder()
            .method(Method::OPTIONS)
            .uri("/x")
            .header("Host", "h")
            .header("Access-Control-Request-Method", "POST")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = dispatch_request(req, "127.0.0.1:2".parse().unwrap(), &ctx).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let pad = resp.headers().get("X-Padding").expect("X-Padding must be present");
        let n = pad.to_str().unwrap().len();
        let range = ctx.config.get_normalized_x_padding_bytes();
        assert!(
            n >= range.from as usize && n <= range.to as usize,
            "padding len {n} must be within [{}, {}]",
            range.from,
            range.to
        );
    }

    /// bd h49yy：obfs 模式缺省 header 同样是 X-Padding（Go
    /// `infra/conf/transport_method.go:352-354`）——此前响应侧缺省写 Referer，
    /// 与 Go 服务端出的 padding 互不通。
    #[tokio::test]
    async fn h3a_obfs_response_uses_default_x_padding_header() {
        let ctx = make_ctx_with_config(Config { x_padding_obfs_mode: true, ..Config::default() });
        let req = Request::builder()
            .method(Method::OPTIONS)
            .uri("/x")
            .header("Host", "h")
            .header("Access-Control-Request-Method", "POST")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = dispatch_request(req, "127.0.0.1:2".parse().unwrap(), &ctx).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let pad = resp.headers().get("X-Padding").expect("obfs default header must be X-Padding");
        assert!(pad.to_str().unwrap().starts_with("?x_padding="), "got {pad:?}");
        assert!(resp.headers().get("Referer").is_none(), "default must not be Referer");
    }

    /// A-4（Go hub.go:129-135）：不带 `Access-Control-Request-Method` 的 OPTIONS 是
    /// `uplinkHTTPMethod: "OPTIONS"` 的上行请求，必须进正常分发（uplink handler 建会话）；
    /// 旧实现一律提前 200，把它吞成空响应 → 会话永远不出现。
    #[tokio::test]
    async fn options_without_acrm_dispatches_to_uplink_handler() {
        let ctx = make_ctx("");
        // 非 obfs 默认配置：Referer 带合法 padding 才过 padding 门。
        let referer = format!("https://ref.example/page?x_padding={}", "X".repeat(200));
        let req = plain_request(Method::OPTIONS, "/sess-a4", "h", Some(referer));
        let resp = dispatch_request(req, "127.0.0.1:2".parse().unwrap(), &ctx).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            ctx.sessions.get("sess-a4").await.is_some(),
            "non-preflight OPTIONS must be dispatched as an uplink request (session upserted)"
        );
    }

    /// 对照：带 `Access-Control-Request-Method` 的 OPTIONS 仍是 CORS preflight——
    /// 200 直接返回，不进分发（不建设话，也不需要 padding）。
    #[tokio::test]
    async fn options_with_acrm_stays_preflight() {
        let ctx = make_ctx("");
        let req = Request::builder()
            .method(Method::OPTIONS)
            .uri("/sess-a4")
            .header("Host", "h")
            .header("Access-Control-Request-Method", "POST")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = dispatch_request(req, "127.0.0.1:2".parse().unwrap(), &ctx).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            ctx.sessions.get("sess-a4").await.is_none(),
            "CORS preflight must not reach the uplink handler"
        );
    }

    /// H3b 回归：非 obfs 无 Referer 且 URL 无 x_padding → 400（Go
    /// IsPaddingValid 空值即 false；旧实现放行裸请求直达业务层）。
    #[tokio::test]
    async fn h3b_missing_padding_rejected() {
        let ctx = make_ctx("");
        // A-4 后非 preflight 的 OPTIONS 也走 padding 门；用 GET 验证同一门。
        let req = Request::builder()
            .method(Method::GET)
            .uri("/x")
            .header("Host", "h")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = dispatch_request(req, "127.0.0.1:2".parse().unwrap(), &ctx).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "missing padding must be 400");
    }

    /// H3b 对照：Referer 携带合法长度 padding → 通过 padding 门（进到分发层，
    /// 非 400）。
    #[tokio::test]
    async fn h3b_valid_referer_padding_passes() {
        let ctx = make_ctx("");
        let referer = format!("https://ref.example/page?x_padding={}", "X".repeat(200));
        let req = plain_request(Method::GET, "/x", "h", Some(referer));
        let resp = dispatch_request(req, "127.0.0.1:2".parse().unwrap(), &ctx).await;
        assert_ne!(resp.status(), StatusCode::BAD_REQUEST, "valid padding must pass gate");
    }

    /// H3b 边界：Referer 存在但无 x_padding 参数 → 空值 → 400（Go 无豁免）。
    #[tokio::test]
    async fn h3b_referer_without_padding_rejected() {
        let ctx = make_ctx("");
        let req = plain_request(Method::GET, "/x", "h", Some("https://ref.example/page".into()));
        let resp = dispatch_request(req, "127.0.0.1:2".parse().unwrap(), &ctx).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    /// 票 ikzy：GET 响应 body drop（客户端断开 / 流结束）即删会话，
    /// 对齐 Go hub.go:352-353 defer——不等 forward task 级联。
    #[tokio::test]
    async fn get_body_drop_removes_session_immediately() {
        let ctx = HandlerContext {
            config: Arc::new(Config::default()),
            h2_params: None,
            host: String::new(),
            base_path: String::new(),
            local_addr: "127.0.0.1:1".parse().unwrap(),
            sessions: Arc::new(SessionMap::new(test_owner())),
            conn_handler: Arc::new(NoopConnHandler),
            max_buffered_posts: 16,
            sc_max_each_post_bytes: 1024 * 1024,
        };

        let req = Request::builder().method(Method::GET).body(Full::new(Bytes::new())).unwrap();
        let resp = handle_stream_down(req, "127.0.0.1:2".parse().unwrap(), "sess-ikzy", &ctx).await;
        assert!(ctx.sessions.get("sess-ikzy").await.is_some(), "GET must register session");

        // 模拟 hyper 终结 GET：drop 响应（body → GuardedStream → guard）
        drop(resp);
        for _ in 0..100 {
            if ctx.sessions.get("sess-ikzy").await.is_none() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            ctx.sessions.get("sess-ikzy").await.is_none(),
            "GET body drop must remove session immediately (Go hub.go:352-353 defer)"
        );
    }

    /// GH #45：同世代的并发 GET 必须只允许一个消费者；第二个 GET 回 409，
    /// 且不得摘除/关闭持有者的会话（UploadQueue 是单消费者队列，共享即瓜分字节流）。
    #[tokio::test]
    async fn duplicate_get_for_same_session_rejected() {
        let ctx = make_ctx("");
        let req = Request::builder().method(Method::GET).body(Full::new(Bytes::new())).unwrap();
        let first =
            handle_stream_down(req, "127.0.0.1:2".parse().unwrap(), "sess-dupget", &ctx).await;
        assert_eq!(first.status(), StatusCode::OK);

        let req = Request::builder().method(Method::GET).body(Full::new(Bytes::new())).unwrap();
        let second =
            handle_stream_down(req, "127.0.0.1:2".parse().unwrap(), "sess-dupget", &ctx).await;
        assert_eq!(second.status(), StatusCode::CONFLICT, "同世代第二个 GET 必须 409");

        let session = ctx.sessions.get("sess-dupget").await.expect("owner session must remain");
        session
            .upload_queue
            .push(Packet::new(b"kept".to_vec(), 0))
            .await
            .expect("owner queue must stay open");
        drop(first);
    }

    /// GH #48：packet-up POST 在**读 body 前**绑定会话世代——body 读取期间旧世代
    /// 被同 id 新世代替换后，迟到 payload 必须回 409，绝不二次 upsert 挂到新世代。
    #[tokio::test]
    async fn packet_up_binds_generation_before_body_read() {
        let ctx = Arc::new(make_ctx(""));
        let (tx, rx) = tokio::sync::mpsc::channel::<io::Result<Frame<Bytes>>>(4);
        let req = Request::builder()
            .method(Method::POST)
            .uri("/sess-bind/0")
            .body(StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx)))
            .unwrap();
        let ctx_task = Arc::clone(&ctx);
        let task =
            tokio::spawn(async move { handle_packet_up(req, "sess-bind", "0", &ctx_task).await });

        // 等 handler 完成 admission（世代已建、正在读 body）。
        let old = loop {
            if let Some(s) = ctx.sessions.get("sess-bind").await {
                break s;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        };

        // 旧世代终结 + 同 id 新世代（重连）。
        ctx.sessions.remove_if_current("sess-bind", &old).await;
        let new = ctx.sessions.upsert("sess-bind", 16).await.expect("new generation");
        assert!(!Arc::ptr_eq(&old, &new));

        // 放行旧 POST 的 body：payload 必须被拒（旧队列已关闭）。
        tx.send(Ok(Frame::data(Bytes::from_static(b"stale")))).await.unwrap();
        drop(tx);
        let resp = task.await.expect("handler task must not panic");
        assert_eq!(resp.status(), StatusCode::CONFLICT, "旧世代 payload 必须 409");

        // 新世代队列只含随后推的哨兵包。
        new.upload_queue.push(Packet::new(b"fresh".to_vec(), 0)).await.expect("new queue open");
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_secs(2), new.upload_queue.read(&mut buf))
            .await
            .expect("sentinel must be readable")
            .expect("queue must not error");
        assert_eq!(&buf[..n], b"fresh", "迟到旧 payload 绝不得进入新世代队列");
    }

    /// GH #30：停机中建会话被拒 → 503（fail-visible），不得发布无 reap 的会话。
    #[tokio::test]
    async fn session_creation_during_shutdown_returns_503() {
        let owner = xray_frame::scope::ComponentScope::new("splithttp-shutdown-test");
        owner.close_gate();
        let mut ctx = make_ctx("");
        ctx.sessions = Arc::new(SessionMap::new(&owner));

        let req = Request::builder().method(Method::GET).body(Full::new(Bytes::new())).unwrap();
        let resp =
            handle_stream_down(req, "127.0.0.1:2".parse().unwrap(), "sess-shutdown", &ctx).await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(ctx.sessions.get("sess-shutdown").await.is_none());
    }

    /// stream-up 填充回归（Go hub.go:219-232）：条件满足（has_referer）时响应
    /// body 持续收到 X keepalive 字节——1..=1 配置下首帧即达、次帧 ~1s。
    #[tokio::test]
    async fn stream_up_sends_x_padding_keepalive() {
        use crate::config::RangeConfig;
        let config = Config {
            x_padding_bytes: Some(RangeConfig::new(1, 1)),
            sc_stream_up_server_secs: Some(RangeConfig::new(1, 1)),
            ..Default::default()
        };
        let ctx = make_ctx_with_config(config);

        let req = Request::builder().method(Method::POST).body(Full::new(Bytes::new())).unwrap();
        let resp = handle_stream_up(req, "sess-keepalive", &ctx, true, false).await;
        assert_eq!(resp.status(), StatusCode::OK);

        // 填充 task 先发后睡（1..=1）：首帧即达，次帧在 ~1s 后——两帧均须为 'X'。
        let mut body = resp.into_body();
        for i in 0..2 {
            let frame = tokio::time::timeout(std::time::Duration::from_secs(5), body.frame())
                .await
                .unwrap_or_else(|_| panic!("keepalive frame {i} must arrive within 5s"))
                .expect("body stream must not end while keepalive task alive")
                .expect("frame io ok");
            let data = frame.into_data().expect("frame must carry data");
            assert_eq!(data.as_ref(), b"X", "keepalive byte must be 'X' (1..=1 range)");
        }
    }

    /// stream-up 填充对照：条件不满足（无 Referer 无 obfs）时 body 为空流
    /// （tx 立即 drop → EOF），无任何填充帧。
    #[tokio::test]
    async fn stream_up_without_padding_conditions_stays_silent() {
        use crate::config::RangeConfig;
        let config = Config {
            x_padding_bytes: Some(RangeConfig::new(1, 1)),
            sc_stream_up_server_secs: Some(RangeConfig::new(1, 1)),
            ..Default::default()
        };
        let ctx = make_ctx_with_config(config);

        let req = Request::builder().method(Method::POST).body(Full::new(Bytes::new())).unwrap();
        let resp = handle_stream_up(req, "sess-silent", &ctx, false, false).await;
        assert_eq!(resp.status(), StatusCode::OK);

        let mut body = resp.into_body();
        let frame = tokio::time::timeout(std::time::Duration::from_secs(3), body.frame()).await;
        assert!(matches!(frame, Ok(None)), "empty stream must EOF without frames, got {frame:?}");
    }

    /// GH #46：stream-up 的 X-padding keepalive 必须**随会话结束而停止**。
    ///
    /// 修前：padding 生产者只靠「响应读端被 drop」退出，而客户端的
    /// `spawn_upload_body_drain` 会持续消费 padding ⇒ 生产者与 drain 都会活过
    /// 实际上传/连接（Go 用 `httpSC.Wait()` 把 padding 绑到会话上）。
    ///
    /// 断言：会话删除（= 逻辑连接结束）⇒ POST 响应体在有限时间内 EOF。
    #[tokio::test]
    async fn stream_up_padding_stops_when_session_ends() {
        use crate::config::RangeConfig;
        let config = Config {
            x_padding_bytes: Some(RangeConfig::new(1, 1)),
            sc_stream_up_server_secs: Some(RangeConfig::new(1, 1)),
            ..Default::default()
        };
        let ctx = make_ctx_with_config(config);

        let req = Request::builder().method(Method::POST).body(Full::new(Bytes::new())).unwrap();
        let resp = handle_stream_up(req, "sess-stop", &ctx, true, false).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let mut body = resp.into_body();

        // 首帧必须到达（keepalive 确实在跑）。
        let frame = tokio::time::timeout(std::time::Duration::from_secs(5), body.frame())
            .await
            .expect("keepalive 首帧必须在 5s 内到达")
            .expect("body stream must not end while session alive")
            .expect("frame io ok");
        assert_eq!(frame.into_data().expect("frame must carry data").as_ref(), b"X");

        // 会话结束（= 逻辑 stream-up 连接终结）⇒ padding 停止 ⇒ 响应体 EOF。
        let session = ctx.sessions.get("sess-stop").await.expect("stream-up must upsert session");
        ctx.sessions.remove_if_current("sess-stop", &session).await;
        let eof = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                match body.frame().await {
                    Some(Ok(_)) => continue,
                    Some(Err(e)) => panic!("padding 流不得报错: {e}"),
                    None => break,
                }
            }
        })
        .await;
        assert!(
            eof.is_ok(),
            "会话结束后 padding 必须停止、响应体必须 EOF（GH #46：不得活过逻辑连接）"
        );
    }

    // ===== dct2d：packet-up body 限额（收集前拒绝）=====

    /// 按需产块并记录已产出字节的 body：用来证明「服务端读了多少」。
    struct ChunkCounter {
        frames_left: usize,
        chunk: usize,
        served: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl hyper::body::Body for ChunkCounter {
        type Data = Bytes;
        type Error = io::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
            if self.frames_left == 0 {
                return Poll::Ready(None);
            }
            self.frames_left -= 1;
            self.served.fetch_add(self.chunk, std::sync::atomic::Ordering::Relaxed);
            Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![0u8; self.chunk])))))
        }
    }

    const TEST_MAX_POST: usize = 1_000_000;

    /// dct2d：`Content-Length` 超限必须在读 body 之前 413（Go hub.go:290）。
    #[tokio::test]
    async fn packet_up_oversized_content_length_rejected_before_read() {
        let ctx = make_ctx("");
        let served = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let body = ChunkCounter { frames_left: 1, chunk: 64 * 1024, served: Arc::clone(&served) };
        let req = Request::builder()
            .method(Method::POST)
            .header(http::header::CONTENT_LENGTH, "2000000000")
            .body(body)
            .unwrap();

        let res = extract_packet_payload(req, &ctx, TEST_MAX_POST).await;
        assert_eq!(res.err(), Some(StatusCode::PAYLOAD_TOO_LARGE), "超限 Content-Length 必须 413");
        assert_eq!(
            served.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "预检拒绝时不得读任何 body 字节"
        );
    }

    /// dct2d：无真 Content-Length（chunked）时按上限读——超限即停，绝不先整读。
    #[tokio::test]
    async fn packet_up_body_read_stops_at_limit() {
        let ctx = make_ctx("");
        let served = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        const CHUNK: usize = 64 * 1024;
        let body = ChunkCounter {
            frames_left: 48, // 3 MiB 可用，上限 1 MiB
            chunk: CHUNK,
            served: Arc::clone(&served),
        };
        let req = Request::builder().method(Method::POST).body(body).unwrap();

        let res = extract_packet_payload(req, &ctx, TEST_MAX_POST).await;
        assert_eq!(res.err(), Some(StatusCode::PAYLOAD_TOO_LARGE));
        let read = served.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            read <= TEST_MAX_POST + CHUNK,
            "越限即停：最多读到 limit + 一块，实际读 {read} 字节"
        );
    }

    /// dct2d 边界：正好等于上限的 body 必须收（不误伤合法最大包）。
    #[tokio::test]
    async fn packet_up_body_exactly_at_limit_accepted() {
        let ctx = make_ctx("");
        let req = Request::builder()
            .method(Method::POST)
            .body(Full::new(Bytes::from(vec![7u8; TEST_MAX_POST])))
            .unwrap();
        let payload = extract_packet_payload(req, &ctx, TEST_MAX_POST).await.expect("上限内必须收");
        assert_eq!(payload.len(), TEST_MAX_POST);
        // lrobv：单帧走 `Bytes` 所有权直传（零拷贝），字节内容必须逐字节原样。
        assert!(payload.iter().all(|b| *b == 7), "单帧 payload 字节不得改动");
    }

    /// 逐帧产出确定字节的 body（第 i 帧整帧填 `(i % 251)`）。
    struct PatternBody {
        frames_left: usize,
        chunk: usize,
        frame_idx: usize,
    }

    impl hyper::body::Body for PatternBody {
        type Data = Bytes;
        type Error = io::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
            if self.frames_left == 0 {
                return Poll::Ready(None);
            }
            self.frames_left -= 1;
            let byte = (self.frame_idx % 251) as u8;
            self.frame_idx += 1;
            Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![byte; self.chunk])))))
        }
    }

    /// lrobv：1 MiB 多帧 body 逐字节往返（拼帧路径不得丢字节/重字节/错序）。
    #[tokio::test]
    async fn packet_up_body_multi_frame_roundtrip_1mib() {
        const FRAMES: usize = 16;
        const CHUNK: usize = 64 * 1024;
        const TOTAL: usize = FRAMES * CHUNK;
        let ctx = make_ctx("");
        let req = Request::builder()
            .method(Method::POST)
            .body(PatternBody { frames_left: FRAMES, chunk: CHUNK, frame_idx: 0 })
            .unwrap();
        let payload = extract_packet_payload(req, &ctx, TOTAL).await.expect("上限内必须收");
        assert_eq!(payload.len(), TOTAL, "1 MiB 逐帧拼接后长度必须精确");
        let mut expected = Vec::with_capacity(TOTAL);
        for i in 0..FRAMES {
            expected.resize(expected.len() + CHUNK, (i % 251) as u8);
        }
        assert!(payload.as_ref() == expected.as_slice(), "1 MiB 往返必须逐字节一致");
    }

    /// dct2d：先头后体也守住总量（header payload 占满预算时 body 不再放行）。
    #[tokio::test]
    async fn packet_up_combined_payload_over_limit_rejected() {
        let ctx = make_ctx("");
        // 默认 placement=body：header/cookie 不参与，这里验证 body 一次性超过 max。
        let req = Request::builder()
            .method(Method::POST)
            .body(Full::new(Bytes::from(vec![7u8; TEST_MAX_POST + 1])))
            .unwrap();
        assert_eq!(
            extract_packet_payload(req, &ctx, TEST_MAX_POST).await.err(),
            Some(StatusCode::PAYLOAD_TOO_LARGE)
        );
    }

    // ===== 3zbwx：session id 校验 + 会话数上限 =====

    fn padded_post(uri_path: &str) -> Request<Full<Bytes>> {
        let uri = format!("{uri_path}?x_padding={}", "X".repeat(200));
        Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header("Host", "h")
            .body(Full::new(Bytes::new()))
            .unwrap()
    }

    /// 3zbwx：超长 session id（>128）必须 400，不得进表。
    #[tokio::test]
    async fn oversize_session_id_rejected_400() {
        let ctx = make_ctx("");
        let long_id = "a".repeat(crate::hub::session::MAX_SESSION_ID_LEN + 1);
        let req = padded_post(&format!("/{long_id}/0"));
        let resp = dispatch_request(req, "127.0.0.1:2".parse().unwrap(), &ctx).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "超长 session id 必须 400");
        assert!(ctx.sessions.get(&long_id).await.is_none(), "被拒 id 不得落表");
    }

    /// 3zbwx：合法 id 正常放行（自定义 sessionIDTable 字母表含符号也放行）。
    #[tokio::test]
    async fn printable_session_id_accepted() {
        let ctx = make_ctx("");
        let req = padded_post("/abc-123_X/0");
        let resp = dispatch_request(req, "127.0.0.1:2".parse().unwrap(), &ctx).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// 3zbwx：会话表满后新 id 明确 429（fail-visible），已有 id 仍可继续。
    #[tokio::test]
    async fn session_table_full_rejects_new_ids_with_429() {
        let mut ctx = make_ctx("");
        ctx.sessions = Arc::new(SessionMap::with_max_sessions(1, test_owner()));

        let resp =
            dispatch_request(padded_post("/sess-a/0"), "127.0.0.1:2".parse().unwrap(), &ctx).await;
        assert_eq!(resp.status(), StatusCode::OK);

        let resp =
            dispatch_request(padded_post("/sess-b/0"), "127.0.0.1:2".parse().unwrap(), &ctx).await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS, "第 2 个新 id 必须 429");

        let resp =
            dispatch_request(padded_post("/sess-a/1"), "127.0.0.1:2".parse().unwrap(), &ctx).await;
        assert_eq!(resp.status(), StatusCode::OK, "已有 id 不受上限影响");
    }

    /// bd hjn8x：Go hub.go 三处 mode 闸的 **3 形态 × 5 mode** 矩阵。
    ///
    /// 放行口径（Go 原文）：`Mode == "" || Mode == "auto"` 恒放行；否则只放行该形态
    /// 自身，且无 session id 的 stream-one 形态额外放行 `"stream-up"`（Go 第一闸的
    /// 白名单是 `Mode != "" && Mode != "auto" && Mode != "stream-one" && Mode != "stream-up"`）。
    #[tokio::test]
    async fn mode_gates_match_go_matrix() {
        for form in ["stream-one", "stream-up", "packet-up"] {
            for configured in ["", "auto", "stream-one", "stream-up", "packet-up"] {
                let ctx =
                    make_ctx_with_config(Config { mode: configured.into(), ..Config::default() });
                let req = match form {
                    "stream-one" => plain_request(
                        Method::GET,
                        &format!("/?x_padding={}", "X".repeat(200)),
                        "h",
                        None,
                    ),
                    "stream-up" => padded_post("/sess-a"),
                    _ => padded_post("/sess-a/0"),
                };
                let resp = dispatch_request(req, "127.0.0.1:2".parse().unwrap(), &ctx).await;
                let allowed = configured.is_empty()
                    || configured == "auto"
                    || configured == form
                    || (form == "stream-one" && configured == "stream-up");
                if allowed {
                    assert_ne!(
                        resp.status(),
                        StatusCode::BAD_REQUEST,
                        "form={form} mode={configured:?} 应放行（Go 同配置放行）"
                    );
                } else {
                    assert_eq!(
                        resp.status(),
                        StatusCode::BAD_REQUEST,
                        "form={form} mode={configured:?} 必须 400（Go hub.go mode 闸）"
                    );
                }
            }
        }
    }

    // ===== issue #49：push/close 竞态的 HTTP 面上浮 =====

    /// #49 场景 3：packet-up 命中已关闭队列（包未被保留）必须 409 Conflict——
    /// 绝不能 200 伪装成功，也不能回 500（500 是服务端内部错误语义，Go hub.go
    /// 把 push 失败映射为 409 让客户端按上传失败处理）。
    #[tokio::test]
    async fn packet_up_to_closed_queue_returns_conflict() {
        let ctx = make_ctx("");
        let session = ctx.sessions.upsert("sess-409", 16).await.unwrap();
        session.upload_queue.close().await;

        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("/sess-409/0?x_padding={}", "X".repeat(200)))
            .header("Host", "h")
            .body(Full::new(Bytes::from_static(b"payload")))
            .unwrap();
        let resp = handle_request(req, "127.0.0.1:2".parse().unwrap(), &ctx).await;
        assert_eq!(resp.status(), StatusCode::CONFLICT, "未保留的包必须 409 Conflict");
    }

    /// 对照：同形态 packet-up 打活跃会话必须仍 200（不得过度 409）。
    #[tokio::test]
    async fn packet_up_to_live_session_still_ok() {
        let ctx = make_ctx("");
        let req = padded_post("/sess-live/0");
        let resp = handle_request(req, "127.0.0.1:2".parse().unwrap(), &ctx).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// #49 场景 4：stream-up 队列中途关闭——pump push 失败必须上浮为响应体
    /// 错误（不得静默 break 后回干净 200）。顺序全由测试编排（受控 body 逐帧
    /// 投喂 + 直接 close），无 timing 交织；5s watchdog 仅防挂死。
    #[tokio::test]
    async fn stream_up_surfaces_queue_closed_via_body_error() {
        use crate::config::RangeConfig;
        let config = Config {
            x_padding_bytes: Some(RangeConfig::new(1, 1)),
            sc_stream_up_server_secs: Some(RangeConfig::new(1, 1)),
            ..Default::default()
        };
        let ctx = make_ctx_with_config(config);

        // 受控 body：测试逐帧投喂，pump 逐帧 push
        let (tx, rx) = tokio::sync::mpsc::channel::<io::Result<Frame<Bytes>>>(4);
        let req = Request::builder()
            .method(Method::POST)
            .uri("/sess-surface")
            .body(StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx)))
            .unwrap();
        let resp = handle_stream_up(req, "sess-surface", &ctx, true, false).await;
        assert_eq!(resp.status(), StatusCode::OK);

        let session =
            ctx.sessions.get("sess-surface").await.expect("stream-up must upsert session");

        // 帧 1：队列开着 → push 正常入队
        tx.send(Ok(Frame::data(Bytes::from_static(b"A")))).await.unwrap();
        // 确定性关闭队列（不经 reap/sleep）
        session.upload_queue.close().await;
        // 帧 2：队列已关 → push 必失败 → 失败信号 → 响应体注错
        let _ = tx.send(Ok(Frame::data(Bytes::from_static(b"B")))).await;
        drop(tx); // body EOF：pump 自然收尾

        // 读响应体：X 填充帧（Ok）之后必须出现 Err（队列关闭上浮），绝不干净 EOF。
        // Ok 帧上限 5：回归（不上浮）时 padding 每 ~1s 一帧，~5s 内红而非挂死。
        let mut body = resp.into_body();
        let mut ok_frames = 0;
        loop {
            let frame = tokio::time::timeout(std::time::Duration::from_secs(5), body.frame())
                .await
                .expect("body must resolve within watchdog (no hang)");
            match frame {
                Some(Ok(_)) => {
                    ok_frames += 1;
                    assert!(ok_frames <= 5, "push 失败未上浮：body 持续正常出帧（旧缺陷形态）");
                },
                Some(Err(_)) => break, // 上浮的队列关闭错误
                None => panic!("push 失败必须上浮为响应体错误，got 干净 EOF"),
            }
        }
    }

    // ===== issue #42：请求体中途失败不得伪装成干净 EOF =====

    /// 捕获交给 dispatcher 的 ServerConn（测试当 dispatcher 用）。
    struct CapturingConnHandler {
        tx: tokio::sync::mpsc::UnboundedSender<ServerConn>,
    }

    impl HubConnHandler for CapturingConnHandler {
        fn add_conn(&self, conn: ServerConn) {
            let _ = self.tx.send(conn);
        }
    }

    /// 构造把 ServerConn 交给测试的 hub ctx（stream-one / stream-down 测试专用）。
    fn make_capturing_ctx() -> (HandlerContext, tokio::sync::mpsc::UnboundedReceiver<ServerConn>) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let ctx = HandlerContext {
            config: Arc::new(Config::default()),
            h2_params: None,
            host: String::new(),
            base_path: "/".into(),
            local_addr: "127.0.0.1:1".parse().unwrap(),
            sessions: Arc::new(SessionMap::new(test_owner())),
            conn_handler: Arc::new(CapturingConnHandler { tx }),
            max_buffered_posts: 16,
            sc_max_each_post_bytes: 1024 * 1024,
        };
        (ctx, rx)
    }

    /// E1：会话交接 dispatcher 必须留下 HTTP 版本 + peer（access log 的 `from` 在
    /// vless/vmess/ss 路径为空，归因只能靠这一行）。
    #[tokio::test]
    async fn session_handoff_logs_http_version_and_peer() {
        #[derive(Clone, Default)]
        struct Capture(Arc<std::sync::Mutex<Vec<String>>>);

        impl tracing::Subscriber for Capture {
            fn enabled(&self, _meta: &tracing::Metadata<'_>) -> bool {
                true
            }

            fn new_span(&self, _attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }

            fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

            fn record_follows_from(&self, _a: &tracing::span::Id, _b: &tracing::span::Id) {}

            fn event(&self, event: &tracing::Event<'_>) {
                struct Msg(String);
                impl tracing::field::Visit for Msg {
                    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                        if field.name() == "message" {
                            self.0.push_str(value);
                        }
                    }

                    fn record_debug(
                        &mut self,
                        field: &tracing::field::Field,
                        value: &dyn std::fmt::Debug,
                    ) {
                        if field.name() == "message" {
                            self.0.push_str(&format!("{value:?}"));
                        }
                    }
                }
                let mut v = Msg(String::new());
                event.record(&mut v);
                self.0.lock().expect("capture lock").push(v.0);
            }

            fn enter(&self, _span: &tracing::span::Id) {}

            fn exit(&self, _span: &tracing::span::Id) {}
        }

        let capture = Capture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let (ctx, _conn_rx) = make_capturing_ctx();
        let req = Request::builder()
            .method(Method::GET)
            .version(http::Version::HTTP_11)
            .body(Full::new(Bytes::new()))
            .unwrap();

        let resp = handle_stream_down(req, "203.0.113.7:4444".parse().unwrap(), "", &ctx).await;
        assert_eq!(resp.status(), StatusCode::OK);

        let lines = capture.0.lock().expect("capture lock").clone();
        assert!(
            lines.iter().any(|l| l.contains("HTTP/1.1") && l.contains("203.0.113.7:4444")),
            "会话交接必须留 HTTP 版本 + peer，实际捕获：{lines:?}"
        );
    }

    /// 头限语义不变：h1 请求头超 `serverMaxHeaderBytes` → 431；配置调大后同一请求放行。
    #[tokio::test]
    async fn h1_header_limit_still_enforced() {
        let big = "X".repeat(9000);
        let req = || {
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .version(http::Version::HTTP_11)
                .header("X-Big", big.as_str())
                .body(Full::new(Bytes::new()))
                .unwrap()
        };

        let resp = dispatch_request(req(), "127.0.0.1:2".parse().unwrap(), &make_ctx("")).await;
        assert_eq!(resp.status(), StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);

        let config = Config { server_max_header_bytes: 65536, ..Config::default() };
        let ctx = make_ctx_with_config(config);
        let resp = dispatch_request(req(), "127.0.0.1:2".parse().unwrap(), &ctx).await;
        assert_ne!(resp.status(), StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }

    /// issue #42：stream-one 请求体在交付一段合法数据后中途失败 → dispatcher 侧
    /// 读端必须收到终止错误（而非干净 EOF），且连接终结后下行随之结束。
    #[tokio::test]
    async fn stream_one_body_error_surfaces_as_reader_error() {
        use tokio::io::AsyncReadExt as _;

        let (ctx, mut conn_rx) = make_capturing_ctx();
        let (tx, rx) = tokio::sync::mpsc::channel::<io::Result<Frame<Bytes>>>(4);
        let req = Request::builder()
            .method(Method::GET)
            .body(StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx)))
            .unwrap();

        let resp = handle_stream_down(req, "127.0.0.1:2".parse().unwrap(), "", &ctx).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let mut conn =
            conn_rx.recv().await.expect("stream-one must hand a ServerConn to dispatcher");

        tx.send(Ok(Frame::data(Bytes::from_static(b"abc")))).await.unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("reader must deliver already-buffered bytes")
            .expect("buffered bytes must not error");
        assert_eq!(&buf[..n], b"abc");

        tx.send(Err(io::Error::new(io::ErrorKind::ConnectionReset, "body reset"))).await.unwrap();
        let err = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("reader must resolve with the terminal error, not hang")
            .expect_err("truncated request body must surface a read error, not clean EOF");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);

        // dispatcher 收读错误后关闭连接：下行 body 必须随之终结（不滞留）
        drop(conn);
        let mut body = resp.into_body();
        let tail = tokio::time::timeout(Duration::from_secs(2), body.frame())
            .await
            .expect("downlink must terminate after conn teardown");
        assert!(tail.is_none(), "downlink must end with EOF, got {tail:?}");
    }

    /// issue #42 对照：正常请求体 EOF（客户端半关闭）仍是干净 EOF，已交付字节不变。
    #[tokio::test]
    async fn stream_one_clean_eof_stays_clean() {
        use tokio::io::AsyncReadExt as _;

        let (ctx, mut conn_rx) = make_capturing_ctx();
        let (tx, rx) = tokio::sync::mpsc::channel::<io::Result<Frame<Bytes>>>(4);
        let req = Request::builder()
            .method(Method::GET)
            .body(StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx)))
            .unwrap();
        let resp = handle_stream_down(req, "127.0.0.1:2".parse().unwrap(), "", &ctx).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let mut conn =
            conn_rx.recv().await.expect("stream-one must hand a ServerConn to dispatcher");

        tx.send(Ok(Frame::data(Bytes::from_static(b"abc")))).await.unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("reader must deliver bytes")
            .expect("buffered bytes must not error");
        assert_eq!(&buf[..n], b"abc");

        drop(tx); // 正常请求体 EOF
        let n = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("clean EOF must resolve")
            .expect("clean client half-close must not error");
        assert_eq!(n, 0, "normal EOF stays EOF");
        drop((conn, resp));
    }

    // ===== GH #47：stream-one 泵语义（双向半关闭不变；响应被取消才抬走上传泵） =====

    /// GH #47 契约（正向）：上行写端关闭（请求体干净 EOF）只是**方向性半关闭**，
    /// 下行必须仍可完整写出并被读完。Go 锚点（26.11.9）：hub.go:375-379——stream-one
    /// 的读端就是 `request.Body`；hub.go:396-402——handler 只在
    /// `request.Context().Done()` 或 `httpSC.Wait()`（dispatcher 收尾）之后才
    /// `conn.Close()`，请求体 EOF 不终止下行方向。
    #[tokio::test]
    async fn stream_one_uplink_eof_keeps_downlink_readable() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (ctx, mut conn_rx) = make_capturing_ctx();
        let (tx, rx) = tokio::sync::mpsc::channel::<io::Result<Frame<Bytes>>>(4);
        let req = Request::builder()
            .method(Method::POST)
            .body(StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx)))
            .unwrap();
        let resp = handle_stream_down(req, "127.0.0.1:2".parse().unwrap(), "", &ctx).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let mut conn =
            conn_rx.recv().await.expect("stream-one must hand a ServerConn to dispatcher");

        tx.send(Ok(Frame::data(Bytes::from_static(b"hello-up")))).await.unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("uplink bytes must arrive")
            .expect("uplink bytes must not error");
        assert_eq!(&buf[..n], b"hello-up");

        drop(tx); // 上行写端关闭（客户端半关闭）
        let n = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("uplink half-close must resolve as clean EOF")
            .expect("clean half-close must not be an error");
        assert_eq!(n, 0, "上行半关闭 = 干净 EOF");

        // 上行已关：下行仍须完整可写、可读。
        let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        conn.write_all(&payload).await.expect("downlink write must survive uplink half-close");
        conn.shutdown().await.expect("downlink shutdown must not fail");

        let mut got = Vec::new();
        let mut body = resp.into_body();
        while let Some(frame) = tokio::time::timeout(Duration::from_secs(5), body.frame())
            .await
            .expect("downlink must deliver all bytes after uplink EOF")
        {
            let frame = frame.expect("downlink frames must be clean");
            got.extend_from_slice(frame.data_ref().expect("data frame"));
        }
        assert_eq!(got, payload, "上行半关闭后下行字节必须完整");
    }

    /// GH #47 契约（反向对称）：下行写端关闭（dispatcher 收尾下行、响应被读到自然
    /// EOF）同样只是**方向性半关闭**——上传泵必须照常把后续请求体交给 dispatcher，
    /// 不得被当成「响应取消」而中止（桥对向腿的 uplink_only 宽限依赖这一点）。
    #[tokio::test]
    async fn stream_one_downlink_eof_keeps_uplink_readable() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (ctx, mut conn_rx) = make_capturing_ctx();
        let (tx, rx) = tokio::sync::mpsc::channel::<io::Result<Frame<Bytes>>>(4);
        let req = Request::builder()
            .method(Method::POST)
            .body(StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx)))
            .unwrap();
        let resp = handle_stream_down(req, "127.0.0.1:2".parse().unwrap(), "", &ctx).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let mut conn =
            conn_rx.recv().await.expect("stream-one must hand a ServerConn to dispatcher");

        // dispatcher 收尾下行；传输层把响应读到自然 EOF 后 drop body。
        conn.write_all(b"response").await.expect("downlink write");
        conn.shutdown().await.expect("downlink shutdown");
        {
            let mut body = resp.into_body();
            let mut got = Vec::new();
            while let Some(frame) = tokio::time::timeout(Duration::from_secs(2), body.frame())
                .await
                .expect("downlink must reach natural EOF")
            {
                let frame = frame.expect("downlink frames must be clean");
                got.extend_from_slice(frame.data_ref().expect("data frame"));
            }
            assert_eq!(got, b"response");
        }

        // 响应已自然结束：上传泵不得被中止，后续请求体照常送达。
        tx.send(Ok(Frame::data(Bytes::from_static(b"late-upload"))))
            .await
            .expect("upload pump must still own the request body after response EOF");
        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("uplink must stay readable after response EOF")
            .expect("uplink read");
        assert_eq!(&buf[..n], b"late-upload");
    }

    /// GH #47 核心：响应**被取消**（下行 body 在自然 EOF 之前被 drop——hyper 在
    /// 客户端 reset / `send_response` 失败 / H3 STOP_SENDING 后都会这样）必须**中止**
    /// stream-one 上传泵：dispatcher 读端随即 EOF，请求体接收半随泵任务释放
    /// （H3 `H3RecvBody::poll_frame` 不再滞留到请求体 EOF/连接关闭）。
    #[tokio::test]
    async fn stream_one_downlink_drop_cancels_upload_pump() {
        use tokio::io::AsyncReadExt as _;

        let (ctx, mut conn_rx) = make_capturing_ctx();
        let (tx, rx) = tokio::sync::mpsc::channel::<io::Result<Frame<Bytes>>>(4);
        let req = Request::builder()
            .method(Method::POST)
            .body(StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx)))
            .unwrap();
        let resp = handle_stream_down(req, "127.0.0.1:2".parse().unwrap(), "", &ctx).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let mut conn =
            conn_rx.recv().await.expect("stream-one must hand a ServerConn to dispatcher");

        // 泵此刻阻塞在请求体读上（无帧可投）。响应 body 在自然 EOF 之前被 drop = 被取消。
        drop(resp);

        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("响应被取消后上传泵必须退出：读端应立即 EOF（滞留 = 泵仍阻塞在请求体上）")
            .expect("泵中止后读端是干净 EOF");
        assert_eq!(n, 0);
        assert!(
            tx.send(Ok(Frame::data(Bytes::from_static(b"late")))).await.is_err(),
            "泵中止后请求体接收半必须已释放（body rx 应关闭）"
        );
    }

    /// GH #47 残余①：dispatcher 释放整个 ServerConn（上行读端 `FailureAwareReader`
    /// 析构）而客户端请求体仍开着且此刻不发送 ⇒ 上传泵必须立即退出并释放请求体
    /// 接收半，不得滞留到请求体 EOF / 连接关闭。此时响应方向是自然 EOF（下行写半
    /// 随连接一起释放），取消依据是「上行已无人消费」而非响应被 drop。
    #[tokio::test]
    async fn stream_one_dispatcher_release_cancels_upload_pump() {
        let (ctx, mut conn_rx) = make_capturing_ctx();
        let (tx, rx) = tokio::sync::mpsc::channel::<io::Result<Frame<Bytes>>>(4);
        let req = Request::builder()
            .method(Method::POST)
            .body(StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx)))
            .unwrap();
        let resp = handle_stream_down(req, "127.0.0.1:2".parse().unwrap(), "", &ctx).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let conn = conn_rx.recv().await.expect("stream-one must hand a ServerConn to dispatcher");

        // 泵此刻阻塞在请求体读上（无帧可投）。dispatcher 直接释放连接。
        drop(conn);

        tokio::time::timeout(Duration::from_secs(2), async {
            while !tx.is_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("dispatcher 释放连接后上传泵必须退出：请求体接收半应被释放（滞留 = 泵仍阻塞在读请求体）");
        drop(resp);
    }

    /// GH #47 回归锚：改动只落 stream-one——stream-down（有 session）响应 body
    /// 终结仍是既有语义（`SessionDropGuard` 注入上行 EOF），队列转发腿不受影响。
    #[tokio::test]
    async fn stream_down_response_drop_keeps_injected_uplink_eof() {
        use tokio::io::AsyncReadExt as _;

        let (ctx, mut conn_rx) = make_capturing_ctx();
        let req = Request::builder().method(Method::GET).body(Full::new(Bytes::new())).unwrap();
        let resp =
            handle_stream_down(req, "127.0.0.1:2".parse().unwrap(), "sess-anchor", &ctx).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let mut conn =
            conn_rx.recv().await.expect("stream-down must hand a ServerConn to dispatcher");

        drop(resp);
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("stream-down 响应终结仍须注入上行 EOF（既有 SessionDropGuard 语义）")
            .expect("injected EOF must be clean");
        assert_eq!(n, 0);
    }

    /// issue #42：stream-down（有 session）上行队列中途失败 → dispatcher 读端
    /// 收到终止错误而非干净 EOF。
    #[tokio::test]
    async fn stream_down_queue_failure_surfaces_as_reader_error() {
        use tokio::io::AsyncReadExt as _;

        let (ctx, mut conn_rx) = make_capturing_ctx();
        let req = Request::builder().method(Method::GET).body(Full::new(Bytes::new())).unwrap();
        let resp = handle_stream_down(req, "127.0.0.1:2".parse().unwrap(), "sess-fail", &ctx).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let mut conn =
            conn_rx.recv().await.expect("stream-down must hand a ServerConn to dispatcher");
        let session = ctx.sessions.get("sess-fail").await.expect("GET must register session");

        session.upload_queue.push(Packet::new(b"abc".to_vec(), 0)).await.unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("forwarder must deliver queued bytes")
            .expect("queued bytes must not error");
        assert_eq!(&buf[..n], b"abc");

        session.upload_queue.fail("upload aborted".into()).await;
        let err = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut buf))
            .await
            .expect("reader must resolve with the terminal error, not hang")
            .expect_err("failed upload queue must surface a read error, not clean EOF");
        assert_eq!(err.kind(), io::ErrorKind::Other);
        drop((conn, resp));
    }

    /// issue #42：stream-up 请求体中途失败 → 会话队列记录终止错误（读侧 Err，
    /// 不是干净 EOF），且响应体注错（客户端看到上传 POST 失败）。
    #[tokio::test]
    async fn stream_up_body_error_marks_session_failed() {
        use crate::config::RangeConfig;
        let config = Config {
            x_padding_bytes: Some(RangeConfig::new(1, 1)),
            sc_stream_up_server_secs: Some(RangeConfig::new(1, 1)),
            ..Default::default()
        };
        let ctx = make_ctx_with_config(config);

        let (tx, rx) = tokio::sync::mpsc::channel::<io::Result<Frame<Bytes>>>(4);
        let req = Request::builder()
            .method(Method::POST)
            .uri("/sess-body-err")
            .body(StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx)))
            .unwrap();
        let resp = handle_stream_up(req, "sess-body-err", &ctx, true, false).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let session =
            ctx.sessions.get("sess-body-err").await.expect("stream-up must upsert session");

        for chunk in [b"A", b"B", b"C"] {
            tx.send(Ok(Frame::data(Bytes::from_static(chunk)))).await.unwrap();
        }
        tx.send(Err(io::Error::new(io::ErrorKind::ConnectionReset, "upload reset"))).await.unwrap();
        drop(tx);

        // 队列：已 push 的字节可读，耗尽后必须 Err（不是干净 EOF）
        let mut buf = [0u8; 8];
        for expected in [b"A", b"B", b"C"] {
            let n =
                tokio::time::timeout(Duration::from_secs(2), session.upload_queue.read(&mut buf))
                    .await
                    .expect("queued bytes must be readable")
                    .expect("queued bytes must not error");
            assert_eq!(&buf[..n], expected);
        }
        let err = tokio::time::timeout(Duration::from_secs(2), session.upload_queue.read(&mut buf))
            .await
            .expect("queue must resolve with the terminal error, not hang")
            .expect_err("body failure must surface as StreamBodyError, not clean EOF");
        assert!(matches!(
            err,
            crate::error::SplitHttpError::StreamBodyError(message) if message.contains("stream-up")
        ));

        // 响应体：填充帧之后必须注错（不得干净 EOF）
        let mut body = resp.into_body();
        let mut ok_frames = 0;
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
                .await
                .expect("body must resolve within watchdog (no hang)");
            match frame {
                Some(Ok(_)) => {
                    ok_frames += 1;
                    assert!(ok_frames <= 5, "body error 未上浮：body 持续正常出帧");
                },
                Some(Err(_)) => break,
                None => panic!("body failure must surface as response body error, got clean EOF"),
            }
        }
    }
}
