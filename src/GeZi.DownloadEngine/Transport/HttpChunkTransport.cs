// GeZi 鸽子下载器
// Copyright (C) 2026 GeZi contributors
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// 默认取流实现：走 Windows 自带的 SChannel（HttpWebRequest）。
// 这是绝大多数直链（夸克、阿里、迅雷）的正确选择，行为与原 bezzad 一致。

using System;
using System.IO;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using GeZi.Core.Support;

namespace GeZi.DownloadEngine.Transport
{
    /// <summary>
    /// 基于 <see cref="HttpWebRequest"/> 的取流实现（SChannel）。
    /// </summary>
    public sealed class HttpChunkTransport : IChunkTransport
    {
        /// <summary>共享单例（无状态）。</summary>
        public static readonly HttpChunkTransport Instance = new HttpChunkTransport();

        /// <inheritdoc />
        public string Name
        {
            get { return "http"; }
        }

        /// <inheritdoc />
        public async Task<ChunkResponse> OpenAsync(ChunkRequest request, CancellationToken cancel)
        {
            if (request == null) throw new ArgumentNullException("request");

            Uri origin = new Uri(request.Url);
            string host = origin.Host;

            // 🚨🚨 2026-11-30：把连接固定到「预检试通的那个地址」。
            //
            // 现场：夸克 CDN 一个域名解析出 8 个 IP，其中 5 个从本机 TCP 完全不通，
            // 系统按自己的顺序挑地址 —— 挑中死节点就是 5~15 秒握手超时，
            // 表现成「分片读取超时 → 收尾永远差几 MB」。
            //
            // 做法：预检已经逐个试过并记下可用地址（PreflightProbe.GoodAddresses），
            // 这里把 URL 的主机名换成该 IP，同时用 Host 头把原域名带回去；
            // 证书按「链可信 + 允许名字不匹配（URL 是 IP）」放行。
            // 一旦这个地址也连不通，就忘掉它并退回系统解析重试一次（自愈）。
            string pin = PreflightProbe.GetGoodAddress(host);
            if (!string.IsNullOrEmpty(pin))
            {
                try
                {
                    return await OpenCoreAsync(request, origin, pin, cancel).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    if (!IsConnectFailure(ex))
                        throw;
                    PreflightProbe.ForgetGoodAddress(host);
                }
            }

            return await OpenCoreAsync(request, origin, null, cancel).ConfigureAwait(false);
        }

        /// <summary>固定地址是否已经失效（失效则回退到系统解析）。</summary>
        private static bool IsConnectFailure(Exception ex)
        {
            var we = ex as WebException;
            if (we == null) return false;
            switch (we.Status)
            {
                case WebExceptionStatus.ConnectFailure:
                case WebExceptionStatus.NameResolutionFailure:
                case WebExceptionStatus.Timeout:
                case WebExceptionStatus.TrustFailure:
                case WebExceptionStatus.SecureChannelFailure:
                    return true;
                default:
                    // 「服务器主动断开」也常发生在死节点上，算一次失效。
                    return we.Status == WebExceptionStatus.ConnectionClosed;
            }
        }

        private static async Task<ChunkResponse> OpenCoreAsync(
            ChunkRequest request, Uri origin, string pin, CancellationToken cancel)
        {
            HttpWebRequest req;
            if (string.IsNullOrEmpty(pin))
            {
                req = (HttpWebRequest)WebRequest.Create(request.Url);
            }
            else
            {
                var builder = new UriBuilder(origin) { Host = pin };
                req = (HttpWebRequest)WebRequest.Create(builder.Uri);
                // Host 头必须是原域名：CDN 按 Host 选站点，签名也在原 URL 里。
                req.Host = origin.Host;
                // 证书是下发域名的，URL 里却是 IP —— 只在此路径上放宽「名字不匹配」，
                // 链错误（自签 / 中间人 / 过期）照样拒绝。
                req.ServerCertificateValidationCallback = AllowPinnedCertificate;
            }

            req.Method = "GET";
            req.AllowAutoRedirect = true;
            req.AutomaticDecompression = DecompressionMethods.None;
            // 🚨 必须 KeepAlive：一个 128 片 / 16 并发的任务里，每条 worker 要连续领 8 片。
            // KeepAlive=false 时每片都要重新 TCP + TLS 握手（到迅雷 CDN 约 1 秒），
            // 实测 83MB 文件 16 线程：KeepAlive=false → 4.95 MB/s，
            // 自研引擎（HttpClient 连接池复用）→ 9.47 MB/s，差 1.9 倍全在握手。
            // 连接池上限由 NetworkConfig.Apply() 的 DefaultConnectionLimit 统一管理。
            req.KeepAlive = true;
            // 🚨 连接池上限必须跟随调用方的真实并发数（历史上这里硬编码 64，
            // 导致 256 线程任务实际只有 64 条 TCP 连接在飞，速度被卡死在 ~3.2 MB/s）。
            // 只增不减：不会把 NetworkConfig 设好的更大预算降下来。
            int wantLimit = request.ConnectionLimit > 0 ? request.ConnectionLimit : 64;
            if (req.ServicePoint.ConnectionLimit < wantLimit)
            {
                req.ServicePoint.ConnectionLimit = wantLimit;
            }
            req.ServicePoint.Expect100Continue = false;
            req.Timeout = request.TimeoutMs;
            req.ReadWriteTimeout = request.TimeoutMs;

            // 🚨 代理策略必须与 API 层、老引擎完全一致：默认强制直连。
            // HttpWebRequest 在 Proxy 属性未设置时会**继承 Windows「Internet 选项」的系统代理**
            // （微软官方文档原文）。本机代理软件常把 CDN 请求劫持/限速，还会改变 TLS
            // ClientHello 指纹触发夸克/UC 的 WAF —— 表现就是"域名能解析但下不动"。
            // 老引擎（Legacy/SegmentedDownloader.cs）一直显式直连，融合引擎的 transport
            // 漏了这一步，属于回归。
            NetworkOptions.ApplyTo(req);

            if (!string.IsNullOrEmpty(request.UserAgent)) req.UserAgent = request.UserAgent;
            if (!string.IsNullOrEmpty(request.Referer)) req.Referer = request.Referer;
            if (!string.IsNullOrEmpty(request.Cookie)) req.Headers["Cookie"] = request.Cookie;
            if (!string.IsNullOrEmpty(request.Origin)) req.Headers["Origin"] = request.Origin;
            if (!string.IsNullOrEmpty(request.IfRange)) req.Headers["If-Range"] = request.IfRange;

            if (request.ExtraHeaders != null)
            {
                foreach (var kv in request.ExtraHeaders)
                {
                    if (string.IsNullOrEmpty(kv.Key)) continue;
                    if (string.Equals(kv.Key, "Host", StringComparison.OrdinalIgnoreCase)) continue;
                    if (string.Equals(kv.Key, "Content-Length", StringComparison.OrdinalIgnoreCase)) continue;
                    if (string.Equals(kv.Key, "Range", StringComparison.OrdinalIgnoreCase)) continue;
                    if (string.Equals(kv.Key, "If-Range", StringComparison.OrdinalIgnoreCase)) continue;
                    req.Headers[kv.Key] = kv.Value;
                }
            }

            if (request.End >= request.Start)
                req.AddRange(request.Start, request.End);
            else if (request.Start > 0)
                req.AddRange(request.Start);

            using (cancel.Register(() => { try { req.Abort(); } catch { } }))
            {
                WebResponse resp = await req.GetResponseAsync().ConfigureAwait(false);
                var http = resp as HttpWebResponse;
                var result = new ChunkResponse();
                result.Stream = resp.GetResponseStream();
                result.StatusCode = http != null ? (int)http.StatusCode : 200;

                if (http != null)
                {
                    string range = http.Headers["Content-Range"];
                    if (!string.IsNullOrEmpty(range))
                    {
                        // bytes 0-1023/186678707
                        int slash = range.IndexOf('/');
                        int dash = range.IndexOf('-');
                        if (dash > 0)
                        {
                            string startTxt = range.Substring(0, dash).Trim();
                            int sp = startTxt.IndexOf(' ');
                            if (sp >= 0) startTxt = startTxt.Substring(sp + 1).Trim();
                            long v;
                            if (long.TryParse(startTxt, out v)) result.ContentRangeStart = v;
                        }
                        if (slash > 0 && slash + 1 < range.Length)
                        {
                            long v;
                            if (long.TryParse(range.Substring(slash + 1).Trim(), out v))
                                result.ContentRangeTotal = v;
                        }
                    }
                    result.ETag = http.Headers["ETag"];
                    result.LastModified = http.Headers["Last-Modified"];
                }

                return result;
            }
        }

        /// <summary>
        /// 固定地址模式下的证书判定：允许「名字不匹配」，其余错误一律拒绝。
        ///
        /// <para>为什么可以放宽名字：URL 里写的是 DNS 解析出来的 IP，证书当然是
        /// 域名证书。而这个 IP 是**我们自己刚解析并握手验证过**的，不是外部传入的，
        /// 所以「名字对不上」不构成降级风险。链错误（自签/中间人/过期）仍然拒绝。</para>
        /// </summary>
        private static bool AllowPinnedCertificate(
            object sender, X509Certificate certificate, X509Chain chain, System.Net.Security.SslPolicyErrors errors)
        {
            if (errors == System.Net.Security.SslPolicyErrors.None) return true;
            if ((errors & System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors) != 0) return false;
            if ((errors & System.Net.Security.SslPolicyErrors.RemoteCertificateNotAvailable) != 0) return false;
            return true;   // 仅「名字不匹配」时放行
        }
    }
}
