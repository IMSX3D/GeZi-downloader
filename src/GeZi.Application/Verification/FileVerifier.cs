// GeZi —— 多网盘下载器 (Multi-cloud downloader)
// Copyright (C) 2026  Yi Yuan
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/agpl-3.0>.

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace GeZi.Services
{
    /// <summary>一次「校验文件」的结论。</summary>
    public sealed class VerifyResult
    {
        /// <summary>文件内容是否**确认**没问题（<c>false</c> 时看 <see cref="Message"/>）。</summary>
        public bool Ok { get; set; }

        /// <summary>
        /// 是否真的比对过内容。
        /// <para><c>false</c> 表示“没查成”（没有哈希、直链过期、网络失败），
        /// 这时绝不能对外说“校验通过”——这正是 K7866 那次事故的教训：
        /// 把「未校验」显示成「已通过」，用户就失去了发现坏文件的唯一机会。</para>
        /// </summary>
        public bool Verified { get; set; }

        /// <summary>给用户看的一句话结论。</summary>
        public string Message { get; set; } = "";

        /// <summary>细节（本地/远端长度、哪一段不一致等），进日志。</summary>
        public string Details { get; set; } = "";
    }

    /// <summary>
    /// 独立的「校验文件」实现（任务右键菜单用）。
    ///
    /// <para>
    /// 为什么单独写一份、而不是复用引擎里的 <c>CrossCheckAsync</c>：
    /// 引擎那份绑定在**正在下载的实例**上（依赖分片表、传输模板、连接租约），
    /// 任务已完成时那个实例早就没了。这里只依赖「文件路径 + 期望哈希 + 一张直链」，
    /// 对完成/失败/取消的任意任务都能跑。
    /// </para>
    ///
    /// <para>
    /// 两条判据，按可信度从高到低：
    /// <list type="number">
    /// <item><b>本地全量哈希</b>：任务记录里带 md5/sha1/sha256 时，整文件重算并比对（最硬）；</item>
    /// <item><b>抽样回读</b>：没有哈希时，取首/中/尾三段与远端逐字节比对（覆盖“块写坏”，
    ///       但按定义不可能覆盖整个文件 —— 所以只报“抽样一致”，不谎称全量）。</item>
    /// </list>
    /// 两者都做不了时如实返回 <c>Verified=false</c>，由 UI 显示「未校验」。
    /// </para>
    /// </summary>
    public static class FileVerifier
    {
        /// <summary>抽样段数：首 / 中 / 尾。</summary>
        private const int SampleCount = 3;

        /// <summary>每段 256 KB —— 与引擎抽样复核保持一致，弱网下单段约 5 秒。</summary>
        private const int SampleBytes = 256 * 1024;

        /// <summary>整个校验的总预算（哈希不限时，抽样限时）。</summary>
        private const int SampleBudgetMs = 20000;

        /// <summary>
        /// 校验一个已落盘的文件。
        /// </summary>
        /// <param name="path">本地文件路径。</param>
        /// <param name="totalSize">应有字节数（&lt;=0 表示未知）。</param>
        /// <param name="md5">记录里的 md5（可空）。</param>
        /// <param name="sha1">记录里的 sha1（可空）。</param>
        /// <param name="sha256">记录里的 sha256（可空）。</param>
        /// <param name="url">新取的直链（可空；空则跳过抽样）。</param>
        /// <param name="headers">请求头（Cookie/UA/Referer 等，可空）。</param>
        /// <param name="ct">取消令牌。</param>
        public static async Task<VerifyResult> VerifyAsync(
            string path, long totalSize,
            string md5, string sha1, string sha256,
            string url, IDictionary<string, string> headers,
            CancellationToken ct = default(CancellationToken))
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            {
                return new VerifyResult
                {
                    Ok = false,
                    Verified = false,
                    Message = "文件不存在，无法校验。",
                };
            }

            long realLen = new FileInfo(path).Length;
            if (totalSize > 0 && realLen != totalSize)
            {
                return new VerifyResult
                {
                    Ok = false,
                    Verified = true,
                    Message = string.Format("文件长度不对：应为 {0} 字节，实际 {1} 字节。", totalSize, realLen),
                    Details = "length mismatch",
                };
            }

            // ---- 判据 1：记录里有哈希 → 全量重算（最硬） ----
            string algo = null;
            string expect = null;
            if (!string.IsNullOrWhiteSpace(sha256)) { algo = "SHA-256"; expect = sha256; }
            else if (!string.IsNullOrWhiteSpace(sha1)) { algo = "SHA-1"; expect = sha1; }
            else if (!string.IsNullOrWhiteSpace(md5)) { algo = "MD5"; expect = md5; }

            if (algo != null)
            {
                string actual = await Task.Run(() => HashFile(path, algo, ct), ct).ConfigureAwait(false);
                if (string.Equals(actual, expect, StringComparison.OrdinalIgnoreCase))
                {
                    return new VerifyResult
                    {
                        Ok = true,
                        Verified = true,
                        Message = algo + " 校验通过（整文件重算一致）。",
                        Details = actual,
                    };
                }
                return new VerifyResult
                {
                    Ok = false,
                    Verified = true,
                    Message = string.Format(
                        "{0} 不一致：文件内容与下载记录不符（已损坏）。\n\n"
                        + "可以右键该任务「删除并移除」后重新下载；如果不想整份重下，"
                        + "用「继续下载」时引擎会按分片补齐。", algo),
                    Details = "expected=" + expect + " actual=" + actual,
                };
            }

            // ---- 判据 2：没有哈希 → 抽样回读 ----
            if (string.IsNullOrWhiteSpace(url))
            {
                return new VerifyResult
                {
                    Ok = true,
                    Verified = false,
                    Message = "无法校验内容：这个任务没有可用的哈希，也拿不到直链（分享已失效或免转存链接不可重取）。\n\n"
                        + "文件长度是对的，但内容没有比对过。",
                    Details = "no hash, no url",
                };
            }

            return await SampleVerifyAsync(path, realLen, url, headers, ct).ConfigureAwait(false);
        }

        /// <summary>整文件哈希（按算法名）。</summary>
        private static string HashFile(string path, string algo, CancellationToken ct)
        {
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                       FileShare.ReadWrite | FileShare.Delete, 1024 * 1024, FileOptions.SequentialScan))
            using (HashAlgorithm h = algo == "SHA-256" ? (HashAlgorithm)SHA256.Create()
                : algo == "SHA-1" ? (HashAlgorithm)SHA1.Create()
                : MD5.Create())
            {
                byte[] buffer = new byte[1024 * 1024];
                int n;
                while ((n = fs.Read(buffer, 0, buffer.Length)) > 0)
                {
                    ct.ThrowIfCancellationRequested();
                    h.TransformBlock(buffer, 0, n, null, 0);
                }
                h.TransformFinalBlock(new byte[0], 0, 0);
                byte[] hash = h.Hash;
                var sb = new System.Text.StringBuilder(hash.Length * 2);
                foreach (byte b in hash) sb.Append(b.ToString("x2"));
                return sb.ToString();
            }
        }

        /// <summary>首/中/尾三段回读比对。</summary>
        private static async Task<VerifyResult> SampleVerifyAsync(
            string path, long totalSize, string url, IDictionary<string, string> headers,
            CancellationToken ct)
        {
            if (totalSize < SampleBytes * 2)
            {
                // 小文件：直接整段比对，反正也不大。
                return await CompareRangeAsync(path, totalSize, url, headers, 0, totalSize - 1, ct)
                    .ConfigureAwait(false);
            }

            long span = totalSize / SampleCount;
            var starts = new long[SampleCount];
            for (int i = 0; i < SampleCount; i++) starts[i] = i * span;
            starts[SampleCount - 1] = totalSize - SampleBytes;

            int same = 0, diff = 0, missed = 0;
            string firstMiss = null;

            using (var budget = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                budget.CancelAfter(SampleBudgetMs);
                for (int i = 0; i < SampleCount; i++)
                {
                    long start = starts[i];
                    long end = Math.Min(totalSize - 1, start + SampleBytes - 1);
                    VerifyResult r = await CompareRangeAsync(path, totalSize, url, headers, start, end, budget.Token)
                        .ConfigureAwait(false);
                    if (r.Verified && r.Ok) same++;
                    else if (r.Verified) diff++;
                    else
                    {
                        missed++;
                        if (firstMiss == null) firstMiss = r.Details;
                    }
                }
            }

            if (diff > 0)
            {
                return new VerifyResult
                {
                    Ok = false,
                    Verified = true,
                    Message = "抽样回读发现内容不一致：文件有坏块（服务器数据与本地不同）。\n\n"
                        + "请重新下载该文件；用「继续下载」时引擎会按分片补齐坏块。",
                    Details = string.Format("same={0} diff={1} missed={2}", same, diff, missed),
                };
            }
            if (same > 0)
            {
                return new VerifyResult
                {
                    Ok = true,
                    Verified = true,
                    Message = string.Format(
                        "抽样回读一致（首/中/尾 {0} 段 × {1} KB 逐字节比对）。\n\n"
                        + "注意这是抽样，不是全量哈希；该任务没有记录哈希可比。",
                        SampleCount, SampleBytes / 1024),
                    Details = string.Format("same={0} diff=0 missed={1}", same, missed),
                };
            }
            return new VerifyResult
            {
                Ok = true,
                Verified = false,
                Message = "未能校验内容：直链已过期或网络受限，一段样本都没取到。\n\n"
                    + "文件长度是对的，但内容没有比对过。稍后可以再试一次。",
                Details = "no sample fetched" + (firstMiss == null ? "" : "：" + firstMiss),
            };
        }

        /// <summary>取远端 [start,end] 区间与本地同偏移逐字节比对（只用一张直链，单连接）。</summary>
        private static async Task<VerifyResult> CompareRangeAsync(
            string path, long totalSize, string url, IDictionary<string, string> headers,
            long start, long end, CancellationToken ct)
        {
            int want = (int)Math.Max(0, end - start + 1);
            if (want <= 0)
                return new VerifyResult { Ok = true, Verified = false, Message = "", Details = "empty range" };

            byte[] remote = null;
            try
            {
                using (var handler = new HttpClientHandler { AutomaticDecompression = DecompressionMethods.None })
                using (var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) })
                {
                    using (var req = new HttpRequestMessage(HttpMethod.Get, url))
                    {
                        req.Headers.Range = new RangeHeaderValue(start, end);
                        if (headers != null)
                        {
                            foreach (var kv in headers)
                            {
                                if (string.IsNullOrEmpty(kv.Key) || kv.Value == null) continue;
                                if (string.Equals(kv.Key, "Cookie", StringComparison.OrdinalIgnoreCase))
                                    req.Headers.TryAddWithoutValidation("Cookie", kv.Value);
                                else if (string.Equals(kv.Key, "Referer", StringComparison.OrdinalIgnoreCase) ||
                                         string.Equals(kv.Key, "User-Agent", StringComparison.OrdinalIgnoreCase) ||
                                         string.Equals(kv.Key, "Origin", StringComparison.OrdinalIgnoreCase))
                                {
                                    // 这几个既是请求头也是内容头，用无验证方式加，避免 HttpClient 校验拦掉
                                    req.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
                                }
                                else
                                    req.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
                            }
                        }

                        using (var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct)
                                   .ConfigureAwait(false))
                        {
                            if (resp.StatusCode != HttpStatusCode.OK && resp.StatusCode != HttpStatusCode.PartialContent)
                            {
                                return new VerifyResult
                                {
                                    Ok = true,
                                    Verified = false,
                                    Message = "",
                                    Details = "HTTP " + (int)resp.StatusCode,
                                };
                            }
                            using (var s = await resp.Content.ReadAsStreamAsync().ConfigureAwait(false))
                            {
                                remote = new byte[want];
                                int total = 0;
                                while (total < want)
                                {
                                    int n = await s.ReadAsync(remote, total, want - total, ct).ConfigureAwait(false);
                                    if (n <= 0) break;
                                    total += n;
                                }
                                if (total != want)
                                {
                                    return new VerifyResult
                                    {
                                        Ok = true,
                                        Verified = false,
                                        Message = "",
                                        Details = "short read " + total + "/" + want,
                                    };
                                }
                            }
                        }
                    }
                }
            }
            catch (OperationCanceledException)
            {
                return new VerifyResult { Ok = true, Verified = false, Message = "", Details = "timeout" };
            }
            catch (Exception ex)
            {
                return new VerifyResult { Ok = true, Verified = false, Message = "", Details = ex.Message };
            }

            byte[] local = new byte[want];
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                       FileShare.ReadWrite | FileShare.Delete))
            {
                fs.Seek(start, SeekOrigin.Begin);
                int read = 0;
                while (read < want)
                {
                    int n = fs.Read(local, read, want - read);
                    if (n <= 0) break;
                    read += n;
                }
                if (read != want)
                {
                    return new VerifyResult
                    {
                        Ok = false,
                        Verified = true,
                        Message = "本地文件读不全（可能被占用或长度不足）。",
                        Details = "local short read " + read + "/" + want,
                    };
                }
            }

            for (int i = 0; i < want; i++)
            {
                if (local[i] != remote[i])
                {
                    return new VerifyResult
                    {
                        Ok = false,
                        Verified = true,
                        Message = "",
                        Details = "mismatch at offset " + (start + i),
                    };
                }
            }
            return new VerifyResult { Ok = true, Verified = true, Message = "", Details = "match" };
        }
    }
}
