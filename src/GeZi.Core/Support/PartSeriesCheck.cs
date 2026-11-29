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
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace GeZi.Core.Support
{
    /// <summary>一条分卷规则被违反的实例。</summary>
    public enum PartSeriesIssueKind
    {
        /// <summary>编号不连续：中间少了某几卷。</summary>
        MissingPart,

        /// <summary>同一个编号出现了两份（重复入队 / 网盘里本来就重名）。</summary>
        DuplicatePart,

        /// <summary>非末卷之间大小不一致 —— 通常是某一卷没下完整。</summary>
        SizeMismatch,

        /// <summary>编号不是从 1 开始：缺前面的卷，解压同样会失败。</summary>
        NoFirstPart,

        /// <summary>同一组分卷被放到了不同目录 —— 分卷包必须整组在同一目录里才能解压。</summary>
        SplitDirectories,
    }

    /// <summary>分卷检查的一条结论（人话，直接可以进日志/弹窗）。</summary>
    public sealed class PartSeriesIssue
    {
        /// <summary>所属分卷组（例如 <c>k7866.rar</c>，已统一小写）。</summary>
        public string SeriesKey { get; set; }

        /// <summary>组内用于展示的名字（取第一份原始文件名）。</summary>
        public string DisplayName { get; set; }

        public PartSeriesIssueKind Kind { get; set; }

        /// <summary>直接给用户看的结论 + 下一步。</summary>
        public string Message { get; set; }
    }

    /// <summary>参与检查的一个文件（名字 + 字节数）。</summary>
    public struct PartFile
    {
        public string Name;
        public long Size;

        public PartFile(string name, long size)
        {
            Name = name;
            Size = size;
        }
    }

    /// <summary>参与「目录一致性」检查的一项：文件名 + 它将被写入（或已存在）的目录。</summary>
    public struct PartFileLocation
    {
        public string Name;
        public string Dir;

        public PartFileLocation(string name, string dir)
        {
            Name = name;
            Dir = dir;
        }
    }

    /// <summary>
    /// 分卷（<c>xxx.partNN.rar</c> / <c>xxx.partNN.exe</c> …）连续性预检。
    ///
    /// <para>
    /// 🚨 为什么需要（2026-11-29 复盘）：用户把 <c>K7866.part11/part13</c> 又加了一遍任务，
    /// 界面只显示“已加入队列”，没有任何地方提示「这套分卷现在到底齐不齐」。
    /// 而分卷包的失败模式很坑：**缺一卷 / 某一卷大小不对**，前面几十卷都白下 ——
    /// 解压时才报错，用户根本不知道是哪一卷的问题。
    /// </para>
    /// <para>
    /// 这个检查在入队时就能给出结论：缺哪几卷、哪一卷大小与首卷不一致、编号是否从 1 开始。
    /// 纯本地逻辑、不联网，因此放在 Core 里让自测直接覆盖（自测不引用 WPF 主项目）。
    /// </para>
    /// <para>
    /// ⚠️ 刻意**只检查、不拦截**：用户完全可能只下其中几卷（补下）。
    /// 结论交给上层决定是提示还是忽略，这里绝不 throw、绝不抛异常打断入队。
    /// </para>
    /// </summary>
    public static class PartSeriesCheck
    {
        // xxx.part01.rar / xxx.part1.exe / xxx.part0007.zip
        // 扩展名允许省略（有些整合包就是 xxx.part01）。
        private static readonly Regex PartPattern = new Regex(
            @"^(?<stem>.+?)\.part(?<num>\d{1,4})(?:\.(?<ext>[^.\\/]+))?$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        /// <summary>
        /// 从文件名里拆出「分卷组名 + 编号」。不是分卷命名时返回 false。
        /// </summary>
        /// <param name="fileName">只给文件名，不要带目录（带目录也只会取最后一段）。</param>
        /// <param name="seriesKey">组名，形如 <c>k7866.rar</c>（统一小写）。</param>
        /// <param name="number">卷号（1 起）。</param>
        public static bool TryParse(string fileName, out string seriesKey, out int number)
        {
            seriesKey = null;
            number = 0;
            if (string.IsNullOrWhiteSpace(fileName)) return false;

            string name = fileName;
            int cut = name.LastIndexOfAny(new[] { '\\', '/' });
            if (cut >= 0 && cut + 1 < name.Length) name = name.Substring(cut + 1);

            Match m = PartPattern.Match(name);
            if (!m.Success) return false;

            string stem = m.Groups["stem"].Value;
            if (string.IsNullOrEmpty(stem)) return false;

            int n;
            if (!int.TryParse(m.Groups["num"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out n)
                || n <= 0 || n > 9999)
                return false;

            string ext = m.Groups["ext"].Success ? m.Groups["ext"].Value : "";
            // 组的身份 = 前缀 + 扩展名：K7866.part01.rar 与 K7866.part02.rar 同组，
            // 但与 xxx.part01.zip 不同组。
            seriesKey = (stem + "." + ext).ToLowerInvariant();
            number = n;
            return true;
        }

        /// <summary>
        /// 检查一组文件里的所有分卷系列，返回所有问题（可能为空 = 没发现问题）。
        /// </summary>
        public static IReadOnlyList<PartSeriesIssue> Analyze(IEnumerable<PartFile> files)
        {
            var issues = new List<PartSeriesIssue>();
            if (files == null) return issues;

            // 组名 → (卷号 → 该卷的所有文件)
            var groups = new Dictionary<string, Dictionary<int, List<PartFile>>>(StringComparer.OrdinalIgnoreCase);
            var display = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            foreach (PartFile f in files)
            {
                string key;
                int num;
                if (!TryParse(f.Name, out key, out num)) continue;
                Dictionary<int, List<PartFile>> byNum;
                if (!groups.TryGetValue(key, out byNum))
                {
                    byNum = new Dictionary<int, List<PartFile>>();
                    groups[key] = byNum;
                    display[key] = f.Name;
                }
                List<PartFile> list;
                if (!byNum.TryGetValue(num, out list))
                {
                    list = new List<PartFile>();
                    byNum[num] = list;
                }
                list.Add(f);
            }

            foreach (var kv in groups)
            {
                string key = kv.Key;
                var byNum = kv.Value;
                // 只有一卷不成系列：用户很可能就是在**补下某一卷**。
                // 这时候拿“缺 part01~part10”去提示只是噪音（而且无从判断究竟缺多少）。
                if (byNum.Count < 2)
                    continue;

                string shown = display[key];
                int max = byNum.Keys.Max();
                int min = byNum.Keys.Min();

                if (min > 1)
                {
                    issues.Add(new PartSeriesIssue
                    {
                        SeriesKey = key,
                        DisplayName = shown,
                        Kind = PartSeriesIssueKind.NoFirstPart,
                        Message = string.Format(
                            "{0}：编号从 part{1:D2} 开始，缺前面的 part01~part{2:D2}。"
                            + "分卷包必须从第 1 卷开始，缺前面的卷解压会失败。",
                            shown, min, (min - 1)),
                    });
                }

                var missing = new List<int>();
                for (int i = 1; i <= max; i++)
                    if (!byNum.ContainsKey(i)) missing.Add(i);
                if (missing.Count > 0)
                {
                    issues.Add(new PartSeriesIssue
                    {
                        SeriesKey = key,
                        DisplayName = shown,
                        Kind = PartSeriesIssueKind.MissingPart,
                        Message = string.Format(
                            "{0}：这套分卷共 {1} 卷，缺 part{2}。补齐后再解压，否则一定报压缩包损坏。",
                            shown, max, JoinNumbers(missing)),
                    });
                }

                var dups = byNum.Where(x => x.Value.Count > 1).Select(x => x.Key).OrderBy(x => x).ToList();
                if (dups.Count > 0)
                {
                    issues.Add(new PartSeriesIssue
                    {
                        SeriesKey = key,
                        DisplayName = shown,
                        Kind = PartSeriesIssueKind.DuplicatePart,
                        Message = string.Format(
                            "{0}：part{1} 出现了 {2} 份，同一卷被加了不止一次。"
                            + "多出来的那一条会被跳过，建议取消重复任务。",
                            shown, JoinNumbers(dups), byNum[dups[0]].Count),
                    });
                }

                // 非末卷之间大小必须一致：分卷包是按固定大小切的，只有最后一卷可以更小。
                // 首卷大小未知（0）时跳过这条 —— 不拿未知当证据。
                long refSize = 0;
                int refNum = 0;
                foreach (int n in byNum.Keys.OrderBy(x => x))
                {
                    long s = byNum[n][0].Size;
                    if (s > 0) { refSize = s; refNum = n; break; }
                }
                if (refSize > 0)
                {
                    var bad = new List<string>();
                    foreach (int n in byNum.Keys.OrderBy(x => x))
                    {
                        if (n == max) continue;                 // 末卷允许更小
                        long s = byNum[n][0].Size;
                        if (s <= 0) continue;                   // 大小未知，不判
                        if (s != refSize)
                            bad.Add(string.Format("part{0:D2}（{1}，part{2:D2} 是 {3}）",
                                n, UtilFormat(s), refNum, UtilFormat(refSize)));
                    }
                    if (bad.Count > 0)
                    {
                        issues.Add(new PartSeriesIssue
                        {
                            SeriesKey = key,
                            DisplayName = shown,
                            Kind = PartSeriesIssueKind.SizeMismatch,
                            Message = string.Format(
                                "{0}：这几卷大小和首卷不一致，很可能是没下完整（不是完整分卷）：{1}。"
                                + "建议删掉它们重新下载，否则解压会报 CRC 错误。",
                                shown, string.Join("；", bad)),
                        });
                    }
                }
            }

            return issues;
        }

        /// <summary>
        /// 检查「同一组分卷是否被放到了不同目录」。
        ///
        /// <para>
        /// 2026-11-29 现场：<c>K7866.part01~10</c> 在 <c>E:\GAME\K7866</c>，
        /// 而 <c>part11/12/13/20/23</c> 被下到了 <c>E:\GAME</c>（下载目录改过一次）。
        /// 单看每个文件都没问题，但**整组不在一处 = 解压必然找不到卷**。
        /// 用户最后是自己发现的，程序从头到尾没提醒过。
        /// </para>
        /// <para>
        /// 这里只做**检测与提示**，不替用户搬文件：归并到哪个目录是用户的决定
        /// （可能故意把大分卷放别的盘）。
        /// </para>
        /// </summary>
        public static IReadOnlyList<PartSeriesIssue> AnalyzeLocations(IEnumerable<PartFileLocation> files)
        {
            var issues = new List<PartSeriesIssue>();
            if (files == null) return issues;

            var groups = new Dictionary<string, List<PartFileLocation>>(StringComparer.OrdinalIgnoreCase);
            foreach (PartFileLocation f in files)
            {
                string key;
                int num;
                if (!TryParse(f.Name, out key, out num)) continue;
                if (string.IsNullOrEmpty(f.Dir)) continue;
                List<PartFileLocation> list;
                if (!groups.TryGetValue(key, out list))
                {
                    list = new List<PartFileLocation>();
                    groups[key] = list;
                }
                list.Add(f);
            }

            foreach (var kv in groups)
            {
                if (kv.Value.Count < 2) continue;
                var dirs = new List<string>();
                foreach (var f in kv.Value)
                {
                    string full;
                    try { full = System.IO.Path.GetFullPath(f.Dir).TrimEnd('\\', '/'); }
                    catch { full = (f.Dir ?? "").TrimEnd('\\', '/'); }
                    if (!dirs.Contains(full, StringComparer.OrdinalIgnoreCase)) dirs.Add(full);
                }
                if (dirs.Count < 2) continue;
                issues.Add(new PartSeriesIssue
                {
                    SeriesKey = kv.Key,
                    DisplayName = kv.Value[0].Name,
                    Kind = PartSeriesIssueKind.SplitDirectories,
                    Message = string.Format(
                        "{0}：同一组分卷被分到了 {1} 个目录（{2}）。\n"
                        + "分卷包必须整组在同一个目录里，否则解压时会报「找不到下一卷」。"
                        + "建议把这一组统一放到一个目录再解压。",
                        kv.Value[0].Name, dirs.Count, string.Join("、", dirs.ToArray())),
                });
            }
            return issues;
        }


        /// <summary>把 [2,3,7] 拼成「02、03、07」。</summary>
        private static string JoinNumbers(IList<int> nums)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < nums.Count; i++)
            {
                if (i > 0) sb.Append('、');
                sb.Append(nums[i].ToString("D2", CultureInfo.InvariantCulture));
            }
            return sb.ToString();
        }

        /// <summary>极简体积格式化（Core 里不引 UI 层的 Util，避免反向依赖）。</summary>
        private static string UtilFormat(long bytes)
        {
            if (bytes <= 0) return "未知";
            string[] units = { "B", "KB", "MB", "GB", "TB" };
            double v = bytes;
            int u = 0;
            while (v >= 1024 && u < units.Length - 1) { v /= 1024; u++; }
            return v.ToString(u == 0 ? "0" : "0.##", CultureInfo.InvariantCulture) + " " + units[u];
        }
    }
}
