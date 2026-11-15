# CVE 复现

> 目标：每月 1 个 CVE 复现。每个目录一篇分析报告 + 可复现的 harness / PoC / ASAN 日志。
> 方法：补丁 diff → 回退修复前版本 → 写 harness → 触发 crash → 分析根因 → 写报告。

## 已完成

| CVE | 组件 | 类型 | 修复提交 | 目录 |
|---|---|---|---|---|
| CVE-2022-40674 | libexpat < 2.4.9 | heap-use-after-free（doContent） | `4a32da87` | [expat-CVE-2022-40674](expat-CVE-2022-40674/) |

## 每个复现包含

```
README.md     分析报告（漏洞信息 / 根因 / 复现 / 影响 / 修复建议）
build.sh      一键编译两个版本 + 跑 PoC
repro.c       harness
poc.bin       PoC 输入
out_vuln.txt  有洞版本的 ASAN 报告
out_fixed.txt 修复版本输出（验证不再崩）
fix.diff      上游修复提交
```
