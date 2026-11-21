# CVE 复现

> 目标：每月 1 个 CVE 复现。每个目录一篇分析报告 + 可复现的 harness / PoC / ASAN 日志。
> 方法：补丁 diff → 回退修复前版本 → 写 harness → 触发 crash → 分析根因 → 写报告。

## 已完成

| CVE | 组件 | 类型 | 修复版本 | 目录 |
|---|---|---|---|---|
| CVE-2022-40674 | libexpat < 2.4.9 | heap-use-after-free（doContent） | 2.4.9 | [expat-CVE-2022-40674](expat-CVE-2022-40674/) |
| CVE-2018-13785 | libpng ≤ 1.6.34 | 整数回绕 → 除零（DoS） | 1.6.35 | [libpng-CVE-2018-13785](libpng-CVE-2018-13785/) |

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

## 写报告的框架

- 通用骨架：`_模板_报告.md`（7 模块：摘要 / 漏洞信息 / 根因 / 复现 / 影响 / 修复 / 附录）
- 写作流程：桌面 `漏洞挖掘学习\漏洞复现报告_框架与流程.md`
- 原则：事实自己核对（hash、行号、版本），表达可以借助 AI；报告要能让别人照着复现。
