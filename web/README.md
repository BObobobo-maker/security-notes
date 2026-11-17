# Web 笔记

> 起步中：PortSwigger Web Security Academy（Apprentice 路线）+ 本地靶场（DVWA / 自建 range）。

## 学习计划

- [ ] Apprentice：SQLi（带外/登录绕过）、XSS（存储型/反射型）、CSRF、文件上传、路径穿越、命令注入
- [ ] 每题按「发现 → 验证 → 影响 → 修复建议」四段写笔记
- [ ] 从 Apprentice 过渡到 Practitioner 时，开始练 Burp 的 Repeater / Intruder / Turbo Intruder
- [ ] 只在**授权范围**内测试（学校/靶场/自己搭的环境），永远不碰未授权目标

## 笔记索引

- [00_最小知识清单](00_最小知识清单.md) —— 二进制/游戏安全方向的 Web "够用标准"（10 项，每周 2×20 分钟）
- [01_sqli_与_文件包含_2026-11-17](01_sqli_与_文件包含_2026-11-17.md) —— SQL 注入判断流程 + php://filter 读源码原理

（每打完一个 lab / 靶场写一篇，放这里）

## 目标

- 2027 年暑假前：能独立完成 Apprentice 全部 + 部分 Practitioner，有一份自己的漏洞报告样例
- 校招时：Web 作为二进制安全之外的第二个方向，避免只会 pwn
