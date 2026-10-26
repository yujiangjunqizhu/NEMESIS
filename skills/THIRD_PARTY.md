# 第三方内容来源与许可

本目录下的技能与参考文档，有一部分方法来自以下开源项目。这里的文本是**改写与提炼**，
不是逐字复制；原项目的版权与许可归原作者，链接保留以便追溯。

| 来源 | 许可 | 用在哪里 |
|---|---|---|
| [P4nda0s/reverse-skills](https://github.com/P4nda0s/reverse-skills) | MIT | `reverse-engineer-anything/references/struct-recovery.md`（从内存访问模式恢复结构体的方法）；`references/ida-workflows.md`（IDAPython/IDALib 批注与 Appcall 的可选工作流） |
| [dslsdzc/rev-skills](https://github.com/dslsdzc/rev-skills) | Apache-2.0（代码）/ CC BY 4.0（文档） | `reverse-engineer-anything/references/address-space.md`（RVA/VA/文件偏移/loader offset 的换算方法）；`scripts/skillcheck.mjs`（技能自检思路：frontmatter 规范、引用可解析、体积预算、不写死本机路径） |
| [haikow/claude-reverse-skills](https://github.com/haikow/claude-reverse-skills) | MIT（reverse-engineering skill） | `reverse-engineer-anything/references/anti-analysis.md`（反分析迹象清单的组织方式） |
| [index-login/MobileRE-Skill](https://github.com/index-login/MobileRE-Skill) | MIT | `reverse-engineer-anything/references/mobile-native.md`（Android 攻击面分诊、native `.so` 审计与函数命名方法）；`scripts/elf_emu.py`（单函数离线仿真的设计思路） |

## 没有采纳的部分

- **整库搬运 122 个技能**：维护成本与上下文占用都不可控，且上游自己的审计记录显示
  事实性缺陷会持续出现。只按需改写少数与本平台工具链对得上的方法。
- **依赖 IDA / IDA-NO-MCP 的专用流程**：本平台以 REA（Ghidra 为主）为引擎，
  照搬会引入一个我们没有的商业依赖。
- **破解 / DRM / 反作弊 / 游戏 / 区块链等方向**：超出"授权范围内的漏洞研究"这个定位。
- **绕过客户端安全护栏的运行时补丁类工具**：明确不集成、不引用。
- **MobileRE-Skill 的 Frida 模块与设备工具**（25 个 monitor/bypass 脚本、脱壳与
  anti-detection 工具）：需要真机、root/Frida 环境和运行时注入，且 anti-detection
  属于规避检测的能力，超出本平台"静态 + 离线仿真"的边界。只吸收其分析结构与
  native 审计方法，不搬运脚本。

## 许可兼容性

NEMESIS 以 AGPL-3.0 发布。MIT、Apache-2.0 与 CC BY 4.0 都允许以兼容方式并入
AGPL 作品；上述内容保留署名，衍生部分同样以 AGPL-3.0 提供。