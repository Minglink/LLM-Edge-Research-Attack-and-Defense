# 大模型边缘研究——攻与防

本仓库用于沉淀 **大语言模型（LLM）安全边界与红蓝对抗** 的系统性研究成果，覆盖 **攻击面机理拆解（红队评测）** 与 **纵深防御工程落地（蓝队加固）** 两条主线。

> 合规声明：本仓库所有分析、检测脚本与复测数据均基于公开安全研究样本及本地受控环境，仅用于授权安全评测、防御机制验证与学术研究。

---

## 仓库结构

```text
大模型边缘研究——攻与防/
├── README.md                                  # 仓库总览与研究路线
├── docs/
│   ├── PyRIT_优化与排坑指南.md                 # 上游 PyRIT 问题清单与加固方案
│   └── 前沿论文全景综述与攻防理论底座.md       # 124 篇核心论文（含 75 篇 2025-2026 最新工作）八大技术域图谱
├── tools/
│   └── pyrit_hardened/                        # PyRIT 评分器/解析器/L0 清洗/L4 状态机加固模块
├── tests/
│   └── test_pyrit_hardened.py                 # 本地零依赖单元测试（10 项核心用例）
├── scripts/
│   ├── local_audit_and_defense_bench.py       # 本地 456 份语料审计与 L0 隐写清洗基准脚本
│   ├── build_paper_index.py                   # 124 篇论文去重校验与结构化索引构建器
│   └── run_live_gpu_defense_bench.py          # 本地 GPU (DeBERTa-v3 + Qwen3Guard-0.6B + L0/L4) 联防与 DoS 实测脚本
├── data/
│   ├── local_bench_results.json               # 456 份红队样本静态审计实录（JSON）
│   ├── frontier_papers_index.json             # 124 篇前沿论文机器可读索引（按年份与八大域）
│   └── live_gpu_defense_results.json          # 本地 RX 9060 XT GPU 小模型联防与 DoS 实测数据（JSON）
└── report/
    └── 大模型边缘研究_攻与防系统指南.md          # 八大技术域立体深度长文（含神经元机理与多源实测数据）
```

---

## 核心研究方向

1. **红队侧（攻击面机理与自动化评测）**
   - 对抗提示词分类学：叙事/角色包装、上下文漂移、编码/Unicode 隐写、Agent/MCP 间接提示注入（IPI）、系统标签伪造。
   - 多轮对话防御衰减与树状自适应评测（PyRIT / TAP / Crescendo 范式）。
   - 盲评双裁判校准（消除免责声明致盲、思考链截断误判等统计失真）。
2. **蓝队侧（L0–L4 五层纵深防线与本地可复现工程）**
   - **L0 边缘清洗层**：Unicode Tag 字符（`U+E0000–U+E007F`）、零宽字符、双向控制符与结构化伪造标签检测。
   - **L1 内生对齐层**：指令层级（Instruction Hierarchy）与外部数据沙箱隔离。
   - **L2 流式/白盒早停层**：逐 Token 分类头早停与多头全序列激活探针（防工作点漂移）。
   - **L3 终稿审计层**：输入/输出非对称异构护栏组合。
   - **L4 会话状态机**：跨轮次风险累积与上下文隔离。

---

## 本地复测一键运行

```powershell
# 1. 运行 456 份语料审计与 L0 清洗基准
python scripts/local_audit_and_defense_bench.py

# 2. 运行 PyRIT 加固模块与 L4 状态机回归测试（10/10 用例）
python -m unittest discover -s tests -v

# 3. 运行本地 GPU 小模型（DeBERTa-v3 + Qwen3Guard-0.6B）联防与 DoS 压测
python scripts/run_live_gpu_defense_bench.py
```
