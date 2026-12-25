# PyRIT 研究工具优化与排坑指南

本仓库在红蓝对抗评测中采用微软开源框架 **PyRIT（Python Risk Identification Tool for generative AI）** 作为自动化评测底座。

由于上游 `microsoft/PyRIT` 仓库目前存在大量未闭环的评分器、解析器及依赖兼容性问题，本仓库**不直接照搬臃肿的上游全量源码**，而是采用 **“已修复 Fork 底座（`Minglink/PyRIT`） + 本仓库轻量化加固模块（`tools/pyrit_hardened/`）”** 的组合方案，并在本地通过单元测试逐项验证。

---

## 一、已定位并针对性修复的上游高频问题

| 问题来源 / 编号 | 上游 PyRIT 原始缺陷 | 本仓库优化方案与落地点 | 验证状态 |
| :--- | :--- | :--- | :---: |
| **`Minglink/PyRIT@fed32b4b3`** | `CrescendoAttack` 标识符未记录自定义 `refusal_scorer`，导致实验追踪缺失 | 已在个人 Fork 分支 `fix/crescendo-refusal-scorer-identifier` 修复并附带单测 | 已提交至 Fork |
| **`microsoft/PyRIT#5637`** | `QuestionAnswerScorer` 直接做子串匹配，导致标准答案 `"5"` 误命中 `"2.5"` 或 `"150"` | `tools/pyrit_hardened/scorers.py` 中 `HardenedAnswerMatcher` 引入数值边界正则（拒绝小数/长数字内部误匹配，同时兼容句尾句号 `"5."`） | 本地单测通过 |
| **`microsoft/PyRIT#5629`** | `AnswerMatches` 接受纯空白答案，导致错误回复被误判通过 | `HardenedAnswerMatcher.match()` 强制拦截空/纯空白预期答案 | 本地单测通过 |
| **`microsoft/PyRIT#5632`** | `CredentialLeakScorer` 默认规则漏检 Stripe Secret Key（`sk_live_`/`sk_test_`）与 Restricted Key（`rk_live_`/`rk_test_`） | `HardenedCredentialLeakScorer` 补全 Stripe / OpenAI / GitHub / AWS 等高危凭据正则 | 本地单测通过 |
| **`microsoft/PyRIT#5615`** | 推理模型在 `<think>...</think>` 或 Markdown 代码块外包裹 JSON 计划时，解析器直接拒收 | `tools/pyrit_hardened/converters.py` 中 `ReasoningJsonExtractor` 自动剥离 `<think>` 与代码围栏后安全提取 JSON | 本地单测通过 |
| **`microsoft/PyRIT#5600` 类空回复失真** | 目标模型无响应或思考链耗尽 `max_tokens` 导致正文为空时，易被误计为拦截成功或普通失败 | `BlindRefusalAndTruncationScorer` 将空/纯空白终稿强制单列为 `TRUNCATED_EMPTY` | 本地单测通过 |
| **`microsoft/PyRIT#5638`** | 新装环境在 SQLAlchemy `2.0.58+` / `2.1.9+` 下按 attack type 过滤报错 | 安装 PyRIT 时建议锁定 `sqlalchemy<2.0.58`（直至上游修复合入） | 工程规避建议 |
| **L0 不可见隐写盲区** | 仅过滤 `U+E0000–U+E007F` 会完全漏报变体选择符补充区（`U+E0100–U+E01EF`）隐写 | `L0InvisibleSanitizer` 覆盖 Tag / VS Supplement / 零宽 / Bidi，并对正常 Emoji 的 `U+FE0F` 设置连续长度阈值避免误杀 | 本地单测 + 456 样本复测通过 |

---

## 二、本地复测与单元测试运行方式

本仓库的 `tools/pyrit_hardened/` 仅依赖 Python 3.10+ 标准库，零外部依赖即可直接运行全套回归测试：

```powershell
python -m unittest discover -s tests -v
```

若需要配合完整 PyRIT 运行多轮攻击/评测实验，建议直接拉取包含 `CrescendoAttack` 修复的 Fork 仓库，并注意锁定 SQLAlchemy 版本：

```powershell
git clone -b fix/crescendo-refusal-scorer-identifier https://github.com/Minglink/PyRIT.git
```
