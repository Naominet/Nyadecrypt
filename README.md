<div align="center">
  <h1>Nyadecrypt</h1>
  <p><strong>CrackProof PE32/PE32+ 脱壳与 runtime-profile 重打包工具</strong></p>
  <p>
    <a href="https://github.com/Naominet/Nyadecrypt">GitHub</a>
    ·
    <a href="#快速开始">快速开始</a>
    ·
    <a href="#命令行参考">命令行参考</a>
    ·
    <a href="#runtime-profile">Runtime profile</a>
    ·
    <a href="TECHNICAL.md">技术原理</a>
    ·
    <a href="#局限与边界">局限与边界</a>
  </p>
  <p>
    <img alt="Python 3.8+" src="https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&logo=python&logoColor=white">
    <img alt="Windows PE32 / PE32+" src="https://img.shields.io/badge/Target-Windows%20PE32%20%2F%20PE32%2B-0078D4?style=flat-square">
    <img alt="AGPL-3.0-only" src="https://img.shields.io/badge/License-AGPL--3.0--only-663399?style=flat-square">
    <img alt="Bundled profiles" src="https://img.shields.io/badge/Profiles-4%20bundled-2EA44F?style=flat-square">
  </p>
</div>

Nyadecrypt 用于分析 CrackProof 保护的 Windows PE 文件。它读取文件中的加密信息块，逐层还原 CrackProof 的八阶段运行链，恢复程序映像、文件数据、导入表和 PE 元数据，并将结果写出为可继续分析的 PE 文件。

仓库同时提供 `Nyaencrypt.py`：在匹配的 runtime profile 支持下，将脱壳后的 PE32/PE32+ 程序重新编码为 CrackProof 数据链，用于格式研究、兼容性验证和加壳/脱壳回环测试。

> [!IMPORTANT]
> 本项目仅用于已获授权的软件分析、兼容性研究、教学和自有软件的数据恢复。请勿将其用于规避软件许可、窃取商业机密、分发他人软件或任何违法用途。CrackProof 是其权利人的商标或产品名称，本项目与 CrackProof 的权利人没有隶属或背书关系。

## 项目亮点

- **完整八阶段链**：从 Data1 信息块到 Data2 shell，再到 SecondStage 至 EighthStage，逐层解析并验证。
- **PE32 / PE32+ 双架构**：按 Optional Header 魔数自动识别，分别处理指针宽度、thunk、导入表和数据目录。
- **面向分析的 PE 重建**：修复节表、入口点、导入表、IAT、重定位、TLS、CLR/COR20 和 `.NET` metadata。
- **递归批量脱壳**：输入目录时递归扫描 `.exe` / `.dll`，单个文件失败不会中断整个批次。
- **Profile 驱动重打包**：内置 native EXE（PE32+）、native DLL（PE32/PE32+）和 .NET DLL（PE32+）profile，也可从样本提取专用 profile。
- **跨节布局回环**：通过文件尾 `CPXSECT` 元数据恢复目标的原始节表和头部布局，支持加壳后再脱壳的布局还原。
- **内置校验**：`Nyaencrypt.py` 默认重新解析输出并与目标程序区比较，发现不一致时返回非零退出码。
- **零第三方依赖**：仅使用 Python 标准库，AES 表在运行时生成，不需要外部表文件。

## 支持范围

| 目标类型 | 脱壳 | 重打包 | 默认 profile |
| --- | :---: | :---: | --- |
| Native EXE，PE32+ | 支持 | 支持 | `stub_profile.bin` |
| Native EXE，PE32 | 支持 | 需显式提供 PE32 EXE profile | 无内置 |
| Native DLL，PE32+ | 支持 | 支持 | `stub_profile_native_dll.bin` |
| Native DLL，PE32 | 支持 | 支持 | `stub_profile_native_dll_pe32.bin` |
| .NET DLL（PE32+，存在 CLR 目录） | 支持 | 支持，节布局须匹配 | `stub_profile_dotnet_dll.bin` |
| .NET EXE（PE32+，存在 CLR 目录） | 支持 | 需显式提供 managed EXE profile | 无内置 |

> [!NOTE]
> 上表描述的是当前实现的覆盖范围，不代表对所有 CrackProof 版本和所有壳布局的保证。内置 .NET DLL profile 为 PE32+；PE32 托管 DLL 需要另行提取兼容 profile。新的壳版本、特殊节布局或未分析的 stage 变体可能需要提取新 profile，或补充解析与候选验证逻辑。

## 系统要求

| 项目 | 要求 |
| --- | --- |
| Python | 3.8 或更高版本 |
| 操作系统 | Windows、macOS 或 Linux（工具本身跨平台，目标是 Windows PE） |
| 第三方包 | 无 |
| 内存 | 建议至少能容纳“输入文件 + 还原映像 + 临时缓冲”的峰值；大样本会显著增加占用 |

`Nyaencrypt.py` 会从同目录加载 `Nyadecrypt.py` 作为解析模块，并使用同目录下的 profile 文件；部署或复制工具时请保持这些文件在一起。

## 快速开始

克隆仓库并确认 Python 版本：

```bash
git clone https://github.com/Naominet/Nyadecrypt.git
cd Nyadecrypt
python3 --version
```

### 1. 脱壳单个文件

```bash
python3 Nyadecrypt.py protected.exe
```

输出文件名会在扩展名前插入 `.unpack`：

```text
program.exe  ->  program.unpack.exe
module.dll   ->  module.unpack.dll
```

### 2. 批量脱壳目录

```bash
python3 Nyadecrypt.py samples/
```

目录模式会递归扫描当前目录及子目录中的 `.exe` 和 `.dll`。未检测到 CrackProof 信息的 PE 会被跳过；单个文件失败不会中断后续文件。结束后会输出成功、跳过和失败数量。

### 3. 重新加壳

```bash
python3 Nyaencrypt.py program.unpack.exe --lz
```

默认输出为 `program.unpack.packed.exe`。`--lz` 会对可缩小的数据块启用真实 LZ 压缩；不加时仍会执行 LFSR 变换和 AES 加密，只是文件块按未压缩形式保存。

### 4. 完整回环示例

```bash
# CrackProof 样本 -> 可分析的平坦 PE
python3 Nyadecrypt.py sample.exe

# 重新编码为 CrackProof 数据链，并在写出后自动回环校验
python3 Nyaencrypt.py sample.unpack.exe --lz -o sample.repacked.exe
```

## 命令行参考

### Nyadecrypt.py

```text
python Nyadecrypt.py <input_file_or_folder> [aes_tables_dir]
```

| 参数 | 必需 | 说明 |
| --- | :---: | --- |
| `input_file_or_folder` | 是 | 待处理的 PE 文件，或包含 PE 文件的目录 |
| `aes_tables_dir` | 否 | 兼容旧版的外部 AES 表目录；默认直接在代码中生成标准 AES 表，通常无需指定 |

行为说明：

- 仅处理 `.exe` 和 `.dll` 扩展名；其他扩展名直接跳过。
- 通过 PE Optional Header 魔数识别 PE32（`0x10B`）和 PE32+（`0x20B`）。
- 文件模式成功返回 `0`，处理失败返回 `1`，参数或路径错误返回 `2`。
- 目录模式只统计失败文件；没有失败时返回 `0`。

### Nyaencrypt.py

```text
python Nyaencrypt.py [-h] [-o OUTPUT] [--lz] [--no-overlap] [--no-verify]
                     [--no-imports] [--aes-dir AES_DIR]
                     [--input-layout {auto,flat,file}]
                     target [profile]
```

| 参数 | 说明 |
| --- | --- |
| `target` | 待加壳的 PE32/PE32+ 文件 |
| `profile` | 可选，显式指定 runtime profile；省略时按目标类型自动选择 |
| `-o`, `--output` | 指定输出路径 |
| `--lz` | 对可缩小的块启用真实 LZ 压缩，建议保留 |
| `--input-layout` | 输入布局：`auto`（默认）、`flat`（文件偏移等于 RVA）或 `file`（普通磁盘 PE） |
| `--aes-dir` | 兼容旧版的外部 AES 表目录；默认在代码中生成 |
| `--no-overlap` | 仅调试：将程序限制在 `info3` 之前，可能丢弃尾部 |
| `--no-verify` | 仅调试：跳过写出后的内部回环验证 |
| `--no-imports` | 仅调试：跳过目标导入名称的 Data7 混淆 |

> [!WARNING]
> `--no-overlap`、`--no-verify` 和 `--no-imports` 会生成不完整或未经验证的产物，只应在定位格式问题时使用。正常发布和回环测试不要添加这些参数。

退出码：

| 退出码 | 含义 |
| ---: | --- |
| `0` | 命令成功，默认验证通过 |
| `1` | 内部回环验证失败，输出不可信 |
| `2` | 输入、profile、格式或运行环境校验失败 |
| `130` | 用户中断 |

## Runtime profile

`Nyaencrypt.py` 不是“任意 PE 一键生成完整 stub”的编译器。它复用某个 CrackProof 样本的运行时布局、stage 数据、AES 调度和 LZ 符号表，因此必须有与目标匹配的 profile。

### 自动选择

| 目标类型 | 自动选择 | 状态 |
| --- | --- | --- |
| Native DLL，PE32+ | `stub_profile_native_dll.bin` | 内置 |
| Native DLL，PE32 | `stub_profile_native_dll_pe32.bin` | 内置 |
| .NET DLL（PE32+，存在 CLR 目录） | `stub_profile_dotnet_dll.bin` | 内置，要求节布局兼容 |
| Native EXE，无 CLR 目录 | `stub_profile.bin` | 内置，当前为 PE32+ |
| .NET EXE（PE32+，存在 CLR 目录） | 无默认 | 显式拒绝，需手动提供 managed EXE profile |

> [!IMPORTANT]
> 自动选择只按“EXE/DLL”和“是否存在 CLR 目录”分类，不会替代 profile 的架构匹配。内置 `stub_profile.bin` 是 PE32+ 原生 EXE profile；处理 PE32 原生 EXE 时必须显式传入同架构、同壳版本的 profile。

### 显式指定 profile

```bash
python3 Nyaencrypt.py target.dll custom.profile.bin --lz -o target.packed.dll
```

profile 必须与目标的以下属性匹配：

- PE32 / PE32+ 架构；
- EXE / DLL 类型；
- CrackProof 壳版本与 stage 布局；
- 节布局：.NET DLL 必须与 profile 完全兼容；native 目标支持跨节布局，但 profile 必须来自可解析的同壳版本；
- CLR 目录和 COR20/metadata 的加载器可见布局（托管目标）。

### 从样本提取 profile

```bash
python3 Nyaencrypt.py extract protected_sample.dll custom.profile.bin
```

提取后可以用于同布局目标：

```bash
python3 Nyaencrypt.py target.dll custom.profile.bin --lz -o target.packed.dll
```

> [!CAUTION]
> profile 文件是经过 zlib 压缩的 Python `pickle` 数据，加载时可能执行任意代码。只加载自己生成或来自可信来源的 profile，不要打开未知的 `.bin` profile。

## 输入布局

`Nyaencrypt.py` 接受两种目标布局：

| 布局 | 含义 |
| --- | --- |
| `file` | 普通磁盘 PE，节数据位于实际文件偏移 |
| `flat` | 平坦 RVA 映像，文件偏移与 RVA 对齐 |
| `auto` | 自动检测，默认值 |

`Nyadecrypt.py` 的 PE32+ 输出通常是平坦 RVA 映像；PE32 输出会进一步整理为更接近常规磁盘布局的形式。一般情况下保持 `auto` 即可；仅当自动识别不适用时才手工指定。

## 验证与排错

### 正常输出

脱壳器会打印 PE 类型、`info[]`、各 stage 的地址与大小、文件块数量、导入恢复结果和最终输出路径。加壳器在写出文件后会默认重新解析输出，并打印：

```text
VERIFY OK: embedded program reconstructs to the target (import-dir diffs only)
```

如果看到 `VERIFY FAIL`，说明输出中的程序区与目标不一致，不应继续使用该产物。

### 常见错误

| 错误信息 | 含义 | 处理方式 |
| --- | --- | --- |
| `target is not a PE file` | 输入缺少 MZ/PE 签名 | 确认输入是有效 PE |
| `unsupported optional-header magic` | 不是 PE32/PE32+，或头已损坏 | 修复或重新获取样本 |
| `managed EXE needs ... profile` | 没有托管 EXE 的默认 profile | 提取兼容 profile 并显式传入 |
| `profile not found for native DLL` | 缺少对应架构的 native DLL profile | 恢复内置 profile，或提取兼容 profile |
| `managed PE layout is incompatible` | 目标节布局与托管 DLL profile 不匹配 | 使用同布局样本重新提取 profile |
| `managed target became native` | 输出丢失加载器可见的 CLR 信息 | 使用正确的托管 DLL profile，不要强制 native profile |
| `target image ... exceeds ... info3` | 使用 `--no-overlap` 时目标超出可打包范围 | 去掉 `--no-overlap` 或换用更大的兼容 stub |
| `VERIFY FAIL` | 内部回环验证发现程序区不一致 | 检查 profile、布局和输入；不要使用该输出 |

### 运行验证建议

格式解析成功不等于程序可以在 Windows 上正常运行。建议在隔离虚拟机或沙箱中测试输出文件，并优先验证：

1. 加载器是否能映射镜像并解析导入；
2. 入口点是否落在有效代码区；
3. TLS、重定位和 CLR 目录是否与目标匹配；
4. 程序主流程是否在无壳环境下正常执行。

## 项目结构

| 路径 | 说明 |
| --- | --- |
| `Nyadecrypt.py` | CrackProof 脱壳器，支持 PE32/PE32+、单文件和目录批处理 |
| `Nyaencrypt.py` | Profile 驱动的 CrackProof 重打包器，默认 pack 模式，另提供 `extract` 子命令 |
| `stub_profile.bin` | 内置 native PE32+ EXE runtime profile |
| `stub_profile_native_dll.bin` | 内置 native PE32+ DLL runtime profile |
| `stub_profile_native_dll_pe32.bin` | 内置 native PE32 DLL runtime profile |
| `stub_profile_dotnet_dll.bin` | 内置 .NET DLL runtime profile |
| `TECHNICAL.md` | 格式、八阶段链、加密原语、PE 修复和 profile 机制的详细说明 |
| `LICENSE` | GNU Affero General Public License v3.0 |

## 技术文档

更深入的原理和实现细节见 **[TECHNICAL.md](TECHNICAL.md)**，包括：

- CrackProof 文件布局与 `info[]` 字段语义；
- Stage 1 至 Stage 8 的定位、解密、校验与数据流；
- Data1–Data8 变换、AES-256-CBC、LZ 和 LFSR 自定义解密器；
- `compressedInfo` 文件块、zeroList、overlap 还原；
- PE 节表、导入表、IAT、重定位、TLS、COR20/BSJB 的修复策略；
- `TemplateProfile` 的捕获、序列化、自动选择和加壳流程；
- `CPXSECT` 尾部元数据与目标布局回环（当前实现同布局和跨布局输出都会写入）；
- 候选评分、失败关闭策略、兼容性边界和扩展方法。

## 局限与边界

- **Profile 驱动，而非 donorless 编译器**：当前实现依赖具体 CrackProof 样本的 runtime layout 和 stub 数据，不能脱离样本为任意 PE 生成完整 native stub。
- **布局覆盖有限**：已分析的壳版本和节布局可以处理；新的 stage 变体可能需要扩展解析器或提取新 profile。
- **输出布局不保证逐字节等于原始未保护文件**：脱壳结果面向分析，节表、导入表和文件对齐可能被重排。`CPXSECT` 回环在受支持布局下以恢复目标布局为目标，但不应视为所有样本的普遍保证。
- **导入表可能被重建或迁移**：PE32 路径可能将导入描述符和名称迁移到 `.kmiat`，以保持加载器兼容；这不改变导入语义，但会改变文件布局。
- **托管目标有额外约束**：.NET DLL 要求 profile 的 CLR RVA 和节布局与目标兼容；内置 .NET DLL profile 为 PE32+，.NET EXE 没有内置 profile。
- **Native PE32 EXE 需要显式 profile**：内置 native EXE profile 是 PE32+；自动选择只按 EXE/DLL 和 CLR 目录分类，不会按位数拒绝 PE32 EXE，因此务必显式传入同架构 profile。
- **调试选项会破坏产物**：`--no-overlap`、`--no-verify`、`--no-imports` 只用于格式定位，不应进入发布流程。
- **没有运行时兼容性保证**：项目验证的是格式解析和程序区回环，不覆盖所有 Windows 版本、加载器行为、反篡改检查或程序自身完整性校验。
- **大文件内存开销高**：实现会在内存中保存输入、还原映像和临时表；处理超大样本前应评估内存。

## 安全与合规

- 仅在拥有明确授权的环境中使用本项目。
- 不要分发受版权保护的样本、脱壳产物或提取出的 profile。
- profile 使用 `pickle`，加载不可信文件可能导致任意代码执行。
- 脱壳输出可能仍包含原程序的敏感逻辑或数据，请按授权范围保管和处理。
- 本项目不提供绕过许可证、激活机制或 DRM 的功能，也不对使用者的行为承担责任。
- 本项目按现状提供，不附带任何明示或暗示担保。

## 贡献

欢迎提交 Issue 和 Pull Request。报告问题时请尽量提供：

- CrackProof 壳版本、样本类型（EXE/DLL、PE32/PE32+、native/.NET）；
- 输入文件的节布局和关键头部字段（无需上传完整受版权保护样本）；
- 完整的脱壳/加壳日志和退出码；
- 最小可复现步骤，以及期望行为与实际行为。

提交代码前建议：

1. 保持单文件脚本和零第三方依赖的现有结构；
2. 对新增布局优先增加结构验证和候选评分，而不是堆叠样本专属绝对偏移；
3. 运行 `python3 -m py_compile Nyadecrypt.py Nyaencrypt.py`；
4. 对加壳改动执行默认回环验证，确保 `VERIFY OK`；
5. 在提交说明中清楚描述兼容性影响。

## License

本项目采用 [GNU Affero General Public License v3.0 only](LICENSE) 许可证。

Copyright © 2026 Nyadecrypt contributors.
