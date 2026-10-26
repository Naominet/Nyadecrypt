# Nyadecrypt 技术原理与实现细节

本文说明 `Nyadecrypt.py` 与 `Nyaencrypt.py` 的实现原理，包括 CrackProof 文件布局、八阶段解密链、Data1–Data8 变换、AES/LZ/LFSR 处理、PE 重建、runtime profile 和布局回环。

> 本文根据当前仓库源码和已分析样本归纳，不是 CrackProof 官方格式文档。不同壳版本可能改变字段偏移、stage 大小或加密参数；实现中的候选搜索和结构验证就是为了覆盖这些差异。

## 1. 总体架构

仓库包含两个单文件工具：

```text
Nyadecrypt.py
  受保护 PE
    -> 解析 Data1 / Data2
    -> 走完 SecondStage 到 EighthStage
    -> 还原 compressedInfo 文件块
    -> 修复 PE 头、节表、导入表、TLS、CLR
    -> 输出 .unpack.exe / .unpack.dll

Nyaencrypt.py
  脱壳后的 PE + runtime profile
    -> 将目标程序区编码成 compressedInfo 数据块
    -> 重建 Data1 / Data2 / 最终 stage 数据
    -> 写出一个新的 CrackProof 格式 PE
    -> 默认重新解析输出并做程序区回环校验
```

设计目标：

1. **格式保真**：尽量复用原壳的 stage 布局、AES 调度、LZ 符号表和 metadata 块，而不是自定义容器。
2. **候选验证**：对可能变化的偏移，不只尝试一个硬编码值，而是枚举候选并用范围、结构和解密结果筛选。
3. **失败关闭**：导入、重定位、TLS、COR20 等关键目录无法验证时，宁可清除或拒绝输出，也不保留会导致加载器崩溃的伪数据。
4. **可回环**：加壳器默认用脱壳器重新解析自己的输出，比较程序区是否一致。

术语约定：

- **RVA**：相对虚拟地址，映像加载后的地址减去 `ImageBase`；
- **VA**：虚拟地址，通常等于 `ImageBase + RVA`；
- **file offset**：PE 文件中的实际字节偏移；
- **donor / 模板**：提供 runtime profile 和 stub 的原始 CrackProof 样本；
- **profile**：从 donor 提取的运行时布局、密钥表、stage 数据和 stub 字节集合。

## 2. 文件布局

### 2.1 顶层布局

一个典型的 CrackProof PE 文件可以概括为：

```text
+0x0000  DOS header / DOS stub / PE header
+0x1000  Data1：8 个加密 DWORD（32 字节）
...      Data2：加密的 shell 区域
...      Data2 原始尾部
...      compressedInfo 指向的压缩数据块
...      PE 节数据 / overlay
```

`Data1` 固定在文件偏移 `0x1000`。`Data2` 的实际文件偏移为：

```text
data2_file_offset = info[4] + 0x1000
```

`Data2` 的总长度为 `info[5]`，其中前 `decrypt_size` 字节需要经过 Data2 解密，剩余部分按原样复制。`decrypt_size` 的计算为：

```text
decrypt_size = info[6] - info[3] + 0x2000
```

文件数据区的起始偏移 `compress_data_offset` 由文件偏移 `0x1080` 的字段推导：

```text
compress_data_offset = ((~u32(file, 0x1080)) & 0xFFFFFFFF) + 0x1000
```

在已知 profile 中，它还满足：

```text
compress_data_offset = info[4] + 0x1000 + info[5]
```

也就是 `Data2` 区域结束、压缩数据块开始的位置。`compressedInfo` 中的 `src` 字段是相对于 `compress_data_offset` 的偏移，而不是绝对文件偏移。

### 2.2 `info[]` 字段

`decrypt_data1()` 解出 8 个 32 位字段。当前实现实际使用到的语义如下：

| 索引 | 含义 | 说明 |
| ---: | --- | --- |
| `info[0]` | 解密种子 | Data1、Data2 的滚动异或初值 |
| `info[1]` | 格式标记 | 固定为 `0x4E4E4F4B`，即 ASCII `KONN` |
| `info[2]` | 未命名常量 | 观测值随样本变化，例如 `0x196C`、`0x1B5C`；当前不用于分支 |
| `info[3]` | Data2 目标基址 | shell/数据区在还原映像中的 RVA 基址；也是 metadata 和 `compressedInfo` 的参照点 |
| `info[4]` | Data2 源偏移基数 | 实际文件偏移为 `info[4] + 0x1000` |
| `info[5]` | Data2 区域总长度 | 包含加密 shell 和原始尾部；`Data2` 结束后紧接压缩数据区 |
| `info[6]` | shell RVA | shell 区域在映像中的起始位置，也是 SecondStage 定位的锚点附近 |
| `info[7]` | 未命名常量 | 已知样本中为 `0xA0`，当前不作为分支依据 |

> `info[2]` 和 `info[7]` 的具体含义没有在源码中显式命名。这里只描述观测到的用途，避免把它们误解为稳定的公开格式版本号。

### 2.3 Stage 描述符

多数 stage 使用 16 字节描述符，可视为一个四元组：

```text
struct StagePair {
    uint32_t src;       // 加密数据在映像中的 RVA
    uint32_t s_size;    // 加密数据大小
    uint32_t dst;       // 解压/解密后的目标 RVA
    uint32_t d_size;    // 解压后的目标大小
};
```

还原流程是：

```text
读取 pair
  -> AES-256-CBC 解密 src 指向的数据
  -> 用 Data3 解密 pair 自身
  -> 用自定义字节 LUT 做流变换
  -> 如果 s_size != d_size，执行 LZ 解压
  -> 得到下一 stage 的数据
```

`decrypt_and_decompress()` 就是这一流程的统一实现。

## 3. 八阶段解密链

代码中的阶段编号和名称如下。注意 `ForthStage`、`SevenStage` 是源码沿用的命名，分别对应 FourthStage 和 SeventhStage。

| 阶段 | 代码标签 | 主要作用 | 产物 |
| ---: | --- | --- | --- |
| 1 | `DecryptData1` | 解密 Data1 信息块 | `info[0..7]` |
| 2 | `DecryptData2` | 解密 shell 并构造内存映像 | 接近运行时 RVA 布局的缓冲区 |
| 3 | `SecondStage` | 取得后续 stage 的地址、密钥、校验值 | ThirdStage 描述符 |
| 4 | `ThirdStage` | 解析 `infoTable`、key slots、复制操作 | 下一阶段的描述符和密钥表 |
| 5 | `ForthStage` | 解密/解压第四层 | FifthStage 数据 |
| 6 | `FifthStage` | 解密/解压第五层 | SevenStage 数据 |
| 7 | `SevenStage` | 解密/解压第七层，定位最终 stage 密钥 | EighthStage 数据 |
| 8 | `EighthStage` | 取得文件数据描述、LFSR、AES 调度、导入信息 | `compressedInfo`、metadata 等 |

### 3.1 Stage 1：Data1

`Data1` 是位于文件偏移 `0x1000` 的 8 个 DWORD。解密使用滚动异或：

```text
tmp = raw[0]
info[0] = tmp

for i in 0..6:
    val = raw[i + 1]
    info[i + 1] = (tmp ^ val) & 0xFFFFFFFF
    tmp = ((i * i) ^ (((tmp + val) & 0xFFFFFFFF) - i)) & 0xFFFFFFFF
```

`info[1]` 必须等于 `0x4E4E4F4B`，否则工具认为文件没有 CrackProof 保护（或不是可识别的变体）。加密方向是同一组等式的逆运算，见 `encrypt_data1_info()`。

### 3.2 Stage 2：Data2

`Data2` 把加密的 shell 数据解密到 `info[3]` 指定的 RVA 基址。解密也是滚动异或：

```text
tmp = (info[0] + (~decrypt_size & 0xFFFFFFFF)) & 0xFFFFFFFF

for i in 0..(decrypt_size / 4 - 1):
    plain = tmp ^ cipher_dword[i]
    tmp = ((i * i) ^ ((tmp + cipher_dword[i] + i) & 0xFFFFFFFF)) & 0xFFFFFFFF
```

之后，工具把 `Data2` 区域末尾的原始尾部复制到 `info[3] + decrypt_size`，长度是 `info[5] - decrypt_size`。这样构造出的 `data` 缓冲区就是后续 stage 使用的“内存映像”，其中的数据按 RVA 寻址。

脱壳器还会执行两个兼容性 fixup：

```text
w32(data, info[3], 0x1000)
data[:0x1000] = file_data[:0x1000]
```

前一个 fixup 把 Data2 目标首 DWORD 写成 `0x1000`，属于脱壳器工作映像的兼容性修正；后一个把原始 PE 头复制回映像，以便后续 header checksum、节表和目录解析在已知状态下工作。加壳器在保存 `raw_shell` 时保留 Data2 的原始明文（首 DWORD 仍为 0），不会把这两个 fixup 写回，从而保证 `encrypt_data2_shell()` 能精确还原原始字节。

### 3.3 Stage 3：SecondStage

在 PE32+ 路径中，工具在 shell 区域中扫描锚点：

```text
在 [info[6], info[6] + 0x3000) 内查找 u32 == info[3]
再在锚点后 [0x20, 0x60) 内查找 u32 == info[6]
```

找到后，`fcs = anchor + delta` 作为 first-stage checksum 的地址。SecondStage 的位置由 `fcs + 0x40` 的 pair 给出，解密 key 为：

```text
second_stage_key = header_checksum ^ first_stage_cs ^ raw_second_stage_key
```

`header_checksum` 来自 `fcs + 0x80` 开始的 checksum pair 链；`first_stage_cs` 来自 `fcs`；`raw_second_stage_key` 来自 `anchor + 0x14`。然后用 `decrypt_data3(..., shift=21)` 解密 SecondStage 的 pair。

SecondStage 内部包含：

- `thirdStageKey`、`forthStageKey`；
- 各 stage 的 checksum pair；
- ThirdStage、ForthStage、FifthStage、SevenStage、EighthStage 的 16 字节 pair；
- `Kernel32.dll` 字符串和导入相关数据。

PE32+ 路径使用 `Kernel32.dll\0` 作为内部锚点，计算 key 区域和 checksum pair 的相对偏移；如果找不到该字符串，则回退到基于 `ss_size - 0x10C8` 的统一偏移。PE32 路径使用固定布局加 `ss_size - 0xBC0` 的偏移修正。

### 3.4 Stage 4：ThirdStage

ThirdStage 由 SecondStage 中的 `thirdStageKey` 和 pair 解密。PE32+ 使用固定的 `decrypt_data3(..., shift=19)`；PE32 会在多个 shift 值中尝试，并以能否找到合法 `infoTable` 作为成功条件。

`infoTable` 是一组 16 字节记录。当前实现识别的记录类型包括：

| 类型 | 含义 | 处理 |
| ---: | --- | --- |
| `1` 或 `0x11` | 加密/数据块描述 | 对记录偏移 `+4` 执行 Data4 解密 |
| `2` | 复制操作表 | 读取 `+4` 指向的复制记录，逐条 Data5 解密并复制 |
| 其他 | 结束或未使用 | 停止或跳过 |

复制记录同样是 16 字节：

```text
uint32_t src;
uint32_t s_size;
uint32_t dst;
uint32_t d_size;
```

当 `s_size == 0` 时结束。只有 `src != 0`、`dst != 0` 且 `d_size == s_size` 时才执行复制。

`keys_addr = infoTable - 0x58`。key slots 以两组、每组 32 字节的形式排列；每组内部每隔 8 字节读取一个 DWORD，读取前先做 Data4 解密。最终得到 4 个关键偏移：

| 索引 | 用途 |
| ---: | --- |
| `key_offsets[0]` | 文件数据块的 LZ Huffman 解码表 |
| `key_offsets[1]` | stage 数据的 LZ Huffman 解码表 |
| `key_offsets[2]` | 文件数据块的 AES-256 解密密钥调度 |
| `key_offsets[3]` | stage 数据的 AES-256 解密密钥调度 |

这个映射在 `decrypt_and_decompress()` 和最终文件循环中可以直接对照：stage 使用 `[3]`/`[1]`，文件块使用 `[2]`/`[0]`。

### 3.5 Stage 5–7：Forth、Fifth、Seven

这三层使用相同的 `decrypt_and_decompress()`，区别在于密钥来源和 pair 的位置。

以 PE32+ 为例，关键推导为：

```text
forth_key = header_checksum ^ checksum(second_stage_cs)
            ^ advance_key(raw_forth_key, 4)

fifth_key = header_checksum ^ checksum(forth_stage_cs)
            ^ u32(forth_region + forth_region_size - 4)

seven_key = header_checksum ^ checksum(fifth_stage_cs)
            ^ (~u32(fifth_start + candidate_offset))
```

`advance_key(key, n)` 不是简单的加法，而是按阶段递增的累加：

```text
for m in 0..n-1:
    for i in 1..(m+1)*100:
        key = (key + i) & 0xFFFFFFFF
```

SevenStage 的密钥候选不是在单一固定偏移上硬编码，而是：

1. 先尝试一组已知的候选偏移；
2. 再扫描 FifthStage 后半段的非零 DWORD；
3. 对每个候选执行完整的解密/解压，只有能得到合法 SevenStage 起始地址时才接受。

这样做的原因是不同样本的 `sevenKey` 位置会变化，且部分合法 key 并不呈现可打印 ASCII 特征。

### 3.6 Stage 8：EighthStage

EighthStage 是最终数据描述层，包含：

- `compressedInfo` 表指针；
- `importTable` 指针；
- 文件 checksum 表；
- 文件级 LFSR/custom decryptor；
- AES 密钥调度和 LZ 表的位置；
- 文件数据块描述和 zeroList；
- 原始入口点、数据目录等 metadata。

PE32+ 路径先通过 `SevenStage` 中的 LFSR 块定位 `customDecryptor`，再在 `customDecryptor` 之前枚举 `eighthStageKey` 候选。每个候选都执行一次完整的 `decrypt_and_decompress()`，以 EighthStage 起始地址是否落在映像范围内作为接受条件。

PE32 路径还会使用 EighthStage 中的 `0x7679` 标记定位最终字段簇。标记附近偏移对应：

```text
importTable      = marker + 0x18
fileChecksums    = marker + 0x30
compressedInfo   = marker + 0x40
zeroList         = marker + 0x48
fileLFSR         = marker + 0x4B4
```

如果标记不存在，则回退到基于 `ss_shift` 的历史固定偏移。PE32 native DLL 的 EighthStage 更短，因此不能假设这些偏移总是落在 stage 内。

## 4. 加密原语 Data1–Data8

| 原语 | 作用 | 核心算法 | 典型使用者 |
| --- | --- | --- | --- |
| Data1 | 解密 `info[]` | 滚动 XOR + 索引混合 | 文件入口 |
| Data2 | 解密 shell | 滚动 XOR | Stage 2 |
| Data3 | 解密 stage 描述符 | DWORD XOR、循环右移、逐项减法 | stage pair、ThirdStage |
| Data4 | 区域字节变换 | 基于 VA 派生 key 的 ROR5 LUT | ThirdStage 记录、key slots、metadata 外层 |
| Data5 | 区域/记录字节变换 | 基于 VA 派生 key 的 ROR6 LUT | 记录、metadata 内层、zeroList |
| Data6 | 生成自定义解密器 | LFSR + x86 指令序列 | SevenStage、文件级 LFSR |
| Data7 | 导入名称混淆 | 半字节交换 + 递减 key | DLL/函数名 |
| Data8 | `.text` 页变换 | 页内 XOR | 部分 EXE 的代码段 |

### 4.1 Data3

解密方向：

```text
v = cipher ^ key
key = key + i
v = ror32(v, shift)
v = v - i
```

加密方向为：

```text
v = plain + i
v = rol32(v, shift)
cipher = v ^ key
key = key + i
```

`key` 在每条 DWORD 后递增 `i`。SecondStage 使用 `shift=21`，ThirdStage 在 PE32+ 使用 `shift=19`；PE32 会尝试 `19, 21, 17, 23, 15, 25, 13, 11`。

### 4.2 Data4 与 Data5

两者都是字节级 LUT：

```text
Data4:
    key1 = ((va >> 8) + va) & 0xFF
    key2 = (key1 + 1) & 0xFF
    v = ror5(byte) ^ key2
    v = ror5(v) ^ key1
    v = ror5(v)

Data5:
    key1 = va & 0xFF
    key2 = (key1 + 1) & 0xFF
    v = ror6(byte) ^ key2
    v = ror6(v) ^ key1
    v = ror6(v)
```

每处理一个字节，`key1` 和 `key2` 都递增 1。实现预先构建 256×256 的字节 LUT，避免逐字节计算旋转。`decrypt_data4()` 读取一个 8 字节头（`va`、`size`）后处理整个区域；`decrypt_data5()` 直接接收 `va` 和 `size`。

### 4.3 Data6 与自定义解密器

`decrypt_data6(data, addr)` 读取 `data[addr + 95]` 作为长度（通常 10–95 字节），用 LFSR 对前 `sz` 字节做 XOR：

```text
lfsr = 1
for byte:
    for bit in 0..7:
        byte ^= (lfsr & 1) << bit
        lfsr <<= 1
        if lfsr & 0x8000:
            lfsr ^= 0x8003
        lfsr &= 0xFFFF
```

解密后的字节序列是一段极小的 x86 风格指令流。`generate_custom_decryptor()` 解析以下 opcode：

| opcode | 操作 |
| --- | --- |
| `0x04` | `ADD AL, imm8` |
| `0x2C` | `SUB AL, imm8` |
| `0x34` | `XOR AL, imm8` |
| `0x90` | `NOP` |
| `0xC0` | `ROL/ROR AL, imm8`（Group 2） |
| `0xC3` | `RET` |
| `0xFE` | `INC/DEC AL`（Group 4） |

解析结果被编译成一个 256 字节查找表，并同时生成 `bytes.translate()` 使用的映射表。这样每个数据块只需一次 C 层 `translate`，而不是在 Python 中逐字节解释指令。

### 4.4 AES-256-CBC

壳中保存的是**解密轮密钥调度**，不是原始 AES key。布局为：

```text
key_off + 0x00: 保留字段
key_off + 0x02: uint16 rounds
key_off + 0x04: 轮密钥数据
```

`aes_decrypt(data, data_off, size, key_off)`：

- 按 16 字节块处理；
- 使用四张 T-table 和逆 S-box；
- CBC 链接，IV 固定为 0；
- 最后一轮使用逆 S-box 组合。

四张 T-table 是 Td0 的循环移位副本，逆 S-box 按 `0x01010101` 复制成 32 位字表；每张表 256 个 `uint32`，全部是标准 AES 常量。已知 profile 的轮数为 14，对应 AES-256。

`Nyaencrypt.py` 的 `derive_aes_encrypt_keys()` 从解密调度反推加密调度，`aes_encrypt_cbc()` 则执行相反方向的 CBC 加密。AES 表是标准常量，由 `gen_aes_tables()` 在运行时生成；如果存在旧式 `aes_*` 文件，也可以通过 `--aes-dir` 加载。

### 4.5 LZ 解压

`decompress(data, data_off, dest, key_off, s_size, d_size)` 读取一个 3 字节表项：

```text
uint16 code_word;
uint8  code_len;
```

符号的含义由 `code_word & 0x300` 决定：

| 类型 | 含义 |
| --- | --- |
| `0x000` | 字面量：写入 `code_word & 0xFF` |
| `0x100` | 计数前缀：`tmp = (tmp << 8) \| byte` |
| `0x200` | 重复/填充：长度 `tmp * op_data`，支持 1/2/4 字节模式 |
| `0x300` | 回溯复制：长度 `op_data`，距离 `tmp + copy_len` |

解压器会检查：

- 源区间和目标区间；
- `tmp2 + copy_len <= d_size`；
- 回溯距离不能超过已输出长度；
- 最终输出必须恰好等于 `d_size`。

`Nyaencrypt.py` 的 `parse_huffman()` 反向遍历解码表，得到 `symbol -> (code, length)`；`compress()` 使用贪心 LZ77 + RLE 生成兼容码流。压缩器只使用解码表中实际存在的符号，无法编码时回退到 no-LZ 块。它不是最优压缩器，目标是生成壳可以正确解码的流，而不是追求最高压缩率。

### 4.6 Data7：导入名称混淆

`decrypt_data7(data, offset, key)` 处理以 NUL 结尾的字符串：

```text
for each byte:
    b = ((b << 4) | (b >> 4)) & 0xFF
    b = (b - key) & 0xFF
    if b == 0:
        b = (-key) & 0xFF
    data[i] = b
    key = (key + 67) & 0xFF
```

初始 key 为字符串 RVA 的低 8 位。DLL 名称和函数名都可能被混淆；函数名位于 `IMAGE_IMPORT_BY_NAME` 的 `Hint` 之后，因此解密时使用 `name_rva + 2` 和 `name_rva & 0xFF`。加密方向见 `encrypt_data7()`。

### 4.7 Data8：`.text` 页变换

部分 EXE 的 `.text` 还经过页级变换。每个 4KB 页只修改 255 个位置：

```text
k = ror32(page_key, 15)

for bi in 1..255:
    rk = ror32(k, 15)
    ri = (rk + bi) & 0xFFFFFFFF
    k = (ri + bi) & 0xFFFFFFFF
    index = page_base + bi * 16 + (ri & 0xF)
    data[index] ^= k & 0xFF
```

页密钥有两个候选公式：

```text
key = page_index + 1
key = 0x8000 * (page_index + 1)
```

实现通过统计“被修改位置在变换后变成 `0xCC`（int3 对齐填充）的比例”来选择公式。正确公式会显著提高 `0xCC` 命中数；如果最佳候选不能明显超过未变换基线，则认为 `.text` 已是明文并跳过。PE32+ 路径对 DLL 直接跳过 Data8；PE32 路径则通过基线判断 DLL 的 `.text` 是否已经是最终形式。

## 5. 文件数据还原

### 5.1 `compressedInfo`

EighthStage 中的 `compressedInfo` 指向一组 16 字节记录：

```text
uint32_t src;       // 相对于 compress_data_offset 的源偏移
uint32_t s_size;    // 磁盘上的加密块大小
uint32_t dst;       // 还原后的目标 RVA
uint32_t d_size;    // 还原后的目标大小
```

记录本身经过 Data5（内层）和 Data4（外层）加密。遇到 `s_size == 0` 的记录时结束。

### 5.2 单块处理管线

```text
读取密文块
  -> AES-256-CBC 解密（key_offsets[2]）
  -> Data6 自定义 LUT 变换（file_dec）
  -> 如果 s_size != d_size，LZ 解压（key_offsets[0]）
  -> 写入 dst
```

注意顺序：解压是最后一步，AES 和 LUT 都作用于压缩后的数据。加壳器的编码顺序完全相反：

```text
明文块
  -> 可选 LZ 压缩
  -> 逆向 LUT 变换
  -> AES-256-CBC 加密
  -> 写入 compressedInfo 指向的数据区
```

### 5.3 Overlap 与临时密钥缓存

CrackProof 的 native overlap 设计允许目标映像的尾部覆盖 shell 区域：运行时先由 shell 完成解密，再把目标程序写到 `[info[3], target_image)`，最后跳转到 OEP。因此：

- `compressedInfo` 记录的目标区间可能覆盖 `compressedInfo` 表本身；
- 也可能覆盖 AES 调度和 LZ 表所在的区域；
- 目标尾部中未存储的零页，在运行时应当保持为零。

脱壳器的处理顺序是（PE32+ overlap 路径；PE32 也会在解码前读完 zeroList 和 compressedInfo）：

1. **在开始解码前读完所有 `compressedInfo` 记录和 zeroList 记录**，避免解压过程覆盖尚未读取的表项；
2. 按所有记录的 `dst + d_size` 和 `CPXSECT` 中的目标 `SizeOfImage` 扩展缓冲区；
3. 把 AES 调度和 LZ 表复制到映像之上的 scratch 区域；
4. 清空 `[info[3], image)` 的尾部，使未覆盖区域还原为目标 BSS 的零；
5. 再逐块解密/解压；
6. 删除 scratch 区域。

这解决了“分组大块解压覆盖控制表”和“目标尾部没有记录但 packed 文件中残留 shell 数据”两个问题。

### 5.4 zeroList

zeroList 是另一组记录：

```text
uint32_t src;
uint32_t s_size;
```

它表示需要在最终映像中清零的区域。PE32+ 路径在文件块解压之后执行；PE32 路径在文件块解压之前执行。两种顺序都对应各自壳版本的运行时行为，不能简单统一。

### 5.5 Metadata 布局 A/B

原始入口点和 16 个数据目录保存在 `info[3]` 附近的两个可能布局中，均使用 Data5 加密：

| 布局 | 起始位置（相对 `info[3]`） | 长度 | EP 字段（相对 `info[3]`） | 数据目录（相对 `info[3]`） | 适用 |
| --- | --- | ---: | ---: | ---: | --- |
| B（新壳默认） | `+0x10` | `0x290` | `+0x20` | `+0x30` | 多数现代样本 |
| A（旧壳） | `+0x40` | `144` | `+0x40` | `+0x50` | 旧布局 |

PE32+ 路径同时解密 A 和 B，优先选择 EP 落在映像范围内的 B；如果 B 的 EP 越界，再尝试 A。PE32 路径先看 `info[3]+0x10` 的首 DWORD 是否大于 `0x10000` 来判断布局，再选择对应分支。

metadata 中保存的是原始入口点和完整数据目录，因此最终 PE 头不能直接信任 packed 文件自身的 EP/目录字段。

## 6. PE 重建

### 6.1 平坦映像与 compact 布局

脱壳过程中，所有 RVA 都按“文件偏移 == RVA”的方式访问。因此最直接的输出是一个平坦 RVA 映像：

```text
file_offset == RVA
SizeOfRawData == VirtualSize
PointerToRawData == VirtualAddress
```

PE32+ 路径通常直接写出这种平坦映像。PE32 路径在写出前调用 `compact_memory_image_to_pe()`，把各节数据按 RVA 取出，裁剪尾部零字节，按 `FileAlignment` 重新排列，并重建：

- `SizeOfRawData`；
- `PointerToRawData`；
- `FileAlignment`；
- `SizeOfHeaders`；
- 输出文件长度。

这使 PE32 输出更接近常规磁盘 PE，同时保持 RVA 内容不变。`CPXSECT` 回环路径会根据目标原始头决定输出 flat 还是 compact。

### 6.2 节表

初始阶段会把 packed 文件的节表改成：

```text
SizeOfRawData = VirtualSize
PointerToRawData = VirtualAddress
```

并按节名调整权限：

- `.rdata` 改为可读写，因为加载器要写入解析后的 IAT；
- PE32 的 `.idata` 改为可读写；
- cross-layout packed 文件将所有节设为 RWX，避免目标节继承 donor 的只读/仅执行权限而在 OEP 处 fault。

随后根据目标头或 `CPXSECT` 恢复节数量、节名、RVA、VirtualSize 和原始节表。多余的旧壳节表项会被清零。

### 6.3 导入表

导入恢复有两类路径：

1. **原始 Import Directory 仍可用**：直接遍历 IDT，对 DLL 名和函数名执行 Data7 解密，并修正 Import/IAT 目录。
2. **Import Directory 不可用或需要重建**：根据 IAT、字符串和 thunk 结构重建 IDT。

PE32 路径还有一个特殊处理：`move_pe32_imports_to_kmiat()` 会把导入描述符、OriginalFirstThunk、名称字符串搬到最后一个节，重命名为 `.kmiat`，并设置 RWX；IAT 保留在原 `.idata` 范围。这样既保持加载器可写 IAT，又避免导入描述符落在被壳压缩/清零的区域。

native PE32 DLL 不走 `.kmiat` 迁移：它已经带有加载器可用的 IDT/IAT，强行搬移可能导致 `LdrpSnapModule` 在 TLS/DllMain 之前崩溃。

导入遍历的关键点：

- IDT 以 `NameRVA == 0` 的项结束，而不是盲目相信目录大小；
- PE32 使用 4 字节 thunk 和 `0x80000000` ordinal 标志；
- PE32+ 使用 8 字节 thunk 和 `0x8000000000000000` ordinal 标志；
- DLL 名称解密前会检查是否已经是可打印 ASCII 的 `.dll`/`.exe` 字符串，避免二次解密；函数名则检查是否已经是可打印 ASCII；
- 解密后统一转小写，处理 `KeRnEl32.dLl` 之类的变体；
- PE32+ 会根据实际 thunk 范围重新计算 IAT Directory；PE32 路径按参考行为把 IAT Directory 清零，但 IDT 仍指向真实 IAT。

### 6.4 入口点

入口点优先从 metadata 的 EP 字段恢复。若 metadata 不可靠，才回退到 packed 文件头。

部分 SEGA 系统组件的 metadata EP 为 0，但导入表包含 `mscoree.dll`。这类程序看似 .NET stub，实际需要 native 入口。工具会在 `.text` 起始处写入一个 6 字节跳转桩：

```asm
FF 25 <disp32>    ; jmp qword ptr [mscoree IAT slot]
```

并把 EP 指向该桩，使加载器能够进入 `_CorExeMain`，同时配合清除伪 COR20 目录避免托管加载器误解。

### 6.5 重定位

只有满足以下条件的 Base Relocation 目录才会保留：

- 每个块 page 按 `0x1000` 对齐；
- 块大小至少 8、按 4 对齐、不越界；
- 重定位项类型只包含 `0`、`3`、`10`；
- 至少存在一个有效块和条目。

校验失败时，清除 Base Relocation 目录和 `DllCharacteristics` 中的相关标志，避免加载器在入口点之前解引用伪数据。

### 6.6 TLS

TLS 目录的处理因架构而异：

- **PE32+**：如果 TLS 目录指向全零的 `IMAGE_TLS_DIRECTORY64`，直接清除目录，避免 `LdrpAllocateTlsEntry` 解引用空指针。
- **PE32**：CrackProof 可能保留 TLS 目录 RVA 但清空其内容。工具优先从原始保护文件的 RVA 映射恢复 24 字节 TLS 目录和模板；失败时尝试在 `.tls`/`.data` 中合成一个最小 TLS 状态；再失败则清除目录。
- PE32 的合成路径会使用 `.data` 末尾 16 字节作为 TLS index/callback 的 scratch，并清零该区域。

### 6.7 CLR / COR20 / BSJB

对于原始 CrackProof 样本，`.NET` 的 COR20 header 和 BSJB metadata 通常不被 Stage 8 文件块覆盖，而是保留在保护文件的原始 RVA 映射位置。脱壳器会：

1. 读取 CLR 目录的 RVA/size；
2. 通过保护文件的节表把 RVA 映射到文件偏移；
3. 验证 COR20 的 `cb == 0x48`；
4. 复制 COR20 header；
5. 验证 metadata 以 `BSJB` 开头并复制；
6. 按需恢复 `.NET Resources`。

如果 COR20 目录存在但 `cb == 0`，说明是壳留下的伪目录，工具会清除它，避免 Windows 把 native 映像误判为托管程序。

对于 `CPXSECT` 重打包产物，payload 中已经包含最终明文 metadata，因此不再从 packed 文件复制，避免读到 donor stub 的错误区域。

### 6.8 其他头部字段

- `Subsystem` 保留保护文件的值；
- 文件长度按 `SizeOfImage` 补齐或截断；
- `DllCharacteristics` 在重定位无效时清理不兼容标志；
- `.rdata` / `.idata` 的写权限按加载器需要调整；
- 输出扩展名保持 `.exe` / `.dll` 类型。

### 6.9 PE32 与 PE32+ 的关键差异

| 项目 | PE32 | PE32+ |
| --- | --- | --- |
| Optional Header 魔数 | `0x10B` | `0x20B` |
| 指针/thunk 宽度 | 4 字节 | 8 字节 |
| 数据目录基址 | `pe + 0x78` | `pe + 0x88` |
| Ordinal 标志 | `0x80000000` | `0x8000000000000000` |
| TLS 结构 | `IMAGE_TLS_DIRECTORY32` | `IMAGE_TLS_DIRECTORY64` |
| SecondStage 偏移修正 | `ss_size - 0xBC0` | `ss_size - 0x10C8` |
| ThirdStage 解密 | 多 shift 尝试 | 优先 `shift=19` |
| EighthStage 字段 | `0x7679` 标记 + 固定偏移回退 | LFSR 距离评分 + 指针扫描 |
| 文件 LFSR 选择 | 实际解码首块验证 | `fileCS` 距离评分 + 回退 |
| 输出布局 | compact | flat（除非 `CPXSECT` 指定 compact） |
| 导入表 | 可能迁移到 `.kmiat` | 原位修复并重建 IAT 范围 |

## 7. 加壳器与 Runtime Profile

### 7.1 为什么需要 profile

CrackProof 的 stub 不是通用运行时。它包含：

- 特定版本的 stage 代码和偏移；
- 固定的 shell 大小、`info[3]`、`info[6]` 和 `decrypt_size`；
- AES 解密调度和 LZ Huffman 表；
- 特定节布局、metadata 块位置和 loader-visible 区域；
- 启动时需要的导入和环境初始化代码。

因此 `Nyaencrypt.py` 采用 **profile 驱动**：从一个可完整解析的带壳样本中提取 `TemplateProfile`，再用它作为模板重新编码目标程序。

### 7.2 `TemplateProfile` 字段

| 字段 | 含义 |
| --- | --- |
| `info` | Data1 解出的 8 个字段 |
| `pe` | packed 模板的 PE header 偏移 |
| `image_size` | 模板的 `SizeOfImage` |
| `decrypt_size` | Data2 解密区域大小 |
| `compress_data_offset` | 压缩数据区起始文件偏移 |
| `raw_shell` | Data2 解密后的原始 shell 明文（不含 unpacker fixup） |
| `decoded_image` | 文件数据循环结束后的工作映像 |
| `key_offsets` | AES/LZ 四个关键表偏移 |
| `eighth_start` | EighthStage 在映像中的地址 |
| `file_dec` | 文件级 Data6 custom decryptor 的 LUT |
| `compressed_info_addr` | `compressedInfo` 记录表地址 |
| `compressed_records` | 原始记录列表 |
| `file_cs_addr` | 文件 checksum 表地址 |
| `data4_va` / `data4_sz` | Data4 外层加密区域 |
| `meta_off` / `meta_size` | metadata 块位置和大小 |
| `meta_ep_rel` | metadata 内 EP 字段的相对偏移 |
| `meta_plain` | metadata 解密后的明文 |
| `meta_ep` | 原始入口点 |
| `zero_list_addr` | PE32 profile 的 zeroList 地址（可选） |

### 7.3 Profile 序列化

`extract` 命令把 profile 保存为：

```python
zlib.compress(pickle.dumps({
    'file_data': bytes(fd),   # 原始 packed 模板的完整字节
    'prof': prof,             # TemplateProfile 实例
}, 9))
```

因此 profile 不只是一个 JSON 配置，而是包含完整 donor stub 和 Python 对象的二进制包。它有几个直接后果：

- profile 通常有数百 KB 到数 MB；
- profile 与壳版本、架构、节布局强绑定；
- `pickle.loads()` 可以执行任意构造的代码，**绝不能加载不可信 profile**；
- 修改 profile 可能同时改变 shell、stage 和 payload 布局，必须重新做回环验证。

### 7.4 自动选择

`_do_pack()` 的选择顺序：

```text
显式提供 profile
  -> 使用显式 profile

否则：
  存在 CLR 目录且是 DLL
    -> stub_profile_dotnet_dll.bin
  是 DLL 且 PE32
    -> stub_profile_native_dll_pe32.bin
  是 DLL 且 PE32+
    -> stub_profile_native_dll.bin
  存在 CLR 目录且是 EXE
    -> 拒绝（没有内置 managed EXE profile）
  其他 EXE
    -> stub_profile.bin
```

注意：自动选择没有对 “native EXE 的 PE32/PE32+” 做进一步区分，内置 `stub_profile.bin` 是 PE32+。PE32 native EXE 需要显式提供同架构 profile，不能直接使用默认 profile。

### 7.5 加壳流程

```text
1. 读取目标 PE，规范化为 file-offset == RVA 的平坦映像
2. 解析目标节表、导入目录、CLR 目录和 PE32/PE32+ 类型
3. 选择 profile
4. 将目标程序区写入 profile.decoded_image 的副本
5. 对目标导入名称执行 Data7 混淆
6. 扫描非零 4KB 页，按连续页合并成块（单块上限 1MB）
7. 对每个块执行 LZ（可选）-> 逆向 LUT -> AES-256-CBC
8. 构造 compressedInfo 记录和 zeroList 终止项
9. 写入目标 EP/数据目录到 metadata，并按 Data5/Data4 加密
10. 重新加密 Data1 info[] 和 Data2 shell
11. 重建 packed PE 头、节表和节数据
12. 写入 CPXSECT 尾部元数据（当前实现同布局和跨布局都会写入）
13. 重新解析输出并比较程序区
```

`load_target_image()` 在 `auto` 模式下，如果输入长度覆盖 `SizeOfImage` 且所有节的 `PointerToRawData == VirtualAddress`，按 `flat` 处理；否则按普通磁盘 PE 的节表把各节展开到 RVA 位置。`--input-layout flat/file` 可以覆盖自动判断。

### 7.6 块编码

`encode_block_nolz()`：

```text
plaintext
  -> inverse_translate_table(file_dec)
  -> AES-256-CBC encrypt（加密调度由解密调度反推）
```

`encode_block()`：

```text
plaintext
  -> LZ compress（如果表中有可用符号且压缩后更小）
  -> inverse_translate_table(file_dec)
  -> AES-256-CBC encrypt
```

如果 LZ 压缩不可用或没有缩小，则退回 no-LZ，令 `s_size == d_size`。解码器会把 `s_size == d_size` 视为“不需要 LZ 解压”。

`compressedInfo` 记录按 4 字节对齐追加到 payload 后面。目标映像中的零页不生成记录，因为运行时映像初始为零；这是压缩率和记录数量的重要优化。

### 7.7 同布局与跨布局

**同布局**（目标节表与 donor 模板一致）：

- `_rebuild_packed_header()` 用目标节名、VirtualSize、RVA 和权限重写 packed 节表；
- `relocate_sections()` 把 packed 节数据页移动到 payload 之后；
- 保留 stub 的入口点，加载器先执行 stub；
- 目标程序区由 `compressedInfo` 还原；
- 当前实现同样追加 `CPXSECT`，用于恢复目标头部和确认 `.text` 已为明文。

**跨布局**（目标节表与 donor 不同）：

- 保留 donor 的节表和导入目录，使 Windows 能正确映射并启动 stub；
- 将 donor 所有节设为 RWX，避免目标节落在 donor 的只读/仅执行区域；
- 目标程序区完全由 payload 还原；
- 在文件尾部追加 `CPXSECT` 元数据，供脱壳器恢复目标节表和头部；
- 托管目标如果节布局不兼容，直接拒绝，而不是输出伪 native DLL。

### 7.8 `CPXSECT` 尾部格式

`Nyaencrypt.py` 在输出文件末尾追加该元数据。源码注释将 trailer 描述为跨布局机制，但当前 `pack_program()` 对同布局和跨布局输出都会写入；两者都由脱壳器用来恢复目标头部。

```text
payload
uint32_t crc32(payload)
uint32_t payload_len
uint8_t  magic[8] = "CPXSECT\0"
```

`payload` 为：

```text
uint32_t nsec;
uint32_t simg;       // SizeOfImage
uint32_t shdr;       // SizeOfHeaders
uint32_t flags;      // bit0 = SKIP_D8，bit1 = 目标导入名已 Data7 加密

uint8_t  section_table[nsec * 40];
uint32_t hdr_len;    // 可选，旧格式没有
uint8_t  header[hdr_len];  // 目标原始 PE 头，长度由 hdr_len 指定
```

作用：

- Windows 加载器忽略 PE overlay，因此不影响 packed 文件启动；
- 脱壳器在读取文件时最先解析该 trailer；
- 用目标原始节表和头部恢复最终 PE，而不是使用 donor 的布局；
- `SKIP_D8` 告诉脱壳器 payload 中的 `.text` 已是最终明文，不要再执行 Data8；
- `bit1` 让脱壳器按目标 thunk 宽度反向执行 Data7，而不是按 packed stub 的导入表。

### 7.9 .NET 加载器可见视图

托管 DLL 不能只把 CLR 数据放进压缩层。Windows 和 .NET 反射工具会在 stub 运行前读取加载器可见的 COR20 和 metadata。因此加壳器会：

1. 要求目标 CLR RVA 与 profile 的 CLR RVA 一致；
2. 要求目标 metadata 以 `BSJB` 开头；
3. 通过 packed PE 的节表把 CLR RVA 和 metadata RVA 映射到 raw 文件偏移；
4. 把目标 COR20 header 和 BSJB metadata 直接写入 packed 文件的对应 raw 区域；
5. 验证输出仍然是 DLL，且 CLR 目录/metadata 可见。

如果目标节布局与 profile 不匹配，或 CLR 数据无法映射到 loader-visible 的 `SizeOfRawData` 范围，工具会抛出 `managed PE layout is incompatible` 或 `packed CLR metadata ...`，拒绝生成输出。

### 7.10 回环验证

默认验证不是运行程序，而是：

```text
packed output
  -> unpack_template() 重新解析
  -> 得到 decoded_image
  -> 与目标平坦映像逐字节比较
```

允许的差异只包括：

- `compressedInfo` 表本身（加壳器会重写记录）；
- 目标导入目录所在的整个节（导入描述符、ILT、IAT 和名称字符串在 decoded image 中处于 Data7 混淆状态）；
- 内部 `_verify_decoded_image()` 还会允许调用方显式指定的 patch 区域（仅调试使用）。

验证通过时打印 `VERIFY OK`；否则打印差异范围并返回 `1`。这能验证“编码/解码链是否正确”，但不能证明：

- Windows 加载器一定能加载；
- stub 在特定系统版本上一定能启动；
- 目标程序的运行时完整性检查不会被触发；
- 所有 TLS/异常处理/延迟导入行为都正确。

因此仍建议在隔离虚拟机中做实际运行测试。

## 8. 兼容性策略

当前实现大量使用“候选 + 验证”，而不是单一固定偏移。典型策略包括：

### 8.1 Shell 锚点

PE32+ 用 `info[3]` 和 `info[6]` 的双重匹配定位 shell anchor，避免把普通数据误认为 anchor。PE32 用 `find_tbl()` 扫描 `info[6]` 附近的候选，并检查 `candidate + 0x58` 指向合法数据。

### 8.2 SecondStage 内部偏移

PE32+ 优先用 `Kernel32.dll\0` 字符串定位 key/checksum 区域；找不到时回退到 `ss_size - 0x10C8` 的统一偏移。这样既覆盖标准布局，也覆盖字符串存在但整体平移的变体。

### 8.3 infoTable

不假设 `infoTable` 在固定地址，而是扫描 ThirdStage 中满足以下条件的记录：

```text
type in (1, 0x11)
type_at_+0x10 == 2
```

并验证 `type 1` 记录中的地址落在映像范围内。找到后再反推 `keys_addr = infoTable - 0x58`。

### 8.4 Stage 密钥

SevenStage 和 EighthStage 的密钥候选会枚举已知偏移、扫描非零 DWORD、遍历 `customDecryptor` 前的数据块，并对每个候选执行完整的解密/解压。只有得到合法 stage 起始地址的候选才会被接受。

### 8.5 文件 LFSR

PE32+ 会收集 EighthStage 中所有 LFSR 候选，优先选择其 `fileCS` 指针最接近 `info[3]` 且位于其后的候选；如果失败，再回退到最后一个具有合法指针的候选。PE32 则用 `file_lfsr_validates()` 实际解码第一个压缩块来验证候选。

### 8.6 `compressedInfo`

对 EighthStage 数据区中的所有指针做 trial Data5 解密，检查解出的四元组是否满足：

- `0 < s_size < 0x200000`；
- `src + compress_data_offset + s_size <= len(file)`；
- `dst >= 0x1000`；
- `dst + d_size <= len(image)`；
- `d_size >= s_size`。

然后优先选择指针位置最接近 `info[3]` 的候选，因为真实的 `compressedInfo` 通常位于 metadata 之后不远处，而诱饵指针更靠后。

### 8.7 metadata

同时尝试 Layout A/B，按 EP 是否落在映像范围内选择。数据目录候选会检查 IDT 的 `NameRVA` 是否非零，而不是只信任某一个字段。

### 8.8 Data8

用 `0xCC` 命中率比较两个页密钥公式和“不变换”基线，只有当最佳公式明显优于基线时才应用变换。PE32+ 要求最佳候选至少达到基线的 2 倍；PE32 要求高于基线。这样既避免对已明文 `.text` 二次变换，也避免漏掉真正需要变换的页。

### 8.9 失败关闭

以下情况会直接拒绝或清除，而不是猜测：

- 找不到合法 stage 起始地址；
- `compressedInfo` 记录越界；
- 导入表/重定位/TLS/COR20 结构无效；
- 托管目标丢失 CLR 可见性；
- packed 输出没有通过回环验证。

### 8.10 典型兼容性修复

| 问题 | 原因 | 当前处理 |
| --- | --- | --- |
| SecondStage 内部偏移漂移 | 只使用固定偏移 | PE32+ 使用 `Kernel32.dll` 锚点；PE32 使用固定布局加候选验证 |
| ThirdStage `infoTable` 无法定位 | 假设固定地址 | 扫描合法记录组合并反推 key 区域 |
| EighthStage key 偏移变化 | 只尝试单一候选 | 扩展候选集，按范围和 trial decrypt 筛选 |
| SevenStage key 被错误过滤 | 使用过窄的 ASCII 特征 | 移除字符集硬过滤，改用结构和输出有效性 |
| PE32 文件级 LFSR 定位失败 | 候选和选择条件不足 | 增加候选，并用首个压缩块实际解码验证 |
| PE32+ 文件级 LFSR 选错 | 多个候选满足浅层条件 | 用 `fileCS` 距离、边界和后续结构联合评分 |
| 文件校验循环越界 | 结束条件没有限制表范围 | 增加显式长度、计数和地址检查 |
| 解压回溯越界 | 损坏记录产生非法距离 | 校验源、目标、距离和最大输出长度 |
| Data8 公式不固定 | 不同文件使用不同页密钥公式 | 同时评估两个公式和“不变换”基线 |
| Data8 误改明文页 | 候选略优就应用 | 要求最佳候选明显优于基线 |
| 导入表重复重建 | 原位恢复后仍进入 fallback | 两条路径互斥，成功后停止 |
| IAT Directory 与真实 IAT 不一致 | 只更新 Import Directory | PE32+ 按 thunk 范围重算；PE32 按参考行为清零 |
| DLL/EXE 目录处理不一致 | 使用统一默认值 | 保留文件类型，按实际目录有效性修复 |
| 输出节 raw offset 与平坦映像不一致 | 沿用紧凑文件字段 | 将 raw offset/size 修正为与 RVA 平坦布局一致 |
| 节表残留保护层条目 | 只覆盖目标节 | 清零多余节表项并修正节数量 |
| Reloc 指向伪数据 | 无条件保留 metadata | 验证重定位块；无效时清除目录 |
| TLS 指向全零结构 | 加载器在 EP 前解引用空地址 | 校验 TLS；PE32 尝试恢复/合成，PE32+ 清理 |
| COR20 指向空/伪 Header | 加载器误判为托管映像 | 校验 Header 和 metadata；无效时清除 |
| 托管 metadata 丢失 | 只恢复外层目录 | 同步恢复 metadata RVA、大小和 BSJB 签名 |
| EP 落入保护层 | 直接使用不可靠字段 | 结合可执行节范围、指令模式和 metadata 选择 |
| 文件长度与 `SizeOfImage` 不一致 | 解密后未统一裁剪/扩展 | 写出前按映像大小补零或截断 |

## 9. 已知边界

1. **不是通用脱壳机**：实现针对 CrackProof 的已知 stage 结构和变体，不覆盖所有商业壳或所有 CrackProof 版本。
2. **不是 donorless 加壳器**：`Nyaencrypt.py` 需要匹配的 runtime profile；profile 内含 donor stub 和布局，不是从零生成完整 native stub。
3. **输出布局可能变化**：PE32 会 compact，PE32+ 通常保持 flat；导入表可能迁移到 `.kmiat`；这些变化是分析兼容性处理，不保证与原始未保护文件逐字节相同。
4. **运行时未完全验证**：回环验证只比较解码后的程序区，不执行 Windows 加载器、TLS 回调、异常处理和程序自身校验。
5. **托管支持有边界**：内置 .NET DLL profile 是 PE32+，且要求节布局和 CLR RVA 匹配；.NET EXE 没有内置 profile。
6. **Native PE32 EXE 需要显式 profile**：内置 native EXE profile 是 PE32+，自动选择不会按位数拒绝 PE32 EXE。
7. **profile 是可信输入**：pickle 反序列化有任意代码执行风险。
8. **内存占用随映像增长**：实现需要同时保存输入、解密映像、scratch 和 payload；超大样本可能受内存限制。
9. **性能是 Python 级别**：AES/LZ 的关键路径用表驱动和 `bytes.translate()` 优化，但整体仍是纯 Python，处理大文件会比原生工具慢。

## 10. 代码地图与扩展建议

### 10.1 关键函数

| 函数/类 | 作用 |
| --- | --- |
| `decrypt_data1` … `decrypt_data8` | 各层加密原语 |
| `gen_aes_tables` | 生成 AES 解密 T-table 和逆 S-box |
| `aes_decrypt` / `aes_round` | AES-256-CBC 解密 |
| `decompress` | CrackProof LZ 解压 |
| `generate_custom_decryptor` | 解析 Data6 字节流并生成 LUT |
| `find_lfsr_block` | 在 stage 中定位 Data6 块 |
| `find_tbl` | PE32 shell 表定位 |
| `_decrypt_file` | 脱壳主流程（PE32/PE32+ 分支） |
| `compact_memory_image_to_pe` | PE32 平坦映像转 compact 布局 |
| `move_pe32_imports_to_kmiat` | PE32 导入表迁移 |
| `_parse_target_hdr_trailer` | 解析 `CPXSECT` |
| `_apply_target_hdr` | 用目标头恢复最终 PE |
| `unpack_template_pe32p` / `unpack_template_pe32` | 提取 profile 时走完 stage 链 |
| `TemplateProfile` | profile 数据模型 |
| `pack_program` | 加壳主流程 |
| `_build_target_hdr_trailer` | 生成 `CPXSECT` |
| `verify` | 加壳输出回环校验 |

### 10.2 增加新布局的推荐步骤

1. 用 `Nyadecrypt.py` 跑通样本，保存完整日志；
2. 对比已知样本的 `info[]`、SecondStage 大小、`Kernel32.dll` 锚点、ThirdStage `infoTable` 位置；
3. 在候选搜索中加入新的结构特征，而不是直接硬编码单一偏移；
4. 用范围检查、表项数量、EP 是否在映像内、解密输出是否可解压等条件筛选；
5. 对 PE32 和 PE32+ 分别验证；
6. 如果加壳也需要支持，先用 `extract` 提取 profile，再测试 `pack -> unpack` 回环；
7. 确认 `VERIFY OK` 后再提交，并在文档中记录样本类型和壳版本。

### 10.3 调试建议

- `Nyaencrypt.py` 中的 `DEBUG_STAGES = True` 会打印每个 stage pair 的范围，以及是否覆盖 `info[3]`；
- 脱壳日志中的 `anchor`、`fcs`、`ss_size`、`eighth_dsz`、`fileCS`、`fileLFSR` 是定位新布局的关键量；
- `--no-verify` 只适合定位编码问题，不应作为正常流程；
- 如果 `VERIFY FAIL` 的范围落在导入区之外，优先检查 stage 解密、`compressedInfo` 记录和 `.text` Data8 处理。

## 11. 合规声明

本项目用于已获授权的软件分析、兼容性研究、教学和自有软件的数据恢复。请遵守当地法律、软件许可和目标程序的权利要求。不要使用本项目绕过许可、激活机制或 DRM，不要分发受版权保护的样本、脱壳产物或提取出的 profile。项目作者不对滥用行为承担责任。
