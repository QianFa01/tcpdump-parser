# tcpdump-parser

一个功能强大的 tcpdump 输出解析器，使用 Rust 编写。

## 功能特性

- ✅ 解析 TCP、UDP、ICMP 协议
- ✅ 提取 IP 地址、端口、时间戳等信息
- ✅ 解析 TCP 标志位（SYN, ACK, FIN, RST, PSH, URG）
- ✅ 流量统计（总包数、字节数、协议分布）
- ✅ 识别热门源/目标地址和端口
- ✅ 连接分析
- ✅ 多种输出格式（表格、JSON、CSV）
- ✅ 过滤功能（协议、IP、端口）

## 编译

```bash
cd tcpdump-parser
cargo build --release
```

## 使用方法

### 基本用法

从文件读取：
```bash
./target/release/tcpdump-parser -i sample.txt
```

从标准输入读取：
```bash
tcpdump -nn | ./target/release/tcpdump-parser
```

### 输出格式

表格格式（默认）：
```bash
./target/release/tcpdump-parser -i sample.txt
```

JSON 格式：
```bash
./target/release/tcpdump-parser -i sample.txt -f json
```

CSV 格式：
```bash
./target/release/tcpdump-parser -i sample.txt -f csv -o output.csv
```

### 统计模式

只显示统计信息：
```bash
./target/release/tcpdump-parser -i sample.txt --stats-only
```

显示详细包信息和统计：
```bash
./target/release/tcpdump-parser -i sample.txt --verbose
```

### 过滤

按协议过滤：
```bash
./target/release/tcpdump-parser -i sample.txt -p tcp
./target/release/tcpdump-parser -i sample.txt -p udp
./target/release/tcpdump-parser -i sample.txt -p icmp
```

按源 IP 过滤：
```bash
./target/release/tcpdump-parser -i sample.txt --source 192.168.1.100
```

按目标 IP 过滤：
```bash
./target/release/tcpdump-parser -i sample.txt --destination 8.8.8.8
```

按端口过滤：
```bash
./target/release/tcpdump-parser -i sample.txt --port 80
```

组合过滤：
```bash
./target/release/tcpdump-parser -i sample.txt -p tcp --port 443 --source 192.168.1
```

## 输出示例

### 表格输出

```
╭────────────────┬──────────┬───────────────────┬────────────────────┬────────┬───────┬──────────────╮
│ Time           │ Protocol │ Source            │ Destination        │ Length │ Flags │ Info         │
├────────────────┼──────────┼───────────────────┼────────────────────┼────────┼───────┼──────────────┤
│ 14:20:01.234   │ TCP      │ 192.168.1.100:54321│ 192.168.1.1:80     │ 0B     │ S     │ seq=123456789│
│ 14:20:01.234   │ TCP      │ 192.168.1.1:80     │ 192.168.1.100:54321│ 0B     │ SA    │ ack=123456790│
│ ...            │ ...      │ ...               │ ...                │ ...    │ ...   │ ...          │
╰────────────────┴──────────┴───────────────────┴────────────────────┴────────┴───────┴──────────────╯
```

### 统计输出

```
=== Network Statistics ===

Total Packets: 23
Total Bytes: 413.00 KB

Protocol Distribution:
  TCP:   17 (73.9%)
  UDP:   3 (13.0%)
  ICMP:  2 (8.7%)
  Other: 0 (0.0%)

TCP Flags Statistics:
  SYN: 3
  ACK: 12
  FIN: 2
  RST: 0
  PSH: 4
  URG: 0

Top Source Addresses:
  1. 192.168.1.100:54321 - 6 packets
  2. 192.168.1.1:80 - 3 packets
  ...

Top Ports:
  1. 80 (HTTP) - 6 packets
  2. 443 (HTTPS) - 5 packets
  3. 22 (SSH) - 3 packets
  ...
```

## 参数说明

| 参数 | 简写 | 说明 |
|------|------|------|
| `--input` | `-i` | 输入文件路径 |
| `--output` | `-o` | 输出文件路径 |
| `--format` | `-f` | 输出格式：table（默认）、json、csv |
| `--stats-only` | | 只显示统计信息 |
| `--verbose` | | 显示详细信息 |
| `--protocol` | `-p` | 按协议过滤：tcp、udp、icmp |
| `--source` | | 按源 IP 过滤 |
| `--destination` | | 按目标 IP 过滤 |
| `--port` | | 按端口过滤 |

## 支持的 tcpdump 格式

解析器支持常见的 tcpdump 输出格式：

```
HH:MM:SS.mmmmmm IP src_ip.src_port > dst_ip.dst_port: Protocol [flags], length N
```

示例：
```
14:20:01.234567 IP 192.168.1.100.54321 > 192.168.1.1.80: Flags [S], seq 123456789, win 65535, length 0
14:20:02.123456 IP 10.0.0.1.53 > 10.0.0.2.12345: UDP, length 45
14:20:02.123459 IP 8.8.8.8 > 192.168.1.100: ICMP echo request, id 1234, seq 1, length 64
```

## 依赖

- `regex` - 正则表达式解析
- `chrono` - 时间处理
- `serde`/`serde_json` - JSON 序列化
- `clap` - 命令行参数解析
- `tabled` - 表格输出
- `anyhow` - 错误处理

## 许可证

MIT License