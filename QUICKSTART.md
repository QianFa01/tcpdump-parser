# 快速开始指南

## 如果您已安装 Rust 和 Cargo

### 1. 编译项目
```bash
cd tcpdump-parser
cargo build --release
```

### 2. 运行示例
```bash
# 使用示例文件
./target/release/tcpdump-parser -i sample.txt

# 查看统计信息
./target/release/tcpdump-parser -i sample.txt --stats-only

# 导出为 JSON
./target/release/tcpdump-parser -i sample.txt -f json -o output.json

# 导出为 CSV
./target/release/tcpdump-parser -i sample.txt -f csv -o output.csv

# 只查看 TCP 流量
./target/release/tcpdump-parser -i sample.txt -p tcp

# 查看特定端口的流量
./target/release/tcpdump-parser -i sample.txt --port 80
```

## 如果您没有安装 Rust

### Windows 安装 Rust

1. 访问 https://rustup.rs/
2. 下载并运行 rustup-init.exe
3. 按照提示完成安装
4. 重启终端

### Linux/macOS 安装 Rust

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

## 实时解析 tcpdump 输出

```bash
# 在 Linux 上（需要 root 权限）
sudo tcpdump -nn | ./target/release/tcpdump-parser

# 在 macOS 上（需要 root 权限）
sudo tcpdump -nn | ./target/release/tcpdump-parser

# 只查看 TCP 统计
sudo tcpdump -nn | ./target/release/tcpdump-parser -p tcp --stats-only
```

## 常用命令组合

### 分析 HTTP 流量
```bash
./target/release/tcpdump-parser -i sample.txt -p tcp --port 80 --verbose
```

### 分析 DNS 查询
```bash
./target/release/tcpdump-parser -i sample.txt -p udp --port 53
```

### 导出特定 IP 的流量为 JSON
```bash
./target/release/tcpdump-parser -i sample.txt --source 192.168.1.100 -f json -o traffic.json
```

### 生成流量报告
```bash
./target/release/tcpdump-parser -i sample.txt --stats-only > report.txt
```