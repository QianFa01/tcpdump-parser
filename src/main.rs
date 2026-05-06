mod parser;
mod stats;
mod output;

use anyhow::Result;
use clap::Parser;
use parser::TcpdumpParser;
use stats::StatsBuilder;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "tcpdump-parser")]
#[command(about = "A powerful tcpdump output parser")]
#[command(version = "0.1.0")]
struct Args {
    #[arg(short, long, help = "Input file path")]
    input: Option<PathBuf>,
    
    #[arg(short, long, help = "Output file path")]
    output: Option<PathBuf>,
    
    #[arg(short, long, default_value = "table", help = "Output format: table, json, csv")]
    format: String,
    
    #[arg(long, help = "Show statistics only")]
    stats_only: bool,
    
    #[arg(long, help = "Show detailed packet information")]
    verbose: bool,
    
    #[arg(short, long, help = "Filter by protocol (tcp, udp, icmp)")]
    protocol: Option<String>,
    
    #[arg(long, help = "Filter by source IP")]
    source: Option<String>,
    
    #[arg(long, help = "Filter by destination IP")]
    destination: Option<String>,
    
    #[arg(long, help = "Filter by port")]
    port: Option<u16>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    
    let content = if let Some(ref input_path) = args.input {
        fs::read_to_string(input_path)?
    } else {
        read_stdin()?
    };
    
    let parser = TcpdumpParser::new();
    let mut packets = parser.parse_file(&content)?;
    
    if packets.is_empty() {
        eprintln!("No packets parsed from input");
        return Ok(());
    }
    
    if let Some(ref proto) = args.protocol {
        let proto_upper = proto.to_uppercase();
        packets.retain(|p| {
            matches!(
                (proto_upper.as_str(), &p.protocol),
                ("TCP", parser::Protocol::TCP) |
                ("UDP", parser::Protocol::UDP) |
                ("ICMP", parser::Protocol::ICMP)
            )
        });
    }
    
    if let Some(ref src) = args.source {
        packets.retain(|p| p.source_ip.to_string().contains(src));
    }
    
    if let Some(ref dst) = args.destination {
        packets.retain(|p| p.dest_ip.to_string().contains(dst));
    }
    
    if let Some(port) = args.port {
        packets.retain(|p| {
            p.source_port == Some(port) || p.dest_port == Some(port)
        });
    }
    
    let stats = StatsBuilder::new(packets.clone()).build();
    
    if args.stats_only {
        output::print_stats(&stats);
    } else {
        match args.format.as_str() {
            "json" => {
                let output = output::export_json(&packets)?;
                write_output(&args.output, &output)?;
            }
            "csv" => {
                let output = output::export_csv(&packets);
                write_output(&args.output, &output)?;
            }
            _ => {
                output::print_packets_table(&packets);
                
                if args.verbose {
                    output::print_stats(&stats);
                }
            }
        }
    }
    
    Ok(())
}

fn read_stdin() -> Result<String> {
    let stdin = io::stdin();
    let mut content = String::new();
    
    for line in stdin.lock().lines() {
        content.push_str(&line?);
        content.push('\n');
    }
    
    Ok(content)
}

fn write_output(output_path: &Option<PathBuf>, content: &str) -> Result<()> {
    if let Some(ref path) = output_path {
        fs::write(path, content)?;
    } else {
        println!("{}", content);
    }
    Ok(())
}