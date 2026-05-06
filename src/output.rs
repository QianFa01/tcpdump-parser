use crate::parser::Packet;
use crate::stats::Stats;
use anyhow::Result;
use serde_json;
use tabled::{Table, Tabled, settings::Style};

#[derive(Tabled)]
struct PacketRow {
    #[tabled(rename = "Time")]
    time: String,
    #[tabled(rename = "Protocol")]
    protocol: String,
    #[tabled(rename = "Source")]
    source: String,
    #[tabled(rename = "Destination")]
    destination: String,
    #[tabled(rename = "Length")]
    length: String,
    #[tabled(rename = "Flags")]
    flags: String,
    #[tabled(rename = "Info")]
    info: String,
}

pub fn print_packets_table(packets: &[Packet]) {
    let rows: Vec<PacketRow> = packets
        .iter()
        .map(|p| PacketRow {
            time: p.timestamp.format("%H:%M:%S%.3f").to_string(),
            protocol: match &p.protocol {
                crate::parser::Protocol::TCP => "TCP".to_string(),
                crate::parser::Protocol::UDP => "UDP".to_string(),
                crate::parser::Protocol::ICMP => "ICMP".to_string(),
                crate::parser::Protocol::Other(n) => n.clone(),
            },
            source: if let Some(port) = p.source_port {
                format!("{}:{}", p.source_ip, port)
            } else {
                p.source_ip.to_string()
            },
            destination: if let Some(port) = p.dest_port {
                format!("{}:{}", p.dest_ip, port)
            } else {
                p.dest_ip.to_string()
            },
            length: format!("{}B", p.length),
            flags: p.flags.as_ref().map(|f| f.to_string()).unwrap_or_default(),
            info: p.info.as_ref().map(|i| {
                if i.len() > 30 {
                    format!("{}...", &i[..27])
                } else {
                    i.clone()
                }
            }).unwrap_or_default(),
        })
        .collect();

    let table = Table::new(rows).with(Style::rounded()).to_string();
    println!("{}", table);
}

pub fn print_stats(stats: &Stats) {
    println!("\n=== Network Statistics ===\n");
    
    println!("Total Packets: {}", stats.total_packets);
    println!("Total Bytes: {} ({:.2} KB)", stats.total_bytes, stats.total_bytes as f64 / 1024.0);
    println!();
    
    println!("Protocol Distribution:");
    println!("  TCP:   {} ({:.1}%)", stats.tcp_packets, 
        percentage(stats.tcp_packets, stats.total_packets));
    println!("  UDP:   {} ({:.1}%)", stats.udp_packets,
        percentage(stats.udp_packets, stats.total_packets));
    println!("  ICMP:  {} ({:.1}%)", stats.icmp_packets,
        percentage(stats.icmp_packets, stats.total_packets));
    println!("  Other: {} ({:.1}%)", stats.other_packets,
        percentage(stats.other_packets, stats.total_packets));
    println!();
    
    println!("TCP Flags Statistics:");
    println!("  SYN: {}", stats.flag_stats.syn_count);
    println!("  ACK: {}", stats.flag_stats.ack_count);
    println!("  FIN: {}", stats.flag_stats.fin_count);
    println!("  RST: {}", stats.flag_stats.rst_count);
    println!("  PSH: {}", stats.flag_stats.psh_count);
    println!("  URG: {}", stats.flag_stats.urg_count);
    println!();
    
    println!("Top Source Addresses:");
    for (i, (addr, count)) in stats.top_sources.iter().enumerate() {
        println!("  {}. {} - {} packets", i + 1, addr, count);
    }
    println!();
    
    println!("Top Destination Addresses:");
    for (i, (addr, count)) in stats.top_destinations.iter().enumerate() {
        println!("  {}. {} - {} packets", i + 1, addr, count);
    }
    println!();
    
    println!("Top Ports:");
    for (i, (port, count)) in stats.top_ports.iter().enumerate() {
        let service = identify_service(*port);
        println!("  {}. {} ({}) - {} packets", i + 1, port, service, count);
    }
    println!();
    
    println!("Top Connections:");
    for (i, conn) in stats.connections.iter().enumerate().take(10) {
        let src = if let Some(sp) = conn.source_port {
            format!("{}:{}", conn.source_ip, sp)
        } else {
            conn.source_ip.clone()
        };
        let dst = if let Some(dp) = conn.dest_port {
            format!("{}:{}", conn.dest_ip, dp)
        } else {
            conn.dest_ip.clone()
        };
        println!("  {}. {} -> {} [{}] {} packets, {} bytes",
            i + 1, src, dst, conn.protocol, conn.packet_count, conn.total_bytes);
    }
}

fn percentage(part: usize, total: usize) -> f64 {
    if total == 0 {
        0.0
    } else {
        (part as f64 / total as f64) * 100.0
    }
}

fn identify_service(port: u16) -> &'static str {
    match port {
        20 => "FTP-data",
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        67 => "DHCP-server",
        68 => "DHCP-client",
        80 => "HTTP",
        110 => "POP3",
        143 => "IMAP",
        443 => "HTTPS",
        465 => "SMTPS",
        993 => "IMAPS",
        995 => "POP3S",
        3306 => "MySQL",
        3389 => "RDP",
        5432 => "PostgreSQL",
        5900 => "VNC",
        6379 => "Redis",
        8080 => "HTTP-proxy",
        8443 => "HTTPS-alt",
        27017 => "MongoDB",
        _ => "unknown",
    }
}

pub fn export_json<T: serde::Serialize>(data: &T) -> Result<String> {
    Ok(serde_json::to_string_pretty(data)?)
}

pub fn export_csv(packets: &[Packet]) -> String {
    let mut csv = String::from("timestamp,source_ip,source_port,dest_ip,dest_port,protocol,length,flags\n");
    
    for packet in packets {
        let flags = packet.flags.as_ref().map(|f| f.to_string()).unwrap_or_default();
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{}\n",
            packet.timestamp.to_rfc3339(),
            packet.source_ip,
            packet.source_port.unwrap_or(0),
            packet.dest_ip,
            packet.dest_port.unwrap_or(0),
            match &packet.protocol {
                crate::parser::Protocol::TCP => "TCP",
                crate::parser::Protocol::UDP => "UDP",
                crate::parser::Protocol::ICMP => "ICMP",
                crate::parser::Protocol::Other(n) => n.as_str(),
            },
            packet.length,
            flags
        ));
    }
    
    csv
}