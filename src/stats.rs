use crate::parser::{Packet, Protocol};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stats {
    pub total_packets: usize,
    pub total_bytes: usize,
    pub tcp_packets: usize,
    pub udp_packets: usize,
    pub icmp_packets: usize,
    pub other_packets: usize,
    pub top_sources: Vec<(String, usize)>,
    pub top_destinations: Vec<(String, usize)>,
    pub top_ports: Vec<(u16, usize)>,
    pub protocol_distribution: HashMap<String, usize>,
    pub connections: Vec<Connection>,
    pub flag_stats: FlagStats,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Connection {
    pub source_ip: String,
    pub dest_ip: String,
    pub source_port: Option<u16>,
    pub dest_port: Option<u16>,
    pub protocol: String,
    pub packet_count: usize,
    pub total_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlagStats {
    pub syn_count: usize,
    pub ack_count: usize,
    pub fin_count: usize,
    pub rst_count: usize,
    pub psh_count: usize,
    pub urg_count: usize,
}

pub struct StatsBuilder {
    packets: Vec<Packet>,
}

impl StatsBuilder {
    pub fn new(packets: Vec<Packet>) -> Self {
        StatsBuilder { packets }
    }
    
    pub fn build(&self) -> Stats {
        Stats {
            total_packets: self.packets.len(),
            total_bytes: self.calculate_total_bytes(),
            tcp_packets: self.count_protocol(Protocol::TCP),
            udp_packets: self.count_protocol(Protocol::UDP),
            icmp_packets: self.count_protocol(Protocol::ICMP),
            other_packets: self.count_other_protocols(),
            top_sources: self.top_sources(10),
            top_destinations: self.top_destinations(10),
            top_ports: self.top_ports(10),
            protocol_distribution: self.protocol_distribution(),
            connections: self.analyze_connections(),
            flag_stats: self.analyze_tcp_flags(),
        }
    }
    
    fn calculate_total_bytes(&self) -> usize {
        self.packets.iter().map(|p| p.length).sum()
    }
    
    fn count_protocol(&self, protocol: Protocol) -> usize {
        self.packets.iter().filter(|p| matches!(p.protocol, ref p if std::mem::discriminant(p) == std::mem::discriminant(&protocol))).count()
    }
    
    fn count_other_protocols(&self) -> usize {
        self.packets.iter().filter(|p| matches!(p.protocol, Protocol::Other(_))).count()
    }
    
    fn top_sources(&self, n: usize) -> Vec<(String, usize)> {
        let mut counts: HashMap<String, usize> = HashMap::new();
        
        for packet in &self.packets {
            let key = if let Some(port) = packet.source_port {
                format!("{}:{}", packet.source_ip, port)
            } else {
                packet.source_ip.to_string()
            };
            *counts.entry(key).or_insert(0) += 1;
        }
        
        let mut sorted: Vec<_> = counts.into_iter().collect();
        sorted.sort_by(|a, b| b.1.cmp(&a.1));
        sorted.into_iter().take(n).collect()
    }
    
    fn top_destinations(&self, n: usize) -> Vec<(String, usize)> {
        let mut counts: HashMap<String, usize> = HashMap::new();
        
        for packet in &self.packets {
            let key = if let Some(port) = packet.dest_port {
                format!("{}:{}", packet.dest_ip, port)
            } else {
                packet.dest_ip.to_string()
            };
            *counts.entry(key).or_insert(0) += 1;
        }
        
        let mut sorted: Vec<_> = counts.into_iter().collect();
        sorted.sort_by(|a, b| b.1.cmp(&a.1));
        sorted.into_iter().take(n).collect()
    }
    
    fn top_ports(&self, n: usize) -> Vec<(u16, usize)> {
        let mut counts: HashMap<u16, usize> = HashMap::new();
        
        for packet in &self.packets {
            if let Some(port) = packet.source_port {
                *counts.entry(port).or_insert(0) += 1;
            }
            if let Some(port) = packet.dest_port {
                *counts.entry(port).or_insert(0) += 1;
            }
        }
        
        let mut sorted: Vec<_> = counts.into_iter().collect();
        sorted.sort_by(|a, b| b.1.cmp(&a.1));
        sorted.into_iter().take(n).collect()
    }
    
    fn protocol_distribution(&self) -> HashMap<String, usize> {
        let mut dist = HashMap::new();
        
        for packet in &self.packets {
            let key = match &packet.protocol {
                Protocol::TCP => "TCP".to_string(),
                Protocol::UDP => "UDP".to_string(),
                Protocol::ICMP => "ICMP".to_string(),
                Protocol::Other(name) => name.clone(),
            };
            *dist.entry(key).or_insert(0) += 1;
        }
        
        dist
    }
    
    fn analyze_connections(&self) -> Vec<Connection> {
        let mut connections: HashMap<String, Connection> = HashMap::new();
        
        for packet in &self.packets {
            let key = format!(
                "{}:{}-{}:{}",
                packet.source_ip,
                packet.source_port.unwrap_or(0),
                packet.dest_ip,
                packet.dest_port.unwrap_or(0)
            );
            
            connections
                .entry(key)
                .and_modify(|conn| {
                    conn.packet_count += 1;
                    conn.total_bytes += packet.length;
                })
                .or_insert(Connection {
                    source_ip: packet.source_ip.to_string(),
                    dest_ip: packet.dest_ip.to_string(),
                    source_port: packet.source_port,
                    dest_port: packet.dest_port,
                    protocol: match &packet.protocol {
                        Protocol::TCP => "TCP",
                        Protocol::UDP => "UDP",
                        Protocol::ICMP => "ICMP",
                        Protocol::Other(_) => "Other",
                    }.to_string(),
                    packet_count: 1,
                    total_bytes: packet.length,
                });
        }
        
        let mut conn_vec: Vec<_> = connections.into_values().collect();
        conn_vec.sort_by(|a, b| b.packet_count.cmp(&a.packet_count));
        conn_vec.into_iter().take(20).collect()
    }
    
    fn analyze_tcp_flags(&self) -> FlagStats {
        let mut stats = FlagStats {
            syn_count: 0,
            ack_count: 0,
            fin_count: 0,
            rst_count: 0,
            psh_count: 0,
            urg_count: 0,
        };
        
        for packet in &self.packets {
            if let Some(flags) = &packet.flags {
                if flags.syn { stats.syn_count += 1; }
                if flags.ack { stats.ack_count += 1; }
                if flags.fin { stats.fin_count += 1; }
                if flags.rst { stats.rst_count += 1; }
                if flags.psh { stats.psh_count += 1; }
                if flags.urg { stats.urg_count += 1; }
            }
        }
        
        stats
    }
}