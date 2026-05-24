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
    pub connections: Vec<BidirectionalConnection>,
    pub flag_stats: FlagStats,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BidirectionalConnection {
    pub endpoint_a: String,
    pub endpoint_b: String,
    pub protocol: String,
    pub packet_count: usize,
    pub total_bytes: usize,
    pub packets_a_to_b: usize,
    pub packets_b_to_a: usize,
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
        self.packets.iter().filter(|p| p.protocol == protocol).count()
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
            let key = packet.protocol.to_string();
            *dist.entry(key).or_insert(0) += 1;
        }

        dist
    }
    
    fn analyze_connections(&self) -> Vec<BidirectionalConnection> {
        let mut connections: HashMap<String, BidirectionalConnection> = HashMap::new();

        for packet in &self.packets {
            let src_ep = format!(
                "{}:{}",
                packet.source_ip,
                packet.source_port.unwrap_or(0)
            );
            let dst_ep = format!(
                "{}:{}",
                packet.dest_ip,
                packet.dest_port.unwrap_or(0)
            );

            // Canonical key: sort endpoints so A->B and B->A share a key
            let (key, is_forward) = if src_ep <= dst_ep {
                (format!("{}|{}", src_ep, dst_ep), true)
            } else {
                (format!("{}|{}", dst_ep, src_ep), false)
            };

            connections
                .entry(key)
                .and_modify(|conn| {
                    conn.packet_count += 1;
                    conn.total_bytes += packet.length;
                    if is_forward {
                        conn.packets_a_to_b += 1;
                    } else {
                        conn.packets_b_to_a += 1;
                    }
                })
                .or_insert_with(|| {
                    let (ea, eb) = if src_ep <= dst_ep {
                        (src_ep.clone(), dst_ep.clone())
                    } else {
                        (dst_ep.clone(), src_ep.clone())
                    };
                    BidirectionalConnection {
                        endpoint_a: ea,
                        endpoint_b: eb,
                        protocol: packet.protocol.to_string(),
                        packet_count: 1,
                        total_bytes: packet.length,
                        packets_a_to_b: if is_forward { 1 } else { 0 },
                        packets_b_to_a: if is_forward { 0 } else { 1 },
                    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::TcpdumpParser;

    fn parse_sample() -> Vec<crate::parser::Packet> {
        let parser = TcpdumpParser::new();
        let content = std::fs::read_to_string("sample.txt").unwrap();
        parser.parse_file(&content).unwrap()
    }

    #[test]
    fn test_total_packets() {
        let packets = parse_sample();
        let stats = StatsBuilder::new(packets).build();
        assert_eq!(stats.total_packets, 25);
    }

    #[test]
    fn test_protocol_counts() {
        let packets = parse_sample();
        let stats = StatsBuilder::new(packets).build();
        assert_eq!(stats.tcp_packets, 20);
        assert_eq!(stats.udp_packets, 3);
        assert_eq!(stats.icmp_packets, 2);
        assert_eq!(stats.other_packets, 0);
    }

    #[test]
    fn test_bidirectional_connections() {
        let packets = parse_sample();
        let stats = StatsBuilder::new(packets).build();
        let tcp_conns: Vec<_> = stats.connections.iter()
            .filter(|c| c.protocol == "TCP")
            .collect();
        assert_eq!(tcp_conns.len(), 3);
    }

    #[test]
    fn test_flag_stats() {
        let packets = parse_sample();
        let stats = StatsBuilder::new(packets).build();
        assert!(stats.flag_stats.syn_count > 0);
        assert!(stats.flag_stats.ack_count > 0);
    }

    #[test]
    fn test_top_ports() {
        let packets = parse_sample();
        let stats = StatsBuilder::new(packets).build();
        assert!(!stats.top_ports.is_empty());
    }
}