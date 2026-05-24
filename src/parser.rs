use anyhow::Result;
use chrono::{DateTime, NaiveTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Packet {
    pub timestamp: DateTime<Utc>,
    pub source_ip: IpAddr,
    pub source_port: Option<u16>,
    pub dest_ip: IpAddr,
    pub dest_port: Option<u16>,
    pub protocol: Protocol,
    pub length: usize,
    pub flags: Option<TcpFlags>,
    pub info: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Protocol {
    TCP,
    UDP,
    ICMP,
    Other(String),
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Protocol::TCP => write!(f, "TCP"),
            Protocol::UDP => write!(f, "UDP"),
            Protocol::ICMP => write!(f, "ICMP"),
            Protocol::Other(name) => write!(f, "{}", name),
        }
    }
}

impl FromStr for Protocol {
    type Err = std::convert::Infallible;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_uppercase().as_str() {
            "TCP" => Ok(Protocol::TCP),
            "UDP" => Ok(Protocol::UDP),
            "ICMP" => Ok(Protocol::ICMP),
            other => Ok(Protocol::Other(other.to_string())),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcpFlags {
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
    pub psh: bool,
    pub urg: bool,
}

impl FromStr for TcpFlags {
    type Err = std::convert::Infallible;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(TcpFlags {
            syn: s.contains('S'),
            ack: s.contains('A'),
            fin: s.contains('F'),
            rst: s.contains('R'),
            psh: s.contains('P'),
            urg: s.contains('U'),
        })
    }
}

impl fmt::Display for TcpFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.syn { write!(f, "S")?; }
        if self.ack { write!(f, "A")?; }
        if self.fin { write!(f, "F")?; }
        if self.rst { write!(f, "R")?; }
        if self.psh { write!(f, "P")?; }
        if self.urg { write!(f, "U")?; }
        Ok(())
    }
}

pub struct TcpdumpParser {
    tcp_regex: Regex,
    udp_regex: Regex,
    icmp_regex: Regex,
    generic_regex: Regex,
    flags_regex: Regex,
    seq_regex: Regex,
    ack_regex: Regex,
    win_regex: Regex,
    length_regex: Regex,
}

impl TcpdumpParser {
    pub fn new() -> Self {
        TcpdumpParser {
            tcp_regex: Regex::new(
                r"(\d{2}:\d{2}:\d{2}\.\d+)\s+IP\s+(\d+\.\d+\.\d+\.\d+)(?:\.(\d+))?\s+>\s+(\d+\.\d+\.\d+\.\d+)(?:\.(\d+))?:\s+(TCP|tcp)[\s\S]+length\s+(\d+)"
            ).unwrap(),
            udp_regex: Regex::new(
                r"(\d{2}:\d{2}:\d{2}\.\d+)\s+IP\s+(\d+\.\d+\.\d+\.\d+)(?:\.(\d+))?\s+>\s+(\d+\.\d+\.\d+\.\d+)(?:\.(\d+))?:\s+(UDP|udp)[\s\S]+length\s+(\d+)"
            ).unwrap(),
            icmp_regex: Regex::new(
                r"(\d{2}:\d{2}:\d{2}\.\d+)\s+IP\s+(\d+\.\d+\.\d+\.\d+)\s+>\s+(\d+\.\d+\.\d+\.\d+):\s+ICMP[\s\S]+length\s+(\d+)"
            ).unwrap(),
            generic_regex: Regex::new(
                r"(\d{2}:\d{2}:\d{2}\.\d+)\s+IP\s+(\d+\.\d+\.\d+\.\d+)(?:\.(\d+))?\s+>\s+(\d+\.\d+\.\d+\.\d+)(?:\.(\d+))?"
            ).unwrap(),
            flags_regex: Regex::new(r"Flags \[([^\]]+)\]").unwrap(),
            seq_regex: Regex::new(r"seq (\d+)").unwrap(),
            ack_regex: Regex::new(r"ack (\d+)").unwrap(),
            win_regex: Regex::new(r"win (\d+)").unwrap(),
            length_regex: Regex::new(r"length (\d+)").unwrap(),
        }
    }
    
    pub fn parse_line(&self, line: &str) -> Result<Option<Packet>> {
        let line = line.trim();
        if line.is_empty() {
            return Ok(None);
        }
        
        if let Some(caps) = self.tcp_regex.captures(line) {
            return self.parse_tcp(&caps, line);
        }
        
        if let Some(caps) = self.udp_regex.captures(&line) {
            return self.parse_udp(&caps);
        }
        
        if let Some(caps) = self.icmp_regex.captures(&line) {
            return self.parse_icmp(&caps);
        }
        
        if let Some(caps) = self.generic_regex.captures(&line) {
            return self.parse_generic(&caps, line);
        }
        
        Ok(None)
    }
    
    fn parse_time(time_str: &str) -> Result<DateTime<Utc>> {
        let naive_time = NaiveTime::parse_from_str(time_str, "%H:%M:%S%.f")?;
        let today = Utc::now().date_naive();
        let naive_dt = today.and_time(naive_time);
        Ok(DateTime::from_naive_utc_and_offset(naive_dt, Utc))
    }
    
    fn parse_tcp(&self, caps: &regex::Captures, line: &str) -> Result<Option<Packet>> {
        let timestamp = Self::parse_time(&caps[1])?;
        let source_ip: IpAddr = caps[2].parse()?;
        let source_port: Option<u16> = caps.get(3).map(|m| m.as_str().parse().unwrap());
        let dest_ip: IpAddr = caps[4].parse()?;
        let dest_port: Option<u16> = caps.get(5).map(|m| m.as_str().parse().unwrap());
        let length: usize = caps[7].parse()?;
        
        let flags = self.extract_tcp_flags(line);
        let info = self.extract_tcp_info(line);
        
        Ok(Some(Packet {
            timestamp,
            source_ip,
            source_port,
            dest_ip,
            dest_port,
            protocol: Protocol::TCP,
            length,
            flags: Some(flags),
            info,
        }))
    }
    
    fn parse_udp(&self, caps: &regex::Captures) -> Result<Option<Packet>> {
        let timestamp = Self::parse_time(&caps[1])?;
        let source_ip: IpAddr = caps[2].parse()?;
        let source_port: Option<u16> = caps.get(3).map(|m| m.as_str().parse().unwrap());
        let dest_ip: IpAddr = caps[4].parse()?;
        let dest_port: Option<u16> = caps.get(5).map(|m| m.as_str().parse().unwrap());
        let length: usize = caps[7].parse()?;
        
        Ok(Some(Packet {
            timestamp,
            source_ip,
            source_port,
            dest_ip,
            dest_port,
            protocol: Protocol::UDP,
            length,
            flags: None,
            info: None,
        }))
    }
    
    fn parse_icmp(&self, caps: &regex::Captures) -> Result<Option<Packet>> {
        let timestamp = Self::parse_time(&caps[1])?;
        let source_ip: IpAddr = caps[2].parse()?;
        let dest_ip: IpAddr = caps[3].parse()?;
        let length: usize = caps[4].parse()?;
        
        Ok(Some(Packet {
            timestamp,
            source_ip,
            source_port: None,
            dest_ip,
            dest_port: None,
            protocol: Protocol::ICMP,
            length,
            flags: None,
            info: None,
        }))
    }
    
    fn parse_generic(&self, caps: &regex::Captures, line: &str) -> Result<Option<Packet>> {
        let timestamp = Self::parse_time(&caps[1])?;
        let source_ip: IpAddr = caps[2].parse()?;
        let source_port: Option<u16> = caps.get(3).map(|m| m.as_str().parse().unwrap());
        let dest_ip: IpAddr = caps[4].parse()?;
        let dest_port: Option<u16> = caps.get(5).map(|m| m.as_str().parse().unwrap());
        
        let length = self.extract_length(line).unwrap_or(0);
        let protocol = self.extract_protocol(line);
        
        Ok(Some(Packet {
            timestamp,
            source_ip,
            source_port,
            dest_ip,
            dest_port,
            protocol,
            length,
            flags: None,
            info: None,
        }))
    }
    
    fn extract_tcp_flags(&self, line: &str) -> TcpFlags {
        if let Some(caps) = self.flags_regex.captures(line) {
            caps[1].parse().unwrap()
        } else {
            TcpFlags {
                syn: false,
                ack: false,
                fin: false,
                rst: false,
                psh: false,
                urg: false,
            }
        }
    }

    fn extract_tcp_info(&self, line: &str) -> Option<String> {
        let mut info = String::new();

        if let Some(caps) = self.seq_regex.captures(line) {
            info.push_str(&format!("seq={} ", &caps[1]));
        }

        if let Some(caps) = self.ack_regex.captures(line) {
            info.push_str(&format!("ack={} ", &caps[1]));
        }

        if let Some(caps) = self.win_regex.captures(line) {
            info.push_str(&format!("win={}", &caps[1]));
        }

        if info.is_empty() {
            None
        } else {
            Some(info.trim().to_string())
        }
    }

    fn extract_length(&self, line: &str) -> Option<usize> {
        self.length_regex.captures(line).and_then(|caps| caps[1].parse().ok())
    }
    
    fn extract_protocol(&self, line: &str) -> Protocol {
        let upper = line.to_uppercase();
        if upper.contains("TCP") {
            Protocol::TCP
        } else if upper.contains("UDP") {
            Protocol::UDP
        } else if upper.contains("ICMP") {
            Protocol::ICMP
        } else {
            Protocol::Other("Unknown".to_string())
        }
    }

    pub fn parse_file(&self, content: &str) -> Result<Vec<Packet>> {
        let mut packets = Vec::new();
        let mut error_count = 0usize;

        for (line_num, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match self.parse_line(line) {
                Ok(Some(packet)) => packets.push(packet),
                Ok(None) => {
                    log::debug!("Line {} did not match any pattern: {}", line_num + 1, trimmed);
                }
                Err(e) => {
                    error_count += 1;
                    log::warn!("Failed to parse line {}: {} -- error: {}", line_num + 1, trimmed, e);
                }
            }
        }

        if error_count > 0 {
            eprintln!("Warning: {} line(s) failed to parse (run with RUST_LOG=warn for details)", error_count);
        }

        Ok(packets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_parser() -> TcpdumpParser {
        TcpdumpParser::new()
    }

    #[test]
    fn test_parse_tcp_syn() {
        let parser = sample_parser();
        let line = "14:20:01.234567 IP 192.168.1.100.54321 > 192.168.1.1.80: Flags [S], seq 123456789, win 65535, length 0";
        let packet = parser.parse_line(line).unwrap().unwrap();
        assert_eq!(packet.protocol, Protocol::TCP);
        assert_eq!(packet.source_ip.to_string(), "192.168.1.100");
        assert_eq!(packet.source_port, Some(54321));
        assert_eq!(packet.dest_ip.to_string(), "192.168.1.1");
        assert_eq!(packet.dest_port, Some(80));
        assert_eq!(packet.length, 0);
        let flags = packet.flags.unwrap();
        assert!(flags.syn);
        assert!(!flags.ack);
    }

    #[test]
    fn test_parse_tcp_synack() {
        let parser = sample_parser();
        let line = "14:20:01.234568 IP 192.168.1.1.80 > 192.168.1.100.54321: Flags [S.], seq 987654321, ack 123456790, win 65535, length 0";
        let packet = parser.parse_line(line).unwrap().unwrap();
        let flags = packet.flags.unwrap();
        assert!(flags.syn);
        assert!(flags.ack);
    }

    #[test]
    fn test_parse_tcp_push_ack() {
        let parser = sample_parser();
        let line = "14:20:01.234570 IP 192.168.1.100.54321 > 192.168.1.1.80: Flags [P.], seq 1:5, ack 1, win 65535, length 4";
        let packet = parser.parse_line(line).unwrap().unwrap();
        let flags = packet.flags.unwrap();
        assert!(flags.psh);
        assert!(flags.ack);
        assert!(!flags.syn);
        assert_eq!(packet.length, 4);
    }

    #[test]
    fn test_parse_udp() {
        let parser = sample_parser();
        let line = "14:20:02.123456 IP 10.0.0.1.53 > 10.0.0.2.12345: UDP, length 45";
        let packet = parser.parse_line(line).unwrap().unwrap();
        assert_eq!(packet.protocol, Protocol::UDP);
        assert_eq!(packet.source_port, Some(53));
        assert_eq!(packet.length, 45);
        assert!(packet.flags.is_none());
    }

    #[test]
    fn test_parse_icmp() {
        let parser = sample_parser();
        let line = "14:20:02.123459 IP 8.8.8.8 > 192.168.1.100: ICMP echo request, id 1234, seq 1, length 64";
        let packet = parser.parse_line(line).unwrap().unwrap();
        assert_eq!(packet.protocol, Protocol::ICMP);
        assert_eq!(packet.source_ip.to_string(), "8.8.8.8");
        assert!(packet.source_port.is_none());
        assert_eq!(packet.length, 64);
    }

    #[test]
    fn test_parse_empty_line() {
        let parser = sample_parser();
        assert!(parser.parse_line("").unwrap().is_none());
        assert!(parser.parse_line("   ").unwrap().is_none());
    }

    #[test]
    fn test_parse_file_sample() {
        let parser = sample_parser();
        let content = std::fs::read_to_string("sample.txt").unwrap();
        let packets = parser.parse_file(&content).unwrap();
        assert_eq!(packets.len(), 25);
    }

    #[test]
    fn test_tcp_flags_display() {
        let flags = TcpFlags { syn: true, ack: true, fin: false, rst: false, psh: false, urg: false };
        assert_eq!(flags.to_string(), "SA");
    }

    #[test]
    fn test_protocol_display() {
        assert_eq!(Protocol::TCP.to_string(), "TCP");
        assert_eq!(Protocol::UDP.to_string(), "UDP");
        assert_eq!(Protocol::ICMP.to_string(), "ICMP");
        assert_eq!(Protocol::Other("GRE".into()).to_string(), "GRE");
    }

    #[test]
    fn test_protocol_from_str() {
        assert_eq!("tcp".parse::<Protocol>().unwrap(), Protocol::TCP);
        assert_eq!("UDP".parse::<Protocol>().unwrap(), Protocol::UDP);
        assert_eq!("Icmp".parse::<Protocol>().unwrap(), Protocol::ICMP);
    }

    #[test]
    fn test_extract_tcp_info() {
        let parser = sample_parser();
        let line = "14:20:01.234568 IP 192.168.1.1.80 > 192.168.1.100.54321: Flags [S.], seq 987654321, ack 123456790, win 65535, length 0";
        let packet = parser.parse_line(line).unwrap().unwrap();
        let info = packet.info.unwrap();
        assert!(info.contains("seq=987654321"));
        assert!(info.contains("ack=123456790"));
        assert!(info.contains("win=65535"));
    }
}