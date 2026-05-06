use anyhow::{Result, bail};
use chrono::{DateTime, NaiveTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Protocol {
    TCP,
    UDP,
    ICMP,
    Other(String),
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

impl TcpFlags {
    pub fn from_str(s: &str) -> Self {
        TcpFlags {
            syn: s.contains('S'),
            ack: s.contains('A'),
            fin: s.contains('F'),
            rst: s.contains('R'),
            psh: s.contains('P'),
            urg: s.contains('U'),
        }
    }
    
    pub fn to_string(&self) -> String {
        let mut flags = String::new();
        if self.syn { flags.push('S'); }
        if self.ack { flags.push('A'); }
        if self.fin { flags.push('F'); }
        if self.rst { flags.push('R'); }
        if self.psh { flags.push('P'); }
        if self.urg { flags.push('U'); }
        flags
    }
}

pub struct TcpdumpParser {
    tcp_regex: Regex,
    udp_regex: Regex,
    icmp_regex: Regex,
    generic_regex: Regex,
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
        let flags_regex = Regex::new(r"Flags \[([^\]]+)\]").unwrap();
        if let Some(caps) = flags_regex.captures(line) {
            TcpFlags::from_str(&caps[1])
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
        let seq_regex = Regex::new(r"seq (\d+)").unwrap();
        let ack_regex = Regex::new(r"ack (\d+)").unwrap();
        let win_regex = Regex::new(r"win (\d+)").unwrap();
        
        let mut info = String::new();
        
        if let Some(caps) = seq_regex.captures(line) {
            info.push_str(&format!("seq={} ", &caps[1]));
        }
        
        if let Some(caps) = ack_regex.captures(line) {
            info.push_str(&format!("ack={} ", &caps[1]));
        }
        
        if let Some(caps) = win_regex.captures(line) {
            info.push_str(&format!("win={}", &caps[1]));
        }
        
        if info.is_empty() {
            None
        } else {
            Some(info.trim().to_string())
        }
    }
    
    fn extract_length(&self, line: &str) -> Option<usize> {
        let length_regex = Regex::new(r"length (\d+)").unwrap();
        length_regex.captures(line).and_then(|caps| caps[1].parse().ok())
    }
    
    fn extract_protocol(&self, line: &str) -> Protocol {
        if line.to_uppercase().contains("TCP") {
            Protocol::TCP
        } else if line.to_uppercase().contains("UDP") {
            Protocol::UDP
        } else if line.to_uppercase().contains("ICMP") {
            Protocol::ICMP
        } else {
            Protocol::Other("Unknown".to_string())
        }
    }
    
    pub fn parse_file(&self, content: &str) -> Result<Vec<Packet>> {
        let mut packets = Vec::new();
        
        for line in content.lines() {
            if let Ok(Some(packet)) = self.parse_line(line) {
                packets.push(packet);
            }
        }
        
        Ok(packets)
    }
}