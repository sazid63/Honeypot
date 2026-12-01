//! UDP honeypot — never replies (INV-NO-REFLECT). Logs every datagram source,
//! size, and first 256 bytes as hex. Used for SSDP (1900), SNMP (161), NTP (123),
//! STUN (3478), SIP (5060), etc.

use crate::net::Sensor;

pub fn observe(sensor: &std::sync::Arc<Sensor>, svc: &str, port: u16, peer: std::net::SocketAddr, data: &[u8]) {
    let log = &sensor.log;
    let _cap = sensor.cfg.limits.max_session_bytes.min(2048);

    log.ev("udp", "datagram")
        .peer(peer)
        .port(port)
        .extra(serde_json::json!({
            "proto": svc,
            "len": data.len(),
            "preview": crate::secret::clean_bytes(data, 256),
        }))
        .bytes(data.len() as u64)
        .sev(if data.len() > 512 { 3 } else { 2 })
        .emit();

    // INV-NO-REFLECT: we NEVER send on this socket
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn udp_ports() {
        let cfg = Config::default();
        assert!(cfg.ports.udp_extra.contains(&1900)); // SSDP
        assert!(cfg.ports.udp_extra.contains(&161));  // SNMP
        assert!(cfg.ports.udp_extra.contains(&123));  // NTP
        assert!(cfg.ports.udp_extra.contains(&3478)); // STUN
        assert!(cfg.ports.udp_extra.contains(&5060)); // SIP
    }
}