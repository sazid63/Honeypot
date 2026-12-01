//! Elasticsearch honeypot (port 9200) + Docker API honeypot (port 2375).
//! Both speak HTTP with specific APIs. The handler is shared but routes to
//! service-specific fake responses.

use crate::config::Config;
use crate::http::{extract_creds, respond_as, Request};
use crate::net::{Sensor, Session};
use crate::payload::capture;
use crate::sigs::scan;
use tokio::net::TcpStream;

pub fn serve(sock: TcpStream, peer: std::net::SocketAddr, sensor: std::sync::Arc<Sensor>) -> crate::net::BoxFut {
    Box::pin(async move {
    let mut sess = Session::new(sock, peer, "http", &sensor);
    let log = sensor.log.clone();
    let _limits = sensor.cfg.limits.clone();

    loop {
        let raw = match sess.read_http_request().await {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(_) => break,
        };
        if raw.is_empty() { continue; }
        if let Some((_, req)) = Request::parse(&raw) {
            let svc = if sess.port == sensor.cfg.ports.elasticsearch { "elastic" } else { "docker" };
            let ev = log.ev(svc, "req")
                .peer(sess.peer)
                .port(sess.port)
                .sid(&sess.sid)
                .method(&req.method)
                .path(&req.path)
                .host(req.host().unwrap_or("-"))
                .ua(req.ua().unwrap_or("-"))
                .bytes(raw.len() as u64);

                let body_str = String::from_utf8_lossy(&req.body);
                let (hits, sev) = scan(&format!("{} {} {}", req.method, req.path, body_str));
                let mut ev = ev.sev(sev);
                if !hits.is_empty() { ev = ev.sigs(&hits); }
                if let Some(payload) = (!req.body.is_empty()).then(|| capture(&req.body, &log.capture_cfg())) {
                    ev = ev.payload(&payload);
                }
                ev.emit();

                if let Some((user, pass)) = extract_creds(&req) {
                    log.ev(svc, "creds")
                        .peer(sess.peer)
                        .port(sess.port)
                        .sid(&sess.sid)
                        .user(&user)
                        .pass(&pass)
                        .path(&req.path)
                        .sev(5)
                        .emit();
                }

                let (status, headers, body) = route_api(&req, sess.port, &sensor.cfg);
                let mut resp = Vec::new();
                if respond_as(&mut resp, status, &headers, &body, &sensor.cfg.web.server_header).is_ok() {
                    let _ = sess.write(&resp).await;
                }
            }
        }
    let _ = sess.close().await;
    })
}

fn route_api(req: &Request, port: u16, cfg: &Config) -> (u16, Vec<(&'static str, &'static str)>, Vec<u8>) {
    // Docker clients append query strings (e.g. `/containers/json?all=1`); route on
    // the path only or every such request looks like a 404.
    let p = req.path.split('?').next().unwrap_or("");
    let is_docker = port == cfg.ports.docker_api;

    if is_docker {
        match (req.method.as_str(), p) {
            ("GET", "/version") => (200, vec![("Content-Type", "application/json")],
                br#"{"Version":"20.10.17","ApiVersion":"1.41","MinAPIVersion":"1.12","GitCommit":"a89b842","GoVersion":"go1.17.8","Os":"linux","Arch":"amd64","KernelVersion":"5.15.0","BuildTime":"2022-06-06T23:00:00.000000000Z"}"#.to_vec()),
            ("GET", "/info") => (200, vec![("Content-Type", "application/json")],
                br#"{"ID":"ABCD:EFGH:IJKL:MNOP","Containers":2,"Images":12,"Driver":"overlay2","MemTotal":8345678901,"Cpus":4}"#.to_vec()),
            ("GET", "/containers/json") => (200, vec![("Content-Type", "application/json")],
                br#"[{"Id":"abc123","Names":["/web"],"Image":"nginx:latest","Status":"Up 2 hours","Ports":[{"PrivatePort":80,"PublicPort":8080,"Type":"tcp"}]}]"#.to_vec()),
            ("GET", "/images/json") => (200, vec![("Content-Type", "application/json")],
                br#"[{"Id":"sha256:abc","RepoTags":["nginx:latest"],"Size":133000000}]"#.to_vec()),
            ("POST", "/exec") => (200, vec![("Content-Type", "application/json")],
                br#"{"Id":"exec123"}"#.to_vec()),
            _ => (404, vec![("Content-Type", "application/json")], br#"{"message":"page not found"}"#.to_vec()),
        }
    } else {
        // Elasticsearch
        match (req.method.as_str(), p) {
            ("GET", "/") => (200, vec![("Content-Type", "application/json")],
                br#"{"name":"es-node","cluster_name":"docker-cluster","cluster_uuid":"abc","version":{"number":"8.5.0","build_flavor":"default","build_type":"docker","build_hash":"abc","build_date":"2022-11-20T00:00:00Z","build_snapshot":false,"lucene_version":"9.4.2"},"tagline":"You Know, for Search"}"#.to_vec()),
            ("GET", "/_cluster/health") => (200, vec![("Content-Type", "application/json")],
                br#"{"cluster_name":"docker-cluster","status":"green","timed_out":false,"number_of_nodes":1,"number_of_data_nodes":1,"active_primary_shards":0,"active_shards":0,"relocating_shards":0,"initializing_shards":0,"unassigned_shards":0}"#.to_vec()),
            ("GET", "/_cat/indices") => (200, vec![("Content-Type", "text/plain")],
                b"green open .kibana_task_manager abc 1 0 10 0 100kb 50kb\n".to_vec()),
            _ => (404, vec![("Content-Type", "application/json")], br#"{"error":{"root_cause":[{"type":"index_not_found_exception"}],"type":"index_not_found_exception"}}"#.to_vec()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn elastic_docker_defaults() {
        let cfg = Config::default();
        assert_eq!(cfg.ports.elasticsearch, 9200);
        assert_eq!(cfg.ports.docker_api, 2375);
        assert!(cfg.services.elasticsearch);
        assert!(cfg.services.docker_api);
    }
}