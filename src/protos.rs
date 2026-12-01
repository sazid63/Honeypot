//! Protocol modules — each service lives in its own file and exports one
//! `serve` function matching `ProtoFn`.

pub mod ssh;
pub mod telnet;
pub mod http;
pub mod https;
pub mod ftp;
pub mod smtp;
pub mod mysql;
pub mod postgres;
pub mod redis;
pub mod mongo;
pub mod memcached;
pub mod mssql;
pub mod elastic_docker;
pub mod raw;
pub mod udp;