//! HTTPS over the existing virtual TCP stream. The TLS engine owns no
//! sockets, so name resolution and all packet traffic stay with the client.

use super::{Response, ResponseReader, Transport};
use purecrypto::tls::{self, Config, Connection, HandshakeStatus, RootCertStore};
use std::io;
use std::sync::Arc;

pub(super) fn config(host: &str, roots: Vec<Vec<u8>>) -> io::Result<Config> {
    if roots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HTTPS needs trusted DER certificates in ClientConfig::tls_roots",
        ));
    }
    let mut store = RootCertStore::new();
    for der in roots {
        store
            .add_der(der)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    }
    Ok(Config::builder()
        .rng(Arc::new(purecrypto::rng::OsRng))
        .server_name(host)
        .roots(store)
        .verify_certificates(true)
        .alpn(vec![b"http/1.1".to_vec()])
        .build())
}

fn invalid(e: tls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

struct Session {
    tls: Connection,
    stream: Transport,
}

impl Session {
    fn flush(&mut self) -> io::Result<()> {
        self.stream.send(&self.tls.pop().map_err(invalid)?)
    }

    fn receive(&mut self) -> io::Result<()> {
        let mut buf = [0; 16 * 1024];
        let n = self.stream.read(&mut buf)?;
        if n == 0 {
            // A forged TCP FIN must not complete a close-delimited body.
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TLS connection ended without close_notify",
            ));
        }
        self.tls.feed(&buf[..n]).map_err(invalid)?;
        Ok(())
    }

    fn handshake(&mut self) -> io::Result<()> {
        loop {
            match self.tls.handshake().map_err(invalid)? {
                HandshakeStatus::WantRead => self.receive()?,
                HandshakeStatus::WantWrite => self.flush()?,
                // The final flight may still be queued.
                HandshakeStatus::Complete => return self.flush(),
            }
        }
    }

    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        for chunk in bytes.chunks(16 * 1024) {
            self.tls.send(chunk).map_err(invalid)?;
            self.flush()?;
        }
        Ok(())
    }

    fn response(&mut self, mut reader: ResponseReader) -> io::Result<Response> {
        loop {
            let bytes = self.tls.recv().map_err(invalid)?;
            if let Some(response) = reader.feed(&bytes)? {
                return Ok(response);
            }
            if self.tls.received_close_notify() {
                return reader.finish();
            }
            self.receive()?;
            // A post-handshake message can require a reply, e.g. KeyUpdate.
            self.flush()?;
        }
    }
}

pub(super) fn exchange(
    config: &Config,
    stream: Transport,
    wire: &[u8],
    reader: ResponseReader,
) -> io::Result<Response> {
    let mut session = Session {
        tls: Connection::client(config).map_err(invalid)?,
        stream,
    };
    session.handshake()?;
    session.send(wire)?;
    let response = session.response(reader)?;
    // There is no connection reuse. A peer may already have closed.
    if session.tls.close().is_ok() {
        let _ = session.flush();
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::Instant;
    use crate::vclient::{Client, ClientConfig, Request};
    use purecrypto::ec::Ed25519PrivateKey;
    use purecrypto::x509::{
        CertSigner, Certificate, DistinguishedName, GeneralName, Time, Validity, extension,
    };
    use std::time::Duration;

    // A tiny private CA and server certificate, recreated in memory.
    fn identity(seed: u8) -> (Vec<u8>, Config) {
        let validity = Validity::new(
            Time::utc(2020, 1, 1, 0, 0, 0),
            Time::utc(2120, 1, 1, 0, 0, 0),
        );
        let ca_key = Ed25519PrivateKey::from_bytes([seed; 32]);
        let ca_name = DistinguishedName::common_name("test CA");
        let signer = CertSigner::Ed25519(&ca_key);
        let root =
            Certificate::self_signed_general(&signer, &ca_name, &validity, 1, true, &[]).unwrap();
        let key = Ed25519PrivateKey::from_bytes([37; 32]);
        let leaf = Certificate::issue_with_extensions(
            &signer,
            &ca_name,
            &DistinguishedName::common_name("server.test"),
            &CertSigner::Ed25519(&key).public_key(),
            &validity,
            2,
            &[extension::subject_alt_name(&[GeneralName::IpV4([
                192, 0, 2, 2,
            ])])],
        )
        .unwrap();
        let config = Config::builder()
            .rng(Arc::new(purecrypto::rng::OsRng))
            .identity(vec![leaf.to_der().to_vec()], tls::SigningKey::Ed25519(key))
            .build();
        (root.to_der().to_vec(), config)
    }

    fn request(ip: &str, trusted: bool, close_notify: bool) -> io::Result<Response> {
        let (ca, config) = identity(13);
        let ca = if trusted { ca } else { identity(7).0 };
        let client = Client::new(
            ClientConfig::default()
                .prefix("192.0.2.1/24".parse().unwrap())
                .tls_roots(vec![ca]),
        );
        let server =
            Client::new(ClientConfig::default().prefix(format!("{ip}/24").parse().unwrap()));
        crate::connect_l3(client.clone(), server.clone());
        let listener = server.listen_tcp(443).unwrap();
        let server_task = std::thread::spawn(move || -> io::Result<()> {
            let stream = Transport {
                conn: listener.accept()?,
                deadline: Instant::now().checked_add(Duration::from_secs(5)),
            };
            let mut session = Session {
                tls: Connection::server(&config).map_err(invalid)?,
                stream,
            };
            session.handshake()?;
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.extend(session.tls.recv().map_err(invalid)?);
                if !request.ends_with(b"\r\n\r\n") {
                    session.receive()?;
                }
            }
            assert!(request.starts_with(b"GET /hello HTTP/1.1\r\nHost: 192.0.2.2\r\n"));
            session.send(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello")?;
            if close_notify {
                session.tls.close().map_err(invalid)?;
                session.flush()?;
            }
            Ok(())
        });
        let req = Request::get(&format!("https://{ip}/hello"))?.timeout(Duration::from_secs(5));
        let result = client.http(&req);
        let served = server_task.join().unwrap();
        if result.is_ok() {
            served.unwrap();
        }
        result
    }

    #[test]
    fn https_authenticates_the_url_and_requires_a_complete_response() {
        let res = request("192.0.2.2", true, true).unwrap();
        assert_eq!(res.status, 200);
        assert_eq!(res.body, b"hello");
        assert_eq!(
            request("192.0.2.3", true, true).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            request("192.0.2.2", false, true).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            request("192.0.2.2", true, false).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn the_request_deadline_includes_a_stalled_handshake() {
        let client = Client::new(
            ClientConfig::default()
                .prefix("192.0.2.1/24".parse().unwrap())
                .tls_roots(vec![identity(13).0]),
        );
        let server = Client::new(ClientConfig::default().prefix("192.0.2.2/24".parse().unwrap()));
        crate::connect_l3(client.clone(), server.clone());
        let _listener = server.listen_tcp(443).unwrap();
        let req = Request::get("https://192.0.2.2/")
            .unwrap()
            .timeout(Duration::from_millis(100));
        assert_eq!(
            client.http(&req).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn https_requires_explicit_trust_anchors_and_respects_nondefault_ports() {
        let client = Client::new(ClientConfig::default());
        let req = Request::get("https://[2001:db8::1]:80/").unwrap();
        let wire = String::from_utf8(req.serialize().unwrap()).unwrap();
        assert!(wire.contains("Host: [2001:db8::1]:80\r\n"));
        assert_eq!(
            client.http(&req).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(config("192.0.2.2", vec![vec![0]]).is_err());
    }
}
