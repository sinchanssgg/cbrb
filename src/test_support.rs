use anyhow::Result;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};

pub struct TlsMaterial {
    pub ca: Vec<u8>,
    pub certs: Vec<Vec<u8>>,
    pub keys: Vec<Vec<u8>>,
}

pub fn generate_tls(n: u32) -> Result<TlsMaterial> {
    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::new(vec![])?;
    ca_params.distinguished_name = DistinguishedName::new();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "CRBB Test CA");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let mut certs = Vec::new();
    let mut keys = Vec::new();
    for i in 0..n {
        let kp = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![format!("node-{i}.cbrb.invalid")])?;
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, format!("node-{}", i));
        params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        ];
        let cert = params.signed_by(&kp, &ca_cert, &ca_key)?;
        certs.push(cert.pem().into_bytes());
        keys.push(kp.serialize_pem().into_bytes());
    }
    Ok(TlsMaterial {
        ca: ca_cert.pem().into_bytes(),
        certs,
        keys,
    })
}
/// Drive the pure protocol through a reliable in-process FIFO event queue.
pub fn deliver_messages(
    nodes: &mut [crate::protocol::Node],
    initial: Vec<(u32, Vec<crate::protocol::Out>)>,
    rng: &mut impl rand_core::CryptoRngCore,
) -> Vec<(
    u32,
    crate::message::Mid,
    Option<zeroize::Zeroizing<Vec<u8>>>,
)> {
    use crate::protocol::{In, Out};
    use std::collections::VecDeque;
    let mut queue = VecDeque::from(initial);
    let mut delivered = Vec::new();
    while let Some((from, outs)) = queue.pop_front() {
        for out in outs {
            match out {
                Out::ToAll(msg) => {
                    for node in nodes.iter_mut() {
                        let next = node.handle(
                            rng,
                            In::Recv {
                                from,
                                msg: msg.clone(),
                            },
                        );
                        queue.push_back((node.id, next));
                    }
                }
                Out::To(id, msg) => {
                    let node = &mut nodes[id as usize];
                    queue.push_back((id, node.handle(rng, In::Recv { from, msg })));
                }
                Out::Deliver(mid, payload) => delivered.push((from, mid, payload)),
            }
        }
    }
    delivered
}
