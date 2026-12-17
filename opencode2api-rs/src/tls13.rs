//! Minimal TLS 1.3 client that reproduces the client hello layout the upstream
//! gateway expects (cipher suite order, GREASE groups, extension order, ALPN).
//! Only AES-128-GCM + X25519 + SHA-256 are implemented, which is what the
//! upstream negotiates.

use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{self, EphemeralPrivateKey};
use ring::digest::{self, Context, SHA256};
use ring::hkdf::{KeyType, Prk, Salt, HKDF_SHA256};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const REC_HANDSHAKE: u8 = 22;
const REC_CCS: u8 = 20;
const REC_ALERT: u8 = 21;
const REC_APP: u8 = 23;

fn io_err(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::Other, e.to_string())
}

struct HkdfLen(usize);

impl KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, salt);
    let tag = hmac::sign(&key, ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn expand_label(secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
    let full = format!("tls13 {}", label);
    let mut info = Vec::with_capacity(full.len() + context.len() + 8);
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    let prk = Prk::new_less_safe(HKDF_SHA256, secret);
    let mut out = vec![0u8; len];
    prk.expand(&[&info[..]], HkdfLen(len))
        .expect("expand label")
        .fill(&mut out)
        .expect("fill label");
    out
}

fn traffic_keys(secret: &[u8]) -> (LessSafeKey, [u8; 12]) {
    let key = expand_label(secret, "key", &[], 16);
    let iv = expand_label(secret, "iv", &[], 12);
    let k = LessSafeKey::new(UnboundKey::new(&aead::AES_128_GCM, &key).expect("aead key"));
    let mut ivv = [0u8; 12];
    ivv.copy_from_slice(&iv);
    (k, ivv)
}

fn nonce_for(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut n = *iv;
    let s = seq.to_be_bytes();
    for i in 0..8 {
        n[4 + i] ^= s[i];
    }
    n
}

fn push_ext(out: &mut Vec<u8>, ty: u16, data: &[u8]) {
    out.extend_from_slice(&ty.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

const GROUP_HYBRID: u16 = 0x11ec;
const GROUP_X25519: u16 = 0x001d;

fn build_client_hello(
    host: &str,
    pubkey: &[u8],
    hybrid_share: &[u8],
    random: &[u8; 32],
    sid: &[u8; 32],
) -> Vec<u8> {
    let mut exts: Vec<u8> = Vec::new();

    // server_name
    let host_b = host.as_bytes();
    let mut sni = Vec::new();
    sni.extend_from_slice(&((host_b.len() + 3) as u16).to_be_bytes());
    sni.push(0);
    sni.extend_from_slice(&(host_b.len() as u16).to_be_bytes());
    sni.extend_from_slice(host_b);
    push_ext(&mut exts, 0x0000, &sni);

    // extended_master_secret
    push_ext(&mut exts, 0x0017, &[]);
    // renegotiation_info
    push_ext(&mut exts, 0xff01, &[0u8]);

    // supported_groups: GREASE + x25519 + secp256r1 + secp384r1
    let mut groups = Vec::new();
    groups.extend_from_slice(&8u16.to_be_bytes());
    groups.extend_from_slice(&GROUP_HYBRID.to_be_bytes());
    groups.extend_from_slice(&GROUP_X25519.to_be_bytes());
    groups.extend_from_slice(&0x0017u16.to_be_bytes());
    groups.extend_from_slice(&0x0018u16.to_be_bytes());
    push_ext(&mut exts, 0x000a, &groups);

    // ec_point_formats: uncompressed
    push_ext(&mut exts, 0x000b, &[1, 0]);
    // session_ticket
    push_ext(&mut exts, 0x0023, &[]);
    // ALPN: http/1.1
    push_ext(
        &mut exts,
        0x0010,
        &[0, 9, 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1'],
    );
    // status_request
    push_ext(&mut exts, 0x0005, &[1, 0, 0, 0, 0]);
    // signature_algorithms
    let sigalgs: [u16; 9] = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
    ];
    let mut sa = Vec::new();
    sa.extend_from_slice(&((sigalgs.len() * 2) as u16).to_be_bytes());
    for s in sigalgs {
        sa.extend_from_slice(&s.to_be_bytes());
    }
    push_ext(&mut exts, 0x000d, &sa);
    // signed_certificate_timestamp
    push_ext(&mut exts, 0x0012, &[]);

    // key_share: GREASE placeholder + x25519
    let mut entries = Vec::new();
    entries.extend_from_slice(&GROUP_HYBRID.to_be_bytes());
    entries.extend_from_slice(&(hybrid_share.len() as u16).to_be_bytes());
    entries.extend_from_slice(hybrid_share);
    entries.extend_from_slice(&GROUP_X25519.to_be_bytes());
    entries.extend_from_slice(&(pubkey.len() as u16).to_be_bytes());
    entries.extend_from_slice(pubkey);
    let mut ks = Vec::new();
    ks.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    ks.extend_from_slice(&entries);
    push_ext(&mut exts, 0x0033, &ks);

    // psk_key_exchange_modes
    push_ext(&mut exts, 0x002d, &[1, 1]);
    // supported_versions: TLS 1.3
    push_ext(&mut exts, 0x002b, &[4, 3, 4, 3, 3]);

    let ciphers: [u16; 17] = [
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013,
        0xc00a, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ];

    let mut body = Vec::new();
    body.extend_from_slice(&[3, 3]);
    body.extend_from_slice(random);
    body.push(32);
    body.extend_from_slice(sid);
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut msg = Vec::with_capacity(body.len() + 4);
    msg.push(1);
    msg.push(((body.len() >> 16) & 0xff) as u8);
    msg.push(((body.len() >> 8) & 0xff) as u8);
    msg.push((body.len() & 0xff) as u8);
    msg.extend_from_slice(&body);
    msg
}

fn take_handshake(buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    if buf.len() < 4 {
        return None;
    }
    let len = ((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | buf[3] as usize;
    if buf.len() < 4 + len {
        return None;
    }
    let msg = buf[..4 + len].to_vec();
    buf.drain(..4 + len);
    Some(msg)
}

fn parse_server_hello(msg: &[u8]) -> io::Result<(u16, u16, Vec<u8>)> {
    if msg.len() < 40 || msg[0] != 2 {
        return Err(io_err("unexpected handshake message"));
    }
    let body = &msg[4..];
    let mut i = 0usize;
    i += 2; // legacy version
    i += 32; // random
    if i >= body.len() {
        return Err(io_err("server hello truncated"));
    }
    let sid_len = body[i] as usize;
    i += 1 + sid_len;
    if i + 3 > body.len() {
        return Err(io_err("server hello truncated"));
    }
    let cipher = u16::from_be_bytes([body[i], body[i + 1]]);
    i += 2;
    i += 1; // compression method
    if i + 2 > body.len() {
        return Err(io_err("server hello has no extensions"));
    }
    let ext_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2;
    let end = (i + ext_len).min(body.len());
    let mut share: Option<Vec<u8>> = None;
    let mut group_chosen = 0u16;
    while i + 4 <= end {
        let et = u16::from_be_bytes([body[i], body[i + 1]]);
        let el = u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
        if i + 4 + el > end {
            break;
        }
        let d = &body[i + 4..i + 4 + el];
        if et == 0x0033 && d.len() >= 4 {
            let group = u16::from_be_bytes([d[0], d[1]]);
            let klen = u16::from_be_bytes([d[2], d[3]]) as usize;
            if (group == GROUP_X25519 || group == GROUP_HYBRID) && d.len() >= 4 + klen {
                share = Some(d[4..4 + klen].to_vec());
                group_chosen = group;
            }
        }
        i += 4 + el;
    }
    let share = share.ok_or_else(|| io_err("server did not send a supported key share"))?;
    Ok((cipher, group_chosen, share))
}

pub struct Tls13 {
    stream: TcpStream,
    write_key: Option<LessSafeKey>,
    write_iv: [u8; 12],
    write_seq: u64,
    read_key: Option<LessSafeKey>,
    read_iv: [u8; 12],
    read_seq: u64,
}

impl Tls13 {
    pub async fn connect(host: &str, port: u16) -> io::Result<Tls13> {
        let stream = TcpStream::connect((host, port)).await?;
        let _ = stream.set_nodelay(true);
        let rng = SystemRandom::new();
        let priv_key =
            EphemeralPrivateKey::generate(&agreement::X25519, &rng).map_err(io_err)?;
        let pub_key = priv_key.compute_public_key().map_err(io_err)?;

        let mut random = [0u8; 32];
        rng.fill(&mut random).map_err(io_err)?;
        let mut sid = [0u8; 32];
        rng.fill(&mut sid).map_err(io_err)?;
        // hybrid key share: ML-KEM-768 encapsulation key || X25519 public key
        let mut smlkem = [0u8; 64];
        rng.fill(&mut smlkem).map_err(io_err)?;
        let ml_seed = ml_kem::Seed::try_from(&smlkem[..]).map_err(io_err)?;
        let ml_dk = ml_kem::DecapsulationKey::<ml_kem::MlKem768>::from_seed(ml_seed);
        let ml_ek_bytes = {
            use ml_kem::KeyExport;
            let ek = ml_dk.encapsulation_key();
            ek.to_bytes().to_vec()
        };
        let mut hybrid_share = Vec::with_capacity(ml_ek_bytes.len() + 32);
        hybrid_share.extend_from_slice(&ml_ek_bytes);
        hybrid_share.extend_from_slice(pub_key.as_ref());

        let ch = build_client_hello(host, pub_key.as_ref(), &hybrid_share, &random, &sid);
        let mut tls = Tls13 {
            stream,
            write_key: None,
            write_iv: [0; 12],
            write_seq: 0,
            read_key: None,
            read_iv: [0; 12],
            read_seq: 0,
        };
        tls.write_plain_record(REC_HANDSHAKE, &ch).await?;

        let mut transcript = Context::new(&SHA256);
        transcript.update(&ch);
        let mut hs_buf: Vec<u8> = Vec::new();

        // ServerHello (plaintext record layer)
        let sh = loop {
            let (typ, data) = tls.read_raw_record().await?;
            match typ {
                REC_HANDSHAKE => {
                    hs_buf.extend_from_slice(&data);
                    if let Some(msg) = take_handshake(&mut hs_buf) {
                        break msg;
                    }
                }
                REC_CCS => continue,
                REC_ALERT => return Err(io_err("upstream alert during handshake")),
                _ => continue,
            }
        };
        transcript.update(&sh);
        let (cipher, group_chosen, share) = parse_server_hello(&sh)?;
        if cipher != 0x1301 {
            return Err(io_err(format!(
                "upstream picked unsupported cipher 0x{:04x}",
                cipher
            )));
        }
        let mut shared: Vec<u8> = Vec::new();
        if group_chosen == GROUP_HYBRID {
            if share.len() != 1088 + 32 {
                return Err(io_err("unexpected hybrid key share length"));
            }
            let ct = ml_kem::Ciphertext::<ml_kem::MlKem768>::try_from(&share[..1088])
                .map_err(io_err)?;
            let ml_ss = {
                use ml_kem::Decapsulate;
                ml_dk.decapsulate(&ct).to_vec()
            };
            let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, &share[1088..]);
            let x_ss: Vec<u8> = agreement::agree_ephemeral(priv_key, &peer, |s| s.to_vec())
                .map_err(|_| io_err("x25519 agreement failed"))?;
            shared.extend_from_slice(&ml_ss);
            shared.extend_from_slice(&x_ss);
        } else {
            let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, &share[..]);
            let x_ss: Vec<u8> = agreement::agree_ephemeral(priv_key, &peer, |s| s.to_vec())
                .map_err(|_| io_err("x25519 agreement failed"))?;
            shared.extend_from_slice(&x_ss);
        }

        let early = hkdf_extract(&[0u8; 32], &[0u8; 32]);
        let empty_hash = digest::digest(&SHA256, &[]);
        let derived = expand_label(&early, "derived", empty_hash.as_ref(), 32);
        let hs_secret = hkdf_extract(&derived, &shared);
        let th = transcript.clone().finish();
        let c_hs = expand_label(&hs_secret, "c hs traffic", th.as_ref(), 32);
        let s_hs = expand_label(&hs_secret, "s hs traffic", th.as_ref(), 32);
        let (rk, riv) = traffic_keys(&s_hs);
        tls.read_key = Some(rk);
        tls.read_iv = riv;
        tls.read_seq = 0;
        let (wk, wiv) = traffic_keys(&c_hs);
        tls.write_key = Some(wk);
        tls.write_iv = wiv;
        tls.write_seq = 0;

        // EncryptedExtensions .. Finished
        let mut hs_enc: Vec<u8> = Vec::new();
        loop {
            let (typ, mut data) = tls.read_raw_record().await?;
            if typ == REC_CCS {
                continue;
            }
            if typ == REC_ALERT {
                return Err(io_err("upstream alert during handshake"));
            }
            if std::env::var("TLS_DEBUG").is_ok() {
                eprintln!("rec typ={} len={}", typ, data.len());
            }
            if typ != REC_APP {
                continue;
            }
            let header = [REC_APP, 3, 3, (data.len() >> 8) as u8, data.len() as u8];
            let (inner, content) = match tls.open_record(&header, &mut data) {
                Ok(v) => v,
                Err(e) => {
                    if std::env::var("TLS_DEBUG").is_ok() {
                        eprintln!("open_record failed on record len={} seq={} err={}", data.len(), tls.read_seq, e);
                    }
                    return Err(e);
                }
            };
            if inner != REC_HANDSHAKE {
                continue;
            }
            hs_enc.extend_from_slice(&content);
            let mut finished = false;
            while let Some(msg) = take_handshake(&mut hs_enc) {
                if std::env::var("TLS_DEBUG").is_ok() {
                    eprintln!("hs msg type={} len={}", msg[0], msg.len());
                }
                transcript.update(&msg);
                if msg[0] == 20 {
                    finished = true;
                }
            }
            if finished {
                break;
            }
        }

        // client Finished
        let th = transcript.clone().finish();
        let finished_key = expand_label(&c_hs, "finished", &[], 32);
        let verify = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &finished_key), th.as_ref());
        let mut msg = Vec::with_capacity(4 + verify.as_ref().len());
        msg.push(20);
        msg.extend_from_slice(&(verify.as_ref().len() as u32).to_be_bytes()[1..]);
        msg.extend_from_slice(verify.as_ref());
        transcript.update(&msg);

        let derived2 = expand_label(&hs_secret, "derived", empty_hash.as_ref(), 32);
        let master = hkdf_extract(&derived2, &[0u8; 32]);
        let c_ap = expand_label(&master, "c ap traffic", th.as_ref(), 32);
        let s_ap = expand_label(&master, "s ap traffic", th.as_ref(), 32);

        // Mirror the compatibility ChangeCipherSpec record the reference client sends.
        tls.stream.write_all(&[20, 3, 3, 0, 1, 1]).await?;
        tls.stream.flush().await?;
        tls.write_encrypted(REC_HANDSHAKE, &msg).await?;

        let (rk, riv) = traffic_keys(&s_ap);
        tls.read_key = Some(rk);
        tls.read_iv = riv;
        tls.read_seq = 0;
        let (wk, wiv) = traffic_keys(&c_ap);
        tls.write_key = Some(wk);
        tls.write_iv = wiv;
        tls.write_seq = 0;
        Ok(tls)
    }

    async fn read_raw_record(&mut self) -> io::Result<(u8, Vec<u8>)> {
        let mut hdr = [0u8; 5];
        self.stream.read_exact(&mut hdr).await?;
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut data = vec![0u8; len];
        self.stream.read_exact(&mut data).await?;
        Ok((hdr[0], data))
    }

    async fn write_plain_record(&mut self, typ: u8, payload: &[u8]) -> io::Result<()> {
        let mut rec = Vec::with_capacity(payload.len() + 5);
        rec.push(typ);
        rec.extend_from_slice(&[3, 1]);
        rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        rec.extend_from_slice(payload);
        self.stream.write_all(&rec).await?;
        self.stream.flush().await
    }

    fn open_record(
        &mut self,
        header: &[u8; 5],
        data: &mut Vec<u8>,
    ) -> io::Result<(u8, Vec<u8>)> {
        let key = self
            .read_key
            .as_ref()
            .ok_or_else(|| io_err("no read key"))?;
        let nonce = nonce_for(&self.read_iv, self.read_seq);
        self.read_seq += 1;
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&header[..]),
                data.as_mut_slice(),
            )
            .map_err(|_| io_err("record decryption failed"))?;
        let mut end = plain.len();
        while end > 0 && plain[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err(io_err("empty record"));
        }
        let inner = plain[end - 1];
        let content = plain[..end - 1].to_vec();
        Ok((inner, content))
    }

    async fn write_encrypted(&mut self, typ: u8, payload: &[u8]) -> io::Result<()> {
        let key = self
            .write_key
            .as_ref()
            .ok_or_else(|| io_err("no write key"))?;
        let nonce = nonce_for(&self.write_iv, self.write_seq);
        self.write_seq += 1;
        let mut buf = Vec::with_capacity(payload.len() + 1 + 16);
        buf.extend_from_slice(payload);
        buf.push(typ);
        let header_len = (buf.len() + 16) as u16;
        let header = [REC_APP, 3, 3, (header_len >> 8) as u8, header_len as u8];
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&header[..]),
            &mut buf,
        )
        .map_err(|_| io_err("record encryption failed"))?;
        let mut rec = Vec::with_capacity(buf.len() + 5);
        rec.extend_from_slice(&header);
        rec.extend_from_slice(&buf);
        self.stream.write_all(&rec).await?;
        self.stream.flush().await
    }

    pub async fn write_app(&mut self, data: &[u8]) -> io::Result<()> {
        let mut off = 0usize;
        while off < data.len() {
            let end = (off + 16_000).min(data.len());
            self.write_encrypted(REC_APP, &data[off..end]).await?;
            off = end;
        }
        Ok(())
    }

    /// Returns the next plaintext chunk of application data, or None on close.
    pub async fn read_app(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            let (typ, mut data) = self.read_raw_record().await?;
            if std::env::var("TLS_DEBUG").is_ok() {
                eprintln!("app rec typ={} len={} seq={}", typ, data.len(), self.read_seq);
            }
            match typ {
                REC_APP => {
                    let header = [REC_APP, 3, 3, (data.len() >> 8) as u8, data.len() as u8];
                    let (inner, content) = self.open_record(&header, &mut data)?;
                    if inner == REC_APP {
                        return Ok(Some(content));
                    }
                    if inner == REC_ALERT {
                        return Ok(None);
                    }
                    // post-handshake messages (NewSessionTicket) are ignored
                    continue;
                }
                REC_ALERT => return Ok(None),
                REC_CCS => continue,
                _ => continue,
            }
        }
    }
}

pub fn test_expand_label(secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> { expand_label(secret, label, context, len) }

pub fn test_hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] { hkdf_extract(salt, ikm) }
