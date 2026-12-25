//! Integration tests for full-size DERP packets over a duplex stream.

use bytes::{BufMut, BytesMut};
use crypto_box::aead::Aead;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use ts_derp::{
    Client, RecvEvent,
    frame::{self, FrameType, Magic},
};
use ts_keys::NodeKeyPair;

fn put_frame(buf: &mut BytesMut, typ: FrameType, body: &[u8]) {
    buf.put_u8(typ as u8);
    buf.put_u32(body.len() as u32);
    buf.put_slice(body);
}

#[tokio::test]
async fn recv_event_returns_max_size_packet_and_following_small_packet() {
    let server_key = NodeKeyPair::new();
    let client_key = NodeKeyPair::new();
    let sender_key = NodeKeyPair::new().public;

    let (client_io, mut server_io) = tokio::io::duplex(256 * 1024);

    let server_pub = server_key.public;
    let client_pub = client_key.public;

    let server_task = tokio::spawn(async move {
        // 1. Send ServerKey (magic + 32-byte server public key).
        let mut sk_body = Vec::with_capacity(8 + 32);
        sk_body.extend_from_slice(Magic::MAGIC.as_ref());
        sk_body.extend_from_slice(&server_pub.to_bytes());
        let mut out = BytesMut::new();
        put_frame(&mut out, FrameType::ServerKey, &sk_body);
        server_io.write_all(&out).await.unwrap();

        // 2. Read ClientInfo frame header + body.
        let mut hdr = [0u8; 5];
        server_io.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], FrameType::ClientInfo as u8);
        let ci_len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut ci_body = vec![0u8; ci_len];
        server_io.read_exact(&mut ci_body).await.unwrap();

        // 3. Send ServerInfo (24-byte nonce + salsa box of `{"version":2}`).
        let nonce_bytes = [7u8; 24];
        let sbox = crypto_box::SalsaBox::new(&client_pub.into(), &server_key.private.into());
        let encrypted = sbox
            .encrypt((&nonce_bytes).into(), br#"{"version":2}"#.as_slice())
            .unwrap();
        let mut si_body = Vec::with_capacity(24 + encrypted.len());
        si_body.extend_from_slice(&nonce_bytes);
        si_body.extend_from_slice(&encrypted);

        // 4. Queue ServerInfo, a 64 KiB RecvPacket (32-byte key + 65,536-byte payload),
        //    and a following small RecvPacket.
        let mut out = BytesMut::new();
        put_frame(&mut out, FrameType::ServerInfo, &si_body);

        let mut big_body = Vec::with_capacity(32 + frame::MAX_PACKET_SIZE);
        big_body.extend_from_slice(&sender_key.to_bytes());
        big_body.resize(32 + frame::MAX_PACKET_SIZE, 0xab);
        put_frame(&mut out, FrameType::RecvPacket, &big_body);

        let mut small_body = Vec::with_capacity(32 + 4);
        small_body.extend_from_slice(&sender_key.to_bytes());
        small_body.extend_from_slice(b"ping");
        put_frame(&mut out, FrameType::RecvPacket, &small_body);

        server_io.write_all(&out).await.unwrap();
        server_io
    });

    let client = Client::handshake(client_io, &client_key)
        .await
        .expect("DERP handshake succeeds");

    let first = client
        .recv_event()
        .await
        .expect("64 KiB relayed packet must not drop the DERP connection");
    match first {
        RecvEvent::Packet(src, pkt) => {
            assert_eq!(src, sender_key);
            assert_eq!(pkt.as_ref().len(), frame::MAX_PACKET_SIZE);
        }
        other => panic!("expected Packet, got {other:?}"),
    }

    let second = client
        .recv_event()
        .await
        .expect("following small packet must be delivered on the same connection");
    match second {
        RecvEvent::Packet(src, pkt) => {
            assert_eq!(src, sender_key);
            assert_eq!(pkt.as_ref(), b"ping");
        }
        other => panic!("expected Packet, got {other:?}"),
    }

    // Sending a full 64 KiB payload succeeds; 64 KiB + 1 is rejected.
    client
        .send_one(sender_key, &vec![0x55u8; frame::MAX_PACKET_SIZE])
        .await
        .expect("sending a 64 KiB packet payload must succeed");
    assert!(
        client
            .send_one(sender_key, &vec![0x55u8; frame::MAX_PACKET_SIZE + 1])
            .await
            .is_err(),
        "sending a packet payload over 64 KiB must fail"
    );

    let _server_io = server_task.await.unwrap();
}

#[tokio::test]
async fn underlay_send_skips_oversized_packet_and_keeps_session_alive() {
    use ts_transport::UnderlayTransport as _;

    let server_key = NodeKeyPair::new();
    let client_key = NodeKeyPair::new();
    let dest_key = NodeKeyPair::new().public;

    let (client_io, mut server_io) = tokio::io::duplex(256 * 1024);
    let server_pub = server_key.public;
    let client_pub = client_key.public;

    let server_task = tokio::spawn(async move {
        // 1. Send ServerKey.
        let mut sk_body = Vec::with_capacity(8 + 32);
        sk_body.extend_from_slice(Magic::MAGIC.as_ref());
        sk_body.extend_from_slice(&server_pub.to_bytes());
        let mut out = BytesMut::new();
        put_frame(&mut out, FrameType::ServerKey, &sk_body);
        server_io.write_all(&out).await.unwrap();

        // 2. Read ClientInfo.
        let mut hdr = [0u8; 5];
        server_io.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], FrameType::ClientInfo as u8);
        let ci_len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut ci_body = vec![0u8; ci_len];
        server_io.read_exact(&mut ci_body).await.unwrap();

        // 3. Send ServerInfo.
        let nonce_bytes = [9u8; 24];
        let sbox = crypto_box::SalsaBox::new(&client_pub.into(), &server_key.private.into());
        let encrypted = sbox
            .encrypt((&nonce_bytes).into(), br#"{"version":2}"#.as_slice())
            .unwrap();
        let mut si_body = Vec::with_capacity(24 + encrypted.len());
        si_body.extend_from_slice(&nonce_bytes);
        si_body.extend_from_slice(&encrypted);
        let mut out = BytesMut::new();
        put_frame(&mut out, FrameType::ServerInfo, &si_body);
        server_io.write_all(&out).await.unwrap();

        // 4. Read the one valid SendPacket frame (the oversized one must have been skipped).
        let mut hdr = [0u8; 5];
        server_io.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], FrameType::SendPacket as u8);
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; len];
        server_io.read_exact(&mut body).await.unwrap();
        body
    });

    let client = Client::handshake(client_io, &client_key)
        .await
        .expect("DERP handshake succeeds");

    let oversized = ts_packet::PacketMut::from(vec![0xeeu8; frame::MAX_PACKET_SIZE + 1]);
    let small = b"still-alive".to_vec();
    client
        .send([(
            dest_key,
            [oversized, ts_packet::PacketMut::from(small.clone())],
        )])
        .await
        .expect("UnderlayTransport::send must skip oversized packet instead of failing session");

    let body = server_task.await.unwrap();
    assert_eq!(&body[..32], &dest_key.to_bytes());
    assert_eq!(&body[32..], &small);
}
