//! Frames and SSH signatures arrive before the caller is trusted, so parsing must survive any bytes.

use std::io::Cursor;

use proptest::prelude::*;
use ssh_key::{HashAlg, LineEnding, PrivateKey, SshSig, private::Ed25519Keypair};
use wot_proto::frame::{Frame, FrameLimits, read_frame, try_decode_frame};
use wot_proto::sshsig::{parse_openssh_pubkey, parse_sshsig, verify_sshsig};

const LIMITS: FrameLimits = FrameLimits { max_control_frame: 4096, max_stream_chunk: 4096 };

/// Both decoders must agree about any buffer, and accept only what they would write themselves.
fn check_frame(bytes: &[u8]) -> Result<(), TestCaseError> {
    let from_reader = read_frame(&mut Cursor::new(bytes), LIMITS);
    match try_decode_frame(bytes, LIMITS) {
        Ok(Some((frame, used))) => {
            prop_assert_eq!(frame.encode(LIMITS).unwrap(), &bytes[..used]);
            prop_assert_eq!(from_reader.unwrap(), Some(frame));
        }
        // More bytes needed: the reader sees a clean end or an unexpected one.
        Ok(None) => prop_assert!(matches!(from_reader, Ok(None) | Err(_))),
        Err(_) => prop_assert!(from_reader.is_err()),
    }
    Ok(())
}

fn signature(message: &[u8]) -> (String, String) {
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]));
    let sig = SshSig::sign(&key, "wot-login-v1", HashAlg::Sha512, message).unwrap();
    (key.public_key().to_openssh().unwrap(), sig.to_pem(LineEnding::LF).unwrap())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(5_000))]

    #[test]
    fn arbitrary_frames(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        check_frame(&bytes)?;
    }

    #[test]
    fn damaged_frames(
        payload in proptest::collection::vec(any::<u8>(), 0..64),
        edits in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..4),
        keep in any::<prop::sample::Index>(),
        extra in proptest::collection::vec(any::<u8>(), 0..16),
    ) {
        let header = serde_json::json!({"v": 1, "req_id": "r", "op": "read"});
        let mut bytes = Frame::from_header(&header, payload, LIMITS).unwrap().encode(LIMITS).unwrap();
        for (at, value) in edits {
            let i = at.index(bytes.len());
            bytes[i] = value;
        }
        check_frame(&bytes[..keep.index(bytes.len() + 1)])?;
        bytes.extend_from_slice(&extra);
        check_frame(&bytes)?;
    }

    #[test]
    fn arbitrary_keys_and_signatures(bytes in proptest::collection::vec(any::<u8>(), 0..256), text in ".{0,80}") {
        let _ = parse_sshsig(&bytes);
        let _ = parse_sshsig(&[b"SSHSIG".as_slice(), &bytes].concat());
        let _ = parse_openssh_pubkey(&text);
        let _ = parse_openssh_pubkey(&format!("ssh-ed25519 {text}"));
    }
}

proptest! {
    // Each case checks signatures, which is slow.
    #![proptest_config(ProptestConfig::with_cases(500))]

    #[test]
    fn a_signature_only_verifies_its_own_message(
        message in proptest::collection::vec(any::<u8>(), 0..64),
        other in proptest::collection::vec(any::<u8>(), 0..64),
        edits in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..4),
    ) {
        let (key, pem) = signature(&message);
        prop_assert!(verify_sshsig(&key, "wot-login-v1", &message, pem.as_bytes()).is_ok());
        if other != message {
            prop_assert!(verify_sshsig(&key, "wot-login-v1", &other, pem.as_bytes()).is_err());
        }
        // A damaged signature must never verify a different message.
        let mut damaged = pem.into_bytes();
        for (at, value) in edits {
            let i = at.index(damaged.len());
            damaged[i] = value;
        }
        if other != message {
            prop_assert!(verify_sshsig(&key, "wot-login-v1", &other, &damaged).is_err());
        }
    }
}
