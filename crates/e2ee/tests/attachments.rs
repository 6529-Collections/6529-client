//! Encrypted attachments against the in-memory delivery service: upload in
//! `6529-e2ee-blob-v1` chunks, the reference in the message, download and
//! verified open on the other side (the web's `media.test.ts` flow).

mod support;

use client_content::EncryptedMediaRef;
use client_content::blob::PLAINTEXT_CHUNK_BYTES;
use client_e2ee::EngineStatus;
use client_e2ee::media::Media;
use client_e2ee::records::{ConversationKind, MessageKind};
use sha2::{Digest, Sha256};
use support::*;

fn ready(w: &World, keys: &StateKeyFactory, user: &User, name: &str) -> Device {
    let mut d = w.device(user, name, keys);
    d.engine.enroll().unwrap();
    assert_eq!(d.engine.status(), EngineStatus::Ready);
    d
}

fn noise(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).unwrap();
    b
}

#[test]
fn an_image_goes_both_ways_and_opens_byte_for_byte() {
    let w = World::new();
    w.ds.state.lock().unwrap().attachments = true;
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a = ready(&w, &keys, &alice, "a1");
    let mut b = ready(&w, &keys, &bob, "b1");
    assert!(a.engine.attachments_enabled());
    let g = a
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Dm, None)
        .unwrap();
    b.engine.sync().unwrap();
    // Two chunks: more than one 1 MiB ciphertext chunk.
    let image = noise(PLAINTEXT_CHUNK_BYTES + 4321);
    let media = Media {
        bytes: image.clone(),
        mime: "image/png".into(),
        name: "noise.png".into(),
        width: Some(640),
        height: Some(480),
    };
    a.engine
        .send_media(&g, "a picture", &[], None, std::slice::from_ref(&media))
        .unwrap();
    assert_eq!(
        w.ds.count("e2ee/blobs/:id/chunks/:i"),
        2,
        "two chunks uploaded"
    );
    b.engine.sync().unwrap();
    let m = b
        .engine
        .messages(&g)
        .into_iter()
        .find(|m| m.kind == MessageKind::Message && m.text == "a picture")
        .unwrap();
    assert!(m.sig_ok);
    let att = &m.attachments[0];
    assert_eq!(
        (att.mime.as_str(), att.size, att.name.as_str(), att.w, att.h),
        (
            "image/png",
            image.len() as u64,
            "noise.png",
            Some(640),
            Some(480)
        )
    );
    // R17's fields ride along for clients that know them; the web ignores them.
    let r = EncryptedMediaRef::from_json(&serde_json::to_value(att).unwrap()).unwrap();
    assert_eq!(r.chunks, 2);
    assert_eq!(r.pt_sha256, Some(Sha256::digest(&image).into()));
    assert!(r.ct.is_some());
    let got = b.engine.get_attachment(&g, &m.id, &att.blob).unwrap();
    assert_eq!(got.as_bytes(), &image[..]);
    // The sender can open its own, and the other way works too.
    let mine = a.engine.get_attachment(&g, &m.id, &att.blob).unwrap();
    assert_eq!(mine.as_bytes(), &image[..]);
    let small = noise(3000);
    b.engine
        .send_media(
            &g,
            "",
            &[],
            None,
            &[Media {
                bytes: small.clone(),
                mime: String::new(),
                name: String::new(),
                width: None,
                height: None,
            }],
        )
        .unwrap();
    a.engine.sync().unwrap();
    let m = a
        .engine
        .messages(&g)
        .into_iter()
        .find(|m| m.kind == MessageKind::Message && !m.attachments.is_empty() && m.text.is_empty())
        .unwrap();
    // The web's defaults for an unnamed, untyped file.
    assert_eq!(
        (
            m.attachments[0].mime.as_str(),
            m.attachments[0].name.as_str()
        ),
        ("application/octet-stream", "file")
    );
    let blob = m.attachments[0].blob.clone();
    let got = a.engine.get_attachment(&g, &m.id, &blob).unwrap();
    assert_eq!(got.as_bytes(), &small[..]);
    assert_eq!(
        a.engine
            .get_attachment(&g, &m.id, "0x00000000000000000000000000000000")
            .unwrap_err()
            .message(),
        "E2EE_NO_ATTACHMENT"
    );
}

#[test]
fn a_tampered_blob_or_a_non_member_is_refused() {
    let w = World::new();
    w.ds.state.lock().unwrap().attachments = true;
    let keys = StateKeyFactory::new();
    let (alice, bob, carol) = (w.user("alice"), w.user("bob"), w.user("carol"));
    let mut a = ready(&w, &keys, &alice, "a1");
    let mut b = ready(&w, &keys, &bob, "b1");
    let mut c = ready(&w, &keys, &carol, "c1");
    let g = a
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Group, Some("pics"))
        .unwrap();
    b.engine.sync().unwrap();
    let image = noise(5000);
    let id = a
        .engine
        .send_media(
            &g,
            "x",
            &[],
            None,
            &[Media {
                bytes: image,
                mime: "image/png".into(),
                name: "x.png".into(),
                width: None,
                height: None,
            }],
        )
        .unwrap();
    b.engine.sync().unwrap();
    let blob = b
        .engine
        .messages(&g)
        .into_iter()
        .find(|m| m.id == id)
        .unwrap()
        .attachments[0]
        .blob
        .clone();
    // Someone else's ciphertext under this id: the reference's ct refuses it.
    {
        let mut s = w.ds.state.lock().unwrap();
        let chunk = s.blobs.get_mut(&blob).unwrap().chunks.get_mut(&0).unwrap();
        let mut bytes = client_mls::codec::unb64(chunk, "c").unwrap();
        bytes[3] ^= 1;
        *chunk = client_mls::codec::b64(&bytes);
    }
    assert!(b.engine.get_attachment(&g, &id, &blob).is_err());
    // A device that was never a member cannot read the blob at all.
    let own = c.engine.device_key().unwrap().to_string();
    let api = w.ds.api("carol");
    let e = client_e2ee::api::E2eeApi::get_blob_chunk(&api, &blob, 0, &own).unwrap_err();
    assert_eq!(e.code.as_deref(), Some("E2EE_NOT_MEMBER"));
    c.engine.sync().unwrap();
}

#[test]
fn attachments_wait_for_the_server_to_allow_them() {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a = ready(&w, &keys, &alice, "a1");
    let _b = ready(&w, &keys, &bob, "b1");
    assert!(!a.engine.attachments_enabled());
    let g = a
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Dm, None)
        .unwrap();
    let e = a
        .engine
        .send_media(
            &g,
            "x",
            &[],
            None,
            &[Media {
                bytes: vec![1, 2, 3],
                mime: "image/png".into(),
                name: "x.png".into(),
                width: None,
                height: None,
            }],
        )
        .unwrap_err();
    assert_eq!(e.message(), "E2EE_ATTACHMENTS_DISABLED");
    assert_eq!(w.ds.count("e2ee/blobs"), 0, "nothing uploaded");
}
