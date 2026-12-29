//! Pending sends: each post is stored first, with a `client_drop_id` and an
//! explicit lifecycle (server mode of [`crate::lifecycle`]), then sent.
//! Retries resend the identical body, so the server's idempotent create
//! (R11-5) returns the same drop instead of a duplicate. The server copy
//! carrying the `client_drop_id` (the create response or its creation
//! frame) settles the send exactly, whichever arrives first.

use crate::api::{Api, ApiError, DropRecord};
use crate::lifecycle::{self, DEFAULT_RETRY_POLICY, Event, Mode, State};
use crate::store::{PendingRow, Store, StoreError};

/// The prefix of a pending row's id, as the web's optimistic drops use.
pub const CLIENT_ID_PREFIX: &str = "temp-";

/// A random UUID v4, lower case.
pub fn uuid_v4() -> Result<String, StoreError> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| StoreError(format!("OS randomness: {e}")))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = client_codec::hex::encode(&b);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

/// A post to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewPost {
    pub wave_id: String,
    pub text: String,
    /// The drop and part replied to.
    pub reply_to: Option<(String, u32)>,
}

/// The create request (`ApiCreateDropRequest`) for a plain chat post.
pub fn create_request(post: &NewPost, client_drop_id: &str) -> serde_json::Value {
    let mut v = serde_json::json!({
        "wave_id": post.wave_id,
        "title": null,
        "parts": [{"content": post.text, "media": [], "quoted_drop": null}],
        "referenced_nfts": [],
        "mentioned_users": [],
        "metadata": [],
        "signature": null,
        "drop_type": "CHAT",
        "client_drop_id": client_drop_id,
    });
    if let Some((drop_id, part)) = &post.reply_to {
        v["reply_to"] = serde_json::json!({"drop_id": drop_id, "drop_part_id": part});
    }
    v
}

fn to_json(s: &State) -> Result<String, StoreError> {
    serde_json::to_string(s).map_err(|e| StoreError(e.to_string()))
}

fn from_json(s: &str) -> Result<State, StoreError> {
    serde_json::from_str(s).map_err(|e| StoreError(format!("pending state: {e}")))
}

/// Queue a post for a fixed adapter. Use [`enqueue_for`] for an account
/// that can change. The HTTP adapter refuses unbound rows, including old ones.
pub fn enqueue(store: &mut Store, post: &NewPost, now_ms: i64) -> Result<PendingRow, StoreError> {
    queue(store, post, now_ms, None)
}

/// Bind a post to the account active at submission, before the first attempt.
pub fn enqueue_for(
    api: &dyn Api,
    store: &mut Store,
    post: &NewPost,
    now_ms: i64,
) -> Result<PendingRow, StoreError> {
    queue(store, post, now_ms, api.posting_account().as_deref())
}

fn queue(
    store: &mut Store,
    post: &NewPost,
    now_ms: i64,
    account: Option<&str>,
) -> Result<PendingRow, StoreError> {
    let client_drop_id = uuid_v4()?;
    let state = lifecycle::step(
        &lifecycle::create(Mode::Server),
        &Event::Submit {
            requires_signature: false,
        },
        &DEFAULT_RETRY_POLICY,
    )
    .state;
    let row = PendingRow {
        client_id: format!("{CLIENT_ID_PREFIX}{}", uuid_v4()?),
        wave_id: post.wave_id.clone(),
        request: create_request(post, &client_drop_id).to_string(),
        client_drop_id,
        state: to_json(&state)?,
        created_at: now_ms,
        server_drop_id: None,
    };
    store.insert_pending_for(&row, account)?;
    Ok(row)
}

/// The result of one send attempt.
#[derive(Clone, Debug, PartialEq)]
pub enum Sent {
    /// Accepted: the server's drop (already merged into the store).
    Posted(DropRecord),
    /// Failed for now; retry at the time given (or by hand when `None`).
    RetryLater { at: Option<i64>, error: String },
    /// The server refused the content, or the send cannot succeed.
    Refused { state: String, reason: String },
    /// Already settled or not found.
    Nothing,
}

fn transition(
    store: &mut Store,
    row: &PendingRow,
    state: &State,
    event: Event,
) -> Result<State, StoreError> {
    let next = lifecycle::step(state, &event, &DEFAULT_RETRY_POLICY).state;
    store.update_pending(&row.client_id, &to_json(&next)?, None)?;
    Ok(next)
}

/// Sends (or resends) a pending post once.
pub fn send(
    api: &dyn Api,
    store: &mut Store,
    client_id: &str,
    now_ms: i64,
) -> Result<Sent, StoreError> {
    let Some(row) = store.pending(client_id)? else {
        return Ok(Sent::Nothing);
    };
    let mut state = from_json(&row.state)?;
    if state.is_terminal() {
        return Ok(Sent::Nothing);
    }
    let account = store.pending_account(client_id)?;
    if account != api.posting_account() {
        return Ok(Sent::RetryLater {
            at: None,
            error: ApiError::AccountChanged.to_string(),
        });
    }
    if state.kind() == "send-failed" {
        state = transition(store, &row, &state, Event::Retry)?;
    }
    let mut request: serde_json::Value =
        serde_json::from_str(&row.request).map_err(|e| StoreError(e.to_string()))?;
    // A server without idempotent create (before R11-5): send without the
    // id and keep that body for any retry, which can then duplicate after a
    // lost response, as on the web today. Learned once per session.
    let strip = |store: &mut Store, request: &mut serde_json::Value| -> Result<(), StoreError> {
        if let Some(o) = request.as_object_mut()
            && o.remove("client_drop_id").is_some()
        {
            store.update_request(&row.client_id, &request.to_string())?;
        }
        Ok(())
    };
    if store.server_lacks_client_drop_id {
        strip(store, &mut request)?;
    }
    let mut result = api.create_drop_for(account.as_deref(), &request);
    if result.as_ref().is_err_and(rejects_client_drop_id) {
        note_server_lacks_client_drop_id(store);
        strip(store, &mut request)?;
        result = api.create_drop_for(account.as_deref(), &request);
    }
    // An expired sign-in (401) says nothing about the post itself. After an
    // unreadable success answer the server may hold the post, and only the
    // id lets a retry find it instead of posting twice.
    let has_id = request.get("client_drop_id").is_some();
    let try_again = |e: &ApiError| match e {
        ApiError::AccountChanged | ApiError::Http { status: 401, .. } => true,
        ApiError::Decode(_) => has_id,
        e => e.retryable(),
    };
    match result {
        Ok(drop) => {
            settle(store, &row, &drop)?;
            Ok(Sent::Posted(drop))
        }
        Err(e) if try_again(&e) => {
            let next = transition(
                store,
                &row,
                &state,
                Event::SendError {
                    retryable: true,
                    at: now_ms,
                    error: Some(e.to_string()),
                },
            )?;
            let at = match next {
                State::SendFailed { next_retry_at, .. } => next_retry_at,
                _ => None,
            };
            Ok(Sent::RetryLater {
                at,
                error: e.to_string(),
            })
        }
        Err(e @ ApiError::Http { status: 409, .. }) => {
            // CLIENT_DROP_ID_REUSED: this id was used for other content.
            let next = transition(
                store,
                &row,
                &state,
                Event::SendError {
                    retryable: false,
                    at: now_ms,
                    error: Some(e.to_string()),
                },
            )?;
            Ok(Sent::Refused {
                state: next.kind().into(),
                reason: e.to_string(),
            })
        }
        Err(e) => {
            let next = transition(
                store,
                &row,
                &state,
                Event::Rejected {
                    reason: Some(e.to_string()),
                },
            )?;
            Ok(Sent::Refused {
                state: next.kind().into(),
                reason: e.to_string(),
            })
        }
    }
}

/// Records, once per session, that the server refuses `client_drop_id`.
pub fn note_server_lacks_client_drop_id(store: &mut Store) {
    if !store.server_lacks_client_drop_id {
        store.server_lacks_client_drop_id = true;
        eprintln!(
            "6529-client: this server does not accept client_drop_id yet (R11-5); \
             sending without it for this session"
        );
    }
}

/// A 400 saying the server does not know `client_drop_id` yet.
pub fn rejects_client_drop_id(e: &ApiError) -> bool {
    matches!(e, ApiError::Http { status: 400, body } if body.contains("client_drop_id") && body.contains("not allowed"))
}

/// Merges the accepted drop, moves the send to `submitted` ("posted") and
/// removes the pending row.
fn settle(store: &mut Store, row: &PendingRow, drop: &DropRecord) -> Result<(), StoreError> {
    store.merge(&row.wave_id, std::slice::from_ref(drop))?;
    let state = from_json(&row.state)?;
    let next = lifecycle::step(&state, &Event::SendOk, &DEFAULT_RETRY_POLICY).state;
    store.update_pending(&row.client_id, &to_json(&next)?, Some(&drop.id))?;
    store.delete_pending(&row.client_id)
}

/// Settles pending sends whose server copy arrived by another path (a
/// frame or a page carrying `client_drop_id`). Returns how many.
pub fn reconcile(store: &mut Store, drops: &[DropRecord]) -> Result<usize, StoreError> {
    let mut n = 0;
    for d in drops {
        if let Some(cid) = &d.client_drop_id
            && let Some(row) = store.pending_by_client_drop_id(cid)?
            && row.wave_id == d.wave_id
        {
            settle(store, &row, d)?;
            n += 1;
        }
    }
    Ok(n)
}

/// Sends that are due: `sending` ones never answered (after a restart) and
/// `send-failed` ones whose retry time has come.
pub fn due(store: &Store, wave_id: &str, now_ms: i64) -> Result<Vec<String>, StoreError> {
    let mut out = Vec::new();
    for row in store.pending_in_wave(wave_id)? {
        match from_json(&row.state)? {
            State::Sending { .. } => out.push(row.client_id),
            State::SendFailed {
                next_retry_at: Some(at),
                ..
            } if at <= now_ms => out.push(row.client_id),
            _ => {}
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::tests::FakeApi;

    fn post(text: &str) -> NewPost {
        NewPost {
            wave_id: "w".into(),
            text: text.into(),
            reply_to: None,
        }
    }

    #[test]
    fn uuid_shape() {
        let u = uuid_v4().unwrap();
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "4");
        assert!(matches!(&u[19..20], "8" | "9" | "a" | "b"));
    }

    #[test]
    fn a_post_is_stored_then_posted() {
        let api = FakeApi::default();
        let mut store = Store::open_in_memory().unwrap();
        let row = enqueue(&mut store, &post("gm"), 1_000).unwrap();
        assert!(row.client_id.starts_with(CLIENT_ID_PREFIX));
        assert_eq!(from_json(&row.state).unwrap().kind(), "sending");
        let Sent::Posted(d) = send(&api, &mut store, &row.client_id, 1_100).unwrap() else {
            panic!()
        };
        assert_eq!(d.content, "gm");
        assert!(store.pending(&row.client_id).unwrap().is_none(), "settled");
        assert!(store.get("w", &d.id).unwrap().is_some());
        assert_eq!(
            api.created.lock().unwrap()[0]["client_drop_id"],
            row.client_drop_id
        );
    }

    #[test]
    fn a_retry_after_restart_waits_for_the_original_account() {
        let api = FakeApi::default();
        let dir = std::env::temp_dir().join(uuid_v4().unwrap());
        let path = dir.join("outbox.db");
        let mut store = Store::open(&path).unwrap();
        *api.account.lock().unwrap() = Some("first".into());
        let row = enqueue_for(&api, &mut store, &post("mine"), 0).unwrap();
        *api.fail_next_create.lock().unwrap() = Some(ApiError::Http {
            status: 401,
            body: String::new(),
        });
        assert!(matches!(
            send(&api, &mut store, &row.client_id, 1).unwrap(),
            Sent::RetryLater { .. }
        ));
        drop(store);

        let mut store = Store::open(&path).unwrap();
        let sent = api.created.lock().unwrap().len();
        for account in [None, Some("other".into())] {
            *api.account.lock().unwrap() = account;
            assert!(matches!(
                send(&api, &mut store, &row.client_id, 2).unwrap(),
                Sent::RetryLater { at: None, .. }
            ));
            assert_eq!(api.created.lock().unwrap().len(), sent);
        }
        *api.account.lock().unwrap() = Some("first".into());
        assert!(matches!(
            send(&api, &mut store, &row.client_id, 3).unwrap(),
            Sent::Posted(_)
        ));
        assert_eq!(store.pending_account(&row.client_id).unwrap(), None);
        let old = enqueue(&mut store, &post("unbound"), 4).unwrap();
        assert!(matches!(
            send(&api, &mut store, &old.client_id, 5).unwrap(),
            Sent::RetryLater { at: None, .. }
        ));
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn retries_resend_the_identical_body() {
        let api = FakeApi::default();
        let mut store = Store::open_in_memory().unwrap();
        let row = enqueue(&mut store, &post("again"), 0).unwrap();
        *api.fail_next_create.lock().unwrap() = Some(ApiError::Network("reset".into()));
        let r = send(&api, &mut store, &row.client_id, 10_000).unwrap();
        assert_eq!(
            r,
            Sent::RetryLater {
                at: Some(11_000),
                error: "network: reset".into()
            }
        );
        assert!(due(&store, "w", 10_500).unwrap().is_empty());
        assert_eq!(
            due(&store, "w", 11_000).unwrap(),
            vec![row.client_id.clone()]
        );
        let Sent::Posted(_) = send(&api, &mut store, &row.client_id, 11_000).unwrap() else {
            panic!()
        };
        assert_eq!(
            api.created.lock().unwrap()[0].to_string(),
            row.request,
            "byte-identical retry"
        );
    }

    #[test]
    fn falls_back_when_the_server_has_no_client_drop_id() {
        let api = FakeApi::default();
        *api.no_client_drop_id.lock().unwrap() = true;
        let mut store = Store::open_in_memory().unwrap();
        let row = enqueue(&mut store, &post("old server"), 0).unwrap();
        let Sent::Posted(d) = send(&api, &mut store, &row.client_id, 1).unwrap() else {
            panic!()
        };
        assert_eq!(d.content, "old server");
        assert!(
            api.created.lock().unwrap()[0]
                .get("client_drop_id")
                .is_none()
        );
        // Learned once: the next post goes without the id from the start.
        assert!(store.server_lacks_client_drop_id);
        let calls = api.created.lock().unwrap().len();
        let row = enqueue(&mut store, &post("second"), 0).unwrap();
        let Sent::Posted(_) = send(&api, &mut store, &row.client_id, 1).unwrap() else {
            panic!()
        };
        let created = api.created.lock().unwrap();
        assert_eq!(created.len(), calls + 1, "no failed round trip first");
        assert!(created[calls].get("client_drop_id").is_none());
    }

    #[test]
    fn refusals_and_reuse() {
        let api = FakeApi::default();
        let mut store = Store::open_in_memory().unwrap();
        let row = enqueue(&mut store, &post("x"), 0).unwrap();
        *api.fail_next_create.lock().unwrap() = Some(ApiError::Http {
            status: 409,
            body: "CLIENT_DROP_ID_REUSED".into(),
        });
        let Sent::Refused { state, .. } = send(&api, &mut store, &row.client_id, 1).unwrap() else {
            panic!()
        };
        assert_eq!(state, "failed");
        let row = enqueue(&mut store, &post("y"), 0).unwrap();
        *api.fail_next_create.lock().unwrap() = Some(ApiError::Http {
            status: 400,
            body: "moderation".into(),
        });
        let Sent::Refused { state, .. } = send(&api, &mut store, &row.client_id, 1).unwrap() else {
            panic!()
        };
        assert_eq!(state, "rejected");
        assert_eq!(
            send(&api, &mut store, &row.client_id, 2).unwrap(),
            Sent::Nothing,
            "terminal"
        );
    }

    /// The first attempt fails with `error`; the post waits and the second
    /// attempt sends the same body.
    fn kept_and_resent(error: ApiError) {
        let api = FakeApi::default();
        let mut store = Store::open_in_memory().unwrap();
        let row = enqueue(&mut store, &post("keep me"), 0).unwrap();
        *api.fail_next_create.lock().unwrap() = Some(error.clone());
        let r = send(&api, &mut store, &row.client_id, 10_000).unwrap();
        assert_eq!(
            r,
            Sent::RetryLater {
                at: Some(11_000),
                error: error.to_string()
            }
        );
        assert_eq!(
            due(&store, "w", 11_000).unwrap(),
            vec![row.client_id.clone()]
        );
        let Sent::Posted(_) = send(&api, &mut store, &row.client_id, 11_000).unwrap() else {
            panic!()
        };
        assert_eq!(
            api.created.lock().unwrap()[0].to_string(),
            row.request,
            "byte-identical retry"
        );
    }

    #[test]
    fn an_expired_sign_in_keeps_the_post() {
        kept_and_resent(ApiError::Http {
            status: 401,
            body: "expired".into(),
        });
    }

    #[test]
    fn an_unreadable_answer_keeps_the_post() {
        kept_and_resent(ApiError::Decode("cut short".into()));
    }

    #[test]
    fn an_unreadable_answer_without_the_id_is_not_retried() {
        let api = FakeApi::default();
        let mut store = Store::open_in_memory().unwrap();
        store.server_lacks_client_drop_id = true;
        let row = enqueue(&mut store, &post("once"), 0).unwrap();
        *api.fail_next_create.lock().unwrap() = Some(ApiError::Decode("cut short".into()));
        let r = send(&api, &mut store, &row.client_id, 1).unwrap();
        assert!(matches!(r, Sent::Refused { .. }), "{r:?}");
        assert!(due(&store, "w", 60_000).unwrap().is_empty());
    }

    #[test]
    fn the_creation_frame_can_settle_first() {
        let mut store = Store::open_in_memory().unwrap();
        let row = enqueue(&mut store, &post("echo"), 0).unwrap();
        let echo = DropRecord {
            id: "server-1".into(),
            wave_id: "w".into(),
            serial_no: 9,
            created_at: 1,
            updated_at: None,
            author: None,
            content: "echo".into(),
            media: vec![],
            is_signed: false,
            client_drop_id: Some(row.client_drop_id.to_uppercase().to_lowercase()),
            json: "{}".into(),
        };
        assert_eq!(reconcile(&mut store, &[echo]).unwrap(), 1);
        assert!(store.pending(&row.client_id).unwrap().is_none());
        assert!(store.get("w", "server-1").unwrap().is_some());
    }
}
