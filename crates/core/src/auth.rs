//! The desktop sign-in (session v2): the API issues a structured challenge
//! for `client_type=desktop` bound to the loopback origin, the signer
//! decodes and signs it, and the API returns an access token and a refresh
//! token. Both tokens stay in memory.

use crate::api::{Api, ApiError, Session};
use crate::signer_client::SignerClient;
use client_codec::ipc::{Refusal, Request, Response, Summary};

/// Why sign-in did not complete.
#[derive(Debug)]
pub enum AuthError {
    Api(ApiError),
    Signer(std::io::Error),
    /// The signer refused, with what it decoded.
    Refused {
        reason: Refusal,
        detail: String,
        summary: Option<Summary>,
    },
    NoKeys,
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthError::Api(e) => write!(f, "{e}"),
            AuthError::Signer(e) => write!(f, "signer: {e}"),
            AuthError::Refused { reason, detail, .. } => {
                write!(f, "the signer refused ({reason:?}): {detail}")
            }
            AuthError::NoKeys => f.write_str("the signer has no keys"),
        }
    }
}

impl std::error::Error for AuthError {}

/// The signed-in session and what the person was shown.
#[derive(Debug)]
pub struct SignedIn {
    pub session: Session,
    pub summary: Summary,
}

/// Signs in the signer's wallet.
pub fn desktop_sign_in(api: &dyn Api, signer: &mut SignerClient) -> Result<SignedIn, AuthError> {
    let wallet = match signer.call(&Request::Identity).map_err(AuthError::Signer)? {
        Response::Identity {
            wallet: Some(w), ..
        } => w,
        _ => return Err(AuthError::NoKeys),
    };
    let nonce = api.session_nonce(&wallet).map_err(AuthError::Api)?;
    let (summary, signature) = match signer
        .call(&Request::SignMessage {
            message: nonce.signable_message.clone(),
        })
        .map_err(AuthError::Signer)?
    {
        Response::Signed {
            summary, signature, ..
        } => (summary, signature),
        Response::Refused {
            reason,
            detail,
            summary,
        } => {
            return Err(AuthError::Refused {
                reason,
                detail,
                summary,
            });
        }
        _ => {
            return Err(AuthError::Signer(std::io::Error::other(
                "unexpected answer",
            )));
        }
    };
    let session = api
        .session_login(&wallet, &nonce, &signature)
        .map_err(AuthError::Api)?;
    Ok(SignedIn { session, summary })
}
