//! The `arlocal` network is the local emulator: nothing labelled with it is
//! signed for, or sent to, another host.

use client_content::ContentError;
use client_content::arweave::DataTx;
use client_content::arweave_publish::{ARLOCAL, ArweaveGateway, ArweaveSigner, publish_arweave};
use std::cell::Cell;

/// Counts what it is asked, and never signs.
#[derive(Default)]
struct Asked(Cell<u32>);

impl ArweaveSigner for Asked {
    fn owner(&self) -> Result<Vec<u8>, ContentError> {
        self.0.set(self.0.get() + 1);
        Err(ContentError::Io("test signer".into()))
    }

    fn sign(&self, _: &str, _: &DataTx) -> Result<Vec<u8>, ContentError> {
        self.0.set(self.0.get() + 1);
        Err(ContentError::Io("test signer".into()))
    }
}

#[test]
fn arlocal_content_is_refused_for_a_remote_gateway_before_signing() {
    let gw = ArweaveGateway::new("https://gateway.invalid").unwrap();
    for private in [true, false] {
        let signer = Asked::default();
        let r = publish_arweave(b"data", &[], ARLOCAL, &signer, &gw, private);
        assert!(
            matches!(r, Err(ContentError::Unsupported(_))),
            "private {private}: {r:?}"
        );
        assert_eq!(signer.0.get(), 0, "private {private}: signer asked");
    }
}

#[test]
fn arlocal_content_for_a_loopback_gateway_reaches_the_signer() {
    for base in ["http://127.0.0.1:1984", "http://[::1]:1984"] {
        let gw = ArweaveGateway::new(base).unwrap();
        for private in [true, false] {
            let signer = Asked::default();
            let r = publish_arweave(b"data", &[], ARLOCAL, &signer, &gw, private);
            assert!(matches!(r, Err(ContentError::Io(_))), "{base}: {r:?}");
            assert_eq!(signer.0.get(), 1, "{base}");
        }
    }
}
