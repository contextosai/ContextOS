//! The endpoint service's wire decoding: any bytes from a socket peer must be
//! refused or decoded without panicking, and a decoded request must encode again.
#![no_main]

use contextos_endpoint::service::wire::{decode_request, encode, frame_len};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(header) = data.get(..4) {
        let _ = frame_len([header[0], header[1], header[2], header[3]]);
    }
    if let Ok(request) = decode_request(data) {
        let frame = encode(&request).expect("a decoded request encodes");
        let again = decode_request(&frame[4..]).expect("and decodes again");
        assert_eq!(again, request);
    }
});
