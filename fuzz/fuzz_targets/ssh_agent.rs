#![no_main]

use libfuzzer_sys::fuzz_target;
use rosec_ssh_agent::protocol::fuzz_request_frame;

fuzz_target!(|input: &[u8]| {
    fuzz_request_frame(input);
});
