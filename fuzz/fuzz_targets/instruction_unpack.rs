//! The vault's instruction decoder on any bytes: it returns an error or an instruction, never panics.
#![no_main]
use leaf_vault::instruction::VaultInstruction;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = VaultInstruction::unpack(data);
});
