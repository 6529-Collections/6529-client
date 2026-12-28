use super::*;

#[test]
fn matches_only_all_224_bytes_of_the_framed_route() {
    let address = "0x0000000000000000000000000000000000000001";
    let wave = "12345678-1234-4234-8234-123456789abc";
    let mut input = RouteV1 { bytes: [0; 224] };
    input.bytes[0] = 1;
    input.bytes[1] = 6;
    input.bytes[2..10].copy_from_slice(&23_i64.to_le_bytes());
    input.bytes[10..18].copy_from_slice(&17_i64.to_le_bytes());
    input.bytes[18..60].copy_from_slice(address.as_bytes());
    input.bytes[60..96].copy_from_slice(wave.as_bytes());
    input.bytes[96..102].copy_from_slice(b"viewer");
    assert_eq!(
        encode_route(23, Some(17), address, wave, "viewer").unwrap(),
        input.bytes
    );
    assert!(encode_route(23, Some(0), address, wave, "viewer").is_none());
    assert!(encode_route(0, None, address, wave, "viewer").is_none());
    assert!(encode_route(23, None, address, wave, "").is_none());
    assert!(encode_route(23, None, address, wave, &"a".repeat(129)).is_none());
    assert!(encode_route(23, None, address, wave, "bad.viewer").is_none());
    let check = |input: &RouteV1| input.matches(23, Some(17), address, wave, "viewer");
    assert!(check(&input));
    for i in 0..224 {
        input.bytes[i] ^= 1;
        assert!(!check(&input));
        input.bytes[i] ^= 1;
    }
    assert!(!input.matches(23, None, address, wave, "viewer"));
    input.bytes[10..18].fill(0);
    assert_eq!(
        encode_route(23, None, address, wave, "viewer").unwrap(),
        input.bytes
    );
    assert!(input.matches(23, None, address, wave, "viewer"));
    assert_eq!(core6529_reader_matches_v1(1, input), 0);
}
