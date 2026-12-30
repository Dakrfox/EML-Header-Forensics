use sha2::Digest;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256(data: &[u8]) -> String {
    hex(&sha2::Sha256::digest(data))
}

pub fn sha1(data: &[u8]) -> String {
    hex(&sha1::Sha1::digest(data))
}

pub fn md5(data: &[u8]) -> String {
    hex(&md5::Md5::digest(data))
}
