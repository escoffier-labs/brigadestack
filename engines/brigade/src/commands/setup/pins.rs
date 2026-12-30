//! Package-pinned fingerprints for historical engine repair releases.
//!
//! Mirrors `src/brigade/component_release_pins.py` and
//! `src/brigade/receipts_import_contract.py::MIN_EVIDENCE_ACK_RELEASE`.

pub const MIN_EVIDENCE_ACK_RELEASE: &str = "0.31.0";

/// Published `component-manifest-v1.json` fingerprints for offline repair:
/// `(manifest_revision, sha256_hex)`.
pub const MANIFEST_DIGESTS: &[(&str, &str)] = &[
    (
        "v0.30.0+02270bc7ffd92640cd8debf39711eca7c8678fc0",
        "046dcba26923a792cb49bea266bfad7c0c8d44beb10c2249356faaa346620ba9",
    ),
    (
        "v0.32.0+682a0ce07a397e058697c40122d94c4ce02f7db8",
        "9325fe49f5a37e32d65d8931ef85e682aac5e061a319cdbc1c187509f6f00e59",
    ),
    (
        "v0.32.1+088da09cb0561c62e5121156b07dfdffe6807f9c",
        "f9550013ac429bcb5696dce17ad91a222125825155e1b6496c3bf6e711dff671",
    ),
];

pub fn find_manifest_pin_by_tag(tag: &str) -> Option<(&'static str, &'static str, &'static str)> {
    for &(revision, digest) in MANIFEST_DIGESTS {
        if let Some((rev_tag, commit)) = revision.split_once('+') {
            if rev_tag == tag {
                return Some((revision, commit, digest));
            }
        }
    }
    None
}
