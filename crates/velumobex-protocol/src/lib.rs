//! Public protocol HTTP surface for Velumobex.

/// Ensures the domain dependency is linked into this crate.
#[must_use]
pub fn domain_linked() -> bool {
    let _: velumobex_domain::time::SystemClock = velumobex_domain::time::SystemClock;
    true
}
