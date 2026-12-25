//! Every vector in `vectors/` (ours, X-Wing, HPKE-PQ, RFC 9180, negative).
//! The same checks run in browsers through the WASM build.

#[test]
fn every_vector_passes() {
    match irondrive_crypto::conformance::run_all() {
        Ok(report) => {
            for (section, n) in &report.sections {
                println!("{section}: {n} checks");
            }
            println!("total: {} checks", report.total());
            assert!(report.total() > 400, "too few checks: {}", report.total());
        }
        Err(failure) => panic!("{failure}"),
    }
}
