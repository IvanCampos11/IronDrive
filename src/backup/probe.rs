//! "Test connection": try what a backup and a restore need from the bucket,
//! using an object of the test's own. Nothing already there is overwritten
//! or deleted.

use std::path::Path;

use super::s3::Store;

/// List, upload, download and remove a small test object. Temporary files go
/// in `scratch`, which must exist. Calls block.
pub fn check(store: &dyn Store, scratch: &Path) -> Result<(), String> {
    store
        .list()
        .map_err(|e| format!("Couldn't list the bucket: {e}"))?;

    let id = uuid::Uuid::new_v4().simple().to_string();
    // Not an archive name, so pruning never counts it.
    let name = format!("connection-test-{id}.txt");
    let source = scratch.join(format!(".probe-{id}"));
    let copy = scratch.join(format!(".probe-{id}.copy"));
    let content = format!("IronDrive connection test {id}\n");

    let result = (|| {
        std::fs::write(&source, &content).map_err(|e| format!("Couldn't write locally: {e}"))?;
        store
            .put_file(&name, &source)
            .map_err(|e| format!("Couldn't upload to the bucket: {e}"))?;
        let read = store
            .get_file(&name, &copy)
            .and_then(|()| std::fs::read(&copy))
            .map_err(|e| format!("Uploaded, but couldn't download it again: {e}"));
        let removed = store.delete(&name).map_err(|e| {
            format!("Couldn't delete the test object {name}, so old backups couldn't be removed either: {e}")
        });
        if read? != content.as_bytes() {
            return Err("The downloaded test object differs from what was sent.".to_string());
        }
        removed
    })();
    let _ = std::fs::remove_file(&source);
    let _ = std::fs::remove_file(&copy);
    result
}
