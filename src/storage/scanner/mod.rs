mod delete;
mod drives;
mod safety;
mod walk;

pub use delete::{
    delete_permanently, move_to_recycle_bin, open_in_explorer, spawn_delete_or_recycle,
};
pub use drives::{enumerate_drives, spawn_enumerate_drives};
pub use safety::is_critical_windows_path;
pub(crate) use walk::extract_lowercase_ext;
pub use walk::spawn_scan;

#[cfg(test)]
mod tests {
    use super::walk::tests::TempDirFixture;
    use super::*;
    use crate::storage::model::StorageWorkerEvent;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc};
    use std::time::Duration;

    #[test]
    fn spawn_enumerate_drives_and_delete_emit_worker_events() {
        let (tx, rx) = mpsc::channel();
        let repainted = Arc::new(AtomicBool::new(false));
        let rp = Arc::clone(&repainted);
        spawn_enumerate_drives(
            tx,
            Some(Arc::new(move || rp.store(true, Ordering::Relaxed))),
        );
        let ev = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("DrivesLoaded event");
        match ev {
            StorageWorkerEvent::DrivesLoaded(drives) => {
                assert!(!drives.is_empty(), "expected at least one Windows drive");
            }
            other => panic!("unexpected event: {other:?}"),
        }
        for _ in 0..100 {
            if repainted.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(repainted.load(Ordering::Relaxed));

        // Permanent delete of temp file & temp dir, plus error on missing path
        let fx = TempDirFixture::new("async_del");
        let file_p = fx.write_file("victim.txt", b"bye");
        let sub_dir = fx.path.join("subdir");
        std::fs::create_dir_all(&sub_dir).unwrap();
        fx.write_file("subdir/inner.bin", b"1234");

        let (tx, rx) = mpsc::channel();
        let rp_del = Arc::new(AtomicBool::new(false));
        let rp_clone = Arc::clone(&rp_del);
        spawn_delete_or_recycle(
            file_p.clone(),
            false,
            true,
            42,
            7,
            tx.clone(),
            Some(Arc::new(move || rp_clone.store(true, Ordering::Relaxed))),
        );
        match rx
            .recv_timeout(Duration::from_secs(5))
            .expect("file delete")
        {
            StorageWorkerEvent::DeleteCompleted {
                tree_gen,
                node_id,
                permanent,
                result,
            } => {
                assert_eq!(tree_gen, 42);
                assert_eq!(node_id, 7);
                assert!(permanent);
                assert!(result.is_ok(), "expected Ok, got {result:?}");
                assert!(!file_p.exists());
            }
            other => panic!("unexpected event: {other:?}"),
        }
        for _ in 0..50 {
            if rp_del.load(Ordering::Acquire) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(rp_del.load(Ordering::Acquire));

        spawn_delete_or_recycle(sub_dir.clone(), true, true, 43, 8, tx.clone(), None);
        match rx.recv_timeout(Duration::from_secs(5)).expect("dir delete") {
            StorageWorkerEvent::DeleteCompleted {
                tree_gen,
                node_id,
                permanent,
                result,
            } => {
                assert_eq!(tree_gen, 43);
                assert_eq!(node_id, 8);
                assert!(permanent);
                assert!(result.is_ok(), "expected Ok, got {result:?}");
                assert!(!sub_dir.exists());
            }
            other => panic!("unexpected event: {other:?}"),
        }

        let missing = fx.path.join("does_not_exist.bin");
        spawn_delete_or_recycle(missing.clone(), false, true, 44, 9, tx.clone(), None);
        match rx
            .recv_timeout(Duration::from_secs(5))
            .expect("missing err")
        {
            StorageWorkerEvent::DeleteCompleted {
                tree_gen,
                node_id,
                permanent,
                result,
            } => {
                assert_eq!(tree_gen, 44);
                assert_eq!(node_id, 9);
                assert!(permanent);
                assert!(result.is_err());
            }
            other => panic!("unexpected event: {other:?}"),
        }

        spawn_delete_or_recycle(missing, false, false, 45, 10, tx, None);
        match rx
            .recv_timeout(Duration::from_secs(5))
            .expect("missing recycle err")
        {
            StorageWorkerEvent::DeleteCompleted {
                tree_gen,
                node_id,
                permanent,
                result,
            } => {
                assert_eq!(tree_gen, 45);
                assert_eq!(node_id, 10);
                assert!(!permanent);
                assert!(result.is_err());
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }
}
