pub mod duplicates;
pub mod locks;
pub mod mft;
pub mod model;
pub mod programs;
pub mod scanner;

pub use duplicates::{find_duplicates, spawn_find_duplicates, spawn_recycle_batch};
pub use locks::{query_file_locks, spawn_check_locks};
pub use model::{
    DriveInfo, DupEvent, DupFile, DupOptions, DupProgress, DuplicateGroup, ExtStat, FileLockOwner,
    InstalledProgram, ProgramEvent, ScanEvent, ScanProgress, ScanSource, StorageNode, StorageTree,
    StorageWorkerEvent,
};
pub use programs::{
    decode_reg_string_value, format_install_date, load_installed_programs, parse_uninstall_command,
    spawn_load_programs, spawn_uninstall, uninstall_program,
};
pub use scanner::{
    delete_permanently, enumerate_drives, is_critical_windows_path, move_to_recycle_bin,
    open_in_explorer, spawn_delete_or_recycle, spawn_enumerate_drives, spawn_scan,
};
