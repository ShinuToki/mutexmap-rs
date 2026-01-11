//! Core collector module for NTAPI-based kernel object enumeration

mod error;

pub use error::CollectorError;

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;

use ntapi::ntobapi::{
    DIRECTORY_QUERY, NtOpenDirectoryObject, NtQueryDirectoryObject, OBJECT_DIRECTORY_INFORMATION,
};
use ntapi::winapi::shared::ntdef::{
    HANDLE, NULL, OBJ_CASE_INSENSITIVE, OBJECT_ATTRIBUTES, PVOID, ULONG, UNICODE_STRING,
};
use ntapi::winapi::shared::ntstatus::{
    STATUS_MORE_ENTRIES, STATUS_NO_MORE_ENTRIES, STATUS_SUCCESS,
};

/// Kernel object types we're interested in
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub enum ObjectType {
    Mutant,
    Semaphore,
}

impl std::fmt::Display for ObjectType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ObjectType::Mutant => write!(f, "Mutant"),
            ObjectType::Semaphore => write!(f, "Semaphore"),
        }
    }
}

/// Represents a kernel synchronization object
#[derive(Debug, Clone, serde::Serialize)]
pub struct KernelObject {
    pub object_type: ObjectType,
    pub name: String,
    pub path: String,
}

/// Buffer size for NtQueryDirectoryObject (64KB as recommended)
const QUERY_BUFFER_SIZE: usize = 64 * 1024;

/// Enumerate all Mutant and Semaphore objects from the Object Manager namespace
pub fn enumerate_objects() -> Result<Vec<KernelObject>, CollectorError> {
    let mut all_objects = Vec::new();

    // Scan the global BaseNamedObjects
    println!("[+] Scanning \\BaseNamedObjects...");
    if let Ok(objects) = enumerate_directory("\\BaseNamedObjects") {
        all_objects.extend(objects);
    }

    // Scan session-specific directories
    for session_id in 0..=10 {
        let session_path = format!("\\Sessions\\{}\\BaseNamedObjects", session_id);
        if let Ok(objects) = enumerate_directory(&session_path)
            && !objects.is_empty()
        {
            println!(
                "[+] Scanning {}... ({} objects)",
                session_path,
                objects.len()
            );
            all_objects.extend(objects);
        }
    }

    Ok(all_objects)
}

/// Enumerate objects in a single directory
fn enumerate_directory(path: &str) -> Result<Vec<KernelObject>, CollectorError> {
    let mut objects = Vec::new();
    let mut subdirs = Vec::new();

    unsafe {
        // Convert path to UNICODE_STRING
        let wide_path: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        let mut unicode_path = UNICODE_STRING {
            Length: ((wide_path.len() - 1) * 2) as u16,
            MaximumLength: (wide_path.len() * 2) as u16,
            Buffer: wide_path.as_ptr() as *mut u16,
        };

        // Set up OBJECT_ATTRIBUTES
        let mut obj_attrs = OBJECT_ATTRIBUTES {
            Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as ULONG,
            RootDirectory: NULL,
            ObjectName: &mut unicode_path,
            Attributes: OBJ_CASE_INSENSITIVE,
            SecurityDescriptor: NULL,
            SecurityQualityOfService: NULL,
        };

        // Open the directory
        let mut dir_handle: HANDLE = NULL;
        let status = NtOpenDirectoryObject(&mut dir_handle, DIRECTORY_QUERY, &mut obj_attrs);

        if status != STATUS_SUCCESS {
            return Err(CollectorError::OpenDirectory {
                path: path.to_string(),
                status: status as u32,
            });
        }

        // Ensure handle is closed on exit
        let _guard = HandleGuard(dir_handle);

        // Allocate buffer for query results
        let mut buffer: Vec<u8> = vec![0u8; QUERY_BUFFER_SIZE];
        let mut context: ULONG = 0;
        let mut return_length: ULONG = 0;

        loop {
            let status = NtQueryDirectoryObject(
                dir_handle,
                buffer.as_mut_ptr() as PVOID,
                QUERY_BUFFER_SIZE as ULONG,
                0, // ReturnSingleEntry = FALSE (get multiple)
                0, // RestartScan = FALSE
                &mut context,
                &mut return_length,
            );

            if status != STATUS_SUCCESS && status != STATUS_MORE_ENTRIES {
                if status == STATUS_NO_MORE_ENTRIES {
                    break;
                }
                return Err(CollectorError::QueryDirectory {
                    path: path.to_string(),
                    status: status as u32,
                });
            }

            // Parse the buffer for OBJECT_DIRECTORY_INFORMATION entries
            let mut ptr = buffer.as_ptr() as *const OBJECT_DIRECTORY_INFORMATION;

            loop {
                let entry = &*ptr;

                // Check for null terminator (end of entries)
                if entry.Name.Buffer.is_null() {
                    break;
                }

                let name = unicode_to_string(&entry.Name);
                let type_name = unicode_to_string(&entry.TypeName);
                let full_path = format!("{}\\{}", path, name);

                match type_name.as_str() {
                    "Mutant" => {
                        objects.push(KernelObject {
                            object_type: ObjectType::Mutant,
                            name: name.clone(),
                            path: full_path,
                        });
                    }
                    "Semaphore" => {
                        objects.push(KernelObject {
                            object_type: ObjectType::Semaphore,
                            name: name.clone(),
                            path: full_path,
                        });
                    }
                    "Directory" => {
                        // Queue subdirectory for later recursion
                        subdirs.push(full_path);
                    }
                    // Skip SymbolicLink and other types to prevent infinite loops
                    _ => {}
                }

                // Move to next entry
                ptr = ptr.add(1);
            }

            // If no more entries, we're done
            if status != STATUS_MORE_ENTRIES {
                break;
            }
        }
    }

    // Recursively scan subdirectories (but skip symbolic links)
    for subdir in subdirs {
        if let Ok(sub_objects) = enumerate_directory(&subdir) {
            objects.extend(sub_objects);
        }
    }

    Ok(objects)
}

/// Convert a UNICODE_STRING to a Rust String
unsafe fn unicode_to_string(us: &UNICODE_STRING) -> String {
    if us.Buffer.is_null() || us.Length == 0 {
        return String::new();
    }

    let len = (us.Length / 2) as usize;
    // SAFETY: We've verified Buffer is not null and Length is valid
    let slice = unsafe { std::slice::from_raw_parts(us.Buffer, len) };
    OsString::from_wide(slice).to_string_lossy().into_owned()
}

/// RAII guard for NT HANDLEs
struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                ntapi::winapi::um::handleapi::CloseHandle(self.0 as *mut _);
            }
        }
    }
}
