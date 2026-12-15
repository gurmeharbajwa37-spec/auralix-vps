//! Supported OS images with per-OS defaults. Neutral, config-driven values.

use serde::{Deserialize, Serialize};

use crate::errors::{AuralixError, Result};

/// One supported OS image.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsImage {
    /// Selection key used by `&deploy <name> <image-key>`-style flows.
    pub key: String,
    /// Runtime image reference.
    pub image: String,
    /// Display name.
    pub label: String,
    /// Default CPU.
    pub default_cpu: u32,
    /// Default memory MiB.
    pub default_memory_mb: u32,
    /// Default disk GiB.
    pub default_disk_gb: u32,
    /// Whether KVM is required for this image family.
    pub kvm: bool,
}

/// The catalog of supported images.
pub fn catalog() -> Vec<OsImage> {
    vec![
        OsImage {
            key: "ubuntu-24.04".into(),
            image: "images:ubuntu/24.04".into(),
            label: "Ubuntu 24.04 LTS".into(),
            default_cpu: 2,
            default_memory_mb: 2048,
            default_disk_gb: 20,
            kvm: false,
        },
        OsImage {
            key: "ubuntu-22.04".into(),
            image: "images:ubuntu/22.04".into(),
            label: "Ubuntu 22.04 LTS".into(),
            default_cpu: 2,
            default_memory_mb: 2048,
            default_disk_gb: 20,
            kvm: false,
        },
        OsImage {
            key: "debian-12".into(),
            image: "images:debian/12".into(),
            label: "Debian 12".into(),
            default_cpu: 1,
            default_memory_mb: 1024,
            default_disk_gb: 15,
            kvm: false,
        },
        OsImage {
            key: "alpine-3.21".into(),
            image: "images:alpine/3.21".into(),
            label: "Alpine 3.21".into(),
            default_cpu: 1,
            default_memory_mb: 512,
            default_disk_gb: 5,
            kvm: false,
        },
        OsImage {
            key: "rocky-8".into(),
            image: "images:rockylinux/8".into(),
            label: "Rocky Linux 8".into(),
            default_cpu: 2,
            default_memory_mb: 2048,
            default_disk_gb: 20,
            kvm: false,
        },
        OsImage {
            key: "fedora-43".into(),
            image: "images:fedora/43".into(),
            label: "Fedora 43".into(),
            default_cpu: 2,
            default_memory_mb: 2048,
            default_disk_gb: 20,
            kvm: false,
        },
        OsImage {
            key: "arch".into(),
            image: "images:archlinux".into(),
            label: "Arch Linux (rolling)".into(),
            default_cpu: 2,
            default_memory_mb: 2048,
            default_disk_gb: 20,
            kvm: false,
        },
        OsImage {
            key: "windows-server-2022".into(),
            image: "win-server-2022".into(),
            label: "Windows Server 2022 (KVM)".into(),
            default_cpu: 4,
            default_memory_mb: 8192,
            default_disk_gb: 60,
            kvm: true,
        },
    ]
}

/// Find an image by key or image reference (case-insensitive).
pub fn find(key: &str) -> Option<OsImage> {
    let needle = key.trim().to_ascii_lowercase();
    catalog().into_iter().find(|i| {
        i.key == needle || i.image.to_ascii_lowercase() == needle || i.key.starts_with(&needle)
    })
}

/// Images installable on an instance of the given virtualization kind.
/// A container instance cannot install images that require KVM; a KVM
/// instance may install any catalog image.
pub fn for_instance(kvm: bool) -> Vec<OsImage> {
    catalog()
        .into_iter()
        .filter(|img| kvm || !img.kvm)
        .collect()
}

/// Image list for select menus.
pub fn keys() -> Vec<String> {
    catalog().iter().map(|i| i.key.clone()).collect()
}

/// Resolve a user-provided image argument to a concrete image spec,
/// falling back to Ubuntu when nothing was given.
pub fn resolve(arg: Option<&str>) -> Result<OsImage> {
    match arg {
        None => Ok(find("ubuntu-24.04").expect("ubuntu in catalog")),
        Some(key) => find(key).ok_or_else(|| {
            AuralixError::validation(format!(
                "unknown OS '{key}'. Run &os-list for supported images"
            ))
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_has_unique_keys() {
        let mut keys: Vec<String> = catalog().iter().map(|i| i.key.clone()).collect();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), catalog().len());
    }

    #[test]
    fn defaults_are_sane() {
        for img in catalog() {
            assert!(img.default_cpu >= 1);
            assert!(img.default_memory_mb >= 512);
            assert!(img.default_disk_gb >= 5);
            assert!(!img.label.is_empty());
        }
    }

    #[test]
    fn find_by_key_prefix() {
        assert!(find("ubuntu").is_some());
        assert!(find("UBUNTU-22.04").is_some());
        assert!(find("alpine-3.21").is_some());
        assert!(find("templeos").is_none());
    }

    #[test]
    fn resolve_defaults_to_ubuntu() {
        let img = resolve(None).unwrap();
        assert_eq!(img.key, "ubuntu-24.04");
        assert!(resolve(Some("banana")).is_err());
    }

    #[test]
    fn kvm_images_flagged() {
        let win = find("windows-server-2022").unwrap();
        assert!(win.kvm);
        let deb = find("debian-12").unwrap();
        assert!(!deb.kvm);
    }

    #[test]
    fn for_instance_filters_kvm_only_images_for_containers() {
        let container = for_instance(false);
        assert!(!container.is_empty());
        assert!(container.iter().all(|i| !i.kvm));
        let vm = for_instance(true);
        assert!(vm.iter().any(|i| i.key == "windows-server-2022"));
    }
}
