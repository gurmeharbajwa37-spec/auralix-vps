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
///
/// Every entry was verified against the `images:` publisher
/// (images.linuxcontainers.org) before being listed: alias resolution
/// succeeds and returns a container image. Debian 11, for example, is
/// deliberately absent — upstream no longer publishes it at all (only
/// bookworm/12, trixie/13 and forky/14 remain), so offering it would
/// fail every install.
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
            key: "ubuntu-26.04".into(),
            image: "images:ubuntu/26.04".into(),
            label: "Ubuntu 26.04 LTS".into(),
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
            key: "debian-13".into(),
            image: "images:debian/13".into(),
            label: "Debian 13".into(),
            default_cpu: 1,
            default_memory_mb: 1024,
            default_disk_gb: 15,
            kvm: false,
        },
        OsImage {
            key: "rocky-9".into(),
            image: "images:rockylinux/9".into(),
            label: "Rocky Linux 9".into(),
            default_cpu: 2,
            default_memory_mb: 2048,
            default_disk_gb: 20,
            kvm: false,
        },
        OsImage {
            key: "rocky-10".into(),
            image: "images:rockylinux/10".into(),
            label: "Rocky Linux 10".into(),
            default_cpu: 2,
            default_memory_mb: 2048,
            default_disk_gb: 20,
            kvm: false,
        },
        OsImage {
            key: "alma-9".into(),
            image: "images:almalinux/9".into(),
            label: "AlmaLinux 9".into(),
            default_cpu: 2,
            default_memory_mb: 2048,
            default_disk_gb: 20,
            kvm: false,
        },
        OsImage {
            key: "alma-10".into(),
            image: "images:almalinux/10".into(),
            label: "AlmaLinux 10".into(),
            default_cpu: 2,
            default_memory_mb: 2048,
            default_disk_gb: 20,
            kvm: false,
        },
        OsImage {
            key: "kali".into(),
            image: "images:kali".into(),
            label: "Kali Linux (rolling)".into(),
            default_cpu: 2,
            default_memory_mb: 2048,
            default_disk_gb: 25,
            kvm: false,
        },
        OsImage {
            key: "archlinux".into(),
            image: "images:archlinux".into(),
            label: "Arch Linux (rolling)".into(),
            default_cpu: 2,
            default_memory_mb: 2048,
            default_disk_gb: 20,
            kvm: false,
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
        assert!(find("rocky-10").is_some());
        assert!(find("kali").is_some());
        assert!(find("arch").is_some());
        assert!(find("templeos").is_none());
    }

    #[test]
    fn catalog_matches_the_supported_os_list() {
        let all = catalog();
        let keys: Vec<&str> = all.iter().map(|i| i.key.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                "ubuntu-24.04",
                "ubuntu-22.04",
                "ubuntu-26.04",
                "debian-12",
                "debian-13",
                "rocky-9",
                "rocky-10",
                "alma-9",
                "alma-10",
                "kali",
                "archlinux",
            ]
        );
        // Every image reference points at the shared `images:` publisher.
        assert!(catalog().iter().all(|i| i.image.starts_with("images:")));
    }

    #[test]
    fn removed_images_are_gone() {
        // Alpine, Fedora, Rocky 8 and Windows were retired from the
        // catalog; they must no longer resolve.
        for gone in ["alpine-3.21", "fedora-43", "rocky-8", "windows-server-2022"] {
            assert!(find(gone).is_none(), "{gone} should be removed");
            assert!(resolve(Some(gone)).is_err(), "{gone} should not resolve");
        }
    }

    #[test]
    fn resolve_defaults_to_ubuntu() {
        let img = resolve(None).unwrap();
        assert_eq!(img.key, "ubuntu-24.04");
        assert!(resolve(Some("banana")).is_err());
    }

    #[test]
    fn all_catalog_images_run_as_containers() {
        // The catalog is Linux-only; every image is installable both as
        // a container and as a VM (publisher ships both variants).
        assert!(catalog().iter().all(|i| !i.kvm));
        let deb = find("debian-12").unwrap();
        assert!(!deb.kvm);
    }

    #[test]
    fn for_instance_offers_the_whole_catalog_to_both_kinds() {
        let container = for_instance(false);
        assert_eq!(container.len(), catalog().len());
        let vm = for_instance(true);
        assert_eq!(vm.len(), catalog().len());
        assert!(vm.iter().any(|i| i.key == "kali"));
        assert!(vm.iter().any(|i| i.key == "ubuntu-26.04"));
    }
}
