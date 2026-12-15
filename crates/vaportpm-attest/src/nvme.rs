// SPDX-License-Identifier: MIT OR Apache-2.0

//! The boot disk's NVMe identity, for replaying the firmware's boot-option variables.
//!
//! UEFI firmware names an NVMe boot option after the device's Identify data: EDK2 builds the
//! description from the controller's model number and serial number and the namespace ID,
//! which on EC2 gives `UEFI Amazon Elastic Block Store vol0123456789abcdef0 1` (the serial is
//! the EBS volume ID). That `Boot####` variable is measured into PCR1
//! (`EV_EFI_VARIABLE_BOOT`), so a verifier needs the identity to replay PCR1. It is replay
//! input, not a measurement: a wrong value fails the comparison with the quoted PCR.
//!
//! Linux exposes the same Identify fields after ExitBootServices: `model` and `serial` on the
//! disk's `device` (the controller, or the subsystem under native multipath; both carry
//! them), `nsid` on the disk, each without the Identify field's trailing padding.

use alloc::string::String;

/// The Identify Controller model and serial number of an NVMe disk, and its namespace ID.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "attest", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "attest", serde(deny_unknown_fields))]
pub struct NvmeIdentity {
    pub model: String,
    pub serial: String,
    pub nsid: u32,
}

#[cfg(feature = "std")]
impl NvmeIdentity {
    /// The identity of a whole NVMe disk (`/dev/nvme0n1`), from sysfs. `None` for anything
    /// that is not an NVMe namespace: another kind of block device, or a disk image file.
    pub fn read_device(path: &std::path::Path) -> anyhow::Result<Option<Self>> {
        use anyhow::Context;
        if std::fs::metadata(path)
            .with_context(|| format!("stat {}", path.display()))?
            .is_file()
        {
            return Ok(None);
        }
        let name = path
            .file_name()
            .with_context(|| format!("{}: no device name", path.display()))?;
        Self::read_sysfs(&std::path::Path::new("/sys/class/block").join(name))
    }

    /// [`NvmeIdentity::read_device`] for the disk whose sysfs directory is `disk`.
    pub fn read_sysfs(disk: &std::path::Path) -> anyhow::Result<Option<Self>> {
        use anyhow::Context;
        let nsid = disk.join("nsid");
        if !nsid.exists() {
            return Ok(None);
        }
        let read = |p: std::path::PathBuf| -> anyhow::Result<String> {
            let s = std::fs::read_to_string(&p).with_context(|| format!("read {}", p.display()))?;
            Ok(s.trim_end().into())
        };
        Ok(Some(NvmeIdentity {
            model: read(disk.join("device/model"))?,
            serial: read(disk.join("device/serial"))?,
            nsid: read(nsid.clone())?
                .parse()
                .with_context(|| format!("parse {}", nsid.display()))?,
        }))
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    fn tree(test: &str, files: &[(&str, &str)]) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("vaportpm-nvme-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for (p, v) in files {
            let f = d.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, v).unwrap();
        }
        d
    }

    #[test]
    fn reads_an_nvme_disk() {
        let d = tree(
            "nvme",
            &[
                ("nsid", "1\n"),
                ("device/model", "Amazon Elastic Block Store              \n"),
                ("device/serial", "vol0c8fc8e080a0ad8a6\n"),
            ],
        );
        assert_eq!(
            NvmeIdentity::read_sysfs(&d).unwrap(),
            Some(NvmeIdentity {
                model: "Amazon Elastic Block Store".into(),
                serial: "vol0c8fc8e080a0ad8a6".into(),
                nsid: 1,
            })
        );
    }

    #[test]
    fn not_nvme_without_nsid() {
        let d = tree("scsi", &[("device/model", "QEMU HARDDISK\n")]);
        assert_eq!(NvmeIdentity::read_sysfs(&d).unwrap(), None);
    }

    #[test]
    fn json_shape() {
        let id = NvmeIdentity {
            model: "m".into(),
            serial: "s".into(),
            nsid: 7,
        };
        let j = serde_json::to_string(&id).unwrap();
        assert_eq!(j, r#"{"model":"m","serial":"s","nsid":7}"#);
        assert_eq!(serde_json::from_str::<NvmeIdentity>(&j).unwrap(), id);
    }
}
