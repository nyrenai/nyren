use std::fs;

use anyhow::{Context, Result, bail};
use aya::{
    Btf, Ebpf,
    maps::{Array, HashMap},
    programs::Lsm,
};
use nyren_common::{
    PROTECT_AUX_ID_OFF, PROTECT_FD_OFF, PROTECT_FDT_OFF, PROTECT_FILES_OFF, PROTECT_LINK_PROG_OFF,
    PROTECT_MAP_ID_OFF, PROTECT_PRIVATE_OFF, PROTECT_PROG_AUX_OFF, PROTECT_TGID_OFF,
};

const VMLINUX_BTF: &str = "/sys/kernel/btf/vmlinux";

/// Writes the kernel struct offsets the self-protection and connect programs read; with the
/// bpf LSM active, registers this process as protected and attaches the self-protection LSM
/// programs. `task_kill` is attached by the caller.
pub fn setup(ebpf: &mut Ebpf, btf: &Btf, lsm: bool) -> Result<()> {
    let raw = fs::read(VMLINUX_BTF)?;
    let mut cfg: Array<_, u32> =
        Array::try_from(ebpf.map_mut("PROTECT_CFG").context("map PROTECT_CFG")?)?;
    let mut off = 0;
    for (idx, ty, member) in [
        (PROTECT_TGID_OFF, "task_struct", "tgid"),
        (PROTECT_FILES_OFF, "task_struct", "files"),
        (PROTECT_FDT_OFF, "files_struct", "fdt"),
        (PROTECT_FD_OFF, "fdtable", "fd"),
        (PROTECT_PRIVATE_OFF, "file", "private_data"),
        (PROTECT_LINK_PROG_OFF, "bpf_link", "prog"),
        (PROTECT_PROG_AUX_OFF, "bpf_prog", "aux"),
        (PROTECT_AUX_ID_OFF, "bpf_prog_aux", "id"),
        (PROTECT_MAP_ID_OFF, "bpf_map", "id"),
    ] {
        let o = member_offset(&raw, ty, member)?;
        if idx == PROTECT_TGID_OFF {
            off = o;
        }
        cfg.set(idx, o, 0)?;
    }
    if !lsm {
        return Ok(());
    }
    let mut protected: HashMap<_, u32, u8> =
        HashMap::try_from(ebpf.map_mut("PROTECTED").context("map PROTECTED")?)?;
    protected.insert(std::process::id(), 1, 0)?;

    for hook in ["ptrace_access_check", "bpf"] {
        let prog: &mut Lsm = ebpf
            .program_mut(hook)
            .with_context(|| format!("program {hook}"))?
            .try_into()?;
        prog.load(hook, btf)?;
        prog.attach()?;
    }
    eprintln!(
        "nyrend: protecting tgid={} (task_struct.tgid at {off}), attached lsm/ptrace_access_check and lsm/bpf",
        std::process::id()
    );
    Ok(())
}

/// Marks every loaded program of `ebpf` and every BPF map nyrend holds as nyrend's, so only
/// nyrend can detach its links and write or open its maps.
pub fn register(ebpf: &mut Ebpf) -> Result<()> {
    let ids: Vec<u32> = ebpf
        .programs()
        .filter_map(|(_, p)| p.info().ok())
        .map(|i| i.id())
        .collect();
    let mut progs: HashMap<_, u32, u8> = HashMap::try_from(
        ebpf.map_mut("PROTECTED_PROGS")
            .context("map PROTECTED_PROGS")?,
    )?;
    for id in &ids {
        progs.insert(id, 1, 0)?;
    }
    eprintln!("nyrend: guarding links of programs {ids:?}");

    let maps = own_map_ids()?;
    let mut guarded: HashMap<_, u32, u8> = HashMap::try_from(
        ebpf.map_mut("PROTECTED_MAPS")
            .context("map PROTECTED_MAPS")?,
    )?;
    for id in &maps {
        guarded.insert(id, 1, 0)?;
    }
    eprintln!("nyrend: guarding maps {maps:?}");
    Ok(())
}

/// Ids of the BPF maps behind this process's open fds.
fn own_map_ids() -> Result<Vec<u32>> {
    let mut ids = Vec::new();
    for entry in fs::read_dir("/proc/self/fdinfo")? {
        let Ok(info) = fs::read_to_string(entry?.path()) else {
            continue;
        };
        if let Some(id) = info
            .lines()
            .find_map(|l| l.strip_prefix("map_id:"))
            .and_then(|v| v.trim().parse().ok())
        {
            ids.push(id);
        }
    }
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

/// Byte offset of `member` in struct `name`, read from raw BTF.
pub(crate) fn member_offset(btf: &[u8], name: &str, member: &str) -> Result<u32> {
    let u32_at = |o: usize| -> Result<u32> {
        Ok(u32::from_le_bytes(
            btf.get(o..o + 4).context("truncated BTF")?.try_into()?,
        ))
    };
    if btf.get(0..2) != Some(&[0x9f, 0xeb]) {
        bail!("not little-endian BTF");
    }
    let hdr_len = u32_at(4)? as usize;
    let types = hdr_len + u32_at(8)? as usize;
    let types_end = types + u32_at(12)? as usize;
    let strs = hdr_len + u32_at(16)? as usize;
    let str_at = |o: u32| -> &[u8] {
        let s = &btf[strs + o as usize..];
        &s[..s.iter().position(|&b| b == 0).unwrap_or(s.len())]
    };

    let mut p = types;
    while p < types_end {
        let name_off = u32_at(p)?;
        let info = u32_at(p + 4)?;
        let vlen = (info & 0xffff) as usize;
        let kind = (info >> 24) & 0x1f;
        let kind_flag = info >> 31 == 1;
        p += 12;
        if kind == 4 && str_at(name_off) == name.as_bytes() {
            for i in 0..vlen {
                let m = p + i * 12;
                if str_at(u32_at(m)?) == member.as_bytes() {
                    let raw = u32_at(m + 8)?;
                    let bits = if kind_flag { raw & 0xff_ffff } else { raw };
                    return Ok(bits / 8);
                }
            }
            bail!("{name} has no member {member}");
        }
        p += match kind {
            1 | 14 | 17 => 4,
            3 => 12,
            4 | 5 | 15 | 19 => vlen * 12,
            6 | 13 => vlen * 8,
            _ => 0,
        };
    }
    bail!("struct {name} not in BTF")
}
