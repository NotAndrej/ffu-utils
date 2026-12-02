// FFU reader, ported from MobileTooling/img2ffu (MIT).
// Copyright (c) 2019 Gustave Monce, 2018 Rene Lergner.
use anyhow::{bail, Context, Result};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::ExitCode;

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn take<R: Read>(r: &mut R, n: usize) -> Result<Vec<u8>> {
    let mut v = vec![0u8; n];
    r.read_exact(&mut v)?;
    Ok(v)
}

fn align_to<R: Read + Seek>(r: &mut R, a: u64) -> Result<()> {
    if a == 0 {
        return Ok(());
    }
    let p = r.stream_position()?;
    let rem = p % a;
    if rem != 0 {
        r.seek(SeekFrom::Current((a - rem) as i64))?;
    }
    Ok(())
}

struct DiskLocation {
    method: u32,
    block: u32,
}

struct WriteDescriptor {
    data_size: u32,
    locations: Vec<DiskLocation>,
}

struct Store {
    major: u16,
    ff_major: u16,
    block_size: u32,
    compression: u32,
    device_path: Option<String>,
    descriptors: Vec<WriteDescriptor>,
    payload_offset: u64,
}

struct Image {
    manifest: String,
    stores: Vec<Store>,
}

fn parse_store<R: Read + Seek>(r: &mut R) -> Result<(Store, u16)> {
    let h = take(r, 244)?;
    let major = u16_at(&h, 4);
    let ff_major = u16_at(&h, 8);
    let block_size = u32_at(&h, 204);
    let write_count = u32_at(&h, 208);
    let validate_count = u32_at(&h, 216);

    let mut compression = 0u32;
    let mut nstores = 1u16;
    let mut device_path = None;

    match (major, ff_major) {
        (2, 2) => {
            let v2 = take(r, 14)?;
            nstores = u16_at(&v2, 0);
            let dpl = u16_at(&v2, 12) as usize;
            let raw = take(r, dpl * 2)?;
            let units: Vec<u16> = raw.chunks_exact(2).map(|c| u16_at(c, 0)).collect();
            device_path = Some(String::from_utf16_lossy(&units));
        }
        (1, 3) => {
            let b = take(r, 4)?;
            compression = u32_at(&b, 0);
        }
        (1, 2) => {}
        _ => bail!("unsupported FFU store format (major={major}, ffu={ff_major})"),
    }

    for _ in 0..validate_count {
        let v = take(r, 12)?;
        let n = u32_at(&v, 8);
        r.seek(SeekFrom::Current(n as i64))?;
    }

    let mut descriptors = Vec::with_capacity(write_count as usize);
    for _ in 0..write_count {
        let bde = take(r, 8)?;
        let loc_count = u32_at(&bde, 0);
        let data_size = if (major, ff_major) == (1, 3) {
            let b = take(r, 4)?;
            u32_at(&b, 0)
        } else {
            0
        };
        let mut locations = Vec::with_capacity(loc_count as usize);
        for _ in 0..loc_count {
            let d = take(r, 8)?;
            locations.push(DiskLocation {
                method: u32_at(&d, 0),
                block: u32_at(&d, 4),
            });
        }
        descriptors.push(WriteDescriptor {
            data_size,
            locations,
        });
    }

    align_to(r, block_size as u64)?;

    Ok((
        Store {
            major,
            ff_major,
            block_size,
            compression,
            device_path,
            descriptors,
            payload_offset: 0,
        },
        nstores,
    ))
}

fn parse<R: Read + Seek>(r: &mut R) -> Result<Image> {
    let sh = take(r, 32)?;
    if &sh[4..16] != b"SignedImage " {
        bail!("not an FFU: bad SignedImage signature");
    }
    let sec_chunk = u32_at(&sh, 16) as u64 * 1024;
    let catalog = u32_at(&sh, 24) as u64;
    let hashes = u32_at(&sh, 28) as u64;
    r.seek(SeekFrom::Current((catalog + hashes) as i64))?;
    align_to(r, sec_chunk)?;

    let start = r.stream_position()?;
    let ih = take(r, 24)?;
    if &ih[4..16] != b"ImageFlash  " {
        bail!("not an FFU: bad ImageFlash signature");
    }
    let ih_size = u32_at(&ih, 0) as u64;
    let manifest_len = u32_at(&ih, 16) as usize;
    let img_chunk = u32_at(&ih, 20) as u64 * 1024;

    let mut dtc = 0u32;
    if ih_size == 28 {
        let b = take(r, 4)?;
        dtc = u32_at(&b, 0);
    }
    r.seek(SeekFrom::Start(start + ih_size))?;
    let manifest = String::from_utf8_lossy(&take(r, manifest_len)?).to_string();

    if dtc > 0 {
        let hdr = take(r, 28)?;
        let total: u64 = (0..7).map(|i| u32_at(&hdr, i * 4) as u64).sum();
        r.seek(SeekFrom::Current(total as i64))?;
    }

    let chunk = if img_chunk > 0 { img_chunk } else { sec_chunk };
    align_to(r, chunk)?;

    let (first, nstores) = parse_store(r)?;
    let multi = first.major == 2 && first.ff_major == 2;
    let mut stores = vec![first];
    if multi {
        for _ in 2..=nstores {
            let (s, _) = parse_store(r)?;
            stores.push(s);
        }
    }

    let data_blocks = r.stream_position()?;
    let mut off = data_blocks;
    for s in &mut stores {
        s.payload_offset = off;
        off += if s.compression != 0 {
            s.descriptors
                .iter()
                .map(|d| d.data_size as u64)
                .sum::<u64>()
        } else {
            s.descriptors.len() as u64 * s.block_size as u64
        };
    }

    Ok(Image { manifest, stores })
}

fn manifest_sections(manifest: &str) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let mut in_store = false;
    let mut min_sec = 0u32;
    let mut sec_size = 0u32;
    for raw in manifest.lines() {
        let line = raw.trim();
        if line.starts_with('[') && line.contains(']') {
            if in_store {
                out.push((min_sec, sec_size));
            }
            let name = line
                .split('[')
                .nth(1)
                .and_then(|s| s.split(']').next())
                .unwrap_or("");
            in_store = name.eq_ignore_ascii_case("Store");
            min_sec = 0;
            sec_size = 0;
        } else if in_store {
            if let Some(v) = line.strip_prefix("MinSectorCount") {
                if let Some(v) = v.split('=').nth(1) {
                    min_sec = v.trim().parse().unwrap_or(0);
                }
            } else if let Some(v) = line.strip_prefix("SectorSize") {
                if let Some(v) = v.split('=').nth(1) {
                    sec_size = v.trim().parse().unwrap_or(0);
                }
            }
        }
    }
    if in_store {
        out.push((min_sec, sec_size));
    }
    out
}

fn store_length(store: &Store, manifest: &str, index: usize) -> u64 {
    let mut max_start = 0u64;
    let mut max_end = 0u64;
    for d in &store.descriptors {
        for l in &d.locations {
            match l.method {
                0 => max_start = max_start.max(l.block as u64),
                2 => max_end = max_end.max(l.block as u64),
                _ => {}
            }
        }
    }
    let total_blocks = max_start + max_end + 2;
    let mut length = total_blocks * store.block_size as u64;
    let sections = manifest_sections(manifest);
    if let Some(&(min_sec, sec_size)) = sections.get(index).or_else(|| sections.first()) {
        let ss = if sec_size == 0 {
            store.block_size as u64
        } else {
            sec_size as u64
        };
        length = length.max(min_sec as u64 * ss);
    }
    length
}

fn info(path: &Path) -> Result<()> {
    let mut r =
        BufReader::new(File::open(path).with_context(|| format!("open {}", path.display()))?);
    let img = parse(&mut r)?;
    let sections = manifest_sections(&img.manifest);
    println!("stores: {}", img.stores.len());
    println!("manifest sections: {}", sections.len());
    for (i, s) in img.stores.iter().enumerate() {
        println!(
            "store {i}: major={} ffu={} block={} descriptors={} compression={} len={}",
            s.major,
            s.ff_major,
            s.block_size,
            s.descriptors.len(),
            s.compression,
            store_length(s, &img.manifest, i)
        );
        if let Some(dp) = &s.device_path {
            println!("         device: {dp}");
        }
    }
    Ok(())
}

fn extract(path: &Path, out: &Path, index: usize) -> Result<()> {
    let mut r =
        BufReader::new(File::open(path).with_context(|| format!("open {}", path.display()))?);
    let img = parse(&mut r)?;
    let store = img
        .stores
        .get(index)
        .with_context(|| format!("store {index} out of range (have {})", img.stores.len()))?;
    if store.compression != 0 {
        bail!(
            "store {index} uses compression algorithm {}; only uncompressed V1/V2 FFUs are supported",
            store.compression
        );
    }

    let block_size = store.block_size as u64;
    if block_size == 0 {
        bail!("store {index} has block size 0");
    }
    let length = store_length(store, &img.manifest, index);

    let f = File::create(out).with_context(|| format!("create {}", out.display()))?;
    f.set_len(length)?;
    let mut w = BufWriter::new(f);

    let mut max_start = 0u64;
    let mut max_end = 0u64;
    for d in &store.descriptors {
        for l in &d.locations {
            match l.method {
                0 => max_start = max_start.max(l.block as u64),
                2 => max_end = max_end.max(l.block as u64),
                _ => {}
            }
        }
    }
    let total_blocks = max_start + max_end + 2;

    for (i, d) in store.descriptors.iter().enumerate() {
        let mut block = vec![0u8; store.block_size as usize];
        r.seek(SeekFrom::Start(
            store.payload_offset + i as u64 * block_size,
        ))?;
        r.read_exact(&mut block)?;
        for l in &d.locations {
            let vblock = match l.method {
                0 => l.block as u64,
                2 => total_blocks - 1 - l.block as u64,
                _ => continue,
            };
            w.seek(SeekFrom::Start(vblock * block_size))?;
            w.write_all(&block)?;
        }
    }
    w.flush()?;

    println!(
        "wrote {} (store {index}, {} bytes, {} blocks)",
        out.display(),
        length,
        store.descriptors.len()
    );
    Ok(())
}

fn usage() {
    println!("usage:");
    println!("  ffu info <file.ffu>");
    println!("  ffu extract <file.ffu> <out.img> [--store N]");
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        usage();
        return Ok(());
    }
    match args[0].as_str() {
        "info" => {
            let p = args.get(1).context("usage: ffu info <file.ffu>")?;
            info(Path::new(p))
        }
        "extract" => {
            let p = args
                .get(1)
                .context("usage: ffu extract <file.ffu> <out.img> [--store N]")?;
            let o = args
                .get(2)
                .context("usage: ffu extract <file.ffu> <out.img> [--store N]")?;
            let mut store = 0usize;
            let mut i = 3;
            while i < args.len() {
                if args[i] == "--store" {
                    i += 1;
                    store = args
                        .get(i)
                        .context("--store needs a number")?
                        .parse()
                        .context("--store must be a number")?;
                }
                i += 1;
            }
            extract(Path::new(p), Path::new(o), store)
        }
        other => {
            usage();
            bail!("unknown command: {other}");
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}