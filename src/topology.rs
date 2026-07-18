//! CPU topology: which logical CPUs are SMT siblings, share a last-level cache, or sit in
//! the same NUMA node.
//!
//! The scheduler steals work from the *nearest* peer first — a sibling thread's L1/L2 is
//! already warm, a same-L3 core is cheap, a different socket pays a cache-coherency and
//! interconnect tax. Without this the runtime treats every core as an equal peer and can
//! drag a hot cache line across the whole machine on every steal. Turning raw core count
//! into usable throughput starts here.
//!
//! Detection is two pure steps behind a hardware-reading front end, so the arithmetic is
//! fully testable without a CPU: [`ApicLayout`] (how an APIC ID decomposes, from CPUID) and
//! [`build`] (fold the per-CPU APIC IDs + NUMA map into proximity-ordered victim lists).

use alloc::vec::Vec;
use conquer_once::spin::OnceCell;

/// The machine topology, detected once on the BSP.
static TOPOLOGY: OnceCell<Topology> = OnceCell::uninit();

/// Detect and cache the machine topology: CPUID gives the APIC-id decode layout, the ACPI
/// SRAT (`numa_affinities`, may be empty) gives NUMA nodes. Call once on the BSP after ACPI
/// discovery and before the scheduler starts stealing. `apic_ids` is in `cpu_index` order.
pub fn init(apic_ids: &[u32], numa_affinities: &[(u32, u32)]) {
    let layout = detect_layout();
    let topo = build(apic_ids, layout, |apic| {
        numa_affinities
            .iter()
            .find(|&&(a, _)| a == apic)
            .map_or(0, |&(_, node)| node)
    });
    TOPOLOGY.init_once(|| topo);
}

/// The detected topology, or `None` if [`init`] has not run (steal falls back to flat order).
pub fn get() -> Option<&'static Topology> {
    TOPOLOGY.try_get().ok()
}

/// `low`-bit mask, saturating at the full word so a width of ≥32 can't shift-overflow.
#[inline]
fn mask(bits: u32) -> u32 {
    if bits >= 32 {
        u32::MAX
    } else {
        (1u32 << bits) - 1
    }
}

/// Smallest `b` with `2^b >= n` (bits needed to enumerate `n` items). `ceil_log2(1) == 0`.
#[inline]
fn ceil_log2(n: u32) -> u32 {
    if n <= 1 {
        0
    } else {
        32 - (n - 1).leading_zeros()
    }
}

/// How an (x2)APIC ID decomposes into SMT-thread / physical-core / package fields plus the
/// last-level-cache sharing boundary — the bit widths come from CPUID leaf 0x1F/0xB and 0x4.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApicLayout {
    /// Low bits selecting the SMT thread within a physical core.
    pub smt_bits: u32,
    /// Low bits selecting (thread, core) within a package — the shift to reach the package id.
    pub core_bits: u32,
    /// Low bits selecting the logical CPUs that share the last-level cache.
    pub llc_bits: u32,
}

impl ApicLayout {
    /// A machine-wide-unique id for the *physical* core (APIC id with the SMT bits stripped).
    /// Two distinct APIC ids are SMT siblings iff this matches.
    #[inline]
    pub fn physical_core(&self, apic: u32) -> u32 {
        apic >> self.smt_bits
    }

    /// Id of the last-level-cache domain this CPU belongs to.
    #[inline]
    pub fn llc(&self, apic: u32) -> u32 {
        apic >> self.llc_bits
    }

    /// Package (socket) id.
    #[inline]
    pub fn package(&self, apic: u32) -> u32 {
        apic >> self.core_bits
    }

    /// SMT thread id within the physical core.
    #[inline]
    pub fn smt(&self, apic: u32) -> u32 {
        apic & mask(self.smt_bits)
    }
}

/// One logical CPU's place in the machine, keyed by scheduler `cpu_index`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuLocation {
    pub apic_id: u32,
    pub smt_id: u32,
    pub physical_core: u32,
    pub llc_id: u32,
    pub package_id: u32,
    pub numa_node: u32,
}

/// Proximity tier between two CPUs — lower is nearer (cheaper to steal from).
/// 0: SMT siblings · 1: share LLC · 2: same package · 3: same NUMA node · 4: remote.
fn distance(a: &CpuLocation, b: &CpuLocation) -> u8 {
    if a.physical_core == b.physical_core {
        0
    } else if a.llc_id == b.llc_id {
        1
    } else if a.package_id == b.package_id {
        2
    } else if a.numa_node == b.numa_node {
        3
    } else {
        4
    }
}

/// The whole machine's topology: per-`cpu_index` locations plus, for each CPU, the other
/// CPUs ordered nearest-first (the steal search order, precomputed once so the hot path is
/// just an array walk).
pub struct Topology {
    locations: Vec<CpuLocation>,
    victim_orders: Vec<Vec<usize>>,
}

impl Topology {
    /// This CPU's location record.
    pub fn location(&self, cpu_index: usize) -> Option<&CpuLocation> {
        self.locations.get(cpu_index)
    }

    pub fn len(&self) -> usize {
        self.locations.len()
    }

    pub fn is_empty(&self) -> bool {
        self.locations.is_empty()
    }

    /// Other CPUs to try stealing from, nearest-first.
    pub fn victim_order(&self, cpu_index: usize) -> &[usize] {
        self.victim_orders
            .get(cpu_index)
            .map_or(&[][..], |v| v.as_slice())
    }

    /// Number of distinct physical cores (logical CPUs minus SMT siblings).
    pub fn physical_cores(&self) -> usize {
        let mut cores: Vec<u32> = self.locations.iter().map(|l| l.physical_core).collect();
        cores.sort_unstable();
        cores.dedup();
        cores.len()
    }

    /// Number of distinct NUMA nodes.
    pub fn numa_nodes(&self) -> usize {
        let mut nodes: Vec<u32> = self.locations.iter().map(|l| l.numa_node).collect();
        nodes.sort_unstable();
        nodes.dedup();
        nodes.len()
    }
}

/// Read this core's APIC-id decode layout from CPUID. It is uniform across a homogeneous
/// machine (which every VM and every current x86 server is), so the BSP reads it once.
///
/// Prefers the extended-topology leaves (0x1F, then 0xB); falls back to the legacy leaf-1 +
/// leaf-4 core/thread counts; degrades to a flat layout (every CPU its own core, one LLC)
/// when the CPU reports nothing — always yielding a correct, if coarser, topology.
pub fn detect_layout() -> ApicLayout {
    let max_leaf = cpuid(0).eax;
    let (smt_bits, core_bits) = match extended_topology_bits(max_leaf) {
        Some(bits) => bits,
        None => legacy_topology_bits(max_leaf),
    };
    let llc_bits = llc_share_bits(max_leaf).unwrap_or(core_bits);
    ApicLayout {
        smt_bits,
        core_bits,
        llc_bits,
    }
}

#[inline]
fn cpuid(leaf: u32) -> core::arch::x86_64::CpuidResult {
    core::arch::x86_64::__cpuid(leaf)
}

#[inline]
fn cpuid_count(leaf: u32, sub: u32) -> core::arch::x86_64::CpuidResult {
    core::arch::x86_64::__cpuid_count(leaf, sub)
}

/// `(smt_bits, core_bits)` from CPUID leaf 0x1F (v2) or 0xB, or `None` if neither is present.
/// Each sub-leaf reports a level type in ECX[15:8] (1 = SMT, 2 = Core) and, in EAX[4:0], the
/// right-shift of the x2APIC id that isolates everything below the *next* level.
fn extended_topology_bits(max_leaf: u32) -> Option<(u32, u32)> {
    let leaf = if max_leaf >= 0x1F {
        0x1F
    } else if max_leaf >= 0x0B {
        0x0B
    } else {
        return None;
    };
    let (mut smt, mut core, mut any) = (0u32, 0u32, false);
    for sub in 0..16 {
        let r = cpuid_count(leaf, sub);
        let level_type = (r.ecx >> 8) & 0xFF;
        if level_type == 0 {
            break; // no more valid levels
        }
        let shift = r.eax & 0x1F;
        match level_type {
            1 => smt = shift,  // SMT level: bits below it are the thread id
            2 => core = shift, // Core level: bits below it are (thread, core) within a package
            _ => {}
        }
        any = true;
    }
    if any {
        Some((smt, core))
    } else {
        None
    }
}

/// Legacy `(smt_bits, core_bits)` from leaf 1 (logical/package) + leaf 4 (cores/package).
fn legacy_topology_bits(max_leaf: u32) -> (u32, u32) {
    let logical_per_pkg = (cpuid(1).ebx >> 16) & 0xFF;
    if logical_per_pkg <= 1 {
        return (0, 0); // uniprocessor package → flat
    }
    let cores_per_pkg = if max_leaf >= 4 {
        ((cpuid_count(4, 0).eax >> 26) & 0x3F) + 1
    } else {
        1
    };
    let threads_per_core = (logical_per_pkg / cores_per_pkg).max(1);
    let smt_bits = ceil_log2(threads_per_core);
    let core_bits = smt_bits + ceil_log2(cores_per_pkg);
    (smt_bits, core_bits)
}

/// Bits of the APIC id shared by CPUs on one last-level cache, from leaf 4's highest cache
/// level (EAX[7:5] = level, EAX[25:14]+1 = logical CPUs sharing it). `None` if leaf 4 absent.
fn llc_share_bits(max_leaf: u32) -> Option<u32> {
    if max_leaf < 4 {
        return None;
    }
    let (mut best_level, mut share_bits) = (0u32, 0u32);
    for sub in 0..16 {
        let r = cpuid_count(4, sub);
        let cache_type = r.eax & 0x1F;
        if cache_type == 0 {
            break; // no more caches
        }
        let level = (r.eax >> 5) & 0x7;
        if level >= best_level {
            let sharing = ((r.eax >> 14) & 0xFFF) + 1;
            best_level = level;
            share_bits = ceil_log2(sharing);
        }
    }
    (best_level > 0).then_some(share_bits)
}

/// Fold per-CPU APIC ids + a decode layout + an APIC-id→NUMA-node map into a [`Topology`].
/// Pure: this is the whole topology derivation, so it is exercised directly in tests.
///
/// `numa_of` returns the NUMA node for an APIC id (0 when the firmware gave no SRAT).
pub fn build(apic_ids: &[u32], layout: ApicLayout, numa_of: impl Fn(u32) -> u32) -> Topology {
    let locations: Vec<CpuLocation> = apic_ids
        .iter()
        .map(|&apic| CpuLocation {
            apic_id: apic,
            smt_id: layout.smt(apic),
            physical_core: layout.physical_core(apic),
            llc_id: layout.llc(apic),
            package_id: layout.package(apic),
            numa_node: numa_of(apic),
        })
        .collect();

    let victim_orders = (0..locations.len())
        .map(|i| {
            let mut others: Vec<usize> = (0..locations.len()).filter(|&j| j != i).collect();
            // Nearest tier first; break ties by APIC id so the order is deterministic (and
            // steals from a stable, cache-friendly sequence rather than a random one).
            others.sort_by_key(|&j| (distance(&locations[i], &locations[j]), locations[j].apic_id));
            others
        })
        .collect();

    Topology {
        locations,
        victim_orders,
    }
}

#[cfg(test)]
mod tests {
    use super::{build, ceil_log2, ApicLayout};

    #[test_case]
    fn ceil_log2_matches_definition() {
        assert_eq!(ceil_log2(1), 0);
        assert_eq!(ceil_log2(2), 1);
        assert_eq!(ceil_log2(3), 2);
        assert_eq!(ceil_log2(4), 2);
        assert_eq!(ceil_log2(5), 3);
        assert_eq!(ceil_log2(8), 3);
    }

    // A 2-socket × 2-core × 2-thread machine: APIC id = pkg<<2 | core<<1 | thread.
    // smt_bits=1, core_bits=2 (thread+core within package), one LLC per package (llc_bits=2).
    fn smt2_core2_pkg2() -> ApicLayout {
        ApicLayout {
            smt_bits: 1,
            core_bits: 2,
            llc_bits: 2,
        }
    }

    #[test_case]
    fn decomposes_smt_core_package() {
        let l = smt2_core2_pkg2();
        // apic 0b101 = package 1, core 0, thread 1
        assert_eq!(l.package(0b101), 1);
        assert_eq!(l.smt(0b101), 1);
        assert_eq!(l.physical_core(0b101), 0b10); // pkg1/core0 strips only the thread bit
        assert_eq!(l.physical_core(0b100), 0b10); // its sibling (thread 0) → same physical core
        assert_ne!(l.physical_core(0b100), l.physical_core(0b110)); // different core
    }

    #[test_case]
    fn victim_order_prefers_sibling_then_llc_then_remote() {
        // 8 logical CPUs, cpu_index i has apic id i.
        let apics: [u32; 8] = [0, 1, 2, 3, 4, 5, 6, 7];
        let topo = build(&apics, smt2_core2_pkg2(), |_| 0);
        // From CPU 0 (pkg0/core0/thr0): nearest is its sibling apic 1 (same physical core),
        // then apics 2,3 (same package/LLC), then the remote package 4..7.
        let order: alloc::vec::Vec<u32> = topo
            .victim_order(0)
            .iter()
            .map(|&j| topo.location(j).unwrap().apic_id)
            .collect();
        assert_eq!(order, alloc::vec![1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(topo.physical_cores(), 4);
    }

    #[test_case]
    fn numa_node_is_the_outer_tier() {
        // Two packages on two NUMA nodes; from CPU 0 the same-node package must precede the
        // remote node even though both are "different package".
        let apics: [u32; 8] = [0, 1, 2, 3, 4, 5, 6, 7];
        // nodes: package 0 (apics 0-3) → node 0; package 1 (apics 4-7) → node 1.
        let topo = build(
            &apics,
            smt2_core2_pkg2(),
            |apic| if apic < 4 { 0 } else { 1 },
        );
        assert_eq!(topo.numa_nodes(), 2);
        // CPU 0's 7 victims end with the remote-node apics 4..7 (the last four positions).
        let order = topo.victim_order(0);
        let last_four: alloc::vec::Vec<u32> = order[3..]
            .iter()
            .map(|&j| topo.location(j).unwrap().apic_id)
            .collect();
        assert_eq!(last_four, alloc::vec![4, 5, 6, 7]);
    }

    #[test_case]
    fn flat_topology_when_no_smt_or_cache_info() {
        // Widths all zero (e.g. QEMU -smp N with no topology): every CPU is its own physical
        // core in one package; victim order is just every other CPU by apic id.
        let apics: [u32; 4] = [0, 1, 2, 3];
        let topo = build(
            &apics,
            ApicLayout {
                smt_bits: 0,
                core_bits: 0,
                llc_bits: 0,
            },
            |_| 0,
        );
        assert_eq!(topo.physical_cores(), 4);
        assert_eq!(topo.victim_order(2), &[0, 1, 3]);
    }
}
