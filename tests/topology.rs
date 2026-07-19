//! Integration test: the topology detector reads a real CPUID/ACPI machine and produces a
//! sane, proximity-ordered model. QEMU is configured (see Cargo.toml test-args) as 2 physical
//! cores × 2 SMT threads on 2 NUMA nodes, so detection must find 2 physical cores and 2 nodes,
//! and every CPU's steal order must be a nearest-first permutation of its peers.
#![no_std]
#![no_main]

use blos::{acpi, allocator, apic, exit_qemu, memory, sched, serial_print, serial_println};
use blos::{topology, QemuExitCode};
use bootloader_api::{entry_point, BootInfo};
use core::panic::PanicInfo;
use x86_64::VirtAddr;

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    serial_print!("topology::detects_smt_llc_numa...\t");

    blos::init();
    let phys_mem_offset = VirtAddr::new(boot_info.physical_memory_offset.into_option().unwrap());
    let mut mapper = unsafe { memory::init(phys_mem_offset) };
    let mut frame_allocator =
        unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut frame_allocator).expect("heap init failed");
    let acpi = acpi::discover_at(
        boot_info.physical_memory_offset.into_option().unwrap(),
        boot_info.rsdp_addr.into_option(),
    )
    .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut frame_allocator);

    // runtime::init runs topology detection from CPUID + the ACPI SRAT.
    let num_cpus = acpi.cpu_apic_ids.len();
    let _workers = sched::runtime::init(&acpi.cpu_apic_ids, &acpi.numa_affinities);
    let topo = topology::get().expect("topology not detected");

    assert_eq!(topo.len(), num_cpus, "topology CPU count mismatch");

    // Dump what we found (visible in the serial log for inspection).
    serial_println!();
    serial_println!(
        "  detected: {num_cpus} logical, {} physical core(s), {} NUMA node(s)",
        topo.physical_cores(),
        topo.numa_nodes()
    );
    for i in 0..num_cpus {
        let loc = topo.location(i).unwrap();
        serial_println!(
            "  cpu{i}: apic={} core={} llc={} pkg={} node={} victims={:?}",
            loc.apic_id,
            loc.physical_core,
            loc.llc_id,
            loc.package_id,
            loc.numa_node,
            topo.victim_order(i)
        );
    }

    // Every CPU's steal order is a permutation of the *other* CPUs (each once, never self).
    for i in 0..num_cpus {
        let order = topo.victim_order(i);
        assert_eq!(order.len(), num_cpus - 1, "cpu{i} victim count wrong");
        for &v in order {
            assert_ne!(v, i, "cpu{i} lists itself as a victim");
        }
        for j in 0..num_cpus {
            if j != i {
                assert_eq!(
                    order.iter().filter(|&&v| v == j).count(),
                    1,
                    "cpu{i} victim order is not a permutation (missing/dup {j})"
                );
            }
        }
        // Nearest-first: the tier of each successive victim is non-decreasing.
        let me = topo.location(i).unwrap();
        let tier = |k: usize| -> u8 {
            let o = topo.location(order[k]).unwrap();
            if o.physical_core == me.physical_core {
                0
            } else if o.llc_id == me.llc_id {
                1
            } else if o.package_id == me.package_id {
                2
            } else if o.numa_node == me.numa_node {
                3
            } else {
                4
            }
        };
        for k in 1..order.len() {
            assert!(tier(k - 1) <= tier(k), "cpu{i} victims not nearest-first");
        }
    }

    // QEMU was told 2 physical cores × 2 threads on 2 NUMA nodes; detection must recover that.
    assert_eq!(
        topo.physical_cores(),
        2,
        "expected 2 physical cores (SMT not detected)"
    );
    assert_eq!(
        topo.numa_nodes(),
        2,
        "expected 2 NUMA nodes (SRAT not parsed)"
    );

    serial_println!("topology::detects_smt_llc_numa...\t[ok]");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
