//! Interactive in-kernel shell.
//!
//! [`Shell`] owns the line buffer and command dispatch and is deliberately independent
//! of the input source, so it can be driven directly in tests. [`run`] wires it to the
//! keyboard scancode stream and runs as an async task on the executor.

use crate::task::keyboard::ScancodeStream;
use crate::{allocator, print, println, vga_buffer};
use alloc::string::String;
use futures_util::stream::StreamExt;
use pc_keyboard::{layouts, DecodedKey, HandleControl, Keyboard, ScancodeSet1};

const PROMPT: &str = "blos> ";

/// Maximum accepted input-line length; further characters are ignored so pathological
/// input can never grow the line buffer without bound.
const MAX_LINE_LEN: usize = 256;

/// Line editing plus command dispatch. Feed it decoded keys via [`Shell::handle_key`].
pub struct Shell {
    line: String,
}

impl Shell {
    pub fn new() -> Self {
        Shell {
            line: String::new(),
        }
    }

    /// The current, not-yet-submitted input line.
    pub fn line(&self) -> &str {
        &self.line
    }

    /// Print the command prompt.
    pub fn prompt(&self) {
        print!("{}", PROMPT);
    }

    /// Process one decoded key: Enter runs the line, Backspace edits it, and any other
    /// printable character is appended and echoed.
    pub fn handle_key(&mut self, key: DecodedKey) {
        match key {
            DecodedKey::Unicode('\n') => {
                println!();
                execute(self.line.trim());
                self.line.clear();
                self.prompt();
            }
            DecodedKey::Unicode('\u{8}') => {
                if self.line.pop().is_some() {
                    vga_buffer::backspace();
                }
            }
            DecodedKey::Unicode(c) if !c.is_control() && self.line.len() < MAX_LINE_LEN => {
                self.line.push(c);
                print!("{}", c);
            }
            _ => {}
        }
    }
}

impl Default for Shell {
    fn default() -> Self {
        Self::new()
    }
}

/// Async task: drive the shell from the keyboard scancode stream.
pub async fn run() {
    let mut scancodes = ScancodeStream::new();
    let mut keyboard = Keyboard::new(
        ScancodeSet1::new(),
        layouts::Us104Key,
        HandleControl::Ignore,
    );
    let mut shell = Shell::new();

    println!();
    println!("Type 'help' for a list of commands.");
    shell.prompt();

    while let Some(scancode) = scancodes.next().await {
        if let Ok(Some(key_event)) = keyboard.add_byte(scancode) {
            if let Some(key) = keyboard.process_keyevent(key_event) {
                shell.handle_key(key);
            }
        }
    }
}

/// Parse and run one command line.
fn execute(line: &str) {
    let line = line.trim();
    if line.is_empty() {
        return;
    }
    let (command, args) = match line.split_once(|c: char| c.is_whitespace()) {
        Some((c, a)) => (c, a.trim()),
        None => (line, ""),
    };

    match command {
        "help" => cmd_help(),
        "echo" => println!("{}", args),
        "clear" => vga_buffer::clear_screen(),
        "mem" => cmd_mem(),
        "uptime" => cmd_uptime(),
        "cores" => cmd_cores(),
        "sched" => cmd_sched(),
        "topology" => cmd_topology(),
        "watchdog" => cmd_watchdog(),
        "bench" => cmd_bench(args),
        "panic" => panic!("panic requested from shell"),
        other => println!("unknown command: '{}' (try 'help')", other),
    }
}

fn cmd_help() {
    println!("BlOS shell commands:");
    println!("  help    show this list");
    println!("  echo    print the given text");
    println!("  clear   clear the screen");
    println!("  mem     show heap usage");
    println!("  uptime  show timer ticks since boot");
    println!("  cores   show the number of online CPU cores");
    println!("  sched   show per-core scheduler stats (tasks/steals/parks/load)");
    println!("  topology  show detected CPU topology (SMT/LLC/NUMA + steal order)");
    println!("  watchdog  sample per-core liveness (advancing / parked / stalled)");
    println!("  bench   [n]  run n compute tasks across all cores and time them");
    println!("  panic   trigger a kernel panic (demonstrates the panic handler)");
}

fn cmd_mem() {
    let (used, free, total) = allocator::heap_stats();
    println!(
        "heap: {} used / {} free / {} total bytes",
        used, free, total
    );
}

fn cmd_cores() {
    use core::sync::atomic::Ordering;
    let online = crate::smp::CPUS_ONLINE.load(Ordering::SeqCst);
    println!("{online} CPU core(s) online, running the work-stealing runtime");
}

fn cmd_sched() {
    println!("per-core scheduler stats (learned work-stealing):");
    for (i, apic_id, s) in crate::sched::runtime::stats() {
        let load = s.load / crate::sched::policy::SCALE;
        let (switches, preempts) = crate::sched::thread::thread_stats(apic_id as u8);
        println!(
            "  core {i} (apic {apic_id}): {} run, {} steals, {} parks, load~{load}, \
             {switches} switches ({preempts} preempt)",
            s.tasks_run, s.steals, s.parks
        );
    }
}

fn cmd_watchdog() {
    use core::sync::atomic::Ordering;
    let n = crate::smp::CPUS_ONLINE.load(Ordering::SeqCst);
    // Sample each core's heartbeat, wait a fixed TSC interval, then sample again.
    let before: alloc::vec::Vec<u64> = (0..n).map(crate::sched::runtime::heartbeat).collect();
    let start = rdtsc();
    let interval = crate::apic::tsc_hz() / 20; // ~50 ms
    while rdtsc().wrapping_sub(start) < interval {
        core::hint::spin_loop();
    }
    println!("watchdog: per-core liveness over ~50ms");
    for (i, &b) in before.iter().enumerate() {
        let delta = crate::sched::runtime::heartbeat(i).wrapping_sub(b);
        let status = if delta > 0 {
            "advancing"
        } else if crate::sched::runtime::is_parked(i) {
            "parked (idle)"
        } else {
            "STALLED"
        };
        println!("  core {i}: +{delta} loops  [{status}]");
    }
}

fn cmd_topology() {
    let Some(topo) = crate::topology::get() else {
        println!("topology not detected");
        return;
    };
    println!(
        "CPU topology: {} logical, {} physical core(s), {} NUMA node(s)",
        topo.len(),
        topo.physical_cores(),
        topo.numa_nodes()
    );
    for i in 0..topo.len() {
        if let Some(loc) = topo.location(i) {
            println!(
                "  cpu{i} (apic {}): core {}, llc {}, pkg {}, node {} | steal order {:?}",
                loc.apic_id,
                loc.physical_core,
                loc.llc_id,
                loc.package_id,
                loc.numa_node,
                topo.victim_order(i)
            );
        }
    }
}

/// Read the timestamp counter — a real, core-count-independent wall-clock (unlike the
/// per-core timer tick, whose global rate scales with the number of cores).
#[inline]
fn rdtsc() -> u64 {
    // SAFETY: RDTSC is always available on x86_64 and only reads the cycle counter.
    unsafe { core::arch::x86_64::_rdtsc() }
}

fn cmd_bench(args: &str) {
    use crate::sched::wait_group::WaitGroup;
    use alloc::sync::Arc;
    use core::sync::atomic::Ordering;
    let n: usize = args.trim().parse().unwrap_or(4000);
    let iters: u64 = 200_000;

    let start = rdtsc();
    let wg = Arc::new(WaitGroup::new(n));

    // Compute-bound tasks; the runtime spreads them across every core. Each signals the
    // wait-group as it finishes.
    for _ in 0..n {
        let wg = wg.clone();
        crate::sched::runtime::spawn(async move {
            let mut acc: u64 = 0;
            for i in 0..iters {
                acc = acc.wrapping_add(i).wrapping_mul(0x9E37_79B1);
            }
            core::hint::black_box(acc);
            wg.done();
        });
    }

    // Reporter task: sleeps until the last compute task wakes the wait-group (no busy
    // polling), then prints the elapsed cycles.
    crate::sched::runtime::spawn(async move {
        wg.wait().await;
        let mcycles = rdtsc().wrapping_sub(start) / 1_000_000;
        let cores = crate::smp::CPUS_ONLINE.load(Ordering::SeqCst);
        println!("bench: {n} tasks x {iters} iters on {cores} cores = {mcycles} Mcycles");
        crate::serial_println!("BENCH n={n} cores={cores} mcycles={mcycles}");
    });

    println!("bench: spawned {n} compute tasks across all cores...");
}

fn cmd_uptime() {
    let secs = crate::apic::uptime_seconds();
    let hz = crate::apic::tsc_hz();
    println!(
        "uptime: {secs} s  (TSC {} MHz, tickless {} scheduler tick/core)",
        hz / 1_000_000,
        if crate::apic::in_tsc_deadline_mode() {
            "tsc-deadline"
        } else {
            "lapic-oneshot"
        }
    );
    println!(
        "power: idle={}  freq={}",
        if crate::power::mwait_idle_enabled() {
            "mwait/C1"
        } else {
            "hlt"
        },
        if crate::power::hwp_enabled() {
            "HWP (autonomous)"
        } else {
            "fixed"
        }
    );
}

#[cfg(test)]
mod tests {
    use super::Shell;
    use pc_keyboard::DecodedKey;

    fn type_str(shell: &mut Shell, s: &str) {
        for c in s.chars() {
            shell.handle_key(DecodedKey::Unicode(c));
        }
    }

    #[test_case]
    fn typing_builds_the_line() {
        let mut shell = Shell::new();
        type_str(&mut shell, "hello world");
        assert_eq!(shell.line(), "hello world");
    }

    #[test_case]
    fn backspace_removes_last_char() {
        let mut shell = Shell::new();
        type_str(&mut shell, "ab");
        shell.handle_key(DecodedKey::Unicode('\u{8}'));
        assert_eq!(shell.line(), "a");
    }

    #[test_case]
    fn backspace_on_empty_line_is_noop() {
        let mut shell = Shell::new();
        shell.handle_key(DecodedKey::Unicode('\u{8}'));
        assert_eq!(shell.line(), "");
    }

    #[test_case]
    fn enter_executes_and_clears_line() {
        let mut shell = Shell::new();
        type_str(&mut shell, "help");
        assert_eq!(shell.line(), "help");
        shell.handle_key(DecodedKey::Unicode('\n'));
        assert_eq!(shell.line(), "");
    }

    #[test_case]
    fn unknown_command_is_handled_gracefully() {
        let mut shell = Shell::new();
        type_str(&mut shell, "definitely-not-a-command");
        shell.handle_key(DecodedKey::Unicode('\n'));
        assert_eq!(shell.line(), "");
    }

    #[test_case]
    fn line_length_is_bounded() {
        let mut shell = Shell::new();
        for _ in 0..5000 {
            shell.handle_key(DecodedKey::Unicode('x'));
        }
        assert!(shell.line().len() <= super::MAX_LINE_LEN);
    }
}
