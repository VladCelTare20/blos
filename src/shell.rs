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

const PROMPT: &str = "> ";

/// Maximum accepted input-line length; further characters are ignored so pathological
/// input can never grow the line buffer without bound.
const MAX_LINE_LEN: usize = 256;

/// Line editing plus command dispatch. Feed it decoded keys via [`Shell::handle_key`].
pub struct Shell {
    line: String,
    /// Current working directory (an absolute, normalized path).
    cwd: String,
}

impl Shell {
    pub fn new() -> Self {
        Shell {
            line: String::new(),
            cwd: String::from("/"),
        }
    }

    /// The current, not-yet-submitted input line.
    pub fn line(&self) -> &str {
        &self.line
    }

    /// The current working directory.
    pub fn cwd(&self) -> &str {
        &self.cwd
    }

    /// Print the command prompt (shows the working directory).
    pub fn prompt(&self) {
        print!("blos:{}{}", self.cwd, PROMPT);
    }

    /// Process one decoded key: Enter runs the line, Backspace edits it, and any other
    /// printable character is appended and echoed.
    pub fn handle_key(&mut self, key: DecodedKey) {
        match key {
            DecodedKey::Unicode('\n') => {
                println!();
                let line = core::mem::take(&mut self.line);
                self.execute(line.trim());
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

impl Shell {
    /// Parse and run one command line.
    fn execute(&mut self, line: &str) {
        let line = line.trim();
        if line.is_empty() {
            return;
        }
        // A line using shell metacharacters — `|` pipelines, `<`/`>`/`>>` redirection — is handed to
        // `/bin/sh`, which parses full pipelines and wires the stages together. (`sh -c` rejoins the
        // rest of argv, so passing the words through works.)
        if line.contains(['|', '<', '>']) {
            self.cmd_run("/bin/sh", &alloc::format!("sh -c {line}"));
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
            "date" => cmd_date(),
            "lspci" => cmd_lspci(),
            "ifconfig" => cmd_ifconfig(),
            "ping" => cmd_ping(args),
            "dhcp" => cmd_dhcp(),
            "nslookup" => cmd_nslookup(args),
            "bench" => cmd_bench(args),
            "pwd" => println!("{}", self.cwd),
            "cd" => self.cmd_cd(args),
            "ls" => self.cmd_ls(args),
            "cat" => self.cmd_cat(args),
            "mkdir" => self.cmd_mkdir(args),
            "write" => self.cmd_write(args),
            "rm" => self.cmd_rm(args),
            "stat" => self.cmd_stat(args),
            "tree" => self.cmd_tree(args),
            "sync" => cmd_sync(),
            "fsload" => cmd_fsload(),
            "exec" => self.cmd_exec(args),
            "panic" => panic!("panic requested from shell"),
            // Anything else: run it as a userspace program from /bin (or an absolute path),
            // passing the whole line as its arguments.
            other => self.cmd_run(other, line),
        }
    }

    /// Run `command` as a userspace program (a bare name is looked up in `/bin`), passing `line`
    /// as its argument string. Blocks until it exits.
    fn cmd_run(&self, command: &str, line: &str) {
        let path = if command.starts_with('/') {
            String::from(command)
        } else {
            alloc::format!("/bin/{command}")
        };
        match crate::user::run_program(&path, line) {
            Some(code) if code != 0 => println!("[exit {code}]"),
            Some(_) => {}
            None => println!("unknown command: '{command}' (try 'help')"),
        }
    }

    /// Turn a user argument into an absolute, normalized path relative to the working dir.
    fn abspath(&self, arg: &str) -> String {
        let joined = if arg.starts_with('/') {
            String::from(arg)
        } else if self.cwd == "/" {
            alloc::format!("/{arg}")
        } else {
            alloc::format!("{}/{arg}", self.cwd)
        };
        normalize(&joined)
    }

    fn cmd_cd(&mut self, args: &str) {
        let target = if args.is_empty() { "/" } else { args };
        let path = self.abspath(target);
        match crate::fs::stat(&path) {
            Ok(m) if m.kind == crate::fs::FileKind::Dir => self.cwd = path,
            Ok(_) => println!("cd: not a directory: {}", path),
            Err(e) => println!("cd: {}: {}", path, fs_err(e)),
        }
    }

    fn cmd_ls(&self, args: &str) {
        let path = self.abspath(if args.is_empty() { "." } else { args });
        match crate::fs::list(&path) {
            Ok(entries) => {
                for e in entries {
                    if e.kind == crate::fs::FileKind::Dir {
                        println!("  {}/", e.name);
                    } else {
                        println!("  {}  ({} bytes)", e.name, e.size);
                    }
                }
            }
            Err(e) => println!("ls: {}: {}", path, fs_err(e)),
        }
    }

    /// Load an ELF from the filesystem (default `/bin/hello`) and run it in ring 3.
    fn cmd_exec(&self, args: &str) {
        let path = self.abspath(if args.is_empty() { "/bin/hello" } else { args });
        let elf = match crate::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) => {
                println!("exec: {}: {}", path, fs_err(e));
                return;
            }
        };
        // Load the ELF into its own isolated address space (per-process page table).
        let process = crate::memory::with_global(|_mapper, fa, phys| {
            crate::process::Process::load(&elf, fa, phys)
        });
        match process {
            Some(Some(proc)) => {
                println!(
                    "exec: running {} as pid {} (entry {:#x})",
                    path, proc.pid, proc.entry
                );
                let code = proc.run();
                println!("exec: pid {} exited with code {}", proc.pid, code);
            }
            Some(None) => println!("exec: {}: not a valid x86-64 ELF executable", path),
            None => println!("exec: memory manager unavailable"),
        }
    }

    fn cmd_cat(&self, args: &str) {
        if args.is_empty() {
            println!("usage: cat <file>");
            return;
        }
        let path = self.abspath(args);
        match crate::fs::read(&path) {
            Ok(bytes) => print!("{}", core::str::from_utf8(&bytes).unwrap_or("<binary>")),
            Err(e) => println!("cat: {}: {}", path, fs_err(e)),
        }
    }

    fn cmd_mkdir(&self, args: &str) {
        if args.is_empty() {
            println!("usage: mkdir <dir>");
            return;
        }
        let path = self.abspath(args);
        // `mkdir -p` semantics: create any missing parents too.
        if let Err(e) = crate::fs::mkdir_all(&path) {
            println!("mkdir: {}: {}", path, fs_err(e));
        }
    }

    fn cmd_write(&self, args: &str) {
        let Some((file, text)) = args.split_once(|c: char| c.is_whitespace()) else {
            println!("usage: write <file> <text>");
            return;
        };
        let path = self.abspath(file);
        if let Err(e) = crate::fs::write(&path, text.as_bytes()) {
            println!("write: {}: {}", path, fs_err(e));
        }
    }

    fn cmd_rm(&self, args: &str) {
        if args.is_empty() {
            println!("usage: rm <path>");
            return;
        }
        let path = self.abspath(args);
        if let Err(e) = crate::fs::remove(&path) {
            println!("rm: {}: {}", path, fs_err(e));
        }
    }

    fn cmd_stat(&self, args: &str) {
        if args.is_empty() {
            println!("usage: stat <path>");
            return;
        }
        let path = self.abspath(args);
        match crate::fs::stat(&path) {
            Ok(m) => {
                let kind = match m.kind {
                    crate::fs::FileKind::Dir => "directory",
                    crate::fs::FileKind::File => "file",
                };
                let unit = if m.kind == crate::fs::FileKind::Dir {
                    "entries"
                } else {
                    "bytes"
                };
                let modified = fmt_time(&crate::time::unix_to_civil(m.mtime));
                println!(
                    "{path}: {kind} ({} {unit}), modified {modified} UTC",
                    m.size
                );
            }
            Err(e) => println!("stat: {}: {}", path, fs_err(e)),
        }
    }

    fn cmd_tree(&self, args: &str) {
        let path = self.abspath(if args.is_empty() { "." } else { args });
        println!("{}", path);
        tree_at(&path, 1);
    }
}

/// Recursively print the directory `path` indented by `depth` levels.
fn tree_at(path: &str, depth: usize) {
    let Ok(entries) = crate::fs::list(path) else {
        return;
    };
    for e in entries {
        for _ in 0..depth {
            print!("  ");
        }
        let child = if path == "/" {
            alloc::format!("/{}", e.name)
        } else {
            alloc::format!("{}/{}", path, e.name)
        };
        if e.kind == crate::fs::FileKind::Dir {
            println!("{}/", e.name);
            tree_at(&child, depth + 1);
        } else {
            println!("{}", e.name);
        }
    }
}

/// Normalize an absolute path: drop `.`, resolve `..`, collapse `//`.
fn normalize(path: &str) -> String {
    let mut stack: alloc::vec::Vec<&str> = alloc::vec::Vec::new();
    for comp in path.split('/').filter(|c| !c.is_empty()) {
        match comp {
            "." => {}
            ".." => {
                stack.pop();
            }
            c => stack.push(c),
        }
    }
    let mut s = String::from("/");
    s.push_str(&stack.join("/"));
    s
}

fn cmd_lspci() {
    let devices = crate::pci::enumerate();
    println!("{} PCI function(s):", devices.len());
    for d in &devices {
        println!(
            "  {:02x}:{:02x}.{}  {:04x}:{:04x}  {} (class {:02x}:{:02x})",
            d.bus,
            d.device,
            d.function,
            d.vendor_id,
            d.device_id,
            crate::pci::class_name(d.class),
            d.class,
            d.subclass
        );
    }
}

fn cmd_date() {
    let dt = crate::time::unix_to_civil(crate::time::now_unix());
    println!("{} UTC", fmt_time(&dt));
}

/// Format a `DateTime` as `YYYY-MM-DD HH:MM:SS`.
fn fmt_time(dt: &crate::time::DateTime) -> String {
    alloc::format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        dt.year,
        dt.month,
        dt.day,
        dt.hour,
        dt.minute,
        dt.second
    )
}

/// A short message for a filesystem error.
fn fs_err(e: crate::fs::FsError) -> &'static str {
    use crate::fs::FsError::*;
    match e {
        NotFound => "no such file or directory",
        AlreadyExists => "already exists",
        NotADirectory => "not a directory",
        IsADirectory => "is a directory",
        NotEmpty => "directory not empty",
        InvalidPath => "invalid path",
    }
}

fn cmd_help() {
    println!("BlOS shell commands:");
    println!("  help / clear / echo / panic");
    println!("  system:  mem  uptime  date  cores  sched  topology  watchdog  lspci  bench [n]");
    println!("  files:   ls [path]   cd [path]   pwd   cat <f>   tree [path]   stat <p>");
    println!("           mkdir <d>   write <f> <text>   rm <path>   sync   fsload");
    println!("  net:     ifconfig   ping [ip]   dhcp   nslookup <host>");
    println!("  user:    exec [path]   (run an ELF in ring 3; default /bin/hello)");
    println!("           <name> [args...]   run a program from /bin, e.g. `hello`");
}

fn cmd_dhcp() {
    match crate::net::dhcp::acquire() {
        Some(l) => println!(
            "lease: {}.{}.{}.{}  gateway {}.{}.{}.{}  dns {}.{}.{}.{}",
            l.ip[0],
            l.ip[1],
            l.ip[2],
            l.ip[3],
            l.gateway[0],
            l.gateway[1],
            l.gateway[2],
            l.gateway[3],
            l.dns[0],
            l.dns[1],
            l.dns[2],
            l.dns[3]
        ),
        None => println!("dhcp: no response"),
    }
}

fn cmd_nslookup(args: &str) {
    if args.is_empty() {
        println!("usage: nslookup <hostname>");
        return;
    }
    match crate::net::dns::resolve(args) {
        Some(ip) => println!("{} -> {}.{}.{}.{}", args, ip[0], ip[1], ip[2], ip[3]),
        None => println!("nslookup: no answer for {}", args),
    }
}

fn cmd_ifconfig() {
    match crate::net::mac() {
        Some(m) => {
            let ip = crate::net::OUR_IP;
            println!(
                "eth0: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}  inet {}.{}.{}.{}  link {}",
                m[0],
                m[1],
                m[2],
                m[3],
                m[4],
                m[5],
                ip[0],
                ip[1],
                ip[2],
                ip[3],
                if crate::net::link_up() { "up" } else { "down" }
            );
        }
        None => println!("eth0: no NIC"),
    }
}

fn cmd_ping(args: &str) {
    let ip = if args.is_empty() {
        crate::net::GATEWAY_IP
    } else {
        match parse_ipv4(args) {
            Some(ip) => ip,
            None => {
                println!("usage: ping <a.b.c.d>");
                return;
            }
        }
    };
    if crate::net::ping(ip) {
        println!("reply from {}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
    } else {
        println!("no reply from {}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
    }
}

fn cmd_sync() {
    match crate::blockfs::save() {
        Ok(n) => println!("filesystem persisted to disk ({n} bytes)"),
        Err(e) => println!("sync failed: {:?}", e),
    }
}

fn cmd_fsload() {
    match crate::blockfs::load() {
        Ok(n) => println!("filesystem loaded from disk ({n} bytes)"),
        Err(e) => println!("fsload failed: {:?}", e),
    }
}

/// Parse a dotted-quad IPv4 address.
fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = s.trim().split('.');
    for slot in out.iter_mut() {
        *slot = parts.next()?.parse().ok()?;
    }
    if parts.next().is_some() {
        return None; // too many octets
    }
    Some(out)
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

    #[test_case]
    fn abspath_joins_and_normalizes() {
        let mut shell = Shell::new();
        shell.cwd = alloc::string::String::from("/a/b");
        assert_eq!(shell.abspath("c"), "/a/b/c");
        assert_eq!(shell.abspath("./c"), "/a/b/c");
        assert_eq!(shell.abspath("../c"), "/a/c");
        assert_eq!(shell.abspath("/x/y"), "/x/y");
        assert_eq!(shell.abspath(".."), "/a");
    }

    #[test_case]
    fn shell_filesystem_commands() {
        let mut shell = Shell::new();
        // mkdir -p, cd (absolute), pwd via cwd.
        shell.execute("mkdir /sh/inner");
        shell.execute("cd /sh");
        assert_eq!(shell.cwd(), "/sh");
        // write with a relative path resolves against cwd.
        shell.execute("write note.txt hi there");
        assert_eq!(crate::fs::read("/sh/note.txt").unwrap(), b"hi there");
        // relative cd down then `..` back up.
        shell.execute("cd inner");
        assert_eq!(shell.cwd(), "/sh/inner");
        shell.execute("cd ..");
        assert_eq!(shell.cwd(), "/sh");
        // rm the file.
        shell.execute("rm note.txt");
        assert!(!crate::fs::exists("/sh/note.txt"));
        // cd into a nonexistent dir leaves cwd unchanged.
        shell.execute("cd /does/not/exist");
        assert_eq!(shell.cwd(), "/sh");
    }
}
