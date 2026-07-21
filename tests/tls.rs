//! Integration test: the TLS 1.3 client state machine, replayed byte-for-byte against the
//! RFC 8448 §3 "Simple 1-RTT Handshake" trace with NO network and NO server.
//!
//! A scripted [`Transport`] hands the client the RFC's exact server records; the RFC's fixed
//! client X25519 key and ClientHello are injected so the transcript — and therefore every
//! derived secret and Finished HMAC — matches the trace. The client's CertificateVerify
//! strategy is "accept" for this replay (RFC 8448's CertificateVerify is RSA `0x0804`, out of
//! scope for BlOS's ECDSA-only verifier); the replay's cryptographic integrity instead rests
//! on the **server Finished HMAC** and the **application-data AEAD**, both asserted below.
//! The ECDSA CertificateVerify path itself is covered by lib unit tests in `tls::mod`.
//!
//! All wire bytes here were extracted verbatim from `curl https://www.rfc-editor.org/rfc/rfc8448.txt`
//! (§3) — see the task report for the extraction script.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::panic::PanicInfo;

use blos::crypto::{sha256::sha256, to_hex, x25519};
use blos::tls::handshake::{build_client_hello, parse_handshake_messages};
use blos::tls::keyschedule::KeySchedule;
use blos::tls::record::{RecordKeys, Suite};
use blos::tls::x509_spki::Verifier;
use blos::tls::{AcceptCertVerify, TlsClient, TlsError, Transport};
use blos::QemuExitCode;
use blos::{acpi, allocator, apic, exit_qemu, memory, serial_print, serial_println};
use bootloader_api::{entry_point, BootInfo};
use x86_64::VirtAddr;

// ---- RFC 8448 §3 wire bytes (extracted verbatim from the RFC text). ----
const RFC_CLIENT_HELLO: &str = "010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef6283024dece7000006130113031302010000910000000b0009000006736572766572ff01000100000a00140012001d0017001800190100010101020103010400230000003300260024001d002099381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c002b0003020304000d0020001e040305030603020308040805080604010501060102010402050206020202002d00020101001c00024001";
const RFC_SERVER_HELLO_RECORD: &str = "160303005a020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e2692800130100002e00330024001d0020c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f002b00020304";
const RFC_SERVER_FLIGHT_RECORD: &str = "17030302a2d1ff334a56f5bff6594a07cc87b580233f500f45e489e7f33af35edf7869fcf40aa40aa2b8ea73f848a7ca07612ef9f945cb960b4068905123ea78b111b429ba9191cd05d2a389280f526134aadc7fc78c4b729df828b5ecf7b13bd9aefb0e57f271585b8ea9bb355c7c79020716cfb9b1183ef3ab20e37d57a6b9d7477609aee6e122a4cf51427325250c7d0e509289444c9b3a648f1d71035d2ed65b0e3cdd0cbae8bf2d0b227812cbb360987255cc744110c453baa4fcd610928d809810e4b7ed1a8fd991f06aa6248204797e36a6a73b70a2559c09ead686945ba246ab66e5edd8044b4c6de3fcf2a89441ac66272fd8fb330ef8190579b3684596c960bd596eea520a56a8d650f563aad27409960dca63d3e688611ea5e22f4415cf9538d51a200c27034272968a264ed6540c84838d89f72c24461aad6d26f59ecaba9acbbb317b66d902f4f292a36ac1b639c637ce343117b659622245317b49eeda0c6258f100d7d961ffb138647e92ea330faeea6dfa31c7a84dc3bd7e1b7a6c7178af36879018e3f252107f243d243dc7339d5684c8b0378bf30244da8c87c843f5e56eb4c5e8280a2b48052cf93b16499a66db7cca71e4599426f7d461e66f99882bd89fc50800becca62d6c74116dbd2972fda1fa80f85df881edbe5a37668936b335583b599186dc5c6918a396fa48a181d6b6fa4f9d62d513afbb992f2b992f67f8afe67f76913fa388cb5630c8ca01e0c65d11c66a1e2ac4c85977b7c7a6999bbf10dc35ae69f5515614636c0b9b68c19ed2e31c0b3b66763038ebba42f3b38edc0399f3a9f23faa63978c317fc9fa66a73f60f0504de93b5b845e275592c12335ee340bbc4fddd502784016e4b3be7ef04dda49f4b440a30cb5d2af939828fd4ae3794e44f94df5a631ede42c1719bfdabf0253fe5175be898e750edc53370d2b";
const RFC_SERVER_FLIGHT_PLAINTEXT: &str = "080000240022000a00140012001d00170018001901000101010201030104001c00024001000000000b0001b9000001b50001b0308201ac30820115a003020102020102300d06092a864886f70d01010b0500300e310c300a06035504031303727361301e170d3136303733303031323335395a170d3236303733303031323335395a300e310c300a0603550403130372736130819f300d06092a864886f70d010101050003818d0030818902818100b4bb498f8279303d980836399b36c6988c0c68de55e1bdb826d3901a2461eafd2de49a91d015abbc9a95137ace6c1af19eaa6af98c7ced43120998e187a80ee0ccb0524b1b018c3e0b63264d449a6d38e22a5fda430846748030530ef0461c8ca9d9efbfae8ea6d1d03e2bd193eff0ab9a8002c47428a6d35a8d88d79f7f1e3f0203010001a31a301830090603551d1304023000300b0603551d0f0404030205a0300d06092a864886f70d01010b05000381810085aad2a0e5b9276b908c65f73a7267170618a54c5f8a7b337d2df7a594365417f2eae8f8a58c8f8172f9319cf36b7fd6c55b80f21a03015156726096fd335e5e67f2dbf102702e608ccae6bec1fc63a42a99be5c3eb7107c3c54e9b9eb2bd5203b1c3b84e0a8b2f759409ba3eac9d91d402dcc0cc8f8961229ac9187b42b4de100000f000084080400805a747c5d88fa9bd2e55ab085a61015b7211f824cd484145ab3ff52f1fda8477b0b7abc90db78e2d33a5c141a078653fa6bef780c5ea248eeaaa785c4f394cab6d30bbe8d4859ee511f602957b15411ac027671459e46445c9ea58c181e818e95b8c3fb0bf3278409d3be152a3da5043e063dda65cdf5aea20d53dfacd42f74f3140000209b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718";
const RFC_CLIENT_FINISHED_RECORD: &str = "170303003575ec4dc238cce60b298044a71e219c56cc77b0517fe9b93c7a4bfc44d87f38f80338ac98fc46deb384bd1caeacab6867d726c40546";
const RFC_SERVER_NST_RECORD: &str = "17030300de3a6b8f90414a97d6959c3487680de5134a2b240e6cffac116e95d41d6af8f6b580dcf3d11d63c758db289a015940252f55713e061dc13e078891a38efbcf5753ad8ef170ad3c7353d16d9da773b9ca7f2b9fa1b6c0d4a3d03f75e09c30ba1e62972ac46f75f7b981be63439b2999ce13064615139891d5e4c5b406f16e3fc181a77ca475840025db2f0a77f81b5ab05b94c01346755f69232c86519d86cbeeac87aac347d143f9605d64f650db4d023e70e952ca49fe5137121c74bc2697687e248746d6df353005f3bce18696129c8153556b3b6c6779b37bf15985684f";
const RFC_SERVER_APPDATA_RECORD: &str = "17030300432e937e11ef4ac740e538ad36005fc4a46932fc3225d05f82aa1b36e30efaf97d90e6dffc602dcb501a59a8fcc49c4bf2e5f0a21c0047c2abf332540dd032e167c2955d";
const RFC_APPDATA_PLAINTEXT: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031";
const RFC_CLIENT_PRIVATE_KEY: &str =
    "49af42ba7f7994852d713ef2784bcbcaa7911de26adc5642cb634540e7ea5005";
const RFC_CLIENT_PUBLIC_KEY: &str =
    "99381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c";
const RFC_SERVER_PUBLIC_KEY: &str =
    "c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f";
const RFC_CLIENT_RANDOM: &str = "cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef6283024dece7";

// Expected RFC 8448 traffic secrets.
const EXP_C_HS: &str = "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21";
const EXP_S_HS: &str = "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38";
const EXP_C_AP: &str = "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5";
const EXP_S_AP: &str = "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643";

fn h(hex_str: &str) -> Vec<u8> {
    (0..hex_str.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex_str[i..i + 2], 16).unwrap())
        .collect()
}

fn h32(hex_str: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&h(hex_str));
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// A test [`Verifier`] that trusts any chain for any host (the RFC 8448 chain is a single
/// self-signed RSA leaf we don't pin here, and its SAN is a test value, not the replay's SNI;
/// chain trust and host validation are exercised separately by the `PinVerifier` /
/// `cert_matches_host` lib tests).
struct AcceptVerifier;
impl Verifier for AcceptVerifier {
    fn verify_chain(&self, _chain: &[Vec<u8>], _host: &str) -> Result<(), TlsError> {
        Ok(())
    }
}

/// A scripted [`Transport`]: hands back a fixed queue of server records on `recv`, capturing
/// everything the client sends into a shared buffer (readable after the client moves the
/// transport into itself).
struct ScriptedTransport {
    recv_queue: Vec<Vec<u8>>,
    recv_pos: usize,
    sent: Rc<RefCell<Vec<Vec<u8>>>>,
}

impl ScriptedTransport {
    fn new(records: Vec<Vec<u8>>, sent: Rc<RefCell<Vec<Vec<u8>>>>) -> Self {
        Self {
            recv_queue: records,
            recv_pos: 0,
            sent,
        }
    }
}

impl Transport for ScriptedTransport {
    fn send(&mut self, data: &[u8]) -> Result<(), TlsError> {
        self.sent.borrow_mut().push(data.to_vec());
        Ok(())
    }
    fn recv(&mut self, _timeout_ms: u64) -> Result<Vec<u8>, TlsError> {
        if self.recv_pos >= self.recv_queue.len() {
            return Err(TlsError::Closed);
        }
        let rec = self.recv_queue[self.recv_pos].clone();
        self.recv_pos += 1;
        Ok(rec)
    }
}

entry_point!(main, config = &blos::BOOT_CONFIG);

fn main(boot_info: &'static mut BootInfo) -> ! {
    let boot_info: &'static BootInfo = boot_info;
    blos::init();
    let phys_off = boot_info.physical_memory_offset.into_option().unwrap();
    let mut mapper = unsafe { memory::init(VirtAddr::new(phys_off)) };
    let mut frame_allocator =
        unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    allocator::init_heap(&mut mapper, &mut frame_allocator).expect("heap init failed");
    let acpi = acpi::discover_at(phys_off, boot_info.rsdp_addr.into_option())
        .expect("ACPI discovery failed");
    apic::init(&acpi, &mut mapper, &mut frame_allocator);

    test_a_rfc8448_pipeline_replay();
    test_c_robustness();

    exit_qemu(QemuExitCode::Success);
}

/// Test A: the flagship RFC 8448 §3 pipeline replay.
fn test_a_rfc8448_pipeline_replay() {
    serial_print!("tls::rfc8448_pipeline_replay...\t");

    let client_random = h32(RFC_CLIENT_RANDOM);
    let client_priv = h32(RFC_CLIENT_PRIVATE_KEY);
    let client_pub = h32(RFC_CLIENT_PUBLIC_KEY);
    let server_pub = h32(RFC_SERVER_PUBLIC_KEY);

    // (a) Our own ClientHello builder emits a structurally valid CH carrying the RFC's
    // random / keyshare / SNI.
    let our_ch = build_client_hello(&client_random, &client_pub, "server");
    assert_eq!(our_ch[0], 1, "ClientHello handshake type");
    let declared = ((our_ch[1] as usize) << 16) | ((our_ch[2] as usize) << 8) | our_ch[3] as usize;
    assert_eq!(declared, our_ch.len() - 4, "CH declared length");
    assert_eq!(
        &our_ch[6..38],
        &client_random,
        "CH carries the client random"
    );
    assert!(
        contains(&our_ch, &client_pub),
        "CH carries the x25519 keyshare"
    );
    assert!(contains(&our_ch, b"server"), "CH carries the SNI");

    // (b) Staged key schedule over the RFC transcript reproduces the RFC 8448 secrets.
    let sh_msg = &h(RFC_SERVER_HELLO_RECORD)[5..]; // strip the 5-byte record header
    let shared = x25519::scalarmult(&client_priv, &server_pub);
    assert_eq!(
        to_hex(&shared),
        "8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d",
        "x25519 shared secret matches RFC 8448"
    );
    let mut transcript = h(RFC_CLIENT_HELLO);
    transcript.extend_from_slice(sh_msg);
    let hash_ch_sh = sha256(&transcript);
    let hs = KeySchedule::derive_handshake(&shared, &hash_ch_sh);
    assert_eq!(to_hex(&hs.client_handshake_traffic_secret), EXP_C_HS);
    assert_eq!(to_hex(&hs.server_handshake_traffic_secret), EXP_S_HS);

    transcript.extend_from_slice(&h(RFC_SERVER_FLIGHT_PLAINTEXT)); // EE..server Finished
    let hash_ch_sf = sha256(&transcript);
    let app = KeySchedule::derive_application(&hs.handshake_secret, &hash_ch_sf);
    assert_eq!(to_hex(&app.client_application_traffic_secret_0), EXP_C_AP);
    assert_eq!(to_hex(&app.server_application_traffic_secret_0), EXP_S_AP);

    // (c) The encrypted server record decrypts to the RFC handshake flight and the four
    // messages parse with the expected types.
    let server_hs = KeySchedule::traffic_keys(&hs.server_handshake_traffic_secret, 16);
    let mut server_hs_keys = RecordKeys::new(Suite::Aes128Gcm, server_hs.key, server_hs.iv);
    let (ct, plaintext) = server_hs_keys
        .unprotect(&h(RFC_SERVER_FLIGHT_RECORD))
        .unwrap();
    assert_eq!(ct, 22, "server flight inner content type = handshake");
    assert_eq!(
        plaintext,
        h(RFC_SERVER_FLIGHT_PLAINTEXT),
        "server flight plaintext"
    );
    let types: Vec<u8> = parse_handshake_messages(&plaintext)
        .unwrap()
        .iter()
        .map(|(t, _)| *t)
        .collect();
    assert_eq!(
        types,
        alloc::vec![8u8, 11, 15, 20],
        "EE, Cert, CertVerify, Finished"
    );

    // (d)+(f) Drive the REAL state machine over a scripted transport with the RFC's exact
    // ClientHello and private key. The server Finished must verify (no BadFinished), and the
    // client Finished record we emit must equal the RFC's byte-for-byte.
    let sent = Rc::new(RefCell::new(Vec::new()));
    let transport = ScriptedTransport::new(
        alloc::vec![
            h(RFC_SERVER_HELLO_RECORD),
            h(RFC_SERVER_FLIGHT_RECORD),
            h(RFC_SERVER_NST_RECORD),
            h(RFC_SERVER_APPDATA_RECORD),
        ],
        Rc::clone(&sent),
    );
    let mut client = TlsClient::handshake(
        transport,
        h(RFC_CLIENT_HELLO),
        client_priv,
        "server",
        &AcceptVerifier,
        &AcceptCertVerify,
    )
    .expect("handshake must complete (server Finished verifies)");

    {
        let sent = sent.borrow();
        assert_eq!(sent.len(), 2, "client sends ClientHello then Finished");
        assert_eq!(
            sent[1],
            h(RFC_CLIENT_FINISHED_RECORD),
            "(f) client Finished record matches RFC 8448 byte-for-byte"
        );
    }

    // (e) The sample server application_data record decrypts to the RFC plaintext (after the
    // NewSessionTicket ahead of it in the stream is skipped).
    let app_data = client.recv(1000).expect("recv application data");
    assert_eq!(
        app_data,
        h(RFC_APPDATA_PLAINTEXT),
        "(e) server app data plaintext"
    );

    serial_println!("[ok]");
}

/// Test C: robustness — `handshake`/`connect` over scripted transports returning
/// truncated/garbage/empty server flights must return `Err(TlsError)`, never panic.
fn test_c_robustness() {
    serial_print!("tls::robustness_no_panic...\t");

    let client_priv = h32(RFC_CLIENT_PRIVATE_KEY);

    // A helper that runs the state machine against a fixed record queue and returns the result.
    fn run(records: Vec<Vec<u8>>, client_priv: [u8; 32]) -> Result<(), TlsError> {
        let sent = Rc::new(RefCell::new(Vec::new()));
        let transport = ScriptedTransport::new(records, sent);
        TlsClient::handshake(
            transport,
            h(RFC_CLIENT_HELLO),
            client_priv,
            "server",
            &AcceptVerifier,
            &AcceptCertVerify,
        )
        .map(|_| ())
    }

    // 1. Empty flight: no ServerHello at all.
    assert!(run(alloc::vec![], client_priv).is_err());

    // 2. Truncated ServerHello record (header claims more than the body carries).
    let mut truncated_sh = h(RFC_SERVER_HELLO_RECORD);
    truncated_sh.truncate(20);
    assert!(run(alloc::vec![truncated_sh], client_priv).is_err());

    // 3. Garbage record (unknown outer content type).
    assert!(run(alloc::vec![alloc::vec![0xff; 40]], client_priv).is_err());

    // 4. Valid ServerHello but a garbage (undecryptable) encrypted flight.
    assert!(run(
        alloc::vec![
            h(RFC_SERVER_HELLO_RECORD),
            alloc::vec![0x17, 0x03, 0x03, 0x00, 0x14]
        ],
        client_priv
    )
    .is_err());

    // 5. Valid ServerHello, then EOF while awaiting the flight.
    assert!(run(alloc::vec![h(RFC_SERVER_HELLO_RECORD)], client_priv).is_err());

    // 6. ServerHello with a non-zero legacy_compression_method (RFC 8446 §4.1.3 MUST-abort).
    let mut bad_comp = h(RFC_SERVER_HELLO_RECORD);
    // record header(5) + handshake header(4) + version(2) + random(32) + sid_len(1, value 0)
    // + cipher_suite(2) = 46; the legacy_compression_method byte is at record offset 46.
    bad_comp[46] = 0x01;
    assert!(run(alloc::vec![bad_comp], client_priv).is_err());

    // 7. Production `connect` over a garbage transport with the kernel-style API surface must
    // also fail cleanly (exercises build_client_hello + the rng closure path).
    let sent = Rc::new(RefCell::new(Vec::new()));
    let transport = ScriptedTransport::new(alloc::vec![alloc::vec![0x16, 0x03, 0x03]], sent);
    let mut seed: u8 = 7;
    let mut rng = |buf: &mut [u8]| {
        for b in buf.iter_mut() {
            seed = seed.wrapping_mul(31).wrapping_add(17);
            *b = seed;
        }
    };
    let result = TlsClient::connect(
        transport,
        "example.com",
        &AcceptVerifier,
        &mut rng,
        &AcceptCertVerify,
    );
    assert!(
        result.is_err(),
        "connect over a garbage transport must error, not panic"
    );

    serial_println!("[ok]");
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    blos::test_panic_handler(info)
}
