//! The `keyp` binary talking to itself in direct mode.

use std::net::UdpSocket;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn keyp(config: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_keyp"));
    command.env("KEYP_CONFIG_DIR", config);
    command
}

fn exit_code(child: &mut Child) -> Option<i32> {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            return status.code();
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    child.kill().unwrap();
    panic!("keyp did not exit");
}

#[test]
fn a_refusal_reaches_the_sender_as_a_decline() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("f.txt");
    std::fs::write(&file, b"new").unwrap();
    let out = tmp.path().join("out");
    std::fs::create_dir(&out).unwrap();
    std::fs::write(out.join("f.txt"), b"old").unwrap();
    // A port that was free a moment ago.
    let addr = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();

    let mut sender = keyp(&tmp.path().join("s"))
        .args(["send", file.to_str().unwrap(), "--listen", &addr])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let mut receiver = keyp(&tmp.path().join("r"))
        .args(["recv", "--connect", &addr, "--yes", "--out"])
        .arg(&out)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    assert_eq!(exit_code(&mut receiver), Some(2));
    assert_eq!(exit_code(&mut sender), Some(5));
}
