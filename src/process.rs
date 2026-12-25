//! Other processes, on Linux and FreeBSD.

/// The name of a running process. One that has ended but is still listed (a zombie) does not count.
pub fn name(pid: i32) -> Option<String> {
    let (state, name) = state_and_name(pid)?;
    (!state.starts_with('Z')).then_some(name)
}

#[cfg(target_os = "linux")]
fn state_and_name(pid: i32) -> Option<(String, String)> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // 12 (name) S ...; the name may contain brackets.
    let (start, state) = s.rsplit_once(") ")?;
    let name = start.split_once(" (")?.1;
    Some((state.into(), name.into()))
}

/// /proc is usually not mounted there.
#[cfg(not(target_os = "linux"))]
fn state_and_name(pid: i32) -> Option<(String, String)> {
    let o = std::process::Command::new("/bin/ps")
        .args(["-o", "stat=", "-o", "comm=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    let s = String::from_utf8(o.stdout).ok()?;
    let (state, name) = s.trim().split_once(char::is_whitespace)?;
    Some((state.into(), name.trim().into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn running_ended_and_missing() {
        let me = name(std::process::id() as i32).unwrap();
        assert!(me.starts_with("chatum"), "{me}");
        let mut c = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let pid = c.id() as i32;
        let t = std::time::Instant::now();
        // Shortly after the start it may still have our name.
        while name(pid).as_deref() != Some("sleep") {
            assert!(t.elapsed().as_secs() < 10);
        }
        c.kill().unwrap();
        while name(pid).is_some() {
            assert!(t.elapsed().as_secs() < 10, "a zombie counts as running");
        }
        c.wait().unwrap();
        assert_eq!(name(pid), None);
    }
}
