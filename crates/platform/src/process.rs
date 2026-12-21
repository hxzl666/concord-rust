use std::io;
use std::process::ExitStatus;

const SYSTEM_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// Runs `program`, an absolute path, to completion with no environment but a system `PATH` and
/// every standard stream on `/dev/null`: the one way Concord's own code starts a child process.
///
/// On macOS no other descriptor reaches the child. There a socket or an accepted connection gets
/// `FD_CLOEXEC` in a second call after the one that made it, and a child started between the two
/// would hold it until it exits, keeping a listener connectable after its owner closed it.
pub async fn run_quiet(program: &str, args: &[&str]) -> io::Result<ExitStatus> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;

        let argv = std::iter::once(program)
            .chain(args.iter().copied())
            .map(CString::new)
            .collect::<Result<Vec<_>, _>>()?;
        let env = CString::new(format!("PATH={SYSTEM_PATH}"))?;
        tokio::task::spawn_blocking(move || spawn::run(&argv, &env))
            .await
            .map_err(io::Error::other)?
    }
    #[cfg(not(target_os = "macos"))]
    {
        use std::process::Stdio;

        tokio::process::Command::new(program)
            .env_clear()
            .env("PATH", SYSTEM_PATH)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
    }
}

#[cfg(target_os = "macos")]
mod spawn {
    use std::ffi::{CStr, CString};
    use std::io;
    use std::mem::MaybeUninit;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;
    use std::ptr;

    struct Attr(libc::posix_spawnattr_t);

    impl Drop for Attr {
        fn drop(&mut self) {
            // SAFETY: `Attr` is only built from an initialised attribute object.
            unsafe { libc::posix_spawnattr_destroy(&mut self.0) };
        }
    }

    struct Actions(libc::posix_spawn_file_actions_t);

    impl Drop for Actions {
        fn drop(&mut self) {
            // SAFETY: `Actions` is only built from an initialised file-actions object.
            unsafe { libc::posix_spawn_file_actions_destroy(&mut self.0) };
        }
    }

    fn check(code: libc::c_int) -> io::Result<()> {
        match code {
            0 => Ok(()),
            code => Err(io::Error::from_raw_os_error(code)),
        }
    }

    /// Like std's own `posix_spawn` path: the signal mask is inherited and SIGPIPE, which a Rust
    /// process ignores, goes back to its default.
    fn attr() -> io::Result<Attr> {
        let mut raw = MaybeUninit::uninit();
        // SAFETY: init writes the object through a valid pointer; it is read only after success.
        check(unsafe { libc::posix_spawnattr_init(raw.as_mut_ptr()) })?;
        // SAFETY: init returned 0, so `raw` holds an initialised attribute object.
        let mut attr = Attr(unsafe { raw.assume_init() });
        let flags = libc::POSIX_SPAWN_CLOEXEC_DEFAULT | libc::POSIX_SPAWN_SETSIGDEF;
        let mut pipe: libc::sigset_t = 0;
        // SAFETY: every pointer is to a live local or to the attribute object `attr` owns.
        unsafe {
            libc::sigemptyset(&mut pipe);
            libc::sigaddset(&mut pipe, libc::SIGPIPE);
            check(libc::posix_spawnattr_setsigdefault(&mut attr.0, &pipe))?;
            check(libc::posix_spawnattr_setflags(
                &mut attr.0,
                flags as libc::c_short,
            ))?;
        }
        Ok(attr)
    }

    fn null_stdio() -> io::Result<Actions> {
        let mut raw = MaybeUninit::uninit();
        // SAFETY: init writes the object through a valid pointer; it is read only after success.
        check(unsafe { libc::posix_spawn_file_actions_init(raw.as_mut_ptr()) })?;
        // SAFETY: init returned 0, so `raw` holds an initialised file-actions object.
        let mut actions = Actions(unsafe { raw.assume_init() });
        for (fd, flags) in [
            (0, libc::O_RDONLY),
            (1, libc::O_WRONLY),
            (2, libc::O_WRONLY),
        ] {
            // SAFETY: the object is initialised and the path is a NUL-terminated literal.
            check(unsafe {
                libc::posix_spawn_file_actions_addopen(
                    &mut actions.0,
                    fd,
                    c"/dev/null".as_ptr(),
                    flags,
                    0,
                )
            })?;
        }
        Ok(actions)
    }

    pub(super) fn run(argv: &[CString], env: &CStr) -> io::Result<ExitStatus> {
        let attr = attr()?;
        let actions = null_stdio()?;
        let args: Vec<*mut libc::c_char> = argv
            .iter()
            .map(|arg| arg.as_ptr().cast_mut())
            .chain(std::iter::once(ptr::null_mut()))
            .collect();
        let envp = [env.as_ptr().cast_mut(), ptr::null_mut()];
        let mut pid = 0;
        // SAFETY: `args` and `envp` are null-terminated arrays of NUL-terminated strings that outlive
        // the call, which does not write through them; `attr` and `actions` are initialised.
        check(unsafe {
            libc::posix_spawn(
                &mut pid,
                args[0],
                &actions.0,
                &attr.0,
                args.as_ptr(),
                envp.as_ptr(),
            )
        })?;
        wait(pid)
    }

    fn wait(pid: libc::pid_t) -> io::Result<ExitStatus> {
        let mut status = 0;
        loop {
            // SAFETY: `pid` is a child this call started and nothing else reaps; `status` is a live local.
            if unsafe { libc::waitpid(pid, &mut status, 0) } == pid {
                return Ok(ExitStatus::from_raw(status));
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn the_exit_status_comes_back() {
        let status = block_on(run_quiet("/bin/sh", &["-c", "exit 3"])).unwrap();
        assert_eq!(status.code(), Some(3));
        assert!(
            block_on(run_quiet("/bin/sh", &["-c", "exit 0"]))
                .unwrap()
                .success()
        );
    }

    #[test]
    fn the_child_gets_only_the_system_path() {
        assert!(
            std::env::var_os("CARGO_MANIFEST_DIR").is_some(),
            "cargo gives the test process a variable the child must not see"
        );
        let script =
            format!(r#"test "$PATH" = {SYSTEM_PATH} && test -z "${{CARGO_MANIFEST_DIR+set}}""#);
        assert!(
            block_on(run_quiet("/bin/sh", &["-c", &script]))
                .unwrap()
                .success()
        );
    }

    #[test]
    fn the_child_starts_with_sigpipe_at_its_default() {
        use std::os::unix::process::ExitStatusExt;

        let status = block_on(run_quiet("/bin/sh", &["-c", "kill -PIPE $$"])).unwrap();
        assert_eq!(status.signal(), Some(libc::SIGPIPE));
    }

    #[test]
    fn the_standard_streams_are_character_devices() {
        let script = "test -c /dev/fd/0 && test -c /dev/fd/1 && test -c /dev/fd/2";
        let status = block_on(run_quiet("/bin/sh", &["-c", script])).unwrap();
        assert!(status.success());
    }

    #[test]
    fn a_missing_program_is_not_found() {
        let err = block_on(run_quiet("/nonexistent/program", &[])).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_descriptor_without_cloexec_stays_out_of_the_child() {
        use std::os::fd::AsRawFd;
        use std::process::{Command, Stdio};

        let _spawn = concord_common::sync::lock(&crate::SPAWN_GUARD);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        // SAFETY: the descriptor stays open, owned by `listener`, for the whole test.
        let cleared = unsafe { libc::fcntl(listener.as_raw_fd(), libc::F_SETFD, 0) };
        assert_eq!(cleared, 0);
        let probe = format!("/dev/fd/{}", listener.as_raw_fd());

        let through_std = Command::new("/bin/test")
            .args(["-e", &probe])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(
            through_std.success(),
            "the probe sees a descriptor the child inherited"
        );

        let status = block_on(run_quiet("/bin/test", &["-e", &probe])).unwrap();
        assert_eq!(status.code(), Some(1));
    }
}
