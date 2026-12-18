from __future__ import annotations

import os
import subprocess
import sys
import sysconfig


def main() -> int:
    """Run `cargo test -p kest-py` with resolved libpython paths for Linux/macOS."""
    env = os.environ.copy()
    env["PYO3_PYTHON"] = sys.executable
    env["PATH"] = os.pathsep.join(
        [os.path.dirname(sys.executable), sys.base_prefix, env.get("PATH", "")]
    )

    candidate_libdirs = [
        os.path.join(sys.base_prefix, "lib"),
        str(sysconfig.get_config_var("LIBDIR") or ""),
    ]
    libdirs = list(dict.fromkeys(d for d in candidate_libdirs if d and os.path.isdir(d)))

    if os.name != "nt" and libdirs:
        rust_flags = [env.get("RUSTFLAGS", "").strip()]
        for d in libdirs:
            rust_flags.append(f"-L native={d}")
            if sys.platform.startswith("linux"):
                rust_flags.append(f"-C link-arg=-Wl,-rpath,{d}")
        env["RUSTFLAGS"] = " ".join(part for part in rust_flags if part)

        lib_env = "DYLD_LIBRARY_PATH" if sys.platform == "darwin" else "LD_LIBRARY_PATH"
        existing = env.get(lib_env, "")
        env[lib_env] = os.pathsep.join([*libdirs, *([existing] if existing else [])])

    proc = subprocess.run(
        ["proto", "run", "cargo", "--", "test", "--locked", "-p", "kest-py"],
        env=env,
        check=False,
    )
    return int(proc.returncode)


if __name__ == "__main__":
    raise SystemExit(main())
