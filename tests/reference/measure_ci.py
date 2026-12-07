"""Measure the bundled decapsulation cases on a Linux host with Valgrind."""
import math
import os
from pathlib import Path
import re
import subprocess
import sys


def main(directory):
    directory.mkdir(parents=True, exist_ok=True)
    binary = Path(__file__).resolve().parent / "bin/reference_check"
    env = dict(os.environ, LD_BIND_NOW="1")
    timing = subprocess.check_output([binary, "15000"], env=env, text=True)
    (directory / "timing.txt").write_text(timing)
    sample = re.search(r"^n/class=15000 .* Welch_t=(\S+)$", timing, re.MULTILINE)
    if not sample or not math.isfinite(float(sample[1])):
        raise ValueError("timing harness did not report a finite two-class measurement")
    print(timing, end="")
    # Use equal-length guest arguments to preserve the initial stack layout.
    for index, case in enumerate(("valid", "rejected")):
        profile = directory / f"callgrind-{case}.out"
        subprocess.run(["valgrind", "--tool=callgrind", "--cache-sim=yes",
                        "--collect-atstart=no", "--toggle-collect=reference_cache_sample",
                        "--error-exitcode=1", f"--callgrind-out-file={profile}",
                        binary, f"cache-{index}"], env=env, check=True)
        lines = profile.read_text().splitlines()
        events = next(line for line in lines if line.startswith("events:")).split()[1:]
        values = next(line for line in lines if line.startswith("totals:")).split()[1:]
        # Callgrind omits trailing zeros from the event vector.
        counters = dict(zip(events, map(int, values + ["0"] * (len(events) - len(values)))))
        if counters["Ir"] <= 0 or counters["Dr"] <= 0:
            raise ValueError(f"{case} decapsulation was not measured")
        print(case, {name: counters[name] for name in ("Ir", "Dr", "Dw", "D1mr", "DLmr")})


if __name__ == "__main__":
    main(Path(sys.argv[1]))
