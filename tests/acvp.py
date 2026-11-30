"""Run the NIST sample projections against the test binary for one parameter set."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess

# usnistgov/ACVP-Server, gen-val/json-files, commit 975de31eb83d87039ec88934fdc47d8c312b892d.
FILES = {
    "keyGen": "d7a62a2c3476957f56dd8d24f9004ea6776ccfe995ffe71a65bb9506dc9c7b1b",
    "encapDecap": "a556952ce869bb89c3a3196a701dad89647c193a34c86eafb61a9d710d5b810f",
}
FIELDS = {
    "keyGen": ("d", "z", "ek", "dk"),
    "encapsulation": ("ek", "m", "c", "k"),
    "decapsulation": ("dk", "c", "k"),
    "encapsulationKeyCheck": ("ek", "testPassed"),
    "decapsulationKeyCheck": ("dk", "testPassed"),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("parameter_set", choices=["512", "768", "1024"])
    parser.add_argument("directory", type=Path, help="contains keyGen.json and encapDecap.json")
    parser.add_argument("--binary", type=Path, default=Path(__file__).parent / "bin/test_acvp")
    args = parser.parse_args()
    records = []
    for name, digest in FILES.items():
        data = (args.directory / f"{name}.json").read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            parser.error(f"unexpected SHA-256 for {name}.json")
        for group in json.loads(data)["testGroups"]:
            if group["parameterSet"] != f"ML-KEM-{args.parameter_set}":
                continue
            op = group.get("function", name)
            for case in group["tests"]:
                fields = [str(case[key]) for key in FIELDS[op]]
                if op == "keyGen":
                    fields[:2] = [fields[0] + fields[1]]
                records.extend([op, str(case["tcId"]), *fields])
    if not records:
        parser.error("no vectors found for selected parameter set")
    subprocess.run([args.binary.resolve()], input="\n".join(records) + "\n", text=True, check=True)


if __name__ == "__main__":
    main()
