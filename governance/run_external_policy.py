import argparse
import hashlib
import hmac
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from governance.verify_authority import (
    verify_authority,
    load_manifest,
)

BOOTSTRAP = """
import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve(strict=True)
sys.path.insert(0, str(root))

import policy.evaluate as engine

expected = root / "policy/evaluate.py"

if Path(engine.__file__).resolve() != expected:
    raise SystemExit("BLOCK: Unexpected policy engine")

sys.argv = ["policy.evaluate", *sys.argv[2:]]

raise SystemExit(engine.main())
"""


def run_external_policy(authority, report, image_id, output):
    output = Path(output).resolve()
    report = Path(report).resolve()

    if report == output:
        raise ValueError("Report and output must be different")

    output.parent.mkdir(parents=True, exist_ok=True)
    output.unlink(missing_ok=True)

    authority = Path(authority).resolve(strict=True)
    report = report.resolve(strict=True)

    verification = verify_authority(authority)
    manifest = load_manifest()

    with tempfile.TemporaryDirectory(
        prefix="sentinel-execution-"
    ) as directory:

        snapshot = Path(directory)

        for name, expected_digest in manifest.items():
            content = (authority / name).read_bytes()

            actual_digest = hashlib.sha256(content).hexdigest()

            if not hmac.compare_digest(
                actual_digest, expected_digest
            ):
                raise ValueError(
                    f"Snapshot integrity failure: {name}"
                )

            destination = snapshot / name
            destination.parent.mkdir(
                parents=True, exist_ok=True
            )

            destination.write_bytes(content)
            destination.chmod(0o400)

        print(
            "Verified authority:",
            verification["authority_commit"],
            flush=True,
        )

        print(
            "Verified snapshot components:",
            len(manifest),
            flush=True,
        )

        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                "-S",
                "-c",
                BOOTSTRAP,
                str(snapshot),
                str(report),
                "--expected-image-id",
                image_id,
                "--output",
                str(output),
            ],
            cwd=snapshot,
            timeout=120,
        )

        if result.returncode not in (0, 1, 2):
            raise ValueError(
                f"Unexpected policy exit code: {result.returncode}"
            )

        if not output.is_file():
            raise ValueError("Policy decision evidence missing")

        decision = json.loads(output.read_text())

        expected_decision = {
            0: "PASS",
            1: "BLOCK",
            2: "REVIEW",
        }[result.returncode]

        if decision.get("decision") != expected_decision:
            raise ValueError("Policy decision mismatch")

        if decision.get("exit_code") != result.returncode:
            raise ValueError("Policy exit code mismatch")

        return result.returncode


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--authority", required=True, type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--expected-image-id", required=True)
    parser.add_argument("--output", required=True, type=Path)

    args = parser.parse_args()

    output = args.output.resolve()

    try:
        if args.report.resolve() == output:
            raise ValueError("Report and output must be different")

        output.parent.mkdir(parents=True, exist_ok=True)
        output.unlink(missing_ok=True)

        return run_external_policy(
            args.authority,
            args.report,
            args.expected_image_id,
            output,
        )

    except (
        OSError,
        ValueError,
        TypeError,
        AttributeError,
        subprocess.SubprocessError,
    ) as exc:

        failure = {
            "decision": "BLOCK",
            "exit_code": 1,
            "release_authorized": False,
            "error": str(exc),
        }

        print(json.dumps(failure, indent=2), file=sys.stderr)

        if args.report.resolve() != output:
            try:
                output.write_text(
                    json.dumps(failure, indent=2) + "\n"
                )
            except OSError:
                pass

        return 1


if __name__ == "__main__":
    sys.exit(main())
