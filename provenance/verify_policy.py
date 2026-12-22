import json
import tempfile
from pathlib import Path

from governance.run_external_policy import run_external_policy


COMPARISON_FIELDS = (
    "artifact",
    "policy_name",
    "policy_version",
    "decision",
    "exit_code",
    "counts",
    "total_findings",
    "unique_vulnerability_ids",
    "findings",
    "report_sha256",
)


def verify_policy(authority, report_bytes, decision, image_id):
    with tempfile.TemporaryDirectory(
        prefix="sentinel-provenance-policy-"
    ) as directory:

        root = Path(directory)
        report = root / "trivy.json"
        output = root / "recomputed-policy.json"

        report.write_bytes(report_bytes)

        result = run_external_policy(
            authority,
            report,
            image_id,
            output,
        )

        recomputed = json.loads(output.read_text())

        if recomputed.get("error") is not None:
            raise ValueError("Policy recomputation failed")

        if result != recomputed.get("exit_code"):
            raise ValueError("Recomputed exit code mismatch")

        for field in COMPARISON_FIELDS:
            if field not in decision or field not in recomputed:
                raise ValueError(
                    f"Missing policy evidence field: {field}"
                )

            original = json.dumps(
                decision[field], sort_keys=True
            )

            expected = json.dumps(
                recomputed[field], sort_keys=True
            )

            if original != expected:
                raise ValueError(
                    f"Policy recomputation mismatch: {field}"
                )

    return True
