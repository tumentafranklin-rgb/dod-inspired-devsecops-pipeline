import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from governance.verify_authority import load_lock
from provenance.validate_runtime import validate_runtime
from provenance.verify_policy import verify_policy

REPOSITORY = (
    "https://github.com/tumentafranklin-rgb/"
    "dod-inspired-devsecops-pipeline"
)

EVIDENCE_FILES = (
    "trivy.json",
    "policy-decision.json",
    "runtime-security.txt",
)


def sha256(content):
    return hashlib.sha256(content).hexdigest()


def generate(evidence_dir, source_commit, run_id, authority_dir):
    evidence_dir = Path(evidence_dir)

    if not re.fullmatch(r"[a-f0-9]{40}", source_commit):
        raise ValueError("Invalid source commit")

    if not re.fullmatch(r"[0-9]+", str(run_id)):
        raise ValueError("Invalid workflow run ID")

    evidence = {
        name: (evidence_dir / name).read_bytes()
        for name in EVIDENCE_FILES
    }

    validate_runtime(evidence["runtime-security.txt"])

    report = json.loads(evidence["trivy.json"])
    decision = json.loads(evidence["policy-decision.json"])

    report_hash = sha256(evidence["trivy.json"])

    if decision.get("report_sha256") != report_hash:
        raise ValueError("Report integrity mismatch")

    artifact = decision["artifact"]
    image_id = report["Metadata"]["ImageID"]

    if not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id):
        raise ValueError("Invalid image identity")

    if artifact.get("image_id") != image_id:
        raise ValueError("Artifact identity mismatch")

    if artifact.get("image_identity_verified") is not True:
        raise ValueError("Image identity not verified")

    if decision.get("error") is not None:
        raise ValueError("Policy execution error")

    expected_codes = {
        "PASS": 0,
        "BLOCK": 1,
        "REVIEW": 2,
    }

    status = decision["decision"]

    if status not in expected_codes:
        raise ValueError("Unknown policy decision")

    if decision.get("exit_code") != expected_codes[status]:
        raise ValueError("Policy exit code mismatch")

    authority = load_lock()

    if decision.get("policy_version") != authority["policy_version"]:
        raise ValueError("Policy version mismatch")

    verify_policy(
        authority_dir,
        evidence["trivy.json"],
        decision,
        image_id,
    )

    return {
        "schema_version": "1.0.0",
        "provenance_type": "sentinel-lab-evidence-manifest",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": {
            "repository": REPOSITORY,
            "commit": source_commit,
            "workflow_run_id": str(run_id),
        },
        "artifact": {
            "image_id": image_id,
            "identity_type": "docker-image-config-id",
        },
        "authority": {
            "repository": authority["authority_repository"],
            "commit": authority["authority_commit"],
            "policy_version": authority["policy_version"],
        },
        "evidence": {
            name: {
                "sha256": sha256(content),
                "size_bytes": len(content),
            }
            for name, content in evidence.items()
        },
        "policy": {
            "decision": status,
            "exit_code": decision["exit_code"],
            "counts": decision["counts"],
        },
        "security": {
            "provenance_authenticated": False,
            "production_authorization_enabled": False,
            "release_authorized": False,
        },
    }


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--evidence-dir", required=True, type=Path)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--authority", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)

    args = parser.parse_args()

    try:
        output = args.output.resolve()

        if output in {
            (args.evidence_dir / name).resolve()
            for name in EVIDENCE_FILES
        }:
            raise ValueError("Output overlaps security evidence")

        output.unlink(missing_ok=True)

        manifest = generate(
            args.evidence_dir,
            args.source_commit,
            args.run_id,
            args.authority,
        )

        output.parent.mkdir(parents=True, exist_ok=True)

        output.write_text(
            json.dumps(manifest, indent=2) + "\n"
        )

        print("PASS: Provenance manifest generated")
        print("Policy decision:", manifest["policy"]["decision"])
        print("Release authorized: False")

        return 0

    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        print(f"BLOCK: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
