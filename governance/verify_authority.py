import argparse
import hashlib
import hmac
import json
import re
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

EXPECTED_REPOSITORY = (
    "https://github.com/tumentafranklin-rgb/"
    "sentinel-security-authority.git"
)

EXPECTED_COMPONENTS = {
    "policy/__init__.py",
    "policy/evaluate.py",
    "policy/validate.py",
    "policy/release_policy.json",
    "risk/__init__.py",
    "risk/authorize.py",
    "risk/exception.schema.json",
    "risk/match.py",
    "risk/signature.py",
    "risk/strict_json.py",
    "risk/trust_registry.py",
    "risk/validate.py",
    "trust/approvers.json",
    "trust/approvers.schema.json",
    "trust/public-keys/.gitkeep",
}


def reject_duplicates(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")

        result[key] = value

    return result


def read_json(path):
    return json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=reject_duplicates,
    )


def load_lock():
    lock = read_json(BASE_DIR / "authority-lock.json")

    required = {
        "schema_version",
        "authority_repository",
        "authority_commit",
        "policy_version",
        "trust_domain",
        "production_authorization_enabled",
    }

    if not isinstance(lock, dict) or set(lock) != required:
        raise ValueError("Invalid authority lock structure")

    if lock["schema_version"] != "1.0.0":
        raise ValueError("Unsupported lock schema")

    if lock["authority_repository"] != EXPECTED_REPOSITORY:
        raise ValueError("Unexpected authority repository")

    commit = lock["authority_commit"]

    if not isinstance(commit, str) or not re.fullmatch(
        r"[a-f0-9]{40}", commit
    ):
        raise ValueError("Invalid authority commit")

    if lock["policy_version"] != "1.0.0":
        raise ValueError("Unsupported policy version")

    if lock["trust_domain"] != "devsecops-portfolio-lab":
        raise ValueError("Unexpected trust domain")

    if lock["production_authorization_enabled"] is not False:
        raise ValueError("Production authorization is prohibited")

    return lock


def load_manifest():
    manifest = {}

    path = BASE_DIR / "authority-components.sha256"

    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([a-f0-9]{64})  (.+)", line)

        if not match:
            raise ValueError("Invalid manifest entry")

        digest, name = match.groups()

        if name not in EXPECTED_COMPONENTS:
            raise ValueError(f"Unexpected manifest component: {name}")

        if name in manifest:
            raise ValueError(f"Duplicate manifest component: {name}")

        manifest[name] = digest

    if set(manifest) != EXPECTED_COMPONENTS:
        raise ValueError("Incomplete authority manifest")

    return manifest


def git_command(root, *args):
    result = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )

    return result.stdout.strip()


def verify_authority(root):
    root = Path(root).resolve(strict=True)

    lock = load_lock()
    manifest = load_manifest()

    actual_commit = git_command(root, "rev-parse", "HEAD")

    if actual_commit != lock["authority_commit"]:
        raise ValueError("Authority commit mismatch")

    repository_root = Path(
        git_command(root, "rev-parse", "--show-toplevel")
    ).resolve()

    if repository_root != root:
        raise ValueError("Unexpected repository root")

    actual_files = set()

    for directory in ("policy", "risk", "trust"):
        base = root / directory

        if base.is_symlink() or not base.is_dir():
            raise ValueError(f"Invalid authority directory: {directory}")

        for path in base.rglob("*"):
            if path.is_symlink():
                raise ValueError(f"Symbolic link prohibited: {path}")

            if path.is_dir():
                continue

            if not path.is_file():
                raise ValueError(f"Invalid authority file: {path}")

            actual_files.add(path.relative_to(root).as_posix())

    if actual_files != EXPECTED_COMPONENTS:
        raise ValueError("Authority component inventory mismatch")

    for name, expected_digest in manifest.items():
        actual_digest = hashlib.sha256(
            (root / name).read_bytes()
        ).hexdigest()

        if not hmac.compare_digest(
            actual_digest, expected_digest
        ):
            raise ValueError(f"Component integrity failure: {name}")

    registry = read_json(root / "trust/approvers.json")

    if registry.get("trust_domain") != lock["trust_domain"]:
        raise ValueError("Trust domain mismatch")

    if registry.get("approvers") != []:
        raise ValueError("Lab trust registry must remain default-deny")

    return {
        "verification_status": "VERIFIED_LAB_AUTHORITY",
        "authority_commit": actual_commit,
        "verified_components": len(manifest),
        "policy_version": lock["policy_version"],
        "trust_domain": lock["trust_domain"],
        "production_authorization_enabled": False,
        "release_authorized": False,
    }


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("authority_directory", type=Path)

    args = parser.parse_args()

    try:
        result = verify_authority(args.authority_directory)

    except (
        OSError,
        ValueError,
        TypeError,
        AttributeError,
        subprocess.SubprocessError,
    ) as exc:
        print(
            json.dumps({
                "verification_status": "BLOCK",
                "release_authorized": False,
                "error": str(exc),
            }, indent=2)
        )

        return 1

    print(json.dumps(result, indent=2))

    return 0


if __name__ == "__main__":
    sys.exit(main())
