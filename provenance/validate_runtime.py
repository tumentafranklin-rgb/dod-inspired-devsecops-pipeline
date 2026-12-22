EXPECTED_ASSERTIONS = (
    "Verifying runtime security: devsecops-smoke",
    "PASS: Docker security configuration",
    "PASS: Kernel security restrictions",
    "PASS: Read-only root filesystem",
    "PASS: Temporary filesystem restrictions",
    "PASS: Temporary storage functionality",
    "PASS: All runtime security assertions",
)


def validate_runtime(content):
    if not isinstance(content, bytes):
        raise ValueError("Invalid runtime evidence type")

    if not content or len(content) > 65536:
        raise ValueError("Invalid runtime evidence size")

    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Invalid runtime evidence encoding") from exc

    lines = tuple(text.splitlines())

    if lines != EXPECTED_ASSERTIONS:
        raise ValueError(
            "Runtime security evidence validation failed"
        )

    return True
