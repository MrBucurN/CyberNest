import json
import sys
import tempfile
from pathlib import Path


def audit_requirements(path: str) -> None:
    # Isolated Python omits the script directory. Only add our trusted package root.
    if not getattr(sys, "frozen", False):
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from cybernest.integrations.static_dependencies import StaticDependencyResolver

    request = json.loads(Path(path).read_text(encoding="utf-8"))
    pins = StaticDependencyResolver().resolve(request["requirements"], request.get("constraints", []))
    with tempfile.TemporaryDirectory(prefix="cybernest-pinned-") as directory:
        requirements = Path(directory) / "requirements.txt"
        requirements.write_text("\n".join(pins) + "\n", encoding="utf-8")
        sys.argv = ["pip_audit", "--requirement", str(requirements), "--no-deps",
                    "--disable-pip", "--format", "json"]
        from pip_audit._cli import audit

        result = audit()
        if result:
            raise SystemExit(result)


def resolve_requirements(arguments: list[str]) -> None:
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--requirement", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--python-version", required=True)
    options = parser.parse_args(arguments)
    if not getattr(sys, "frozen", False):
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from cybernest.fixes.requirements import read_requirements
    from cybernest.integrations.static_dependencies import StaticDependencyResolver

    source = read_requirements(Path(options.requirement))
    if source.unsupported_reason:
        raise ValueError(source.unsupported_reason)
    pins = StaticDependencyResolver(options.python_version).resolve(
        [str(requirement) for _, requirement in source.requirements]
    )
    from packaging.requirements import Requirement
    selected = [Requirement(pin) for pin in pins]
    Path(options.report).write_text(json.dumps({"install": [
        {"metadata": {"name": req.name, "version": str(next(iter(req.specifier)).version)}}
        for req in selected
    ]}), encoding="utf-8")


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("A tool name is required.")

    arguments = sys.argv[1:]
    if len(arguments) >= 2 and arguments[0] == "-m" and arguments[1] == "pip":
        arguments = arguments[1:]
    tool, *arguments = arguments
    sys.argv = [tool, *arguments]

    if tool == "audit-requirements" and len(arguments) == 2 and arguments[0] == "--input":
        audit_requirements(arguments[1])
        return
    if tool == "resolve-requirements":
        resolve_requirements(arguments)
        return
    if tool == "bandit":
        from bandit.cli.main import main as run

        result = run()
    elif tool == "pip_audit":
        from pip_audit._cli import audit

        result = audit()
    elif tool == "pip":
        from pip._internal.cli.main import main as run

        result = run(arguments)
    else:
        raise SystemExit(f"Unsupported tool: {tool}")

    if result is not None:
        raise SystemExit(result)


if __name__ == "__main__":
    main()
