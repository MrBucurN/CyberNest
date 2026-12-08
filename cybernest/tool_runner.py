import sys


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("A tool name is required.")

    tool, *arguments = sys.argv[1:]
    sys.argv = [tool, *arguments]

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
