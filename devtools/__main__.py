import argparse

import uvicorn

from redaxa_recognizer import Recognizer, Settings

from .app import create_inspector


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the Redaxa Recognizer local inspector")
    parser.add_argument("--port", type=int, default=8001)
    parser.add_argument(
        "--rules-only",
        action="store_true",
        help="Use the built-in rules without a model or config file",
    )
    args = parser.parse_args()
    engine = Recognizer(Settings(model=None)) if args.rules_only else None
    uvicorn.run(create_inspector(engine), host="127.0.0.1", port=args.port, access_log=False)


if __name__ == "__main__":
    main()
