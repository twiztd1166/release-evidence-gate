from __future__ import annotations

import argparse
import json

from .gate import GateError, load_policy, stage
from .workflows import check_workflows


def main(argv=None):
    parser = argparse.ArgumentParser(description="Stage explicit-schema evidence or check direct GitHub artifact uploads.")
    parser.add_argument("--root", default=".")
    parser.add_argument("--policy", default="evidence-policy.json")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check-workflows")
    command = sub.add_parser("stage")
    command.add_argument("--profile", required=True)
    args = parser.parse_args(argv)
    try:
        policy = load_policy(args.root, args.policy)
        result = check_workflows(args.root, policy) if args.command == "check-workflows" else stage(args.root, policy, args.profile)
    except GateError as error:
        print(json.dumps({"status": "FAIL", "reason": str(error)}))
        return 1
    except (OSError, TypeError, OverflowError):
        # Do not echo raw OS paths, attacker-controlled values or secret content.
        print(json.dumps({"status": "FAIL", "reason": "filesystem or input precondition failed; no success receipt issued"}))
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
