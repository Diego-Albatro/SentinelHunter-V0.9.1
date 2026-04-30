from pathlib import Path
import json
import sys


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.business_logic.finding_builder import (  # noqa: E402
    build_business_logic_finding,
    build_business_logic_review_record,
)
from core.business_logic.manifest import validate_business_logic_manifest  # noqa: E402
from core.business_logic.validator import validate_business_logic_evidence  # noqa: E402


def _parse_args(argv):
    args = {"manifest": None, "evidence": None, "pretty": False}
    tokens = list(argv or [])
    index = 0

    while index < len(tokens):
        token = tokens[index]
        if token == "--pretty":
            args["pretty"] = True
            index += 1
            continue
        if token in ("--manifest", "--evidence"):
            if index + 1 >= len(tokens):
                return None, f"missing_value_for_{token.lstrip('-')}"
            args[token.lstrip("-")] = tokens[index + 1]
            index += 2
            continue
        return None, f"unknown_argument_{token}"

    if not args["manifest"]:
        return None, "missing_manifest"
    if not args["evidence"]:
        return None, "missing_evidence"

    return args, None


def _read_json_file(path_value):
    try:
        path = Path(path_value)
        return json.loads(path.read_text(encoding="utf-8")), None
    except Exception as exc:
        return None, str(exc)


def _write_json(payload, stdout, pretty=False):
    indent = 2 if pretty else None
    text = json.dumps(payload, indent=indent, sort_keys=True)
    stdout.write(text)
    stdout.write("\n")


def _input_error(message, pretty=False, stdout=None):
    output = stdout or sys.stdout
    _write_json({"status": "input_error", "error": message}, output, pretty=pretty)
    return 2


def main(argv=None, stdout=None):
    output = stdout or sys.stdout
    args, arg_error = _parse_args(sys.argv[1:] if argv is None else argv)
    pretty = bool(args.get("pretty")) if args else "--pretty" in list(argv or [])

    if arg_error:
        return _input_error(arg_error, pretty=pretty, stdout=output)

    manifest, manifest_error = _read_json_file(args["manifest"])
    if manifest_error:
        return _input_error(f"manifest_json_error: {manifest_error}", pretty=args["pretty"], stdout=output)

    evidence, evidence_error = _read_json_file(args["evidence"])
    if evidence_error:
        return _input_error(f"evidence_json_error: {evidence_error}", pretty=args["pretty"], stdout=output)

    manifest_validation = validate_business_logic_manifest(manifest)
    if not manifest_validation.get("ok"):
        _write_json(
            {
                "status": "manifest_invalid",
                "errors": manifest_validation.get("errors", []),
                "warnings": manifest_validation.get("warnings", []),
            },
            output,
            pretty=args["pretty"],
        )
        return 2

    validation_result = validate_business_logic_evidence(manifest, evidence)
    if validation_result.get("client_ready") is True:
        finding = build_business_logic_finding(manifest, validation_result)
        _write_json(
            {
                "status": "confirmed",
                "validation_result": validation_result,
                "finding": finding,
            },
            output,
            pretty=args["pretty"],
        )
        return 0

    review_record = build_business_logic_review_record(manifest, validation_result)
    status = "internal_review" if review_record else "not_confirmed"
    _write_json(
        {
            "status": status,
            "validation_result": validation_result,
            "review_record": review_record,
        },
        output,
        pretty=args["pretty"],
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
