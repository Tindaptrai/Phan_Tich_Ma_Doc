"""Prepare an immutable course candidate release or explicitly evaluate its holdout."""

import argparse
import json
from pathlib import Path

from agent_rf.candidate_evaluation import evaluate_release, prepare_release


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    prepare = commands.add_parser('prepare', help='Metadata-only readiness; opens no PE sources')
    for name in ('model', 'split', 'config', 'review', 'output'):
        prepare.add_argument('--' + name, type=Path, required=True)
    prepare.add_argument('--model-sha256', required=True)
    prepare.add_argument('--metadata-sha256', required=True)
    evaluate = commands.add_parser('evaluate', help='One recorded RF-only test attempt after freeze')
    evaluate.add_argument('--record', type=Path, required=True)
    evaluate.add_argument('--record-sha256', required=True)
    evaluate.add_argument('--data-root', type=Path, required=True)
    evaluate.add_argument('--include-test', action='store_true', help='Explicitly open the reserved test sources')
    args = parser.parse_args(argv)
    try:
        if args.command == 'prepare':
            result = prepare_release(args.model, args.split, args.config, args.review, args.output,
                expected_artifact_sha256=args.model_sha256, expected_metadata_sha256=args.metadata_sha256)
        else:
            result = evaluate_release(args.record, args.data_root,
                expected_record_sha256=args.record_sha256, include_test=args.include_test)
    except (ValueError, OSError, RuntimeError) as error:
        parser.exit(1, 'Candidate release needs review: ' + str(error) + '\n')
    print(json.dumps(result, indent=2, allow_nan=False))
    if args.command == 'evaluate':
        counts = result.get('counts', {})
        if counts.get('errors', 0) or counts.get('scored') != counts.get('selected'):
            return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
