"""Reconcile saved E2 records using only metadata/JSON; no prediction or sample IO."""

import csv
import hashlib
import json
import math
import sys
from collections import Counter
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    value = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1048576), b''):
            value.update(block)
    return value.hexdigest()


def read_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


def metrics(rows):
    pairs = Counter((row['label'], row['binary_prediction']) for row in rows)
    tn, fp, fn, tp = (pairs[pair] for pair in [(0, 0), (0, 1), (1, 0), (1, 1)])
    definitions = {'precision': (tp, tp + fp, 'No predicted positives'),
        'recall': (tp, tp + fn, 'No scored positive labels'),
        'f1': (2 * tp, 2 * tp + fp + fn, 'No scored or predicted positives'),
        'fpr': (fp, fp + tn, 'No scored negative labels'),
        'accuracy': (tp + tn, len(rows), 'No scored rows')}
    return {'tp': tp, 'fp': fp, 'tn': tn, 'fn': fn, 'support_positive': tp + fn, 'support_negative': tn + fp,
        **{name: n / d if d else None for name, (n, d, _) in definitions.items()},
        'na_reasons': {name: reason for name, (_, d, reason) in definitions.items() if not d}}


def coverage(rows):
    labels = Counter(row['label'] for row in rows)
    return {'overall': 1.0, 'positive': 1.0 if labels[1] else None, 'negative': 1.0 if labels[0] else None,
        'selected_by_label': {str(k): labels[k] for k in (0, 1)},
        'scored_by_label': {str(k): labels[k] for k in (0, 1)}}


def audit(record_path, record_sha256, evaluation_sha256):
    record_path = Path(record_path)
    require(digest(record_path) == record_sha256, 'Frozen record SHA differs')
    lock = read_json(record_path)
    require(lock['schema'] == 'agentrf_candidate_release_v1' and lock['status'] == 'frozen_for_course_e2', 'Wrong release')
    report_path = record_path.parent / 'test-evaluation/evaluation.json'
    require(digest(report_path) == evaluation_sha256, 'Evaluation SHA differs')
    report = read_json(report_path)
    require(report['record_sha256'] == record_sha256 and Path(report['record']) == record_path, 'Report release binding differs')
    require(report['status'] == 'completed' and report['counts'] == {'selected': 95, 'scored': 95, 'errors': 0}
            and report['errors'] == [], 'Expected the reported complete 95-row run')
    require(report['candidate'] == lock['candidate'] and report['protocol'] == lock['protocol'], 'Candidate/protocol differs')
    require(report['label_review'] == lock['label_review'], 'Peer-review disclosure differs')
    for role, item in lock['files'].items():
        require(digest(item['path']) == item['sha256'], 'Frozen file changed: ' + role)
    metadata = read_json(lock['files']['metadata']['path'])
    require(metadata['model_id'] == report['model_id'] == lock['candidate']['model_id']
            and metadata['schema_version'] == report['schema_version']
            and metadata['threshold'] == lock['candidate']['threshold'] == 0.5, 'Model/schema/threshold differs')
    with Path(lock['files']['split']['path']).open(encoding='utf-8-sig', newline='') as stream:
        rows = list(csv.DictReader(stream))
    require(len(rows) == len({row['sample_id'] for row in rows}) == len({row['sha256'] for row in rows}) == 140,
            'Split count, duplicate ID or duplicate SHA differs')
    dev = {row['sample_id']: row for row in rows if row['split_role'] == 'dev'}
    test = {row['sample_id']: row for row in rows if row['split_role'] == 'test'}
    require(len(dev) == 45 and len(test) == 95 and all(row['label_status'] == 'approved' for row in rows), 'Split roles/approval differ')
    require(Counter(row['label'] for row in test.values()) == {'0': 80, '1': 15}, 'Test label counts differ')
    require(set(metadata['train_sample_ids']) == set(dev) and len(metadata['train_sample_ids']) == 45, 'Training IDs differ')
    for sid, sha, label, origin, generation in zip(metadata['train_sample_ids'], metadata['train_sha256'],
            metadata['train_labels'], metadata['train_origin_ids'], metadata['train_generations']):
        row = dev[sid]
        require((row['sha256'], int(row['label']), row['origin_id'], row['generation']) == (sha, label, origin, generation),
                'Training provenance differs')
    require(not set(test).intersection(metadata['train_sample_ids'])
            and not {row['sha256'] for row in test.values()}.intersection(metadata['train_sha256']), 'Train/test overlap')
    predictions = report['predictions']
    by_id = {row['sample_id']: row for row in predictions}
    require(len(predictions) == len(by_id) == 95 and set(by_id) == set(test), 'Prediction cohort differs')
    for sid, prediction in by_id.items():
        expected = test[sid]
        require(all(prediction[key] == expected[key] for key in ('sha256', 'source', 'domain'))
                and type(prediction['label']) is int and prediction['label'] == int(expected['label']), 'Prediction identity/label differs')
        score, decision = prediction['rf_score'], prediction['binary_prediction']
        require(type(score) in (int, float) and math.isfinite(score) and 0 <= score <= 1
                and type(decision) is int and decision == int(score >= 0.5), 'Score/threshold decision differs')
    observations_path = report_path.parent / 'observations.jsonl'
    observations = [json.loads(line) for line in observations_path.read_text(encoding='utf-8').splitlines() if line]
    require(len(observations) == 95 and len({row['sample_id'] for row in observations}) == 95
            and {row['sample_id'] for row in observations} == set(test), 'Observation cohort differs')
    for observed in observations:
        prediction = by_id[observed['sample_id']]
        require(observed['status'] == 'scored' and all(observed[key] == prediction[key]
                for key in ('sha256', 'label', 'source', 'domain')), 'Observation identity/status differs')
        measured, rf = observed['measurement'], observed['prediction']
        require(measured['status'] == 'ok' and measured['sha256'] == prediction['sha256']
                and measured['schema_version'] == metadata['base_schema_version']
                and set(measured['features']) == set(metadata['base_feature_names']), 'PE measurement metadata differs')
        require(rf['model_id'] == metadata['model_id'] and rf['schema_version'] == metadata['schema_version']
                and rf['feature_count'] == len(metadata['feature_names'])
                and rf['import_feature_count'] == len(metadata['import_vocabulary'])
                and rf['rf_score'] == prediction['rf_score'] and rf['binary_prediction'] == prediction['binary_prediction'],
                'Observation RF prediction differs')
    recomputed = metrics(predictions)
    require(report['metrics'] == recomputed and report['coverage'] == coverage(predictions), 'Metrics/coverage differ')
    require(report['always_negative_reference_accuracy'] == 80 / 95, 'Constant reference differs')
    for field, key in [('by_source', 'source'), ('by_domain', 'domain')]:
        groups = {row[key] for row in predictions}
        require(set(report[field]) == groups, 'Breakdown groups differ')
        for group in groups:
            subset = [row for row in predictions if row[key] == group]
            require(report[field][group] == {'counts': {'selected': len(subset), 'scored': len(subset), 'errors': 0},
                    'coverage': coverage(subset), 'metrics': metrics(subset)}, 'Breakdown values differ')
    return {'status': 'saved_e2_consistency_passed', 'model_id': metadata['model_id'], 'test_rows_verified': 95,
        'train_test_id_hash_overlap': 0, 'observations_verified': 95, 'recomputed_metrics': recomputed,
        'record_sha256': record_sha256, 'evaluation_sha256': evaluation_sha256,
        'observations_sha256': digest(observations_path), 'sample_sources_opened': 0,
        'model_deserializations': 0, 'prediction_replays': 0, 'label_review': report['label_review'],
        'meaning': 'Saved arithmetic/provenance consistency only; not independent labels, prediction replay or generalization evidence.'}


if __name__ == '__main__':
    print(json.dumps(audit(*sys.argv[1:]), indent=2, allow_nan=False))
