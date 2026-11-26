"""Freeze selected local review inputs. Never creates or reuses an approval."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from urllib.parse import urlsplit

import publication_review as gate


def _blocked(path):
    return any(re.match(r'^(?:\.env(?:$|\.)|\.?browser-session(?:$|[._-])|\.?browser-runtime(?:$|[._-]))',
                        part, re.I) for part in path.parts)


def report_input_consistency(report):
    """Review explicit trigger-step contradictions; never authenticates evidence."""
    steps = report.get('steps', [])
    parsed, issues, unknown = {}, [], 0
    for index, step in enumerate(steps, 1):
        if type(step) is not dict:
            continue
        poc = step.get('poc')
        request = re.match(r'^\s*([A-Z]+)\s+\S+\s+HTTP/\d(?:\.\d)?\s*$', poc.splitlines()[0]) if isinstance(poc, str) and poc.splitlines() else None
        host = re.search(r'^Host:\s*([^\s]+)\s*$', poc, re.M | re.I) if isinstance(poc, str) else None
        if request and host:
            parsed[index] = (request.group(1), host.group(1).lower())
        elif step.get('kind') == 'http':
            unknown += 1
    points = report.get('vulnerability_points') or []
    if type(points) is not list:
        points = []
        issues.append({'code': 'vulnerability_points_not_structured', 'field': 'vulnerability_points'})
    for index, point in enumerate(points):
        if type(point) is not dict or type(point.get('trigger_step')) is not int or point['trigger_step'] not in parsed:
            continue
        method, host = parsed[point['trigger_step']]
        declared = point.get('url') or point.get('host')
        declared_host = None
        if isinstance(declared, str) and declared:
            try:
                declared_host = urlsplit(declared if '://' in declared else '//' + declared).netloc.lower()
            except ValueError:
                pass
        if declared_host and declared_host != host:
            issues.append({'code': 'trigger_host_disagrees_with_http_step', 'field': f'vulnerability_points[{index}]', 'step': point['trigger_step']})
        if point.get('method') and point['method'] != method:
            issues.append({'code': 'trigger_method_disagrees_with_http_step', 'field': f'vulnerability_points[{index}]', 'step': point['trigger_step']})
    return {'status': 'needs_review' if issues else 'no_declared_conflict', 'issues': issues,
            'http_steps_parsed': len(parsed), 'http_steps_unparsed': unknown,
            'evidence_authenticity': 'not_assessed', 'screenshot_content': 'independent_review_required'}


def create_snapshot(*, task_root, report_path, ledger_path, manifest_path, output):
    """Copy current bytes, local reference closure and images into a new task root.

    The manifest may be an earlier review, but only its evidence path declarations
    are used. Decisions, reviewer identity and check results are never copied.
    """
    reader = gate._Reader(task_root)
    root = reader.root

    def read(value, limit=gate.MAX_FILE):
        path = gate._path(root, value)
        if _blocked(path.relative_to(root)):
            gate._fail('snapshot_sensitive_path')
        return reader.read(path, limit=limit)

    report_file, report_raw = read(report_path, gate.MAX_JSON)
    ledger_file, ledger_raw = read(ledger_path)
    manifest_file, manifest_raw = read(manifest_path, gate.MAX_JSON)
    report = gate._object(gate._json(report_raw), 'invalid_report')
    ledger = gate._object(gate._json(ledger_raw), 'invalid_ledger')
    manifest = gate._object(gate._json(manifest_raw), 'invalid_manifest')
    if len({report_file, ledger_file, manifest_file}) != 3:
        gate._fail('snapshot_inputs_overlap')
    if not report.get('task_id') or report['task_id'] != ledger.get('task_id'):
        gate._fail('ledger_task_mismatch')
    catalog = gate._catalog(ledger)
    matches = [entry for entry in ledger.get('findings', [])
               if type(entry) is dict and entry.get('finding_id') == report.get('finding_id')]
    if len(matches) != 1:
        gate._fail('snapshot_finding_missing_or_ambiguous')
    selected = {report_file, ledger_file}

    def include(value):
        path, _ = read(value)
        if path == manifest_file:
            gate._fail('snapshot_review_is_not_evidence')
        selected.add(path)
        return path

    visits = [0]

    def reference(value, seen=()):
        visits[0] += 1
        if visits[0] > 4096 or len(seen) > 32:
            gate._fail('reference_budget')
        if type(value) is dict:
            for key in ('source_id', 'evidence_id', 'case_id'):
                if value.get(key):
                    value = value[key]
                    break
            else:
                value = value.get('ref') or value.get('file') or value.get('path')
        value = gate._text(value, 'invalid_ledger_reference', 4096)
        name = re.sub(r'^(source|case|evidence):', '', value)
        if name in catalog:
            if name in seen:
                gate._fail('cyclic_ledger_reference')
            collection, item = catalog[name]
            values = item.get('evidence_refs', []) if collection == 'cases' else [item.get('ref') or item.get('file') or item.get('path')]
            for child in gate._array(values, 'invalid_ledger_reference', limit=256):
                reference(child, seen + (name,))
        elif re.match(r'^(source|case|evidence|https?):', value, re.I):
            gate._fail('nonlocal_ledger_reference')
        else:
            include(value.split('#', 1)[0])

    for case_id in gate._array(matches[0].get('case_refs'), 'finding_without_cases'):
        collection, case = catalog.get(case_id, (None, None))
        if collection != 'cases':
            gate._fail('snapshot_case_missing')
        for key in ('baseline_ref', 'equivalent_ref', 'variant_ref'):
            if case.get(key) is not None:
                reference(case[key])
        for value in case.get('evidence_refs', []):
            reference(value)
        triage = gate._object(case.get('triage') or {}, 'invalid_triage')
        for section in gate.TRIAGE_SECTIONS:
            for value in gate._object(triage.get(section) or {}, 'invalid_triage_section').get('evidence_refs', []):
                reference(value)
        for value in triage.get('evidence_refs', []):
            reference(value)
        validation = case.get('ssrf_validation')
        if type(validation) is dict and validation.get('policy_ref'):
            reference(validation['policy_ref'])
    for value in matches[0].get('evidence_refs', []):
        reference(value)
    validation = matches[0].get('ssrf_validation')
    if type(validation) is dict and validation.get('policy_ref'):
        reference(validation['policy_ref'])
    evidence = gate._array(manifest.get('evidence', []), 'snapshot_manifest_evidence_missing')
    for entry in evidence:
        include(gate._object(entry, 'invalid_evidence').get('path'))
    for step in gate._array(report.get('steps'), 'invalid_steps'):
        shot = gate._object(step, 'invalid_step').get('shot')
        if shot:
            include(shot if os.path.isabs(shot) else report_file.parent / shot)

    destination = Path(os.path.abspath(root / os.fspath(output)))
    try:
        relative_destination = destination.relative_to(root)
    except ValueError:
        gate._fail('path_outside_task')
    if not relative_destination.parts or _blocked(relative_destination):
        gate._fail('snapshot_output_invalid')
    raw_parts = Path(output).parts
    if any(part in ('.', '..') or ':' in part for part in (raw_parts[1:] if Path(output).anchor else raw_parts)):
        gate._fail('unsafe_path')
    if destination.exists():
        gate._fail('snapshot_output_exists')
    # Read all inputs before creating an output. Re-read against a separate
    # bounded reader so a concurrent append cannot silently change the bundle.
    verifier = gate._Reader(root)
    for path in selected:
        _, again = verifier.read(path)
        if again != reader.files[os.path.normcase(str(path))][2]:
            gate._fail('snapshot_input_changed')
    relative = {path: path.relative_to(root) for path in selected}
    copied = {os.path.normcase(str(path)): destination / local for path, local in relative.items()}

    def relocate_reference(value):
        if type(value) is list:
            return [relocate_reference(item) for item in value]
        if type(value) is dict:
            return {key: relocate_reference(item) if key in {'ref', 'file', 'path'} else copy.deepcopy(item)
                    for key, item in value.items()}
        if isinstance(value, str):
            base, separator, fragment = value.partition('#')
            if os.path.isabs(base):
                candidate = Path(os.path.abspath(base))
                try:
                    local = candidate.relative_to(root)
                except ValueError:
                    return value
                return local.as_posix() + (separator + fragment if separator else '')
        return value

    report_frozen, ledger_frozen = copy.deepcopy(report), copy.deepcopy(ledger)
    # Relocate citation fields only. A business payload may itself contain a
    # path/file key; rewriting it would alter the claimed request or result.
    for collection in ('sources', 'evidence'):
        for item in ledger_frozen.get(collection, []):
            for key in ('ref', 'file', 'path'):
                if key in item:
                    item[key] = relocate_reference(item[key])
    for item in ledger_frozen.get('cases', []):
        for key in ('baseline_ref', 'equivalent_ref', 'variant_ref', 'evidence_refs', 'recovery_refs'):
            if key in item:
                item[key] = relocate_reference(item[key])
        triage = item.get('triage')
        if type(triage) is dict:
            for section in [triage, *(triage.get(name) for name in gate.TRIAGE_SECTIONS)]:
                if type(section) is dict and 'evidence_refs' in section:
                    section['evidence_refs'] = relocate_reference(section['evidence_refs'])
        context = item.get('request_context')
        if type(context) is dict and 'identity_ref' in context:
            context['identity_ref'] = relocate_reference(context['identity_ref'])
        validation = item.get('ssrf_validation')
        if type(validation) is dict and 'policy_ref' in validation:
            validation['policy_ref'] = relocate_reference(validation['policy_ref'])
    for item in ledger_frozen.get('findings', []):
        if 'evidence_refs' in item:
            item['evidence_refs'] = relocate_reference(item['evidence_refs'])
        validation = item.get('ssrf_validation')
        if type(validation) is dict and 'policy_ref' in validation:
            validation['policy_ref'] = relocate_reference(validation['policy_ref'])
    for step in report_frozen.get('steps', []):
        shot = step.get('shot')
        if isinstance(shot, str) and os.path.isabs(shot):
            replacement = copied.get(os.path.normcase(os.path.abspath(shot)))
            if replacement is not None:
                step['shot'] = str(replacement)
    replacements = {report_file: (json.dumps(report_frozen, ensure_ascii=False, indent=2) + '\n').encode(),
                    ledger_file: (json.dumps(ledger_frozen, ensure_ascii=False, indent=2) + '\n').encode()}
    if len(replacements[report_file]) > gate.MAX_JSON or len(replacements[ledger_file]) > gate.MAX_FILE:
        gate._fail('snapshot_output_size_limit')
    if sum(len(replacements.get(source, reader.files[os.path.normcase(str(source))][2])) for source in selected) > gate.MAX_TOTAL:
        gate._fail('snapshot_output_size_limit')
    if any(local == Path('snapshot-inputs.json') for local in relative.values()):
        gate._fail('snapshot_reserved_filename')
    current = root
    for part in relative_destination.parts[:-1]:
        current = current / part
        if not current.exists():
            current.mkdir(mode=0o700)
        gate._path(root, current, directory=True)
    destination.mkdir(mode=0o700)  # Exclusive; an earlier bundle is never replaced.
    written = []
    for source in sorted(selected, key=str):
        local = relative[source]
        target = destination / local
        target.parent.mkdir(parents=True, exist_ok=True)
        gate._path(root, target.parent, directory=True)
        raw = replacements.get(source, reader.files[os.path.normcase(str(source))][2])
        with target.open('xb') as handle:
            handle.write(raw)
        written.append({'path': local.as_posix(), 'sha256': hashlib.sha256(raw).hexdigest(),
                        'source_sha256': hashlib.sha256(reader.files[os.path.normcase(str(source))][2]).hexdigest(),
                        'bytes': len(raw)})
    by_path = {item['path']: item for item in written}
    result = {'schema': 1, 'status': 'pending_independent_review',
              'task_root': str(destination), 'task_id': report['task_id'], 'finding_id': report['finding_id'],
              'report': by_path[relative[report_file].as_posix()], 'ledger': by_path[relative[ledger_file].as_posix()],
              'files': written, 'approval_created': False,
              'input_consistency': report_input_consistency(report_frozen),
              'source_manifest_sha256': hashlib.sha256(manifest_raw).hexdigest(),
              'note': 'Fresh independent review must bind these frozen bytes. No prior decision or reviewer assertion has been carried forward.'}
    with (destination / 'snapshot-inputs.json').open('x', encoding='utf-8') as handle:
        json.dump(result, handle, ensure_ascii=False, indent=2)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('task-root', 'report', 'ledger', 'manifest', 'output'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args(argv)
    try:
        result = create_snapshot(task_root=args.task_root, report_path=args.report,
                                 ledger_path=args.ledger, manifest_path=args.manifest, output=args.output)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except gate.PublicationReviewError as error:
        print(json.dumps({'status': 'failed', 'code': error.code, 'approval_created': False}))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps({'status': 'failed', 'code': 'snapshot_failed', 'approval_created': False}))
    return 1


if __name__ == '__main__':
    sys.exit(main())
