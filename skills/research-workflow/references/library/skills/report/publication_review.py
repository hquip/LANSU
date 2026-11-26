"""Bounded, offline publication gate; declarations are not authenticated verdicts.

The reviewer must examine existing evidence independently.  This module verifies
that the declarations, report, ledger and source bytes are consistently bound;
the selected cases must also have recorded, supported pre-report triage.  It
cannot determine whether a business claim, evidence kind or screenshot is true.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import threading
import unicodedata
from dataclasses import dataclass
from datetime import datetime


CHECKS = ('boundary', 'baseline', 'actual_effect', 'impact',
          'alternative_explanations', 'scope_and_severity', 'exclusions',
          'duplicate_review')
TRIAGE_SECTIONS = ('constraint', 'boundary', 'impact', 'alternatives')
MATERIAL_KINDS = {'raw_http', 'browser_log', 'tool_output', 'business_record', 'source'}
MAX_JSON = 2 * 1024 * 1024
MAX_FILE = 16 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_FILES = 256
MAX_AUDIT = 8 * 1024 * 1024
AUDIT_SECONDS = 20
FRAMEWORK_ROOT = Path(__file__).resolve().parents[3]
_HTTP_INTEGRITY = None


def _http_integrity():
    global _HTTP_INTEGRITY
    if _HTTP_INTEGRITY is None:
        path = Path(__file__).resolve().with_name('http_request_integrity.py')
        spec = importlib.util.spec_from_file_location('_publication_http_integrity', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _HTTP_INTEGRITY = module
    return _HTTP_INTEGRITY


class PublicationReviewError(ValueError):
    """Only fixed diagnostic codes are exposed; never source text or paths."""
    def __init__(self, code):
        self.code = code
        super().__init__('正式报告准入未通过 [' + code + ']；保留为草稿并复核已有材料。')


def _fail(code):
    raise PublicationReviewError(code)


def _text(value, code='invalid_text', limit=8192):
    if not isinstance(value, str) or not value.strip() or len(value) > limit or '\x00' in value:
        _fail(code)
    return value


def _identifier(value):
    value = _text(value, 'invalid_identity', 128)
    if value != value.strip() or any(ord(c) < 32 for c in value):
        _fail('invalid_identity')
    return value


def _sha(value):
    if not isinstance(value, str) or not re.fullmatch('[0-9a-f]{64}', value):
        _fail('invalid_sha256')
    return value


def _object(value, code):
    if type(value) is not dict:
        _fail(code)
    return value


def _array(value, code, limit=MAX_FILES, empty=False):
    if type(value) is not list or len(value) > limit or (not empty and not value):
        _fail(code)
    return value


def _json(raw):
    def pairs(entries):
        result = {}
        for key, value in entries:
            if key in result:
                _fail('duplicate_json_key')
            result[key] = value
        return result
    try:
        return json.loads(raw.decode('utf-8-sig'), object_pairs_hook=pairs,
                          parse_constant=lambda _: _fail('nonfinite_json'))
    except PublicationReviewError:
        raise
    except (UnicodeError, ValueError, RecursionError):
        _fail('invalid_json')


def _linked(info):
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, 'st_file_attributes', 0) & 0x400)


def _path(root, value, *, relative=False, directory=False):
    try:
        raw = os.fspath(value)
        if not isinstance(raw, str) or not raw or '\x00' in raw or any(ord(c) < 32 for c in raw):
            _fail('unsafe_path')
        if relative and (os.path.isabs(raw) or re.match(r'^[A-Za-z]:', raw) or raw.startswith(('\\', '/'))):
            _fail('unsafe_path')
        candidate = Path(raw) if os.path.isabs(raw) else root / raw
        # Reject traversal syntax and Windows alternate streams before normalization.
        parts = Path(raw).parts
        for part in parts[1:] if Path(raw).anchor else parts:
            if part in ('.', '..') or ':' in part or part.endswith((' ', '.')):
                _fail('unsafe_path')
        candidate = Path(os.path.abspath(candidate))
        if os.path.commonpath([os.path.normcase(root), os.path.normcase(candidate)]) != os.path.normcase(root):
            _fail('path_outside_task')
        current = Path(candidate.anchor)
        for part in candidate.parts[1:]:
            current = current / part
            info = current.lstat()
            if _linked(info):
                _fail('linked_file')
        info = candidate.lstat()
        if directory:
            if not stat.S_ISDIR(info.st_mode):
                _fail('not_directory')
        elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            _fail('not_regular_file')
        return candidate
    except PublicationReviewError:
        raise
    except (OSError, TypeError, ValueError):
        _fail('unreadable_path')


class _Reader:
    def __init__(self, root):
        try:
            self.root = Path(os.path.abspath(os.fspath(root)))
        except (ValueError, TypeError):
            _fail('invalid_task_root')
        _path(self.root, self.root, directory=True)
        self.files = {}
        self.total = 0

    def read(self, value, *, relative=False, limit=MAX_FILE):
        path = _path(self.root, value, relative=relative)
        key = os.path.normcase(str(path))
        if key in self.files:
            raw = self.files[key][2]
            if len(raw) > limit:
                _fail('file_budget')
            return path, raw
        if len(self.files) >= MAX_FILES:
            _fail('file_count_budget')
        try:
            before = path.lstat()
            if before.st_size > limit or self.total + before.st_size > MAX_TOTAL:
                _fail('file_budget')
            descriptor = os.open(path, os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0))
            with os.fdopen(descriptor, 'rb') as handle:
                opened = os.fstat(handle.fileno())
                if _linked(opened) or not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1 or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
                    _fail('file_changed')
                raw = handle.read(min(limit, MAX_TOTAL - self.total) + 1)
                after = os.fstat(handle.fileno())
            if len(raw) > limit or self.total + len(raw) > MAX_TOTAL:
                _fail('file_budget')
            if (opened.st_size, opened.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                _fail('file_changed')
            _path(self.root, path)
            final = path.lstat()
            if (final.st_dev, final.st_ino, final.st_size, final.st_mtime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
                _fail('file_changed')
        except PublicationReviewError:
            raise
        except OSError:
            _fail('unreadable_file')
        self.total += len(raw)
        self.files[key] = (path, hashlib.sha256(raw).hexdigest(), raw)
        return path, raw

    def bound(self, value, digest, *, relative=False, limit=MAX_FILE):
        digest = _sha(digest)
        path, raw = self.read(value, relative=relative, limit=limit)
        if hashlib.sha256(raw).hexdigest() != digest:
            _fail('hash_mismatch')
        return path, raw


@dataclass(frozen=True)
class PublicationReviewToken:
    task_root: Path
    bindings: tuple
    task_id: str
    finding_id: str
    review_sha256: str

    def recheck(self):
        reader = _Reader(self.task_root)
        for path, digest in self.bindings:
            reader.bound(path, digest)
        return self


def recheck_publication(token):
    if not isinstance(token, PublicationReviewToken):
        _fail('invalid_review_token')
    return token.recheck()


def _run_ledger(path, task_root, task_id):
    # A Windows .cmd shim invokes a shell and may rewrite the auditor exit code.
    node = shutil.which('node.exe' if os.name == 'nt' else 'node')
    script = FRAMEWORK_ROOT / 'bin' / 'research' / 'feature-ledger-audit.mjs'
    if not node or not script.is_file():
        _fail('ledger_auditor_unavailable')
    try:
        child = subprocess.Popen([node, str(script), str(path), '--task-root', str(task_root), '--task-id', task_id],
                                 cwd=str(FRAMEWORK_ROOT), stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, shell=False)
    except OSError:
        _fail('ledger_auditor_unavailable')
    output, overflow = bytearray(), []
    def drain():
        try:
            while True:
                chunk = child.stdout.read(65536)
                if not chunk:
                    break
                if len(output) + len(chunk) > MAX_AUDIT:
                    overflow.append(True)
                    child.kill()
                    break
                output.extend(chunk)
        except OSError:
            overflow.append(True)
    thread = threading.Thread(target=drain, daemon=True)
    thread.start()
    try:
        child.wait(timeout=AUDIT_SECONDS)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=5)
        thread.join(timeout=5)
        child.stdout.close()
        _fail('ledger_audit_timeout')
    thread.join(timeout=5)
    child.stdout.close()
    if thread.is_alive() or overflow:
        _fail('ledger_audit_budget')
    if child.returncode not in (0, 2):
        _fail('ledger_audit_failed')
    result = _object(_json(bytes(output)), 'ledger_audit_failed')
    if result.get('status') not in ('complete', 'partial'):
        _fail('ledger_audit_failed')
    return result


def _catalog(ledger):
    result = {}
    for collection, id_key in [('sources', 'source_id'), ('evidence', 'evidence_id'), ('cases', 'case_id')]:
        for item in _array(ledger.get(collection, []), 'invalid_ledger_collection', limit=10000, empty=True):
            item = _object(item, 'invalid_ledger_record')
            name = _identifier(item.get(id_key))
            if name in result:
                _fail('ambiguous_ledger_reference')
            result[name] = (collection, item)
    return result


def _reference_paths(value, catalog, reader, seen=(), budget=None):
    if budget is None:
        budget = [0]
    budget[0] += 1
    if budget[0] > 4096 or len(seen) > 32:
        _fail('reference_budget')
    if type(value) is dict:
        for key, prefix in [('source_id', 'source'), ('evidence_id', 'evidence'), ('case_id', 'case')]:
            if value.get(key):
                value = prefix + ':' + _identifier(value[key])
                break
        else:
            value = value.get('ref') or value.get('file') or value.get('path')
    value = _text(value, 'invalid_ledger_reference', 4096)
    name = re.sub(r'^(source|case|evidence):', '', value)
    if name in catalog:
        if name in seen:
            _fail('cyclic_ledger_reference')
        kind, item = catalog[name]
        values = item.get('evidence_refs') if kind == 'cases' else [item.get('ref') or item.get('file') or item.get('path')]
        _array(values, 'invalid_ledger_reference', limit=256)
        result = set()
        for reference in values:
            result.update(_reference_paths(reference, catalog, reader, seen + (name,), budget))
        return result
    if re.match(r'^(source|case|evidence|https?):', value, re.I):
        _fail('nonlocal_ledger_reference')
    path = _path(reader.root, value.split('#', 1)[0], relative=True)
    return {os.path.normcase(str(path))}


def _validate_publication(data, *, report_path, task_root, review_path, base_dir=None):
    """Verify one selected finding; unrelated pending ledger work is not a veto."""
    _object(data, 'invalid_report')
    reader = _Reader(task_root)
    report_file, raw_report = reader.read(report_path, limit=MAX_JSON)
    if _json(raw_report) != data:
        _fail('report_data_mismatch')
    review_file, raw_review = reader.read(review_path, limit=MAX_JSON)
    if report_file == review_file:
        _fail('review_not_independent_file')
    review = _object(_json(raw_review), 'invalid_review')
    if type(review.get('schema')) is not int or review['schema'] != 1:
        _fail('unsupported_review_schema')
    if review.get('decision') != 'ready' or review.get('classification') != 'confirmed_security':
        _fail('review_not_ready')
    for key in ('task_id', 'finding_id', 'author_id'):
        if _identifier(data.get(key)) != _identifier(review.get(key)):
            _fail('review_identity_mismatch')
    reviewer = _identifier(review.get('reviewer_id'))
    author = _identifier(review['author_id'])
    normalize = lambda text: unicodedata.normalize('NFKC', text).casefold().strip()
    if normalize(reviewer) == normalize(author):
        _fail('reviewer_not_independent')
    try:
        reviewed_at = datetime.fromisoformat(_text(review.get('reviewed_at'), 'missing_review_time', 64).replace('Z', '+00:00'))
        if reviewed_at.utcoffset() is None:
            _fail('invalid_review_time')
    except ValueError:
        _fail('invalid_review_time')
    if _sha(review.get('report_sha256')) != hashlib.sha256(raw_report).hexdigest():
        _fail('report_hash_mismatch')
    selected = _object(review.get('ledger'), 'invalid_ledger_binding')
    ledger_file, ledger_raw = reader.bound(selected.get('path'), selected.get('sha256'), relative=True)
    if ledger_file in (report_file, review_file):
        _fail('invalid_ledger_binding')
    ledger = _object(_json(ledger_raw), 'invalid_ledger')
    if ledger.get('task_id', ledger.get('target', {}).get('task_id') if type(ledger.get('target')) is dict else None) != data['task_id']:
        _fail('ledger_task_mismatch')
    catalog = _catalog(ledger)
    findings = _array(ledger.get('findings'), 'invalid_findings', limit=10000)
    matches = [item for item in findings if type(item) is dict and item.get('finding_id') == data['finding_id']]
    if len(matches) != 1 or matches[0].get('finding_status') not in ('source-confirmed', 'reproduced'):
        _fail('finding_not_confirmed')
    finding = matches[0]
    case_refs = _array(finding.get('case_refs'), 'finding_without_cases')
    if len(set(case_refs)) != len(case_refs):
        _fail('ambiguous_case_reference')
    audit = _run_ledger(ledger_file, reader.root, data['task_id'])
    outcome = _object(audit.get('outcome_summary'), 'ledger_audit_failed')
    if outcome.get('task_scope', {}).get('status') != 'matched':
        _fail('ledger_task_mismatch')
    triage_audit = _object(audit.get('triage_review'), 'triage_audit_failed')
    if type(triage_audit.get('schema')) is not int or triage_audit['schema'] != 1 or triage_audit.get('task_scope') != 'matched':
        _fail('triage_audit_failed')
    triage_cases = _array(triage_audit.get('cases'), 'triage_audit_failed', limit=10000, empty=True)
    for case_id in case_refs:
        assessments = [item for item in triage_cases if type(item) is dict and item.get('case_id') == case_id]
        if (len(assessments) != 1 or assessments[0].get('status') != 'ready'
                or assessments[0].get('classification') != 'confirmed_boundary'
                or assessments[0].get('supports_publication') is not True):
            _fail('case_triage_not_ready')
    confirmed = outcome.get('findings', {}).get('with_complete_case_records_by_status', {}).get(finding['finding_status'], {}).get('ids', [])
    complete = outcome.get('case_validation', {}).get('structurally_complete', {}).get('ids', [])
    if data['finding_id'] not in confirmed or any(case not in complete for case in case_refs):
        _fail('finding_evidence_incomplete')
    required_paths, baseline_paths = set(), set()
    triage_paths = {section: set() for section in TRIAGE_SECTIONS}
    triage_case_paths = []
    all_triage_paths = set()
    for case_id in case_refs:
        kind, case = catalog.get(case_id, (None, {}))
        if kind != 'cases' or case.get('case_kind', 'security_test') != 'security_test' or case.get('coverage_status') != 'tested':
            _fail('case_not_security_test')
        _text(case.get('hypothesis'), 'missing_hypothesis')
        evidence_refs = _array(case.get('evidence_refs'), 'case_without_evidence')
        baseline = case.get('baseline_ref') or case.get('equivalent_ref')
        baseline_paths.update(_reference_paths(baseline, catalog, reader))
        for reference in evidence_refs + [baseline] + ([case['variant_ref']] if case.get('variant_ref') else []):
            required_paths.update(_reference_paths(reference, catalog, reader))
        # Resolve the same declarations that the ledger auditor assessed.  A
        # ready review cannot replace missing or contradictory case triage.
        triage = _object(case.get('triage'), 'invalid_case_triage')
        current_triage_paths = {section: set() for section in TRIAGE_SECTIONS}
        for section in TRIAGE_SECTIONS:
            entry = _object(triage.get(section), 'invalid_case_triage')
            for reference in _array(entry.get('evidence_refs'), 'invalid_case_triage'):
                paths = _reference_paths(reference, catalog, reader)
                triage_paths[section].update(paths)
                current_triage_paths[section].update(paths)
                all_triage_paths.update(paths)
        triage_case_paths.append(current_triage_paths)
        for reference in _array(triage.get('evidence_refs', []), 'invalid_case_triage', empty=True):
            all_triage_paths.update(_reference_paths(reference, catalog, reader))
    registry, material_paths, registry_paths, nonimage_paths = {}, set(), set(), set()
    for record in _array(review.get('evidence'), 'invalid_evidence_registry'):
        record = _object(record, 'invalid_evidence_registry')
        name = _identifier(record.get('id'))
        if name in registry:
            _fail('duplicate_evidence_id')
        kind = record.get('kind')
        if kind not in MATERIAL_KINDS | {'policy', 'image'}:
            _fail('invalid_evidence_kind')
        path, _ = reader.bound(record.get('path'), record.get('sha256'), relative=True)
        path_key = os.path.normcase(str(path))
        if path_key in registry_paths:
            _fail('duplicate_evidence_path')
        registry_paths.add(path_key)
        if path in (report_file, review_file, ledger_file):
            _fail('circular_evidence')
        if kind in MATERIAL_KINDS or (kind == 'policy' and path_key in all_triage_paths):
            ledger_refs = _array(record.get('ledger_refs'), 'unbound_evidence')
            for reference in ledger_refs:
                if _reference_paths(reference, catalog, reader) != {path_key}:
                    _fail('evidence_ledger_mismatch')
            if path_key not in required_paths | all_triage_paths:
                _fail('evidence_outside_finding')
            if kind in MATERIAL_KINDS:
                material_paths.add(path_key)
        if kind != 'image':
            nonimage_paths.add(path_key)
        registry[name] = {'path': path_key, 'kind': kind, 'sha256': record['sha256']}
    if not required_paths.issubset(material_paths):
        _fail('unhashed_case_material')
    if not all_triage_paths.issubset(nonimage_paths):
        _fail('unhashed_triage_material')
    for case_paths in triage_case_paths:
        for section in ('boundary', 'impact', 'alternatives'):
            if not case_paths[section] & material_paths:
                _fail('triage_without_original_material')

    def check_refs(record, *, material=True):
        record = _object(record, 'invalid_review_item')
        rationale = _text(record.get('rationale'), 'missing_review_rationale')
        if rationale.strip().casefold() in {'unknown', 'yes', 'ok', 'supported', '未知', '待核', '通过', '已验证'}:
            _fail('review_rationale_unresolved')
        refs = _array(record.get('evidence_refs'), 'missing_review_evidence')
        if any(not isinstance(ref, str) or ref not in registry for ref in refs):
            _fail('unknown_review_evidence')
        refs = set(refs)
        originals = {ref for ref in refs if registry[ref]['kind'] in MATERIAL_KINDS}
        if material and not originals:
            _fail('review_without_original_material')
        if not material and not any(registry[ref]['kind'] != 'image' for ref in refs):
            _fail('review_without_original_material')
        return refs, originals

    checks = _object(review.get('checks'), 'missing_review_checks')
    if set(checks) != set(CHECKS):
        _fail('missing_review_checks')
    triage_checks = {'boundary': triage_paths['constraint'] | triage_paths['boundary'],
                     'impact': triage_paths['impact'],
                     'alternative_explanations': triage_paths['alternatives']}
    for key in CHECKS:
        entry = _object(checks[key], 'invalid_review_check')
        if entry.get('status') != 'supported':
            _fail('unsupported_review_check')
        refs, originals = check_refs(entry, material=key not in ('scope_and_severity', 'exclusions', 'duplicate_review'))
        if key == 'baseline' and not baseline_paths.issubset({registry[ref]['path'] for ref in originals}):
            _fail('baseline_review_mismatch')
        if not triage_checks.get(key, set()).issubset({registry[ref]['path'] for ref in refs if registry[ref]['kind'] != 'image'}):
            _fail('triage_review_mismatch')
    for key in ('harms', 'steps'):
        originals = _array(data.get(key), 'invalid_report_items', limit=256)
        reviewed = _array(review.get(key), 'missing_claim_reviews', limit=256)
        if len(originals) != len(reviewed):
            _fail('claim_review_count_mismatch')
        indexes = set()
        for item in reviewed:
            item = _object(item, 'invalid_claim_review')
            index = item.get('index')
            if type(index) is not int or index < 1 or index > len(originals) or index in indexes:
                _fail('claim_review_index_mismatch')
            indexes.add(index)
            _, sources = check_refs(item)
            if key == 'steps':
                shot = _object(item.get('screenshot'), 'missing_screenshot_provenance')
                if shot.get('origin') != 'capture':
                    _fail('screenshot_not_capture')
                image_ref, source_ref = shot.get('evidence_ref'), shot.get('record_ref')
                if image_ref not in registry or registry[image_ref]['kind'] != 'image' or source_ref not in sources:
                    _fail('screenshot_without_original_record')
                if registry[image_ref]['path'] == registry[source_ref]['path'] or registry[image_ref]['sha256'] == registry[source_ref]['sha256']:
                    _fail('screenshot_self_support')
                original = _object(originals[index - 1], 'invalid_report_step')
                if original.get('kind', 'http') == 'http':
                    issue = _http_integrity().http_request_issue(original.get('poc'))
                    if issue:
                        _fail(issue)
                root = _path(reader.root, base_dir if base_dir is not None else report_file.parent, directory=True)
                image_path = _path(reader.root, root / _text(original.get('shot'), 'missing_step_screenshot', 4096))
                if registry[image_ref]['path'] != os.path.normcase(str(image_path)):
                    _fail('screenshot_path_mismatch')
    token = PublicationReviewToken(reader.root, tuple((path, digest) for path, digest, _ in reader.files.values()),
                                   data['task_id'], data['finding_id'], hashlib.sha256(raw_review).hexdigest())
    # The external structural reader does not lock files.  Check every bound byte
    # again after it returns and once more through token.recheck() before publish.
    return token.recheck()


def validate_publication(data, *, report_path, task_root, review_path, base_dir=None):
    try:
        return _validate_publication(data, report_path=report_path, task_root=task_root,
                                     review_path=review_path, base_dir=base_dir)
    except PublicationReviewError:
        raise
    except (OSError, TypeError, KeyError, ValueError, RecursionError):
        _fail('invalid_publication_material')
