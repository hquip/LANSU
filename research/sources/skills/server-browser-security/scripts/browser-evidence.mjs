#!/usr/bin/env node
// Offline manifest checks only. This CLI never executes samples or dereferences evidence IDs.
import { open, realpath, unlink } from 'node:fs/promises';
import path from 'node:path';
import { createHash } from 'node:crypto';

const MAX_INPUT_BYTES = 2 * 1024 * 1024;
const MAX_OUTPUT_BYTES = 2 * 1024 * 1024;
const MAX_BUILD_EXPANSION_ENTRIES = 4096;
const MAX_BUILD_EXPANSION_BYTES = 1024 * 1024;
const BUILD_FIELDS = ['browser', 'engine', 'vendor', 'version', 'revision', 'build_id', 'binary_sha256', 'platform', 'architecture', 'build_config_ref'];
const BUILD_KEYS = ['id', ...BUILD_FIELDS, 'patch_refs', 'evidence_refs', 'runtime_evidence_refs', 'build_flags', 'patch_observations', 'condition_observations', 'path_observations'];
const IDENTITY_FIELDS = ['engine', 'build_id', 'platform', 'architecture', 'error_class'];
const UNKNOWN = new Set(['unknown', 'unspecified', 'unavailable', 'n/a', 'null', '?', '??', '<unknown>', '<unresolved>']);
const HELP = `Usage:
  node browser-evidence.mjs build-check --input manifest.json [--output new-result.json]
  node browser-evidence.mjs crash-group --input manifest.json [--output new-result.json]

Reads one explicit local JSON manifest (max 2 MiB). Evidence IDs are not opened.
Writes at most 2 MiB of JSON to stdout; --output writes the same new file and refuses overwrites.
build-check permits at most 4096 expanded correlation entries and 1 MiB of their compact JSON.
UNC, NT/MUP, and device-style path prefixes are refused. Windows alternate streams are refused.
The CLI initiates no network requests; OS mounts and path resolution remain outside this guarantee.
No browser, subprocess, sample execution, or vulnerability determination.
Schemas and synthetic examples: ../references/offline-evidence-tools.md and ../references/patch-applicability.md
`;

class InputError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}
function fail(code, message) { throw new InputError(code, message); }
function recognizedUnsafePathPrefix(filename) {
  if (typeof filename !== 'string') return false;
  const windowsForm = filename.replaceAll('/', '\\');
  return windowsForm.startsWith('\\\\')
    || /^\\(?:\?\?|GLOBALROOT|Device|Mup|UNC|DosDevices)(?:\\|$)/iu.test(windowsForm);
}
function hasWindowsAlternateStream(filename) {
  if (process.platform !== 'win32' || typeof filename !== 'string') return false;
  for (let index = 0; index < filename.length; index += 1) {
    if (filename[index] === ':' && !(index === 1 && /^[A-Za-z]$/u.test(filename[0]))) return true;
  }
  return false;
}
function localPath(filename, kind) {
  const label = kind === 'input' ? 'Input' : 'Output';
  if (recognizedUnsafePathPrefix(filename)) {
    fail(`${kind}_path`, `${label} must use a local filesystem path without UNC, NT, MUP, or device prefixes.`);
  }
  if (hasWindowsAlternateStream(filename)) {
    fail(`${kind}_path`, `${label} must use a regular Windows path without an alternate data stream.`);
  }
}
function object(value, location, allowed) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail('schema', `${location} must be an object.`);
  if (Object.keys(value).some(key => !allowed.includes(key))) fail('schema', `${location} has unsupported fields; use the documented schema.`);
}
function string(value, location, max = 512) {
  if (typeof value !== 'string' || value.length > max || !value.trim() || /[\x00-\x1f\x7f]/u.test(value)) {
    fail('schema', `${location} must be a nonempty bounded string without control characters.`);
  }
}
function token(value, location) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u.test(value)) {
    fail('schema', `${location} must be a short evidence/record ID, not a path, URL, or raw content.`);
  }
}
function list(value, location, limit = 100) {
  if (!Array.isArray(value) || value.length > limit) fail('schema', `${location} must be an array with at most ${limit} entries.`);
}
function strings(value, location, { limit = 100, tokens = false } = {}) {
  if (value === undefined) return;
  list(value, location, limit);
  value.forEach((item, index) => (tokens ? token : string)(item, `${location}[${index}]`));
}
function refs(record, location, names = ['evidence_refs']) {
  for (const name of names) strings(record[name], `${location}.${name}`, { tokens: true });
}
function optionalStrings(record, location, fields) {
  for (const field of fields) if (record[field] !== undefined) string(record[field], `${location}.${field}`);
}
function oneOf(value, choices, location) {
  if (!choices.includes(value)) fail('schema', `${location} must be one of: ${choices.join(', ')}.`);
}
function uniqueField(records, field, location) {
  const values = records.map(record => record[field]);
  if (new Set(values).size !== values.length) fail('schema', `${location} contains duplicate ${field} values.`);
}
function validateBuildFlag(record, location) {
  object(record, location, ['id', 'name', 'value', 'evidence_refs']);
  token(record.id, `${location}.id`);
  string(record.name, `${location}.name`);
  string(record.value, `${location}.value`);
  refs(record, location);
}
function validatePatchObservation(record, location) {
  object(record, location, ['id', 'fix_id', 'kind', 'status', 'commit', 'patch_id', 'changed_paths', 'evidence_refs']);
  token(record.id, `${location}.id`);
  token(record.fix_id, `${location}.fix_id`);
  oneOf(record.kind, ['upstream', 'vendor_backport', 'unknown'], `${location}.kind`);
  oneOf(record.status, ['present', 'absent', 'unknown'], `${location}.status`);
  optionalStrings(record, location, ['commit', 'patch_id']);
  strings(record.changed_paths, `${location}.changed_paths`);
  refs(record, location);
}
function validateConditionObservation(record, location) {
  object(record, location, ['id', 'condition_id', 'status', 'evidence_refs']);
  token(record.id, `${location}.id`);
  token(record.condition_id, `${location}.condition_id`);
  oneOf(record.status, ['met', 'not_met', 'unknown'], `${location}.status`);
  refs(record, location);
}
function validatePathObservation(record, location) {
  object(record, location, ['id', 'path_id', 'status', 'evidence_refs']);
  token(record.id, `${location}.id`);
  token(record.path_id, `${location}.path_id`);
  oneOf(record.status, ['reachable', 'unreachable', 'unknown'], `${location}.status`);
  refs(record, location);
}
function validateBuildCollections(record, location) {
  const collections = [
    ['build_flags', validateBuildFlag, 'name'],
    ['patch_observations', validatePatchObservation, 'fix_id'],
    ['condition_observations', validateConditionObservation, 'condition_id'],
    ['path_observations', validatePathObservation, 'path_id'],
  ];
  for (const [field, validator, relationField] of collections) {
    const records = record[field] ?? [];
    list(records, `${location}.${field}`);
    records.forEach((item, index) => validator(item, `${location}.${field}[${index}]`));
    uniqueIds(records, `${location}.${field}`);
    uniqueField(records, relationField, `${location}.${field}`);
  }
}
function validateBuild(record, location, extraKeys = []) {
  object(record, location, [...BUILD_KEYS, ...extraKeys]);
  token(record.id, `${location}.id`);
  optionalStrings(record, location, BUILD_FIELDS.filter(field => field !== 'build_config_ref'));
  if (record.build_config_ref !== undefined) token(record.build_config_ref, `${location}.build_config_ref`);
  if (record.binary_sha256 !== undefined && !/^[a-fA-F0-9]{64}$/u.test(record.binary_sha256)) fail('schema', `${location}.binary_sha256 must have 64 hex characters.`);
  refs(record, location, ['evidence_refs', 'patch_refs', 'runtime_evidence_refs']);
  validateBuildCollections(record, location);
}
function uniqueIds(records, location) {
  if (new Set(records.map(record => record.id)).size !== records.length) fail('schema', `${location} contains duplicate IDs.`);
}
function known(value) { return typeof value === 'string' && value.trim() !== '' && !UNKNOWN.has(value.trim().toLowerCase()); }
function nonempty(value) { return Array.isArray(value) && value.length > 0; }
function evidence(record) { return record.evidence_refs ?? []; }
function missing(record, fields, arrays = []) {
  return [...fields.filter(field => !known(record[field])), ...arrays.filter(field => !nonempty(record[field]))];
}
function equality(left, right) {
  return !known(left) || !known(right) ? 'missing' : left === right ? 'equal' : 'different';
}
function membership(value, choices) {
  return !known(value) || !nonempty(choices) ? 'missing' : choices.includes(value) ? 'listed' : 'not_listed';
}
function referenceSetEquality(left, right) {
  if (!nonempty(left) || !nonempty(right)) return 'missing';
  return JSON.stringify([...new Set(left)].sort()) === JSON.stringify([...new Set(right)].sort()) ? 'equal' : 'different';
}
function matchEquality(left, right, evidenceReady = true) {
  if (!evidenceReady || !known(left) || !known(right)) return 'unknown';
  return left === right ? 'match' : 'conflict';
}
function matchMembership(value, choices, evidenceReady = true) {
  if (!evidenceReady || !known(value) || !nonempty(choices)) return 'unknown';
  return choices.includes(value) ? 'match' : 'conflict';
}
function matchSets(left, right, evidenceReady = true) {
  if (!evidenceReady || !nonempty(left) || !nonempty(right)) return 'unknown';
  return JSON.stringify([...new Set(left)].sort()) === JSON.stringify([...new Set(right)].sort()) ? 'match' : 'conflict';
}
function allRequired(statuses) {
  if (statuses.some(status => status === 'conflict')) return 'conflict';
  return statuses.length > 0 && statuses.every(status => status === 'match') ? 'match' : 'unknown';
}
function anyIdentity(statuses) {
  if (statuses.some(status => status === 'match')) return 'match';
  return statuses.length > 0 && statuses.every(status => status === 'conflict') ? 'conflict' : 'unknown';
}
function digest(value) { return createHash('sha256').update(JSON.stringify(value)).digest('hex'); }

function correlateFlags(required, observed) {
  const byName = new Map((observed ?? []).map(record => [record.name, record]));
  const records = (required ?? []).map(requirement => {
    const observation = byName.get(requirement.name);
    const ready = nonempty(requirement.evidence_refs) && nonempty(observation?.evidence_refs);
    return {
      requirement_id: requirement.id,
      observation_id: observation?.id ?? null,
      status: matchEquality(requirement.value, observation?.value, ready),
      requirement_evidence_refs: requirement.evidence_refs ?? [],
      observation_evidence_refs: observation?.evidence_refs ?? [],
    };
  });
  return { status: allRequired(records.map(record => record.status)), records };
}

function correlateConditions(requirements, observations) {
  const byId = new Map((observations ?? []).map(record => [record.condition_id, record]));
  const records = (requirements ?? []).map(requirement => {
    const observation = byId.get(requirement.id);
    let status = 'unknown';
    if (nonempty(requirement.evidence_refs) && nonempty(observation?.evidence_refs)) {
      if (observation.status === 'met') status = 'match';
      else if (observation.status === 'not_met') status = 'conflict';
    }
    return {
      condition_id: requirement.id,
      observation_id: observation?.id ?? null,
      status,
      requirement_evidence_refs: requirement.evidence_refs ?? [],
      observation_evidence_refs: observation?.evidence_refs ?? [],
    };
  });
  return { status: allRequired(records.map(record => record.status)), records };
}

function correlatePaths(requirements, observations) {
  const byId = new Map((observations ?? []).map(record => [record.path_id, record]));
  const records = (requirements ?? []).map(requirement => {
    const observation = byId.get(requirement.id);
    let status = 'unknown';
    if (nonempty(requirement.evidence_refs) && nonempty(observation?.evidence_refs)) {
      if (observation.status === 'reachable') status = 'match';
      else if (observation.status === 'unreachable') status = 'conflict';
    }
    return {
      path_id: requirement.id,
      observation_id: observation?.id ?? null,
      status,
      requirement_evidence_refs: requirement.evidence_refs ?? [],
      observation_evidence_refs: observation?.evidence_refs ?? [],
    };
  });
  return { status: allRequired(records.map(record => record.status)), records };
}

function correlateFix(fix, build) {
  const observation = (build.patch_observations ?? []).find(record => record.fix_id === fix.id);
  const evidenceReady = nonempty(fix.evidence_refs) && nonempty(observation?.evidence_refs);
  let presence = 'unknown';
  if (evidenceReady && observation.status === 'present') presence = 'match';
  else if (evidenceReady && observation.status === 'absent') presence = 'conflict';
  const commit = matchEquality(fix.commit, observation?.commit, evidenceReady);
  const patchId = matchEquality(fix.patch_id, observation?.patch_id, evidenceReady);
  const changedPaths = matchSets(fix.changed_paths, observation?.changed_paths, evidenceReady);
  return {
    fix_id: fix.id,
    observation_id: observation?.id ?? null,
    observation_kind: observation?.kind ?? null,
    presence,
    identity_alignment: anyIdentity([commit, patchId].filter(status => status !== 'unknown')),
    comparisons: { commit, patch_id: patchId, changed_paths: changedPaths },
    fix_evidence_refs: fix.evidence_refs ?? [],
    observation_evidence_refs: observation?.evidence_refs ?? [],
    manual_review: ['patch_content_equivalence', 'vendor_backport_provenance', 'changed_paths_and_build_inclusion'],
  };
}

function compareBuildIdentity(left, right) {
  const fields = ['browser', 'engine', 'vendor', 'version', 'revision', 'build_id', 'binary_sha256', 'platform', 'architecture', 'build_config_ref'];
  const ready = nonempty(left.evidence_refs) && nonempty(right.evidence_refs);
  const comparisons = Object.fromEntries(fields.map(field => [field, matchEquality(left[field], right[field], ready)]));
  comparisons.patch_refs = matchSets(left.patch_refs, right.patch_refs, ready);
  return { status: allRequired(Object.values(comparisons)), comparisons };
}

function validateBuildExpansionBudget(target, advisories, experiments, fixes) {
  const entries = advisories.reduce((total, record) => total
    + (record.required_build_flags ?? []).length
    + (record.affected_conditions ?? []).length
    + (record.required_paths ?? []).length
    + (record.fix_ids ?? []).length, 0)
    + experiments.length * ((target.build_flags ?? []).length + fixes.length);
  if (entries > MAX_BUILD_EXPANSION_ENTRIES) {
    fail('schema_budget', `build-check correlation expansion exceeds the ${MAX_BUILD_EXPANSION_ENTRIES}-entry total limit.`);
  }

  let bytes = 0;
  const charge = records => {
    for (const record of records) {
      bytes += Buffer.byteLength(JSON.stringify(record), 'utf8') + 1;
      if (bytes > MAX_BUILD_EXPANSION_BYTES) {
        fail('schema_budget', 'build-check expanded correlation data exceeds the 1 MiB total limit.');
      }
    }
  };
  for (const advisory of advisories) {
    charge(correlateFlags(advisory.required_build_flags, target.build_flags).records);
    charge(correlateConditions(advisory.affected_conditions, target.condition_observations).records);
    charge(correlatePaths(advisory.required_paths, target.path_observations).records);
    charge((advisory.fix_ids ?? []).map(fixId => correlateFix(fixes.find(fix => fix.id === fixId), target)));
  }
  for (const experiment of experiments) {
    charge(correlateFlags(target.build_flags, experiment.build_flags).records);
    charge(fixes.map(fix => correlateFix(fix, experiment)));
  }
}

function buildCheck(data) {
  object(data, 'manifest', ['schema_version', 'target', 'advisories', 'experiments', 'fixes']);
  validateBuild(data.target, 'target');
  for (const field of ['advisories', 'experiments', 'fixes']) list(data[field] ?? [], field);
  const advisories = data.advisories ?? [];
  const experiments = data.experiments ?? [];
  const fixes = data.fixes ?? [];
  fixes.forEach((record, index) => {
    const location = `fixes[${index}]`;
    object(record, location, ['id', 'commit', 'patch_id', 'changed_paths', 'evidence_refs']);
    token(record.id, `${location}.id`);
    optionalStrings(record, location, ['commit', 'patch_id']);
    strings(record.changed_paths, `${location}.changed_paths`);
    refs(record, location);
  });
  advisories.forEach((record, index) => {
    const location = `advisories[${index}]`;
    object(record, location, ['id', 'browser', 'engine', 'vendors', 'platforms', 'architectures', 'affected_versions', 'fixed_versions', 'required_build_flags', 'affected_conditions', 'required_paths', 'fix_ids', 'fix_refs', 'prerequisite_refs', 'evidence_refs']);
    token(record.id, `${location}.id`);
    optionalStrings(record, location, ['browser', 'engine']);
    for (const field of ['vendors', 'platforms', 'architectures', 'affected_versions', 'fixed_versions']) strings(record[field], `${location}.${field}`);
    strings(record.fix_ids, `${location}.fix_ids`, { tokens: true });
    const flags = record.required_build_flags ?? [];
    list(flags, `${location}.required_build_flags`);
    flags.forEach((flag, flagIndex) => validateBuildFlag(flag, `${location}.required_build_flags[${flagIndex}]`));
    uniqueIds(flags, `${location}.required_build_flags`);
    uniqueField(flags, 'name', `${location}.required_build_flags`);
    for (const field of ['affected_conditions', 'required_paths']) {
      const requirements = record[field] ?? [];
      list(requirements, `${location}.${field}`);
      requirements.forEach((requirement, requirementIndex) => {
        const requirementLocation = `${location}.${field}[${requirementIndex}]`;
        object(requirement, requirementLocation, ['id', 'evidence_refs']);
        token(requirement.id, `${requirementLocation}.id`);
        refs(requirement, requirementLocation);
      });
      uniqueIds(requirements, `${location}.${field}`);
    }
    refs(record, location, ['fix_refs', 'prerequisite_refs', 'evidence_refs']);
  });
  experiments.forEach((record, index) => {
    const location = `experiments[${index}]`;
    validateBuild(record, location, ['target_id', 'purpose', 'input_ref', 'result_ref']);
    for (const field of ['target_id', 'input_ref', 'result_ref']) if (record[field] !== undefined) token(record[field], `${location}.${field}`);
    if (record.purpose !== undefined && !['baseline', 'before_fix', 'after_fix', 'other'].includes(record.purpose)) fail('schema', `${location}.purpose is unsupported.`);
  });
  uniqueIds([data.target, ...advisories, ...experiments, ...fixes], 'build-check');
  const fixIds = new Set(fixes.map(record => record.id));
  const conditionRequirements = advisories.flatMap(record => record.affected_conditions ?? []);
  const pathRequirements = advisories.flatMap(record => record.required_paths ?? []);
  uniqueIds(conditionRequirements, 'advisory affected_conditions');
  uniqueIds(pathRequirements, 'advisory required_paths');
  const conditionIds = new Set(conditionRequirements.map(record => record.id));
  const pathIds = new Set(pathRequirements.map(record => record.id));
  advisories.forEach((record, index) => (record.fix_ids ?? []).forEach(fixId => {
    if (!fixIds.has(fixId)) fail('schema', `advisories[${index}].fix_ids references an unknown fix ID.`);
  }));
  [data.target, ...experiments].forEach((record, buildIndex) => {
    const location = buildIndex === 0 ? 'target' : `experiments[${buildIndex - 1}]`;
    (record.patch_observations ?? []).forEach(observation => {
      if (!fixIds.has(observation.fix_id)) fail('schema', `${location}.patch_observations references an unknown fix ID.`);
    });
    (record.condition_observations ?? []).forEach(observation => {
      if (!conditionIds.has(observation.condition_id)) fail('schema', `${location}.condition_observations references an unknown affected condition ID.`);
    });
    (record.path_observations ?? []).forEach(observation => {
      if (!pathIds.has(observation.path_id)) fail('schema', `${location}.path_observations references an unknown required path ID.`);
    });
  });
  const target = data.target;
  validateBuildExpansionBudget(target, advisories, experiments, fixes);
  return {
    schema_version: 1,
    command: 'build-check',
    scope: 'provided_manifest_only',
    applicability: 'not_evaluated',
    security_conclusion: 'not_evaluated',
    target: {
      id: target.id,
      evidence_refs: evidence(target),
      runtime_evidence_refs: target.runtime_evidence_refs ?? [],
      build_config_ref: target.build_config_ref ?? null,
      patch_refs: target.patch_refs ?? [],
      missing_fields: missing(target, BUILD_FIELDS, ['evidence_refs', 'runtime_evidence_refs', 'build_flags']),
      build_flags: (target.build_flags ?? []).map(record => ({ id: record.id, evidence_refs: record.evidence_refs ?? [] })),
      patch_observations: (target.patch_observations ?? []).map(record => ({ id: record.id, fix_id: record.fix_id, kind: record.kind, evidence_refs: record.evidence_refs ?? [] })),
    },
    advisories: advisories.map(record => {
      const evidenceReady = nonempty(target.evidence_refs) && nonempty(record.evidence_refs);
      const scopeDimensions = {
        browser: matchEquality(target.browser, record.browser, evidenceReady),
        engine: matchEquality(target.engine, record.engine, evidenceReady),
        vendor: matchMembership(target.vendor, record.vendors, evidenceReady),
        platform: matchMembership(target.platform, record.platforms, evidenceReady),
        architecture: matchMembership(target.architecture, record.architectures, evidenceReady),
      };
      const flags = correlateFlags(record.required_build_flags, target.build_flags);
      const conditions = correlateConditions(record.affected_conditions, target.condition_observations);
      const paths = correlatePaths(record.required_paths, target.path_observations);
      return {
        id: record.id,
        evidence_refs: evidence(record),
        fix_refs: record.fix_refs ?? [],
        prerequisite_refs: record.prerequisite_refs ?? [],
        missing_fields: missing(record, ['browser', 'engine'], ['vendors', 'platforms', 'architectures', 'affected_versions', 'fixed_versions', 'required_build_flags', 'affected_conditions', 'required_paths', 'fix_ids', 'fix_refs', 'prerequisite_refs', 'evidence_refs']),
        literal_comparisons: {
          browser: equality(target.browser, record.browser),
          engine: equality(target.engine, record.engine),
          vendor: membership(target.vendor, record.vendors),
          platform: membership(target.platform, record.platforms),
          architecture: membership(target.architecture, record.architectures),
          target_version_in_declared_affected_versions: membership(target.version, record.affected_versions),
          target_version_in_declared_fixed_versions: membership(target.version, record.fixed_versions),
        },
        evidence_correlation: {
          scope: { status: allRequired(Object.values(scopeDimensions)), dimensions: scopeDimensions },
          affected_version_literal: matchMembership(target.version, record.affected_versions, evidenceReady),
          fixed_version_literal: matchMembership(target.version, record.fixed_versions, evidenceReady),
          build_flags: flags,
          affected_conditions: conditions,
          path_reachability: paths,
          fixes: (record.fix_ids ?? []).map(fixId => correlateFix(fixes.find(fix => fix.id === fixId), target)),
        },
        manual_review: ['version_range_and_channel_semantics', 'advisory_scope_and_prerequisites', 'vendor_backports_and_patch_content', 'deployed_binary_provenance', 'build_flag_semantics', 'request_time_conditions', 'input_and_code_path_reachability'],
      };
    }),
    experiments: experiments.map(record => {
      const identity = compareBuildIdentity(target, record);
      const flags = correlateFlags(target.build_flags, record.build_flags);
      return {
        id: record.id,
        evidence_refs: evidence(record),
        runtime_evidence_refs: record.runtime_evidence_refs ?? [],
        build_config_ref: record.build_config_ref ?? null,
        patch_refs: record.patch_refs ?? [],
        input_ref: record.input_ref ?? null,
        result_ref: record.result_ref ?? null,
        purpose: record.purpose ?? null,
        missing_fields: missing(record, [...BUILD_FIELDS, 'target_id', 'purpose', 'input_ref', 'result_ref'], ['evidence_refs', 'runtime_evidence_refs', 'build_flags']),
        target_association: equality(record.target_id, target.id),
        literal_comparisons: Object.fromEntries([...BUILD_FIELDS.map(field => [field, equality(target[field], record[field])]), ['patch_refs', referenceSetEquality(target.patch_refs, record.patch_refs)]]),
        evidence_correlation: {
          target_association: matchEquality(record.target_id, target.id, nonempty(record.evidence_refs) && nonempty(target.evidence_refs)),
          build_identity: identity,
          build_flags: flags,
          fixes: fixes.map(fix => correlateFix(fix, record)),
        },
        manual_review: ['whether_build_differences_change_the_hypothesis', 'patch_content_and_build_inclusion', 'input_and_result_evidence', 'experiment_result_interpretation', 'local_result_scope'],
      };
    }),
    limits: ['references_not_opened_or_authenticated', 'declared_observation_statuses_are_not_independently_verified', 'missing_fields_are_material_gaps_not_vulnerabilities', 'only_exact_literal_comparison_no_version_ordering_or_range_parsing', 'match_conflict_unknown_are_dimension_correlations_not_vulnerability_verdicts', 'matching_fields_do_not_prove_equivalent_builds_or_a_fix', 'changed_path_equality_does_not_prove_patch_equivalence_or_runtime_reachability', 'experiment_labels_and_results_do_not_prove_security_effect', 'no_finding_or_coverage_status_assigned'],
  };
}

function crashGroup(data) {
  object(data, 'manifest', ['schema_version', 'crashes']);
  list(data.crashes, 'crashes', 1000);
  data.crashes.forEach((record, index) => {
    const location = `crashes[${index}]`;
    object(record, location, ['id', 'browser', ...IDENTITY_FIELDS, 'revision', 'binary_sha256', 'build_config_ref', 'symbols_verified', 'stack_complete', 'frames', 'evidence_refs', 'input_ref']);
    token(record.id, `${location}.id`);
    optionalStrings(record, location, ['browser', ...IDENTITY_FIELDS, 'revision', 'binary_sha256']);
    if (record.binary_sha256 !== undefined && !/^[a-fA-F0-9]{64}$/u.test(record.binary_sha256)) fail('schema', `${location}.binary_sha256 must have 64 hex characters.`);
    for (const field of ['build_config_ref', 'input_ref']) if (record[field] !== undefined) token(record[field], `${location}.${field}`);
    for (const field of ['symbols_verified', 'stack_complete']) if (record[field] !== undefined && typeof record[field] !== 'boolean') fail('schema', `${location}.${field} must be boolean.`);
    refs(record, location);
    list(record.frames ?? [], `${location}.frames`, 128);
    (record.frames ?? []).forEach((frame, frameIndex) => {
      const frameLocation = `${location}.frames[${frameIndex}]`;
      object(frame, frameLocation, ['module', 'symbol', 'offset', 'address']);
      optionalStrings(frame, frameLocation, ['module', 'symbol']);
      if (frame.address !== undefined && (typeof frame.address !== 'string' || !/^0x[0-9a-fA-F]{1,32}$/u.test(frame.address))) fail('schema', `${frameLocation}.address must be hexadecimal text.`);
      if (frame.offset !== undefined && (typeof frame.offset !== 'string' || !/^(?:0x[0-9a-fA-F]{1,32}|[0-9]{1,32})$/u.test(frame.offset))) fail('schema', `${frameLocation}.offset must be decimal or hexadecimal text.`);
    });
  });
  uniqueIds(data.crashes, 'crashes');
  const groups = new Map();
  const records = data.crashes.map(record => {
    const gaps = missing(record, IDENTITY_FIELDS, ['evidence_refs', 'frames']);
    if (record.symbols_verified !== true) gaps.push('symbols_verified');
    if (record.stack_complete !== true) gaps.push('stack_complete');
    const frames = record.frames ?? [];
    frames.forEach((frame, index) => {
      for (const field of ['module', 'symbol']) {
        if (!known(frame[field]) || /^0x[0-9a-fA-F]+$/u.test(frame[field])) gaps.push(`frames[${index}].${field}`);
      }
    });
    const eligible = gaps.length === 0;
    const signature = eligible ? digest({
      identity: ['browser', ...IDENTITY_FIELDS, 'revision', 'binary_sha256', 'build_config_ref'].map(field => record[field] ?? null),
      frames: frames.map(frame => [frame.module, frame.symbol, frame.offset === undefined ? null : BigInt(frame.offset).toString()]),
    }) : digest({ isolated_record_id: record.id });
    const groupId = `${eligible ? 'stack' : 'isolated'}-${signature}`;
    if (!groups.has(groupId)) groups.set(groupId, { id: groupId, match_basis: eligible ? 'exact_manifest_identity_and_ordered_symbol_frames' : 'insufficient_evidence_keep_separate', record_ids: [] });
    groups.get(groupId).record_ids.push(record.id);
    return {
      id: record.id,
      evidence_refs: evidence(record),
      input_ref: record.input_ref ?? null,
      group_id: groupId,
      grouping: eligible ? 'eligible' : 'isolated',
      gaps,
      identity_corroboration_gaps: missing(record, ['revision', 'binary_sha256', 'build_config_ref']),
    };
  });
  return {
    schema_version: 1,
    command: 'crash-group',
    scope: 'provided_manifest_only',
    security_conclusion: 'not_evaluated',
    records,
    groups: [...groups.values()].map(group => ({ ...group, count: group.record_ids.length })),
    limits: ['groups_are_review_candidates_not_root_cause_deduplication', 'symbols_and_build_ids_are_user_assertions_not_verified_by_this_tool', 'all_provided_frames_and_identity_fields_are_compared', 'absolute_address_ignored_function_offsets_preserved', 'unknown_identity_or_incomplete_symbols_kept_separate', 'no_samples_executed_or_finding_status_assigned'],
  };
}

async function readManifest(filename) {
  let handle;
  try {
    localPath(filename, 'input');
    const canonical = await realpath(filename);
    localPath(canonical, 'input');
    handle = await open(canonical, 'r');
    const stat = await handle.stat();
    if (!stat.isFile()) fail('input_type', 'Input must be a regular JSON file.');
    if (stat.size > MAX_INPUT_BYTES) fail('input_size', 'Input exceeds the 2 MiB limit.');
    const buffer = Buffer.alloc(MAX_INPUT_BYTES + 1);
    let used = 0;
    while (used < buffer.length) {
      const { bytesRead } = await handle.read(buffer, used, buffer.length - used, null);
      if (bytesRead === 0) break;
      used += bytesRead;
    }
    if (used > MAX_INPUT_BYTES) fail('input_size', 'Input exceeds the 2 MiB limit.');
    let data;
    try { data = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, used)).replace(/^\uFEFF/u, '')); }
    catch { fail('input_json', 'Input must be valid UTF-8 JSON; content is not echoed.'); }
    if (!data || data.schema_version !== 1) fail('schema', 'schema_version must be 1.');
    return { data, canonical };
  } catch (error) {
    if (error instanceof InputError) throw error;
    fail('input_read', 'Cannot read the specified input file.');
  } finally { if (handle) await handle.close(); }
}

async function writeNew(filename, input, output) {
  let handle;
  let target;
  let created = false;
  try {
    localPath(filename, 'output');
    const requested = path.resolve(filename);
    localPath(requested, 'output');
    const parent = await realpath(path.dirname(requested));
    localPath(parent, 'output');
    target = path.join(parent, path.basename(requested));
    localPath(target, 'output');
    if (process.platform === 'win32' && (/[. ]$/u.test(target) || /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/iu.test(path.basename(target)))) {
      fail('output_path', 'Output must name a regular new file, not a Windows device, alternate stream, or ambiguous filename.');
    }
    const same = process.platform === 'win32' ? target.toLowerCase() === input.toLowerCase() : target === input;
    if (same) fail('output_exists', 'Output cannot overwrite the input file.');
    handle = await open(target, 'wx', 0o600);
    created = true;
    await handle.writeFile(output, 'utf8');
    await handle.close();
    handle = undefined;
  } catch (error) {
    if (handle) {
      try { await handle.close(); } catch {}
      handle = undefined;
    }
    if (created && target) {
      try { await unlink(target); } catch {}
    }
    if (error instanceof InputError) throw error;
    if (error.code === 'EEXIST') fail('output_exists', 'Output already exists; choose a new file.');
    fail('output_write', 'Cannot create the specified output file; an interrupted write may leave that new file incomplete.');
  } finally { if (handle) await handle.close(); }
}

async function main(args) {
  if (args.length === 1 && ['--help', '-h'].includes(args[0])) { process.stdout.write(HELP); return; }
  const [command, ...options] = args;
  if (!['build-check', 'crash-group'].includes(command)) fail('usage', 'Choose build-check or crash-group; use --help for usage.');
  const parsed = {};
  for (let index = 0; index < options.length; index += 2) {
    const key = options[index];
    const value = options[index + 1];
    if (!['--input', '--output'].includes(key) || parsed[key] !== undefined || !value || value.startsWith('--')) fail('usage', 'Expected one --input and optionally one --output path.');
    parsed[key] = value;
  }
  if (!parsed['--input']) fail('usage', '--input is required; no default search is performed.');
  const { data, canonical } = await readManifest(parsed['--input']);
  const result = command === 'build-check' ? buildCheck(data) : crashGroup(data);
  const output = `${JSON.stringify(result, null, 2)}\n`;
  if (Buffer.byteLength(output, 'utf8') > MAX_OUTPUT_BYTES) {
    fail('output_size', 'Result exceeds the 2 MiB UTF-8 JSON output limit; reduce the manifest within the documented budgets.');
  }
  if (parsed['--output']) await writeNew(parsed['--output'], canonical, output);
  process.stdout.write(output);
}

main(process.argv.slice(2)).catch(error => {
  process.stderr.write(`${JSON.stringify({ error: { code: error instanceof InputError ? error.code : 'internal_error', message: error instanceof InputError ? error.message : 'Unexpected local processing failure; no input content is echoed.' } })}\n`);
  process.exitCode = 1;
});
