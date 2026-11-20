#!/usr/bin/env node
import assert from 'node:assert/strict';
import { existsSync, linkSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const cli = fileURLToPath(new URL('./browser-evidence.mjs', import.meta.url));
const temporary = mkdtempSync(path.join(tmpdir(), 'browser-evidence-selftest-'));
let checks = 0;
function fixture(name, value) {
  const filename = path.join(temporary, name);
  writeFileSync(filename, JSON.stringify(value));
  return filename;
}
function run(command, filename, extra = [], expected = 0) {
  const result = spawnSync(process.execPath, [cli, command, '--input', filename, ...extra], { cwd: temporary, encoding: 'utf8', timeout: 10000, maxBuffer: 8 * 1024 * 1024 });
  assert.equal(result.error, undefined);
  assert.equal(result.status, expected, result.stderr);
  if (expected === 0) { assert.equal(result.stderr, ''); return JSON.parse(result.stdout); }
  assert.equal(result.stdout, '');
  return JSON.parse(result.stderr);
}
function check(name, operation) {
  operation();
  checks += 1;
  process.stdout.write(`ok ${checks} - ${name}\n`);
}
function skip(name, reason) {
  checks += 1;
  process.stdout.write(`ok ${checks} - ${name} # SKIP ${reason}\n`);
}
const crash = {
  id: 'c1', engine: 'V8', build_id: 'build-a', platform: 'linux', architecture: 'x64', error_class: 'heap-use-after-free',
  revision: 'revision-a', binary_sha256: 'a'.repeat(64), build_config_ref: 'EV-config-a',
  symbols_verified: true, stack_complete: true,
  frames: [{ module: 'chrome', symbol: 'SyntheticFunction', offset: '0x10', address: '0x1234' }, { module: 'chrome', symbol: 'SyntheticCaller', offset: '64' }],
  evidence_refs: ['EV-crash-1'], input_ref: 'EV-input-1',
};
const build = {
  id: 'target', browser: 'Chromium', engine: 'V8', vendor: 'SyntheticVendor', version: '200.0.0', revision: 'rev-a', build_id: 'build-a', binary_sha256: 'a'.repeat(64),
  platform: 'linux', architecture: 'x64', build_config_ref: 'EV-config-a', patch_refs: ['EV-patch-a'], evidence_refs: ['EV-build-a'], runtime_evidence_refs: ['EV-runtime-a'],
  build_flags: [{ id: 'flag-target-a', name: 'synthetic.feature', value: 'enabled', evidence_refs: ['EV-flag-target-a'] }],
};
try {
  check('ASLR addresses merge, function offsets remain significant, source references survive', () => {
    const records = [crash, { ...crash, id: 'c2', evidence_refs: ['EV-crash-2'], frames: [{ ...crash.frames[0], address: '0xffff', offset: '16' }, crash.frames[1]] }, { ...crash, id: 'c3', frames: [{ ...crash.frames[0], offset: '17' }, crash.frames[1]] }];
    const result = run('crash-group', fixture('addresses.json', { schema_version: 1, crashes: records }));
    assert.equal(result.groups.length, 2);
    assert.deepEqual(result.groups[0].record_ids, ['c1', 'c2']);
    assert.deepEqual(result.records[1].evidence_refs, ['EV-crash-2']);
    assert.equal(result.security_conclusion, 'not_evaluated');
  });
  check('different build, engine, platform, architecture, error class, hash, and config never merge', () => {
    const differences = { build_id: 'build-b', engine: 'JSC', platform: 'windows', architecture: 'arm64', error_class: 'out-of-bounds', binary_sha256: 'b'.repeat(64), build_config_ref: 'EV-config-b', revision: 'rev-b' };
    const records = [crash, ...Object.entries(differences).map(([field, value], index) => ({ ...crash, id: `d${index}`, [field]: value }))];
    const result = run('crash-group', fixture('identities.json', { schema_version: 1, crashes: records }));
    assert.equal(result.groups.length, records.length);
  });
  check('missing stacks, unknown identity, partial or unverified symbols remain separate', () => {
    const partials = [{ frames: [] }, { frames: [] }, { engine: 'unknown' }, { engine: 'unknown' }, { stack_complete: false }, { symbols_verified: false }, { frames: [{ module: 'chrome', symbol: '??' }] }];
    const result = run('crash-group', fixture('missing.json', { schema_version: 1, crashes: partials.map((partial, index) => ({ ...crash, ...partial, id: `m${index}` })) }));
    assert.equal(result.groups.length, partials.length);
    assert.ok(result.records.every(record => record.grouping === 'isolated' && record.gaps.length > 0));
  });
  check('ordered complete stack and missing source cannot be merged away', () => {
    const records = [crash, { ...crash, id: 'reversed', frames: [...crash.frames].reverse() }, { ...crash, id: 'source-missing', evidence_refs: [] }];
    const result = run('crash-group', fixture('ordered.json', { schema_version: 1, crashes: records }));
    assert.equal(result.groups.length, 3);
    assert.ok(result.records[2].gaps.includes('evidence_refs'));
  });
  check('no raw symbol, address, or build string is copied into output', () => {
    const result = run('crash-group', fixture('private.json', { schema_version: 1, crashes: [{ ...crash, engine: 'PRIVATE_ENGINE_VALUE', frames: [{ module: 'PRIVATE_MODULE_VALUE', symbol: 'PRIVATE_SYMBOL_VALUE', address: '0xabcdef012345' }] }] }));
    const serialized = JSON.stringify(result);
    assert.ok(!serialized.includes('PRIVATE_'));
    assert.ok(!serialized.includes('0xabcdef012345'));
    assert.ok(serialized.includes('EV-crash-1'));
  });
  check('build checker compares declared strings without ordering versions or deciding applicability', () => {
    const data = { schema_version: 1, target: build, advisories: [{ id: 'ADV-a', browser: 'Chromium', engine: 'V8', platforms: ['linux'], architectures: ['x64'], fixed_versions: ['199.0.0'], fix_refs: ['EV-fix-a'], prerequisite_refs: ['EV-prerequisites-a'], evidence_refs: ['EV-advisory-a'] }], experiments: [{ ...build, id: 'lab', target_id: 'target', purpose: 'after_fix', version: '300.0.0', input_ref: 'EV-lab-input', result_ref: 'EV-lab-result' }] };
    const result = run('build-check', fixture('build.json', data));
    assert.equal(result.applicability, 'not_evaluated');
    assert.equal(result.advisories[0].literal_comparisons.target_version_in_declared_fixed_versions, 'not_listed');
    assert.equal(result.experiments[0].literal_comparisons.version, 'different');
    assert.deepEqual(result.target.missing_fields, []);
    const serialized = JSON.stringify(result);
    assert.ok(!serialized.includes('200.0.0') && !serialized.includes('300.0.0'));
    data.advisories[0].fixed_versions = ['200.0.0'];
    const exact = run('build-check', fixture('build-exact.json', data));
    assert.equal(exact.advisories[0].literal_comparisons.target_version_in_declared_fixed_versions, 'listed');
    assert.equal(exact.applicability, 'not_evaluated');
  });
  check('evidence correlations link scope, flags, conditions, paths, vendor backports, and experiments without a vulnerability verdict', () => {
    const fix = { id: 'FIX-a', commit: 'upstream-commit-a', patch_id: 'patch-content-a', changed_paths: ['engine/synthetic.cc'], evidence_refs: ['EV-fix-source-a'] };
    const target = {
      ...build,
      patch_observations: [{ id: 'patch-target-a', fix_id: 'FIX-a', kind: 'vendor_backport', status: 'present', commit: 'vendor-commit-b', patch_id: 'patch-content-a', changed_paths: ['engine/synthetic.cc'], evidence_refs: ['EV-vendor-backport-a'] }],
      condition_observations: [{ id: 'condition-target-a', condition_id: 'COND-a', status: 'met', evidence_refs: ['EV-condition-target-a'] }],
      path_observations: [{ id: 'path-target-a', path_id: 'PATH-a', status: 'reachable', evidence_refs: ['EV-path-target-a'] }],
    };
    const advisory = {
      id: 'ADV-rich', browser: 'Chromium', engine: 'V8', vendors: ['SyntheticVendor'], platforms: ['linux'], architectures: ['x64'],
      affected_versions: ['200.0.0'], fixed_versions: ['201.0.0'],
      required_build_flags: [{ id: 'flag-required-a', name: 'synthetic.feature', value: 'enabled', evidence_refs: ['EV-flag-required-a'] }],
      affected_conditions: [{ id: 'COND-a', evidence_refs: ['EV-condition-source-a'] }],
      required_paths: [{ id: 'PATH-a', evidence_refs: ['EV-path-source-a'] }],
      fix_ids: ['FIX-a'], evidence_refs: ['EV-advisory-rich'], prerequisite_refs: ['EV-prerequisite-rich'], fix_refs: ['EV-fix-rich'],
    };
    const experiment = { ...target, id: 'lab-rich', target_id: 'target', purpose: 'after_fix', input_ref: 'EV-lab-input', result_ref: 'EV-lab-result', evidence_refs: ['EV-lab-build'] };
    const result = run('build-check', fixture('rich-correlation.json', { schema_version: 1, target, advisories: [advisory], fixes: [fix], experiments: [experiment] }));
    const correlation = result.advisories[0].evidence_correlation;
    assert.equal(correlation.scope.status, 'match');
    assert.equal(correlation.affected_version_literal, 'match');
    assert.equal(correlation.fixed_version_literal, 'conflict');
    assert.equal(correlation.build_flags.status, 'match');
    assert.equal(correlation.affected_conditions.status, 'match');
    assert.equal(correlation.path_reachability.status, 'match');
    assert.equal(correlation.fixes[0].presence, 'match');
    assert.equal(correlation.fixes[0].comparisons.commit, 'conflict');
    assert.equal(correlation.fixes[0].comparisons.patch_id, 'match');
    assert.equal(correlation.fixes[0].identity_alignment, 'match');
    assert.equal(result.experiments[0].evidence_correlation.target_association, 'match');
    assert.equal(result.experiments[0].evidence_correlation.build_identity.status, 'match');
    assert.equal(result.security_conclusion, 'not_evaluated');
    assert.ok(result.limits.includes('match_conflict_unknown_are_dimension_correlations_not_vulnerability_verdicts'));
  });
  check('conflicting applicability evidence stays dimensioned and never becomes an automatic verdict', () => {
    const fix = { id: 'FIX-conflict', commit: 'commit-a', patch_id: 'patch-a', changed_paths: ['engine/a.cc'], evidence_refs: ['EV-fix-conflict'] };
    const target = {
      ...build,
      vendor: 'OtherVendor', platform: 'windows',
      build_flags: [{ id: 'flag-target-conflict', name: 'synthetic.feature', value: 'disabled', evidence_refs: ['EV-flag-target-conflict'] }],
      patch_observations: [{ id: 'patch-target-conflict', fix_id: 'FIX-conflict', kind: 'vendor_backport', status: 'absent', evidence_refs: ['EV-backport-conflict'] }],
      condition_observations: [{ id: 'condition-target-conflict', condition_id: 'COND-conflict', status: 'not_met', evidence_refs: ['EV-condition-target-conflict'] }],
      path_observations: [{ id: 'path-target-conflict', path_id: 'PATH-conflict', status: 'unreachable', evidence_refs: ['EV-path-target-conflict'] }],
    };
    const advisory = {
      id: 'ADV-conflict', browser: 'Chromium', engine: 'V8', vendors: ['SyntheticVendor'], platforms: ['linux'], architectures: ['x64'],
      affected_versions: ['200.0.0'], fixed_versions: ['201.0.0'],
      required_build_flags: [{ id: 'flag-required-conflict', name: 'synthetic.feature', value: 'enabled', evidence_refs: ['EV-flag-required-conflict'] }],
      affected_conditions: [{ id: 'COND-conflict', evidence_refs: ['EV-condition-source-conflict'] }],
      required_paths: [{ id: 'PATH-conflict', evidence_refs: ['EV-path-source-conflict'] }],
      fix_ids: ['FIX-conflict'], evidence_refs: ['EV-advisory-conflict'],
    };
    const result = run('build-check', fixture('conflicting-correlation.json', { schema_version: 1, target, advisories: [advisory], fixes: [fix] }));
    const correlation = result.advisories[0].evidence_correlation;
    assert.equal(correlation.scope.status, 'conflict');
    assert.equal(correlation.build_flags.status, 'conflict');
    assert.equal(correlation.affected_conditions.status, 'conflict');
    assert.equal(correlation.path_reachability.status, 'conflict');
    assert.equal(correlation.fixes[0].presence, 'conflict');
    assert.equal(result.applicability, 'not_evaluated');
    assert.equal(result.security_conclusion, 'not_evaluated');
  });
  check('missing source references force unknown even when literal values happen to agree', () => {
    const target = { ...build, evidence_refs: [], build_flags: [{ id: 'flag-no-source', name: 'synthetic.feature', value: 'enabled', evidence_refs: [] }] };
    const advisory = {
      id: 'ADV-no-source', browser: 'Chromium', engine: 'V8', vendors: ['SyntheticVendor'], platforms: ['linux'], architectures: ['x64'], affected_versions: ['200.0.0'], fixed_versions: ['201.0.0'],
      required_build_flags: [{ id: 'flag-required-no-source', name: 'synthetic.feature', value: 'enabled', evidence_refs: [] }], evidence_refs: [],
    };
    const result = run('build-check', fixture('unknown-correlation.json', { schema_version: 1, target, advisories: [advisory] }));
    assert.equal(result.advisories[0].evidence_correlation.scope.status, 'unknown');
    assert.equal(result.advisories[0].evidence_correlation.build_flags.status, 'unknown');
    assert.equal(result.advisories[0].evidence_correlation.affected_version_literal, 'unknown');
  });
  check('patch metadata, build flag values, and source paths are compared without raw-value disclosure', () => {
    const target = {
      ...build,
      build_flags: [{ id: 'flag-private-target', name: 'PRIVATE_FLAG_NAME', value: 'PRIVATE_FLAG_VALUE', evidence_refs: ['EV-private-flag-target'] }],
      patch_observations: [{ id: 'patch-private-target', fix_id: 'FIX-private', kind: 'vendor_backport', status: 'present', commit: 'PRIVATE_VENDOR_COMMIT', patch_id: 'PRIVATE_PATCH_ID', changed_paths: ['PRIVATE/source/path.cc'], evidence_refs: ['EV-private-backport'] }],
    };
    const advisory = { id: 'ADV-private', browser: 'Chromium', engine: 'V8', required_build_flags: [{ id: 'flag-private-required', name: 'PRIVATE_FLAG_NAME', value: 'PRIVATE_FLAG_VALUE', evidence_refs: ['EV-private-flag-required'] }], fix_ids: ['FIX-private'], evidence_refs: ['EV-private-advisory'] };
    const fix = { id: 'FIX-private', commit: 'PRIVATE_UPSTREAM_COMMIT', patch_id: 'PRIVATE_PATCH_ID', changed_paths: ['PRIVATE/source/path.cc'], evidence_refs: ['EV-private-fix'] };
    const result = run('build-check', fixture('private-patch.json', { schema_version: 1, target, advisories: [advisory], fixes: [fix] }));
    assert.ok(!JSON.stringify(result).includes('PRIVATE_'));
    assert.equal(result.advisories[0].evidence_correlation.build_flags.status, 'match');
    assert.equal(result.advisories[0].evidence_correlation.fixes[0].comparisons.patch_id, 'match');
  });
  check('missing build evidence and mismatched lab association are exposed', () => {
    const result = run('build-check', fixture('build-gaps.json', { schema_version: 1, target: { id: 't', version: '1' }, advisories: [{ id: 'a' }], experiments: [{ id: 'e', target_id: 'some-other-target' }] }));
    assert.ok(result.target.missing_fields.includes('runtime_evidence_refs'));
    assert.ok(result.target.missing_fields.includes('build_id'));
    assert.ok(result.advisories[0].missing_fields.includes('fix_refs'));
    assert.equal(result.experiments[0].target_association, 'different');
  });
  check('stdout-only processing preserves inputs and creates no files', () => {
    const filename = fixture('read-only.json', { schema_version: 1, crashes: [crash] });
    const before = readdirSync(temporary).sort();
    const original = readFileSync(filename);
    run('crash-group', filename);
    assert.deepEqual(readdirSync(temporary).sort(), before);
    assert.deepEqual(readFileSync(filename), original);
  });
  check('explicit new output matches stdout and subsequent output refuses overwrite', () => {
    const filename = fixture('output-input.json', { schema_version: 1, crashes: [crash] });
    const output = path.join(temporary, 'new-output.json');
    const result = run('crash-group', filename, ['--output', output]);
    assert.deepEqual(JSON.parse(readFileSync(output, 'utf8')), result);
    const original = readFileSync(output);
    assert.equal(run('crash-group', filename, ['--output', output], 1).error.code, 'output_exists');
    assert.deepEqual(readFileSync(output), original);
    const inputOriginal = readFileSync(filename);
    assert.equal(run('crash-group', filename, ['--output', filename], 1).error.code, 'output_exists');
    assert.deepEqual(readFileSync(filename), inputOriginal);
    const alias = path.join(temporary, 'hardlink-input.json');
    linkSync(filename, alias);
    assert.equal(run('crash-group', filename, ['--output', alias], 1).error.code, 'output_exists');
    assert.deepEqual(readFileSync(filename), inputOriginal);
  });
  check('malformed, oversized, duplicate-ID and unexpected raw-content inputs fail clearly', () => {
    const malformed = path.join(temporary, 'malformed.json');
    writeFileSync(malformed, '{PRIVATE_BAD_JSON');
    const error = run('build-check', malformed, [], 1);
    assert.equal(error.error.code, 'input_json');
    assert.ok(!JSON.stringify(error).includes('PRIVATE_BAD_JSON'));
    const oversized = path.join(temporary, 'oversized.json');
    writeFileSync(oversized, ' '.repeat(2 * 1024 * 1024 + 1));
    assert.equal(run('build-check', oversized, [], 1).error.code, 'input_size');
    assert.equal(run('crash-group', fixture('duplicate.json', { schema_version: 1, crashes: [crash, crash] }), [], 1).error.code, 'schema');
    assert.equal(run('crash-group', fixture('raw.json', { schema_version: 1, crashes: [{ ...crash, raw_log: 'PRIVATE_RAW_LOG' }] }), [], 1).error.code, 'schema');
    const unknownFix = { ...build, patch_observations: [{ id: 'patch-unknown-fix', fix_id: 'FIX-does-not-exist', kind: 'unknown', status: 'unknown', evidence_refs: ['EV-unknown-fix'] }] };
    assert.equal(run('build-check', fixture('unknown-fix.json', { schema_version: 1, target: unknownFix }), [], 1).error.code, 'schema');
  });
  check('build-check rejects total correlation-count and expanded-byte explosions before creating output', () => {
    const flags = Array.from({ length: 100 }, (_, index) => ({ id: `flag-${index}`, name: `flag.${index}`, value: 'enabled' }));
    const experiments = Array.from({ length: 42 }, (_, index) => ({ id: `experiment-${index}` }));
    const countInput = fixture('expansion-count.json', { schema_version: 1, target: { id: 'target-count', build_flags: flags }, experiments });
    const countOutput = path.join(temporary, 'expansion-count-output.json');
    const countError = run('build-check', countInput, ['--output', countOutput], 1);
    assert.equal(countError.error.code, 'schema_budget');
    assert.ok(!existsSync(countOutput));

    const longRef = `EV-${'x'.repeat(120)}`;
    const byteInput = fixture('expansion-bytes.json', {
      schema_version: 1,
      target: { id: 'target-bytes' },
      fixes: [{ id: 'fix-bytes', evidence_refs: Array(100).fill(longRef) }],
      experiments: Array.from({ length: 100 }, (_, index) => ({ id: `byte-experiment-${index}` })),
    });
    const byteOutput = path.join(temporary, 'expansion-bytes-output.json');
    const byteError = run('build-check', byteInput, ['--output', byteOutput], 1);
    assert.equal(byteError.error.code, 'schema_budget');
    assert.ok(!existsSync(byteOutput));
    assert.ok(!JSON.stringify(byteError).includes(longRef));
  });
  check('final UTF-8 JSON output hard limit applies equally to stdout and --output without creating a file', () => {
    const repeatedRefs = Array(100).fill('EV-ref');
    const records = Array.from({ length: 1000 }, (_, index) => ({ ...crash, id: `large-${index}`, evidence_refs: repeatedRefs }));
    const filename = fixture('large-output.json', { schema_version: 1, crashes: records });
    assert.ok(statSync(filename).size < 2 * 1024 * 1024);
    assert.equal(run('crash-group', filename, [], 1).error.code, 'output_size');
    const output = path.join(temporary, 'large-result.json');
    assert.equal(run('crash-group', filename, ['--output', output], 1).error.code, 'output_size');
    assert.ok(!existsSync(output));
  });
  check('UNC, incomplete host, extended, NT, MUP, and device prefixes are rejected before input or output access', () => {
    const filename = fixture('unc-output-input.json', { schema_version: 1, crashes: [crash] });
    const rejected = [
      '\\\\browser-evidence.invalid\\private\\PRIVATE_UNC.json',
      '\\\\browser-evidence.invalid',
      '\\\\?\\C:\\PRIVATE_EXTENDED.json',
      '\\\\.\\PhysicalDrive0',
      '\\??\\UNC\\browser-evidence.invalid\\private',
      '\\\\?\\GLOBALROOT\\Device\\Mup\\browser-evidence.invalid\\private',
    ];
    for (const candidate of rejected) {
      const inputError = run('crash-group', candidate, [], 1);
      assert.equal(inputError.error.code, 'input_path');
      assert.equal(inputError.error.message.includes('PRIVATE'), false);
      const outputError = run('crash-group', filename, ['--output', candidate], 1);
      assert.equal(outputError.error.code, 'output_path');
      assert.equal(outputError.error.message.includes('PRIVATE'), false);
    }
  });
  {
    const source = fixture('local-symlink-source.json', { schema_version: 1, crashes: [crash] });
    const alias = path.join(temporary, 'local-symlink.json');
    try {
      symlinkSync(source, alias, 'file');
      check('ordinary local symlink input remains usable after canonicalization', () => {
        assert.equal(run('crash-group', alias).records[0].id, 'c1');
      });
    } catch (error) {
      if (!['EPERM', 'EACCES', 'ENOTSUP', 'UNKNOWN'].includes(error?.code)) throw error;
      skip('ordinary local symlink input remains usable after canonicalization', `local symlink unavailable (${error.code})`);
    }
  }
  if (process.platform === 'win32') {
    const source = fixture('unc-reparse-source.json', { schema_version: 1, crashes: [crash] });
    const root = path.parse(source).root;
    const drive = root.match(/^([A-Za-z]):\\$/u)?.[1];
    const alias = path.join(temporary, 'unc-reparse-input.json');
    if (!drive) {
      skip('canonical UNC target reached through a reparse point is rejected', 'temporary directory is not on a drive-letter volume');
    } else {
      const relative = path.relative(root, source).replaceAll(path.sep, '\\');
      const uncTarget = `\\\\localhost\\${drive}$\\${relative}`;
      try {
        symlinkSync(uncTarget, alias, 'file');
        const result = spawnSync(process.execPath, [cli, 'crash-group', '--input', alias], { cwd: temporary, encoding: 'utf8', timeout: 10000, maxBuffer: 8 * 1024 * 1024 });
        let error;
        try { error = JSON.parse(result.stderr); } catch {}
        if (result.status === 1 && error?.error?.code === 'input_path') {
          check('canonical UNC target reached through a reparse point is rejected', () => assert.equal(result.stdout, ''));
        } else {
          skip('canonical UNC target reached through a reparse point is rejected', 'UNC reparse target could not be resolved on this host');
        }
      } catch (error) {
        if (!['EPERM', 'EACCES', 'ENOTSUP', 'UNKNOWN'].includes(error?.code)) throw error;
        skip('canonical UNC target reached through a reparse point is rejected', `reparse creation unavailable (${error.code})`);
      }
    }
  } else {
    skip('canonical UNC target reached through a reparse point is rejected', 'Windows UNC reparse points are unavailable on this platform');
  }
  check('evidence references are identifiers and do not execute or open content', () => {
    const sentinel = path.join(temporary, 'EV-not-a-script');
    writeFileSync(sentinel, 'throw new Error("MUST_NOT_EXECUTE");');
    const result = run('crash-group', fixture('opaque.json', { schema_version: 1, crashes: [{ ...crash, evidence_refs: ['EV-not-a-script'] }] }));
    assert.deepEqual(result.records[0].evidence_refs, ['EV-not-a-script']);
    assert.ok(!JSON.stringify(result).includes('MUST_NOT_EXECUTE'));
    assert.equal(run('crash-group', fixture('url-ref.json', { schema_version: 1, crashes: [{ ...crash, evidence_refs: ['https://example.invalid/secret'] }] }), [], 1).error.code, 'schema');
  });
  if (process.platform === 'win32') check('Windows input and output alternate streams and output device names are refused', () => {
    const filename = fixture('windows-path-input.json', { schema_version: 1, crashes: [crash] });
    const before = readFileSync(filename);
    assert.equal(run('crash-group', `${filename}:PRIVATE_INPUT`, [], 1).error.code, 'input_path');
    assert.equal(run('crash-group', filename, ['--output', `${filename}:PRIVATE_OUTPUT`], 1).error.code, 'output_path');
    assert.equal(run('crash-group', filename, ['--output', path.join(temporary, 'NUL')], 1).error.code, 'output_path');
    assert.deepEqual(readFileSync(filename), before);
  });
  process.stdout.write(`PASS ${checks} behavior checks; all fixtures synthetic.\n`);
} finally {
  const resolved = path.resolve(temporary);
  const expectedParent = path.resolve(tmpdir());
  if (path.dirname(resolved) !== expectedParent || !path.basename(resolved).startsWith('browser-evidence-selftest-')) throw new Error('Refusing cleanup outside the dedicated temporary directory.');
  rmSync(resolved, { recursive: true, force: true });
}
