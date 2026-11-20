// Relabel already received legacy metadata only. No I/O or payload inspection.
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const own = (value, key) => Object.hasOwn(value, key);
const legacyVerdict = value => value === 'INJECTABLE' || value === 'SUSPECT';

// Keep both values if a mixed record already contains a different modern alias.
function rename(value, oldKey, newKey) {
  if (!own(value, oldKey)) return;
  if (!own(value, newKey)) value[newKey] = value[oldKey];
  else if (!Object.is(value[newKey], value[oldKey])) {
    const prior = own(value, 'legacyMetadataConflicts') ? value.legacyMetadataConflicts : [];
    value.legacyMetadataConflicts = [
      ...(Array.isArray(prior) ? prior : [prior]),
      { field: newKey, legacyValue: value[oldKey], currentValue: value[newKey], validation: 'unverified' },
    ];
  }
  delete value[oldKey];
}

function relabelPositionAccounting(value) {
  if (!record(value) || !own(value, 'positionsTested')) return value;
  const result = { ...value };
  rename(result, 'positionsTested', 'legacyPositionsAttempted');
  result.positionAccounting = 'legacy-declared-attempts-unverified';
  return result;
}

const NOTES = {
  sqliAutoProbe: 'CANDIDATE/SIGNAL are unverified legacy observations, not confirmed vulnerabilities. Original signal strings and request/response evidence are retained without re-evaluation. legacyPositionsAttempted preserves the old declared attempt count; actual execution and sequence completeness have not been verified. Independent semantic, identity and business-impact checks remain required.',
  sqliProvePoc: 'comparisonChannel is a legacy channel label, not confirmation of injection or business impact. Original evidence and actual values are retained without re-evaluation. Independent semantic, identity and business-effect checks remain required.',
  authMatrixTest: 'HTTP 2xx and identical response hashes describe transport/body observations only. Business access remains unverified. Check identity, object ownership, public/shared policy and actual read/write effect before concluding an authorization vulnerability.',
  idorProbe: 'HTTP 2xx and distinct response hashes describe transport/body observations only. Business access remains unverified. Check identity, object ownership, public/shared policy and actual data/action before concluding an authorization vulnerability.',
};

/**
 * Accept the structured result of one named tool, before output serialization.
 * Only exact legacy metadata slots of these four tools are considered. Business
 * data, nested response bodies, raw artifacts and modern-only records pass through.
 * This function neither adds validated counts nor reclassifies observed signals.
 */
export function normalizeLegacyToolResultMetadata(toolName, value) {
  if (!record(value)) return value;
  if (toolName === 'sqliAutoProbe') {
    const summary = record(value.summary) ? value.summary : null;
    const results = Array.isArray(value.results) ? value.results : [];
    const hasOldSummary = summary && (own(summary, 'injectable') || own(summary, 'suspect'));
    const hasOldVerdict = results.some(result => record(result) && Array.isArray(result.findings) &&
      result.findings.some(finding => record(finding) && legacyVerdict(finding.verdict)));
    if (!hasOldSummary && !hasOldVerdict) return value;
    const result = { ...value, note: NOTES.sqliAutoProbe };
    if (summary) {
      result.summary = { ...relabelPositionAccounting(summary) };
      rename(result.summary, 'injectable', 'candidate');
      rename(result.summary, 'suspect', 'signal');
    }
    if (Array.isArray(value.results)) result.results = results.map(item => {
      if (!record(item)) return item;
      const next = relabelPositionAccounting(item);
      if (!Array.isArray(item.findings) || !item.findings.some(finding =>
        record(finding) && legacyVerdict(finding.verdict))) return next;
      return { ...next, findings: item.findings.map(finding => {
        if (!record(finding) || !legacyVerdict(finding.verdict)) return finding;
        return { ...finding, verdict: finding.verdict === 'INJECTABLE' ? 'CANDIDATE' : 'SIGNAL' };
      }) };
    });
    return result;
  }
  if (toolName === 'sqliProvePoc' && record(value.summary) && own(value.summary, 'injectionConfirmedBy')) {
    const result = { ...value, summary: { ...value.summary }, note: NOTES.sqliProvePoc };
    rename(result.summary, 'injectionConfirmedBy', 'comparisonChannel');
    return result;
  }
  if (toolName === 'authMatrixTest' && own(value, 'identitiesWith2xx')) {
    const result = { ...value, note: NOTES.authMatrixTest };
    rename(result, 'identitiesWith2xx', 'identitiesWithTransport2xx');
    return result;
  }
  if (toolName === 'idorProbe' && own(value, 'accessible2xx')) {
    const result = { ...value, note: NOTES.idorProbe };
    rename(result, 'accessible2xx', 'transport2xxValues');
    rename(result, 'distinctBodyCount', 'distinctTransport2xxBodyCount');
    return result;
  }
  return value;
}
