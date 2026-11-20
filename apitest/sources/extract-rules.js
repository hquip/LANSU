// HaE-style extraction ruleset used by the `extractSecrets` MCP tool.
// Each rule: { group, name, regex, sflt?, sensitive, color }
//  - regex : primary match pattern (String.raw so backslashes are literal)
//  - sflt  : optional secondary regex; a match is kept only if it ALSO matches sflt
//  - sensitive : HaE semantics = case-SENSITIVE when true (case-insensitive when false)
// Edit freely; extractSecrets compiles each rule independently and skips any that fail.
export default [
  // ── Fingerprint ─────────────────────────────────────────────
  { group: 'Fingerprint', name: 'Shiro', sensitive: true, color: 'green', regex: String.raw`(=deleteMe|rememberMe=)` },
  { group: 'Fingerprint', name: 'JSON Web Token', sensitive: true, color: 'green', regex: String.raw`(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9._-]{10,}|eyJ[A-Za-z0-9_\/+-]{10,}\.[A-Za-z0-9._\/+-]{10,})` },
  { group: 'Fingerprint', name: 'Swagger UI', sensitive: false, color: 'red', regex: String.raw`((swagger-ui.html)|("swagger":)|(Swagger UI)|(swaggerUi)|(swaggerVersion))` },
  { group: 'Fingerprint', name: 'Ueditor', sensitive: false, color: 'green', regex: String.raw`(ueditor\.(config|all)\.js)` },
  { group: 'Fingerprint', name: 'Druid', sensitive: false, color: 'orange', regex: String.raw`(Druid Stat Index)` },
  { group: 'Fingerprint', name: 'PDF.js Viewer', sensitive: false, color: 'green', regex: String.raw`(pdf.worker)` },
  { group: 'Fingerprint', name: 'Vite DevMode', sensitive: true, color: 'red', regex: String.raw`(/\@vite/client)` },

  // ── Maybe Vulnerability ─────────────────────────────────────
  { group: 'Maybe Vulnerability', name: 'Java Deserialization', sensitive: false, color: 'yellow', regex: String.raw`(javax\.faces\.ViewState)` },
  { group: 'Maybe Vulnerability', name: 'Debug Logic Parameters', sensitive: false, color: 'cyan', regex: String.raw`((access=)|(adm=)|(admin=)|(alter=)|(cfg=)|(clone=)|(config=)|(create=)|(dbg=)|(debug=)|(delete=)|(disable=)|(edit=)|(enable=)|(exec=)|(execute=)|(grant=)|(load=)|(make=)|(modify=)|(rename=)|(reset=)|(root=)|(shell=)|(test=)|(toggl=))` },
  { group: 'Maybe Vulnerability', name: 'URL As A Value', sensitive: false, color: 'cyan', regex: String.raw`(=(https?)(://|%3a%2f%2f))` },
  { group: 'Maybe Vulnerability', name: 'Upload Form', sensitive: false, color: 'yellow', regex: String.raw`(type\=\"file\")` },
  { group: 'Maybe Vulnerability', name: 'DoS Paramters', sensitive: false, color: 'cyan', regex: String.raw`((size=)|(page=)|(num=)|(limit=)|(start=)|(end=)|(count=))` },
  { group: 'Maybe Vulnerability', name: 'Passwd File', sensitive: true, color: 'red', regex: String.raw`(/root:/bin/bash)` },
  { group: 'Maybe Vulnerability', name: 'Win.ini File', sensitive: true, color: 'red', regex: String.raw`(for 16-bit app)` },

  // ── Basic Information ───────────────────────────────────────
  { group: 'Basic Information', name: 'Email', sensitive: false, color: 'yellow',
    regex: String.raw`(\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,5}\b)`,
    sflt: String.raw`^((?!.*\.(jpg|jpeg|png|gif|bmp|webp|svg|tiff|ico?)$).*@.*\..*)$` },
  { group: 'Basic Information', name: 'Chinese IDCard', sensitive: true, color: 'orange', regex: String.raw`[^0-9]((\d{8}(0\d|10|11|12)([0-2]\d|30|31)\d{3}$)|(\d{6}(18|19|20)\d{2}(0[1-9]|10|11|12)([0-2]\d|30|31)\d{3}(\d|X|x)))[^0-9]` },
  { group: 'Basic Information', name: 'Chinese Mobile Number', sensitive: false, color: 'orange', regex: String.raw`[^\w]((?:(?:\+|0{0,2})86)?1(?:(?:3[\d])|(?:4[5-79])|(?:5[0-35-9])|(?:6[5-7])|(?:7[0-8])|(?:8[\d])|(?:9[189]))\d{8})[^\w]` },
  { group: 'Basic Information', name: 'Internal IP Address', sensitive: true, color: 'cyan', regex: String.raw`[^0-9]((127\.0\.0\.1)|(10\.\d{1,3}\.\d{1,3}\.\d{1,3})|(172\.((1[6-9])|(2\d)|(3[01]))\.\d{1,3}\.\d{1,3})|(192\.168\.\d{1,3}\.\d{1,3}))` },
  { group: 'Basic Information', name: 'MAC Address', sensitive: true, color: 'green', regex: String.raw`(^([a-fA-F0-9]{2}(:[a-fA-F0-9]{2}){5})|[^a-zA-Z0-9]([a-fA-F0-9]{2}(:[a-fA-F0-9]{2}){5}))` },

  // ── Sensitive Information ───────────────────────────────────
  { group: 'Sensitive Information', name: 'Cloud Key', sensitive: false, color: 'yellow', regex: String.raw`(((access)(|-|_)(key)(|-|_)(id|secret))|(LTAI[a-z0-9]{12,20}))` },
  { group: 'Sensitive Information', name: 'Windows File/Dir Path', sensitive: true, color: 'green', regex: String.raw`[^\w]([a-zA-Z]:\\\\?(?:[^<>:/\\|?*]+\\\\?)*)([^<>:/\\|?*]+(?:\.[^<>:/\\|?*]+)?)` },
  { group: 'Sensitive Information', name: 'Password Field', sensitive: false, color: 'yellow', regex: String.raw`(((|\\)(|'|")(|[\.\w]{1,32})([p](ass|wd|asswd|assword))(|[\.\w]{1,32})(|\\)(|'|")( |)(:|[=]{1,3}|![=]{1,2}|[\)]{0,1}\.val\()( |)(|\\)('|")([^'"]+?)(|\\)('|")(|,|\)))|((|\\)('|")([^'"]+?)(|\\)('|")(|\\)(|'|")( |)(:|[=]{1,3}|![=]{1,2})( |)(|[\.\w]{1,32})([p](ass|wd|asswd|assword))(|[\.\w]{1,32})(|\\)(|'|")))` },
  { group: 'Sensitive Information', name: 'Username Field', sensitive: false, color: 'green', regex: String.raw`(((|\\)(|'|")(|[\.\w]{1,32})(([u](ser|name|sername))|(account)|((((create|update)((d|r)|(by|on|at)))|(creator))))(|[\.\w]{1,32})(|\\)(|'|")( |)(:|[=]{1,3}|![=]{1,2}|[\)]{0,1}\.val\()( |)(|\\)('|")([^'"]+?)(|\\)('|")(|,|\)))|((|\\)('|")([^'"]+?)(|\\)('|")(|\\)(|'|")( |)(:|[=]{1,3}|![=]{1,2})( |)(|[\.\w]{1,32})(([u](ser|name|sername))|(account)|((((create|update)((d|r)|(by|on|at)))|(creator))))(|[\.\w]{1,32})(|\\)(|'|")))` },
  { group: 'Sensitive Information', name: 'WeCom Key', sensitive: false, color: 'green', regex: String.raw`((corp)(id|secret))` },
  { group: 'Sensitive Information', name: 'JDBC Connection', sensitive: false, color: 'yellow', regex: String.raw`(jdbc:[a-z:]+://[a-z0-9\.\-_:;=/@?,&]+)` },
  { group: 'Sensitive Information', name: 'Authorization Header', sensitive: false, color: 'yellow', regex: String.raw`((basic [a-z0-9=:_\+\/-]{5,100})|(bearer [a-z0-9_.=:_\+\/-]{5,100}))` },
  { group: 'Sensitive Information', name: 'Sensitive Field', sensitive: false, color: 'yellow', regex: String.raw`(((|\\)(|'|")(|[\.\w]{1,32})(key|secret|token|config|auth|access|admin|ticket)(|[\.\w]{1,32})(|\\)(|'|")( |)(:|[=]{1,3}|![=]{1,2}|[\)]{0,1}\.val\()( |)(|\\)('|")([^'"]+?)(|\\)('|")(|,|\)))|((|\\)('|")([^'"]+?)(|\\)('|")(|\\)(|'|")( |)(:|[=]{1,3}|![=]{1,2})( |)(|[\.\w]{1,32})(key|secret|token|config|auth|access|admin|ticket)(|[\.\w]{1,32})(|\\)(|'|")))` },
  { group: 'Sensitive Information', name: 'Mobile Number Field', sensitive: false, color: 'green', regex: String.raw`(((|\\)(|'|")(|[\.\w]{1,32})(mobile|phone|sjh|shoujihao|concat)(|[\.\w]{1,32})(|\\)(|'|")( |)(:|[=]{1,3}|![=]{1,2}|[\)]{0,1}\.val\()( |)(|\\)('|")([^'"]+?)(|\\)('|")(|,|\)))|((|\\)('|")([^'"]+?)(|\\)('|")(|\\)(|'|")( |)(:|[=]{1,3}|![=]{1,2})( |)(|[\.\w]{1,32})(mobile|phone|sjh|shoujihao|concat)(|[\.\w]{1,32})(|\\)(|'|")))` },
  { group: 'Sensitive Information', name: 'Userinfo In Link', sensitive: false, color: 'green',
    regex: String.raw`(?:"|'|\`)(((?:[a-zA-Z]{1,10}://|//)[^"'/]{1,}\.[a-zA-Z]{2,}[^"']{0,})|((?:/|\.\./|\./)[^"'><,;|*()(%%$^/\\\[\]][^"'><,;|()]{1,})|([a-zA-Z0-9_\-/]{1,}/[a-zA-Z0-9_\-/]{1,}\.(?:[a-zA-Z]{1,4}|action)(?:[\?|#][^"|']{0,}|))|([a-zA-Z0-9_\-/]{1,}/[a-zA-Z0-9_\-/]{3,}(?:[\?|#][^"|']{0,}|))|([a-zA-Z0-9_\-]{1,}\.(?:\w)(?:[\?|#][^"|']{0,}|)))(?:"|'|\`)`,
    sflt: String.raw`((([p](ass|wd|asswd|assword))|(([u](ser|name|sername))|(account)|((((create|update)((d|r)|(by|on|at)))|(creator)))))=[\.\w]{1,32})` },
  { group: 'Sensitive Information', name: 'User Identity', sensitive: false, color: 'green', regex: String.raw`(\b(?:(localStorage|sessionStorage)\.(setItem|getItem)|setCookie|Cookies\.set)\s*\(\s*['"](.+?)['"].*?)` },

  // ── Other ───────────────────────────────────────────────────
  { group: 'Other', name: 'Linkfinder', sensitive: true, color: 'gray', regex: String.raw`(?:"|'|\`)(((?:[a-zA-Z]{1,10}://|//)[^"'/]{1,}\.[a-zA-Z]{2,}[^"']{0,})|((?:/|\.\./|\./)[^"'><,;|*()(%%$^/\\\[\]][^"'><,;|()]{1,})|([a-zA-Z0-9_\-/]{1,}/[a-zA-Z0-9_\-/]{1,}\.(?:[a-zA-Z]{1,4}|action)(?:[\?|#][^"|']{0,}|))|([a-zA-Z0-9_\-/]{1,}/[a-zA-Z0-9_\-/]{3,}(?:[\?|#][^"|']{0,}|))|([a-zA-Z0-9_\-]{1,}\.(?:\w)(?:[\?|#][^"|']{0,}|)))(?:"|'|\`)` },
  { group: 'Other', name: 'Source Map', sensitive: false, color: 'pink', regex: String.raw`(\.js\.map)` },
  { group: 'Other', name: 'Create Script', sensitive: false, color: 'green', regex: String.raw`(\{[^{}]*\}\s*\[[^\s]*\]\s*\+\s*"[^\s]*\.js")`, sflt: String.raw`"?([\w].*?)"?:"(.*?)"` },
  { group: 'Other', name: 'URL Schemes', sensitive: false, color: 'yellow', regex: String.raw`(\b(?![\w]{0,10}?https?://)(([A-Za-z0-9-\.]{1,20})://([-\w+&@#/%?=~_|!:,.;]*[-\w+&@#/%=~_|])?))` },
  { group: 'Other', name: 'Router Push', sensitive: false, color: 'magenta', regex: String.raw`(\$router\.push)` },
  { group: 'Other', name: 'All URL', sensitive: true, color: 'gray', regex: String.raw`(https?://[-A-Za-z0-9+&@#/%?=~_|!:,.;一-鿿]+[-A-Za-z0-9+&@#/%=~_|])` },
  { group: 'Other', name: '302 Location', sensitive: false, color: 'gray', regex: String.raw`Location: ([^\r\n]*)` },
  { group: 'Other', name: 'OSKeys', sensitive: true, color: 'gray', regex: String.raw`<Key>(.*?)</Key>` }
];
