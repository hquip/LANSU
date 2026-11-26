#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
render_report.py —— 把结构化漏洞报告数据 (report.json) 套同目录 template.docx 直接渲染为干净 DOCX。

设计目标（单一 report 技能自包含、直接出正式报告）：
  - 不存在草稿模式、草稿目录或任何【待复核草稿】前缀/水印，直接输出干净 DOCX 报告到目标路径（相对文件名默认落 Desktop/SRC报告）。
  - 如需绑定复核 JSON 哈希，可按需传 --review 与 --task-root。
  - 强制中文正文=微软雅黑、全文纯黑（模板 Normal 是 Calibri，中文会 fallback，必须显式设）。
  - PoC 原始请求块西文用等宽字体（Consolas）、中文用微软雅黑，整段保留、不打码。
  - 每个复现 Step 的截图经 Pillow 真解码校验后内嵌；截图缺失不静默跳过，插醒目占位并以退出码 3 提示。
  - 生成后清空 docx 作者/公司等元数据（提交前脱敏自检的一环）。

用法：
  python -X utf8 render_report.py <report.json> <输出.docx> [--base-dir 截图相对路径根] [--output-dir 输出目录]
  python -X utf8 render_report.py <report.json> --validate-only
  - <report.json>  UTF-8（可带 BOM），结构见下方 SCHEMA 注释 / skills/report/report.example.json
  - <输出.docx>    绝对路径直接写入该位置；相对文件名默认写入 Desktop/SRC报告（或 --output-dir）
  - --base-dir     解析 step.shot 相对路径的根目录，默认取 report.json 所在目录

退出码：0 成功；2 参数/文件错误；3 字段或截图缺失（DOCX 已生成并标明缺口）；4 结构或文字检查未通过；5 显式 --review 校验未通过。
"""
import sys, os, json, argparse, re, tempfile, shutil, uuid, hashlib, stat, importlib.util, copy, io
from contextlib import contextmanager


def default_report_dir(env=None):
    """Literal user Desktop, independent of the Windows redirected known folder."""
    settings = os.environ if env is None else env
    user_root = settings.get('USERPROFILE') if os.name == 'nt' else settings.get('HOME')
    user_root = user_root or os.path.expanduser('~')
    if not os.path.isabs(user_root):
        raise ValueError('用户目录必须是绝对路径，未生成报告。')
    return os.path.join(user_root, 'Desktop', 'SRC报告')


def resolve_report_path(out_path, output_dir=None, env=None):
    """Resolve output .docx path: absolute paths write directly; relative names go under output_dir or Desktop/SRC报告."""
    raw = os.fspath(out_path)
    if not raw or os.path.splitext(raw)[1].lower() != '.docx':
        raise ValueError('报告输出必须是 .docx 文件路径。')
    if os.path.isabs(raw):
        selected = os.path.abspath(raw)
        if output_dir is not None:
            root = os.fspath(output_dir)
            if not root or not os.path.isabs(root):
                raise ValueError('--output-dir 必须是绝对目录。')
            root_real = os.path.normcase(os.path.realpath(root))
            selected_real = os.path.normcase(os.path.realpath(selected))
            try:
                confined = os.path.commonpath([root_real, selected_real]) == root_real
            except ValueError:
                confined = False
            if not confined or selected_real == root_real:
                raise ValueError('输出路径不在指定的 --output-dir 目录内。')
    else:
        root = os.fspath(output_dir) if output_dir is not None else default_report_dir(env)
        if not root or not os.path.isabs(root):
            raise ValueError('--output-dir 必须是绝对目录。')
        selected = os.path.abspath(os.path.join(root, raw))
        root_real = os.path.normcase(os.path.realpath(root))
        selected_real = os.path.normcase(os.path.realpath(selected))
        try:
            confined = os.path.commonpath([root_real, selected_real]) == root_real
        except ValueError:
            confined = False
        if not confined or selected_real == root_real:
            raise ValueError('相对输出路径不能跳出目标报告目录。')
    if os.path.islink(selected):
        raise ValueError('报告输出不能覆盖链接文件。')
    return selected


def protect_input_path(out_path, input_path):
    """Compare the resolved publication destination, including input aliases."""
    if input_path is not None and os.path.normcase(os.path.realpath(out_path)) == os.path.normcase(os.path.realpath(input_path)):
        raise ValueError('DOCX 输出不能覆盖 report.json 输入')


_PUBLICATION_API = None
_HTTP_INTEGRITY = None
_PLACEHOLDER_RE = re.compile(
    r'\s*(?:TODO|TBD|待填写|待核|待补充|\[(?:待填写|待核|待补充|To fill|TODO|TBD)[^\]]*\])\s*', re.I
)


def _http_integrity():
    global _HTTP_INTEGRITY
    if _HTTP_INTEGRITY is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'http_request_integrity.py')
        spec = importlib.util.spec_from_file_location('_framework_report_http_integrity', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _HTTP_INTEGRITY = module
    return _HTTP_INTEGRITY


def _validated_image_bytes(image_path):
    """Read once, verify and decode the first frame with Pillow, returning original bytes."""
    value = os.fspath(image_path)
    if value.startswith(('\\\\', '//')) or re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', value):
        raise ValueError('不支持网络图片路径')
    resolved = os.path.realpath(value)
    if resolved.startswith(('\\\\', '//')):
        raise ValueError('不支持网络图片路径')
    from PIL import Image as PillowImage, ImageFile
    if ImageFile.LOAD_TRUNCATED_IMAGES:
        raise ValueError('Pillow LOAD_TRUNCATED_IMAGES 必须为 False')
    with open(resolved, 'rb') as fh:
        payload = fh.read()
    with PillowImage.open(io.BytesIO(payload)) as picture:
        picture.verify()
    with PillowImage.open(io.BytesIO(payload)) as picture:
        picture.seek(0)
        picture.load()
    return payload


def _report_qualifications(data, final=False):
    """Validate optional top-level limitations/notes fields."""
    values, missing = {}, []
    for key in ('limitations', 'notes'):
        item = data.get(key)
        if item is None:
            continue
        if isinstance(item, str):
            if not item.strip():
                continue
            entries = [(key, item)]
        elif isinstance(item, list):
            if not all(isinstance(x, str) and x.strip() for x in item):
                raise ReportValidationError([f'{key}：数组元素必须是非空字符串'])
            if not item:
                continue
            entries = [(f'{key}[{idx}]', txt) for idx, txt in enumerate(item)]
        else:
            raise ReportValidationError([f'{key}：必须是字符串、字符串数组或 null'])
        values[key] = item
        missing.extend(p for p, txt in entries if _PLACEHOLDER_RE.fullmatch(txt))
    if final and missing:
        raise ReportValidationError(['报告说明存在未填占位符：' + ', '.join(missing)])
    return {'values': values, 'missing_fields': missing}


def _publication_api():
    """Load the sibling validator by absolute path, including library imports."""
    global _PUBLICATION_API
    if _PUBLICATION_API is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'publication_review.py')
        spec = importlib.util.spec_from_file_location('_framework_report_publication_review', path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        try:
            spec.loader.exec_module(module)
        except Exception:
            sys.modules.pop(spec.name, None)
            raise
        _PUBLICATION_API = module
    return _PUBLICATION_API


def resolve_publication_path(out_path, base=None, publication='final', output_dir=None):
    return resolve_report_path(out_path, output_dir)


def _validate_final(data, *, input_path, review_path, task_root, base, append_to=None):
    _report_qualifications(data, final=True)
    if not review_path:
        return None
    api = _publication_api()
    if append_to:
        raise api.PublicationReviewError('final_append_forbidden')
    if not input_path or not task_root:
        raise api.PublicationReviewError('final_review_required')
    token = api.validate_publication(data, report_path=input_path, review_path=review_path,
                                     task_root=task_root, base_dir=base)
    expected_images = _image_bindings(token)
    images = Document()
    for step in data['steps']:
        path = step.get('shot')
        if not isinstance(path, str) or not path.strip():
            raise api.PublicationReviewError('final_image_incomplete')
        full = path if os.path.isabs(path) else os.path.join(base, path)
        try:
            raw_image = _validated_image_bytes(full)
        except Exception:
            raise api.PublicationReviewError('final_image_unreadable') from None
        _check_image_binding(raw_image, full, expected_images)
        try:
            images.add_picture(io.BytesIO(raw_image), width=Inches(6.0))
        except Exception:
            raise api.PublicationReviewError('final_image_unreadable') from None
    token.recheck()
    return token


def _image_bindings(token):
    return {os.path.normcase(os.path.realpath(path)): digest for path, digest in token.bindings}


def _check_image_binding(payload, path, expected):
    if expected is not None:
        digest = expected.get(os.path.normcase(os.path.realpath(path)))
        if digest is None or hashlib.sha256(payload).hexdigest() != digest:
            raise _publication_api().PublicationReviewError('final_image_changed')


REPORT_LOCK_MARKER = b'framework-report-lock-v1\n'


def _report_lock_path(out_path):
    actual = os.path.realpath(out_path)
    key = hashlib.sha256(os.path.normcase(actual).encode('utf-8')).hexdigest()[:32]
    return os.path.join(os.path.dirname(actual), '.report-lock-%s.lock' % key)


@contextmanager
def _report_lock(out_path):
    """Fail promptly on concurrent helper writes; never delete another lock file."""
    lock_path = _report_lock_path(out_path)
    os.makedirs(os.path.dirname(lock_path), exist_ok=True)
    descriptor = None
    locked = False
    created = False
    binary = getattr(os, 'O_BINARY', 0)
    try:
        try:
            descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_EXCL | binary, 0o600)
            created = True
        except FileExistsError:
            observed = os.lstat(lock_path)
            if stat.S_ISLNK(observed.st_mode) or not stat.S_ISREG(observed.st_mode):
                raise ValueError('报告锁载体不是普通文件，未修改或删除该文件')
            descriptor = os.open(lock_path, os.O_RDWR | binary | getattr(os, 'O_NOFOLLOW', 0))
            opened = os.fstat(descriptor)
            if (observed.st_dev, observed.st_ino) != (opened.st_dev, opened.st_ino):
                raise ValueError('报告锁载体在打开时发生变化，未修改或删除该文件')
        os.lseek(descriptor, 0, os.SEEK_SET)
        try:
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        except OSError as exc:
            raise ValueError('报告正在由另一个操作写入，未发布新稿；该操作结束后可重试') from exc
        if created:
            written = 0
            while written < len(REPORT_LOCK_MARKER):
                size = os.write(descriptor, REPORT_LOCK_MARKER[written:])
                if not size:
                    raise OSError('报告锁标记写入未完成')
                written += size
        else:
            os.lseek(descriptor, 0, os.SEEK_SET)
            if os.read(descriptor, len(REPORT_LOCK_MARKER) + 1) != REPORT_LOCK_MARKER:
                raise ValueError('发现非本生成器的报告锁载体，未修改或删除该文件')
        yield
    finally:
        if descriptor is not None:
            try:
                if locked:
                    try:
                        os.lseek(descriptor, 0, os.SEEK_SET)
                        if os.name == 'nt':
                            import msvcrt
                            msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
                        else:
                            import fcntl
                            fcntl.flock(descriptor, fcntl.LOCK_UN)
                    except OSError:
                        # Closing our descriptor also releases its OS lock.
                        pass
            finally:
                os.close(descriptor)
from xml.etree import ElementTree

try:
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')
except Exception:
    pass

try:
    from docx import Document
    from docx.shared import Pt, Inches, Cm, Mm, RGBColor
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
except ImportError:
    sys.stderr.write("[render_report] 缺少 python-docx，请先: pip install python-docx\n")
    sys.exit(2)

# ------- report.json SCHEMA（* 必填；可选字段类型与空值限制见 validate_report）-------
# 统一使用 report 技能的 template.docx 直接生成干净正式 DOCX，无需任何外部平台模板准备步骤。
# 通用产品报告显式 report_type=product 并填写完整 product。
# {
#   "title":        "*一行漏洞标题（=文件名，谁的站+做成了啥；匿名闸/越权措辞认 vuln-report-format）",
#   "target_url":   "*人打开的站 https://...",
#   "level":        "*中危 | 高危 | 严重",
#   "level_reason": "一句定级依据（并进「漏洞等级」行，可空）",
#   "vuln_type":    "类型全称 + CWE（可空）",
#   "affected":     "影响资产：主域 + API 路径 + 关联资产（可空）",
#   "urls":         ["漏洞URL清单，一行一个，不写注解", "..."],
#   "description":  "*漏洞描述：第一人称大白话，可含 \\n 多段（根因+做成了啥+关键结论）",
#   "harms":        ["*漏洞危害，每条一行事实（有例子必举实值）", "能批量泄露/改 ..."],
#   "limitations": "可选；未验证的环节、证据范围及结论限制，也可为字符串数组；正文原样保留",
#   "notes":        "可选；兼容既有补充说明，也可为字符串数组；正文原样保留，不作内部备注",
#   "interfaces":   ["1. https://.../api 出处:JS https://.../app.js", "2. ..."],
#   "preconditions": ["*复现前需要准备的账号、角色、对象归属、状态和取值来源"],
#   "vulnerability_points": [
#     {"location":"*METHOD URL / 页面 / 函数",
#      "input":"*参数位置和名称，或非参数触发条件",
#      "change":"*原值 → 修改值，或步骤顺序差异",
#      "trigger_step":3,  # 必填，从 1 开始，必须引用实际存在的步骤
#      "reason":"*正常应怎样 + 实际哪里越界，不推测未验证的源码"}
#   ],
#   "steps": [
#     {"title":"*一句话标题（脚本自动编号）",
#      "kind":"http",  # 可选，默认 http；也可用 ui / command
#      "note":"*做什么、在哪里操作、使用哪个身份、哪些值如何取得和修改",
#      "poc":"*原始 HTTP 请求或命令整段（ui 可不填，其余必填）",
#      "result":"*实际观察到了什么，与正常预期有哪些差异",
#      "response_excerpt":"真实关键响应或命令输出（可选，提供时不能为空）",
#      "shot":"shots/step1.png", "shot_desc":"自己订单接口 200", "cap":"图：xxx"}
#   ],
#   "fix": "修复建议：按SRC快照要求；通用产品报告必填"
# }
# --------------------------------------------------------------------------

CN = "微软雅黑"          # eastAsia 字体名（Word 中文名最稳）
CN_ASCII = "Microsoft YaHei"
MONO = "Consolas"
BLACK = RGBColor(0, 0, 0)
COMPLETENESS_PROPERTY = 'FrameworkReportCompleteness'
COMPLETENESS_XML_NS = 'http://schemas.openxmlformats.org/officeDocument/2006/custom-properties'
COMPLETENESS_VALUE_NS = 'http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes'
COMPLETENESS_MAX_BYTES = 65536
COMPLETENESS_HINTS = 200


class RenderResult(list):
    """List-compatible diagnostics with metadata for the entire saved document."""

    def __init__(self, diagnostics, completeness):
        super().__init__(diagnostics)
        self.completeness = completeness


def _custom_properties_part(doc):
    from docx.opc.constants import RELATIONSHIP_TYPE
    parts = [rel.target_part for rel in doc.part.package.rels.values()
             if rel.reltype == RELATIONSHIP_TYPE.CUSTOM_PROPERTIES and not rel.is_external]
    if len(parts) > 1:
        raise ValueError('DOCX 包含多个自定义属性部分，无法安全记录成稿完整性')
    return parts[0] if parts else None


def _read_completeness(doc):
    """Read only our bounded metadata; never infer completeness from body wording."""
    try:
        part = _custom_properties_part(doc)
        if part is None or len(part.blob) > COMPLETENESS_MAX_BYTES:
            return None
        root = ElementTree.fromstring(part.blob)
        values = [prop.find('{%s}lpwstr' % COMPLETENESS_VALUE_NS)
                  for prop in root.findall('{%s}property' % COMPLETENESS_XML_NS)
                  if prop.get('name') == COMPLETENESS_PROPERTY]
        if len(values) != 1 or values[0] is None:
            return None
        state = json.loads(values[0].text or '')
        if not isinstance(state, dict) or set(state) != {'version', 'step_count', 'missing_count', 'missing_steps', 'prior_unknown'}:
            return None
        if type(state['version']) is not int or state['version'] != 1:
            return None
        if any(type(state[key]) is not int or not 0 <= state[key] <= 2147483647
               for key in ('step_count', 'missing_count')):
            return None
        steps = state['missing_steps']
        if type(state['prior_unknown']) is not bool or not isinstance(steps, list) or len(steps) > COMPLETENESS_HINTS:
            return None
        if state['missing_count'] > state['step_count'] or len(steps) > state['missing_count']:
            return None
        if any(type(step) is not int or not 1 <= step <= state['step_count'] for step in steps):
            return None
        if steps != sorted(set(steps)):
            return None
        return state
    except (ValueError, TypeError, ElementTree.ParseError, KeyError):
        return None


def _write_completeness(doc, state):
    from docx.opc.constants import RELATIONSHIP_TYPE, CONTENT_TYPE
    from docx.opc.packuri import PackURI
    from docx.opc.part import Part
    part = _custom_properties_part(doc)
    if part is None:
        root = ElementTree.Element('{%s}Properties' % COMPLETENESS_XML_NS)
    else:
        if len(part.blob) > COMPLETENESS_MAX_BYTES:
            raise ValueError('DOCX 自定义属性超过完整性处理上限，未发布新稿')
        root = ElementTree.fromstring(part.blob)
        if root.tag != '{%s}Properties' % COMPLETENESS_XML_NS:
            raise ValueError('DOCX 自定义属性格式无效，未发布新稿')
    properties = root.findall('{%s}property' % COMPLETENESS_XML_NS)
    for prop in properties:
        if prop.get('name') == COMPLETENESS_PROPERTY:
            root.remove(prop)
    used = {int(prop.get('pid')) for prop in root
            if (prop.get('pid') or '').isdigit()}
    pid = 2
    while pid in used:
        pid += 1
    prop = ElementTree.SubElement(root, '{%s}property' % COMPLETENESS_XML_NS,
                                 {'fmtid': '{D5CDD505-2E9C-101B-9397-08002B2CF9AE}',
                                  'pid': str(pid), 'name': COMPLETENESS_PROPERTY})
    ElementTree.SubElement(prop, '{%s}lpwstr' % COMPLETENESS_VALUE_NS).text = json.dumps(state, separators=(',', ':'))
    blob = ElementTree.tostring(root, encoding='utf-8', xml_declaration=True)
    if len(blob) > COMPLETENESS_MAX_BYTES:
        raise ValueError('DOCX 完整性元数据超过上限，未发布新稿')
    if part is None:
        part = Part(PackURI('/docProps/custom.xml'), CONTENT_TYPE.OFC_CUSTOM_PROPERTIES, blob, doc.part.package)
        doc.part.package.relate_to(part, RELATIONSHIP_TYPE.CUSTOM_PROPERTIES)
    elif hasattr(part, '_element'):
        from docx.oxml import parse_xml
        part._element = parse_xml(blob)
    else:
        part._blob = blob


class ReportValidationError(ValueError):
    """内容结构或文字检查未通过；与文件错误、截图缺失分别处理。"""

    def __init__(self, errors):
        self.errors = errors
        super().__init__('\n'.join(errors))


def validate_report(data):
    """检查会渲染的字段结构和文字，不判断证据真实性、严重性或截图是否存在。"""
    errors = []
    warnings = []

    def text_content(value, path, narrative=False):
        if not isinstance(value, str):
            return
        invalid = sorted({ord(char) for char in value
                          if not (ord(char) in (0x09, 0x0A, 0x0D)
                                  or 0x20 <= ord(char) <= 0xD7FF
                                  or 0xE000 <= ord(char) <= 0xFFFD
                                  or 0x10000 <= ord(char) <= 0x10FFFF)})
        if invalid:
            # 只输出字段路径与码点，不回显可能含凭据或非法编码的字段值。
            codes = ', '.join('U+%04X' % code for code in invalid)
            errors.append('%s：含 DOCX/XML 无法表示的字符 %s；请核对原始材料，不可静默丢弃' %
                          (path, codes))
        if narrative:
            if '\uFFFD' in value:
                errors.append('%s：含替换字符 U+FFFD；请核对原文并修正，不能猜测或自动替换' % path)
            if any(term in value for term in ('姊妹洞', '姐妹洞', '兄弟洞')):
                warnings.append('%s：请复核“姊妹洞/姐妹洞/兄弟洞”的用法；研究结论应写明接口、参数及具体关系，原始业务名称或证据引述保留原文' % path)

    def nonempty_string(value, path, narrative=False):
        if not isinstance(value, str) or not value.strip():
            errors.append('%s：必须是非空字符串' % path)
        text_content(value, path, narrative)

    def string_list(value, path, required=False, narrative=False):
        if value is None and not required:
            return
        if not isinstance(value, list):
            errors.append('%s：必须是字符串数组' % path)
        elif required and not value:
            errors.append('%s：必须至少有一项' % path)
        else:
            for i, item in enumerate(value):
                nonempty_string(item, '%s[%d]' % (path, i), narrative)

    def optional_strings(obj, keys, prefix='', narrative=False):
        for key in keys:
            if key in obj and obj[key] is not None and not isinstance(obj[key], str):
                errors.append('%s%s：必须是字符串或 null' % (prefix, key))
            text_content(obj.get(key), prefix + key, narrative)

    if not isinstance(data, dict):
        raise ReportValidationError(['report：顶层必须是对象'])
    report_type = data.get('report_type', 'src')
    if report_type not in ('src', 'product'):
        errors.append('report_type：必须是 src 或 product')
    if report_type == 'product':
        product = data.get('product')
        if not isinstance(product, dict):
            errors.append('product：通用产品报告必须提供对象')
        else:
            for key in ('vendor', 'name', 'affected_versions', 'tested_version', 'discovered_at'):
                nonempty_string(product.get(key), 'product.' + key, narrative=True)
            optional_strings(product, ('environment', 'validation_level', 'disclosure_status'),
                             'product.', narrative=True)
            if product.get('validation_level') not in (None, 'static', 'local_harness', 'client', 'backend'):
                errors.append('product.validation_level：必须是 static、local_harness、client 或 backend')
            string_list(product.get('version_refs'), 'product.version_refs')
            string_list(product.get('asset_evidence'), 'product.asset_evidence')
    if 'supplement_reason' in data:
        nonempty_string(data['supplement_reason'], 'supplement_reason', narrative=True)
    for key in ('title', 'target_url', 'level', 'description', 'fix'):
        nonempty_string(data.get(key), key, narrative=key in ('title', 'level', 'description', 'fix'))
    for key in ('harms', 'preconditions'):
        string_list(data.get(key), key, required=True, narrative=True)
    for key in ('urls', 'interfaces'):
        string_list(data.get(key), key)
    optional_strings(data, ('level_reason', 'vuln_type', 'affected'), narrative=True)

    steps = data.get('steps')
    if not isinstance(steps, list) or not steps:
        errors.append('steps：必须是非空对象数组')
        steps = []
    for i, step in enumerate(steps):
        path = 'steps[%d]' % i
        if not isinstance(step, dict):
            errors.append('%s：必须是对象' % path)
            continue
        for key in ('title', 'note', 'result'):
            nonempty_string(step.get(key), path + '.' + key, narrative=True)
        kind = step.get('kind', 'http')
        if kind not in ('http', 'ui', 'command'):
            errors.append('%s.kind：必须是 http、ui 或 command' % path)
        if kind in ('http', 'command') or 'poc' in step:
            nonempty_string(step.get('poc'), path + '.poc')
        if kind == 'http':
            try:
                _http_integrity().validate_http_request(step.get('poc'), path + '.poc')
            except ValueError as exc:
                errors.append(str(exc))
        if 'response_excerpt' in step:
            nonempty_string(step['response_excerpt'], path + '.response_excerpt')
        # 缺省、null、空白 shot 属截图不完整，由渲染占位并返回 exit 3。
        optional_strings(step, ('shot',), path + '.')
        optional_strings(step, ('shot_desc', 'cap'), path + '.', narrative=True)

    points = data.get('vulnerability_points')
    if not isinstance(points, list) or not points:
        errors.append('vulnerability_points：必须是非空对象数组')
        points = []
    for i, point in enumerate(points):
        path = 'vulnerability_points[%d]' % i
        if not isinstance(point, dict):
            errors.append('%s：必须是对象' % path)
            continue
        for key in ('location', 'input', 'change', 'reason'):
            nonempty_string(point.get(key), path + '.' + key, narrative=key == 'reason')
        trigger = point.get('trigger_step')
        if type(trigger) is not int or not 1 <= trigger <= len(steps):
            errors.append('%s.trigger_step：必须是 1 到 %d 的整数，引用实际存在的步骤' %
                          (path, len(steps)))
    if errors:
        raise ReportValidationError(errors)
    qualifications = _report_qualifications(data)
    if qualifications['missing_fields']:
        warnings.append('报告说明待补或待核：' + ', '.join(qualifications['missing_fields']))
    return warnings


def step_title(title):
    """兼容旧稿 Step1 / 步骤 1：前缀，避免自动编号后重复。"""
    clean = re.sub(r'^\s*(?:step|步骤)\s*\d+\s*(?:[:：.、)）\-]\s*)?',
                   '', title, flags=re.IGNORECASE).strip()
    return clean or title.strip()


def _set_font(run, size=11.0, bold=False, mono=False):
    """显式设字体：中文走 eastAsia，全部纯黑；样式继承在中文上常失效，必须逐 run 设。"""
    name = MONO if mono else CN_ASCII
    run.font.name = name
    rpr = run._element.get_or_add_rPr()
    rf = rpr.get_or_add_rFonts()
    rf.set(qn('w:ascii'), name)
    rf.set(qn('w:hAnsi'), name)
    rf.set(qn('w:eastAsia'), CN)
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = BLACK


def _paragraph_layout(p, *, before=0, after=5, line=1.15, keep_next=False,
                      keep_together=False):
    """Format new paragraphs locally; appending must not restyle old content."""
    pf = p.paragraph_format
    pf.space_before = Pt(before)
    pf.space_after = Pt(after)
    pf.line_spacing = line
    pf.keep_with_next = keep_next
    pf.keep_together = keep_together
    pf.page_break_before = False
    pf.widow_control = True
    return p


def _configure_new_document(doc):
    """Use a consistent page even when the optional template is unavailable."""
    for section in doc.sections:
        section.page_width = Cm(21)
        section.page_height = Cm(29.7)
        section.top_margin = section.bottom_margin = Cm(2.2)
        section.left_margin = section.right_margin = Cm(2.2)
        section.header_distance = section.footer_distance = Cm(1.0)


def h2(doc, text):
    # Keep the internal helper name for callers; visible main blocks are level 1.
    p = doc.add_paragraph(style='Heading 1')
    _paragraph_layout(p, before=12, after=5, keep_next=True, keep_together=True)
    _set_font(p.add_run(text), size=13, bold=True)
    return p


def subsection(doc, text):
    p = doc.add_paragraph(style='Heading 2')
    _paragraph_layout(p, before=9, after=4, keep_next=True, keep_together=True)
    _set_font(p.add_run(text), size=12, bold=True)
    return p


def _multiline(p, text, size=11.0, bold=False, mono=False):
    """把含 \n 的文本写进一个段落，行间用软换行（保持是同一段、排版紧凑）。"""
    # Word 用统一换行表示；原始 HTTP 的 CRLF 不能变成两次换行。
    for i, ln in enumerate(text.replace('\r\n', '\n').replace('\r', '\n').split('\n')):
        if i > 0:
            p.add_run().add_break()
        _set_font(p.add_run(ln), size=size, bold=bold, mono=mono)


def body(doc, text, size=11.0, bold=False, *, after=5, keep_next=False):
    p = doc.add_paragraph()
    _paragraph_layout(p, after=after, keep_next=keep_next)
    _multiline(p, str(text), size=size, bold=bold)
    return p


def metadata(doc, label, value):
    """A compact label/value line, without promoting metadata to a chapter."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    p = doc.add_paragraph()
    _paragraph_layout(p, after=3)
    _set_font(p.add_run(label + '：'), size=10.5, bold=True)
    _multiline(p, str(value), size=10.5)
    return p


def block_label(doc, text):
    return body(doc, text, size=10.5, bold=True, after=2, keep_next=True)


def bullet(doc, text):
    p = doc.add_paragraph(style='List Bullet')
    _paragraph_layout(p, after=4)
    _set_font(p.add_run(str(text)), size=11)
    return p


def poc_block(doc, text):
    p = doc.add_paragraph()
    _paragraph_layout(p, after=6, line=1.0)
    pf = p.paragraph_format
    pf.left_indent = Mm(2)
    pf.right_indent = Mm(2)
    shade = OxmlElement('w:shd')
    shade.set(qn('w:val'), 'clear')
    shade.set(qn('w:fill'), 'F3F3F3')
    p._p.get_or_add_pPr().append(shade)
    _multiline(p, str(text), size=9.5, mono=True)
    return p


def picture(doc, path, cap, base, missing, step_number, description=None, expected_image_hashes=None):
    if not path or not path.strip():
        label = '步骤 %d：未提供截图路径（steps[%d].shot）' % (step_number, step_number - 1)
        body(doc, '（截图缺失，成稿前必须补：%s）' % label, size=10, bold=True)
        missing.append(label)
        return
    full = path if os.path.isabs(path) else os.path.join(base, path)
    if os.path.exists(full):
        try:
            raw_image = _validated_image_bytes(full)
            _check_image_binding(raw_image, full, expected_image_hashes)
            shape = doc.add_picture(io.BytesIO(raw_image))
            section = doc.sections[-1]
            max_width = max(1, section.page_width - section.left_margin - section.right_margin)
            max_height = max(1, min(Mm(170), section.page_height - section.top_margin - section.bottom_margin - Mm(18)))
            scale = min(1.0, max_width / shape.width, max_height / shape.height)
            shape.width = max(1, int(shape.width * scale))
            shape.height = max(1, int(shape.height * scale))
            image_paragraph = doc.paragraphs[-1]
            _paragraph_layout(image_paragraph, after=2, line=1.0,
                              keep_next=True, keep_together=True)
            image_paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
        except Exception as e:
            if _PUBLICATION_API is not None and isinstance(e, _PUBLICATION_API.PublicationReviewError):
                raise
            body(doc, f'（截图渲染失败：{path} — {e}）', bold=True)
            missing.append('步骤 %d：%s' % (step_number, path))
            return
        # Repeated captions need only one display; source data and image stay intact.
        caption_text = description or cap or '复现结果'
        caption = '图 %d：%s' % (step_number, caption_text)
        if cap and str(cap) != str(caption_text):
            caption += '；' + str(cap)
        p = body(doc, caption, size=9, after=6)
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    else:
        _set_font(doc.add_paragraph().add_run(f'（截图缺失，成稿前必须补：{path}）'),
                  size=10, bold=True)
        missing.append('步骤 %d：%s' % (step_number, path))


def optional(doc, heading, value):
    """可选主块：有值才开一级标题。返回是否写了。"""
    if value is None:
        return False
    if isinstance(value, str) and not value.strip():
        return False
    if isinstance(value, (list, tuple)) and not value:
        return False
    h2(doc, heading)
    return True


def _scrub_app_xml(doc):
    """清 docProps/app.xml 里的 Company / Manager（属 extended-properties，core_properties 够不着）。"""
    ns = 'http://schemas.openxmlformats.org/officeDocument/2006/extended-properties'
    for part in doc.part.package.iter_parts():
        if str(part.partname) == '/docProps/app.xml':
            # app.xml 常为普通 Part，没有 _element；不要吞异常后声称已清理。
            element = ElementTree.fromstring(part.blob)
            for tag in ('Company', 'Manager'):
                for node in element.iter('{%s}%s' % (ns, tag)):
                    node.text = ''
            cleaned = ElementTree.tostring(element, encoding='utf-8', xml_declaration=True)
            if hasattr(part, '_element'):
                from docx.oxml import parse_xml
                part._element = parse_xml(cleaned)
            else:
                part._blob = cleaned
            break


def _save_atomic(doc, out_path, append_to=None, before_publish=None):
    """Publish only a fully saved document; preserve history for in-place append."""
    absolute = os.path.abspath(out_path)
    parent = os.path.dirname(absolute)
    os.makedirs(parent, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=parent, prefix='.report-', suffix='.docx', delete=False) as stream:
            temporary = stream.name
        doc.save(temporary)
        if before_publish:
            before_publish()
        if append_to and os.path.normcase(os.path.realpath(append_to)) == os.path.normcase(os.path.realpath(absolute)):
            history = os.path.join(parent, '.history')
            os.makedirs(history, exist_ok=True)
            if os.path.normcase(os.path.realpath(history)) != os.path.normcase(os.path.join(os.path.realpath(parent), '.history')):
                raise ValueError('历史目录不能通过链接指向其它目录')
            original = os.path.basename(absolute)
            shutil.copy2(append_to, os.path.join(history, '%s.%s.docx' %
                                              (os.path.splitext(original)[0], uuid.uuid4().hex)))
        os.replace(temporary, absolute)
        temporary = None
    finally:
        if temporary and os.path.exists(temporary):
            os.unlink(temporary)


def render(data, out_path, base, append_to=None, output_dir=None, input_path=None,
           publication='final', review_path=None, task_root=None):
    # 必须先校验；直接调用本函数同样不能覆盖已有输出或创建半份内容稿。
    data = copy.deepcopy(data)
    validate_report(data)
    out_path = resolve_publication_path(out_path, base, publication, output_dir)
    protect_input_path(out_path, input_path)
    if append_to and (not isinstance(data.get('supplement_reason'), str) or not data['supplement_reason'].strip()):
        raise ReportValidationError(['supplement_reason：追加复核材料时必须说明补充原因'])
    token = None
    if publication == 'final':
        token = _validate_final(data, input_path=input_path, review_path=review_path,
                                task_root=task_root, base=base, append_to=append_to)

    def protect_bound_material():
        if token and any(os.path.normcase(os.path.realpath(path)) == os.path.normcase(os.path.realpath(out_path))
                         for path, _ in token.bindings):
            raise _publication_api().PublicationReviewError('output_overwrites_bound_material')

    protect_bound_material()

    def before_publish():
        resolved = resolve_publication_path(out_path, base, publication, output_dir)
        protect_input_path(resolved, input_path)
        protect_bound_material()
        if token:
            token.recheck()

    # Ordinary generation uses the same lease as append. It cannot overwrite an
    # in-progress append, and in-place append reads the latest source under it.
    with _report_lock(out_path):
        return _render_locked(data, out_path, base, append_to=append_to,
                              publication=publication, before_publish=before_publish,
                              expected_image_hashes=_image_bindings(token) if token else None)


def _render_locked(data, out_path, base, append_to=None, publication='final', before_publish=None, expected_image_hashes=None):
    missing = []
    missing_steps = []
    previous = {'version': 1, 'step_count': 0, 'missing_count': 0, 'missing_steps': [], 'prior_unknown': False}
    here = os.path.dirname(os.path.abspath(__file__))
    tmpl = os.path.join(here, 'template.docx')
    if append_to:
        if not isinstance(data.get('supplement_reason'), str) or not data['supplement_reason'].strip():
            raise ReportValidationError(['supplement_reason：追加复核材料时必须说明补充原因'])
        doc = Document(append_to)
        previous = _read_completeness(doc) or {**previous, 'prior_unknown': True}
        doc.add_page_break()
        h2(doc, '驳回复核补充说明')
        body(doc, data['supplement_reason'])
    else:
        doc = Document(tmpl) if os.path.exists(tmpl) else Document()
        _configure_new_document(doc)

    # ---- 漏洞标题（用 Title 样式，已纯黑）----
    p = doc.add_paragraph(style='Title')
    _paragraph_layout(p, after=8, line=1.15, keep_next=True, keep_together=True)
    _set_font(p.add_run(data.get('title', '（未命名漏洞）')), size=18, bold=True)

    if True:
        # ---- 目标网站URL ----
        metadata(doc, '复现入口' if data.get('report_type') == 'product' else '目标网站URL', data.get('target_url'))

        if data.get('report_type') == 'product':
            product = data['product']
            metadata(doc, '发现时间', product['discovered_at'])
            block_label(doc, '受影响产品及版本')
            for label, key in (('厂商', 'vendor'), ('产品', 'name'), ('已验证版本', 'tested_version'),
                               ('受影响版本及依据范围', 'affected_versions')):
                metadata(doc, label, product[key])
            for label, key in (('验证环境', 'environment'), ('验证层级', 'validation_level'), ('公开状态', 'disclosure_status')):
                if product.get(key):
                    metadata(doc, label, product[key])
            if product.get('version_refs'):
                block_label(doc, '版本与源码依据：')
                for item in product['version_refs']:
                    body(doc, item, size=10.5, after=3)
            if product.get('asset_evidence'):
                block_label(doc, '已核实的资产范围：')
                for item in product['asset_evidence']:
                    body(doc, item, size=10.5, after=3)

        # ---- 漏洞等级（+一句依据）----
        metadata(doc, '漏洞等级', data.get('level'))
        if data.get('level_reason'):
            metadata(doc, '定级依据', data['level_reason'])

        # ---- 漏洞类型（可选）----
        metadata(doc, '漏洞类型', data.get('vuln_type'))

        # ---- 漏洞影响资产（可选）----
        metadata(doc, '漏洞影响资产', data.get('affected'))

        # ---- 漏洞URL（清单，一行一个，不写注解）----
        if data.get('urls'):
            block_label(doc, '相关地址：')
            for u in data['urls']:
                body(doc, u, size=10.5, after=3)

        # ---- 漏洞描述 ----
        if optional(doc, '漏洞描述', data.get('description')):
            body(doc, data['description'])

        # ---- 漏洞危害（每条一行）----
        if optional(doc, '漏洞危害', data.get('harms')):
            for h in data['harms']:
                bullet(doc, h)

        for key, item in _report_qualifications(data)['values'].items():
            h2(doc, {'limitations': '验证限制', 'notes': '补充说明'}[key])
            if isinstance(item, list):
                for text in item:
                    bullet(doc, text)
            else:
                body(doc, item)

        # ---- 涉及接口清单 ----
        if optional(doc, '涉及接口清单', data.get('interfaces')):
            for it in data['interfaces']:
                body(doc, it)

        # ---- 漏洞复现步骤（POC）：定位信息随对应触发步骤展示 ----
        h2(doc, '漏洞复现步骤（POC）')
        subsection(doc, '复现条件')
        for condition in data['preconditions']:
            body(doc, condition)

        trigger_steps = {point['trigger_step'] for point in data['vulnerability_points']}
        for number, st in enumerate(data['steps'], 1):
            suffix = '（触发）' if number in trigger_steps else ''
            subsection(doc, '步骤 %d：%s%s' % (number, step_title(st['title']), suffix))
            body(doc, st['note'])
            for point_number, point in enumerate(data['vulnerability_points'], 1):
                if point['trigger_step'] != number:
                    continue
                body(doc, '定位 %d：%s\n输入：%s\n改动：%s' %
                     (point_number, point['location'], point['input'], point['change']),
                     size=10.5, after=3)
                body(doc, '判断依据：' + point['reason'], size=10.5, after=4)
            kind = st.get('kind', 'http')
            if st.get('poc'):
                label = {'http': '原始 HTTP 请求：', 'command': '执行命令：', 'ui': '操作内容：'}
                block_label(doc, label[kind])
                poc_text = _http_integrity().ensure_http_header_terminator(st['poc']) if kind == 'http' else st['poc']
                poc_block(doc, poc_text)
            body(doc, '结果：' + st['result'])
            if st.get('response_excerpt'):
                block_label(doc, '关键输出：' if kind == 'command' else '关键响应：')
                poc_block(doc, st['response_excerpt'])
            before = len(missing)
            picture(doc, st.get('shot'), st.get('cap'), base, missing, number,
                    description=st.get('shot_desc'), expected_image_hashes=expected_image_hashes)
            if len(missing) != before:
                missing_steps.append(previous['step_count'] + number)

        # ---- 修复建议 ----
        if optional(doc, '修复建议', data.get('fix')):
            body(doc, data['fix'])

    # ---- 元数据脱敏（提交前自检的一环）----
    # 只清 core.xml 里会带出身份的字段；逐属性 try，跨 python-docx 版本兜底。
    # 注意：company/manager 属于 docProps/app.xml，不是 core_properties，单独处理。
    try:
        cp = doc.core_properties
        for _attr in ('author', 'last_modified_by', 'title', 'comments',
                      'subject', 'keywords', 'category', 'content_status', 'identifier'):
            try:
                setattr(cp, _attr, '')
            except Exception:
                pass
    except Exception:
        pass
    _scrub_app_xml(doc)

    completeness = {'version': 1, 'step_count': previous['step_count'] + len(data['steps']),
                    'missing_count': previous['missing_count'] + len(missing),
                    'missing_steps': (previous['missing_steps'] + missing_steps)[:COMPLETENESS_HINTS],
                    'prior_unknown': previous['prior_unknown']}
    _write_completeness(doc, completeness)
    inherited = ['原稿已记录步骤 %d：截图缺失或不可用，仍待补齐' % step for step in previous['missing_steps']]
    omitted = previous['missing_count'] - len(previous['missing_steps'])
    if omitted:
        inherited.append('原稿另有 %d 个已记录的缺失或不可用截图，仍待补齐' % omitted)
    if previous['prior_unknown']:
        inherited.append('原稿完整性未核实：缺少有效的本生成器完整性记录，未检查旧正文或截图')

    if expected_image_hashes is not None and (completeness['missing_count'] or completeness['prior_unknown']):
        raise _publication_api().PublicationReviewError('final_image_incomplete')

    os.makedirs(os.path.dirname(os.path.abspath(out_path)) or '.', exist_ok=True)
    if before_publish:
        before_publish()
    if publication == 'final' and not append_to:
        _save_atomic(doc, out_path, out_path if os.path.exists(out_path) else None,
                     before_publish=before_publish)
    else:
        _save_atomic(doc, out_path, append_to)
    result = RenderResult(inherited + missing, completeness)
    result.extend('报告说明待补或待核：' + name for name in _report_qualifications(data)['missing_fields'])
    result.out_path = out_path
    result.publication = publication
    return result


def main():
    ap = argparse.ArgumentParser(description='使用 report/template.docx 直接生成干净 DOCX 报告')
    ap.add_argument('report_json')
    ap.add_argument('out_docx', nargs='?')
    ap.add_argument('--base-dir', default=None, help='step.shot 相对路径根（默认 report.json 所在目录）')
    ap.add_argument('--output-dir', help='可选输出目录（默认 Desktop/SRC报告；传绝对路径 out_docx 时直接写入）')
    ap.add_argument('--final', action='store_true', help='兼容参数：直接生成正式 DOCX 报告')
    ap.add_argument('--review', help='可选：与报告和原始材料哈希绑定的复核 JSON')
    ap.add_argument('--task-root', help='可选：配合 --review 使用的任务目录')
    ap.add_argument('--validate-only', action='store_true',
                    help='仅检查内容结构、原始 HTTP 完整性与字符（配合 --review 时同时核对绑定材料）')
    ap.add_argument('--append-to', help='保留原 DOCX 正文并在末尾追加驳回复核说明；同路径输出留历史副本')
    args = ap.parse_intermixed_args()
    if not args.validate_only and not args.out_docx:
        ap.error('渲染时必须提供 out_docx；仅校验可使用 --validate-only')

    if not os.path.exists(args.report_json):
        sys.stderr.write(f"[render_report] 找不到 {args.report_json}\n")
        return 2
    try:
        with open(args.report_json, 'r', encoding='utf-8-sig', errors='strict') as f:
            data = json.load(f)
    except UnicodeDecodeError:
        sys.stderr.write('[render_report] report.json 不是有效的 UTF-8 文件；请在编辑器中按原编码正确打开后另存为 UTF-8（可带 BOM），再重试。未生成或覆盖 DOCX。\n')
        return 2
    except Exception as e:
        sys.stderr.write(f"[render_report] report.json 解析失败：{e}\n")
        return 2

    base = args.base_dir or os.path.dirname(os.path.abspath(args.report_json))
    publication = 'final'
    try:
        warnings = validate_report(data)
        if args.append_to and (not isinstance(data.get('supplement_reason'), str) or not data['supplement_reason'].strip()):
            raise ReportValidationError(['supplement_reason：追加复核材料时必须说明补充原因'])
        for warning in warnings:
            sys.stderr.write('[render_report] 文字复核提示：%s\n' % warning)
        if args.validate_only:
            if args.review:
                _validate_final(data, input_path=args.report_json, review_path=args.review,
                                task_root=args.task_root, base=base, append_to=args.append_to)
                print('[render_report] 复核材料绑定与图片可读性检查通过；未生成文件。')
            else:
                print('[render_report] 内容结构、原始 HTTP 与字符检查通过；未生成文件。')
            return 0
        args.out_docx = resolve_publication_path(args.out_docx, base, publication, args.output_dir)
        protect_input_path(args.out_docx, args.report_json)
        missing = render(data, args.out_docx, base, append_to=args.append_to, output_dir=args.output_dir,
                         input_path=args.report_json, publication=publication, review_path=args.review,
                         task_root=args.task_root)
    except ReportValidationError as exc:
        sys.stderr.write('[render_report] 内容结构或文字检查未通过，未生成或覆盖 DOCX：\n')
        for error in exc.errors:
            sys.stderr.write('    - %s\n' % error)
        return 4
    except Exception as exc:
        if _PUBLICATION_API is not None and isinstance(exc, _PUBLICATION_API.PublicationReviewError):
            code = exc.code if re.fullmatch(r'[a-z0-9_]{1,80}', str(exc.code)) else 'publication_review_rejected'
            sys.stderr.write('[render_report] 复核绑定未通过（%s）；未生成或覆盖 DOCX。\n' % code)
            return 5
        sys.stderr.write('[render_report] 文件读取或 DOCX 写入失败：%s\n' % exc)
        return 2

    steps_all = data['steps']
    completeness = missing.completeness
    print(f"[render_report] 已生成 DOCX 报告：{missing.out_path}")
    if completeness['prior_unknown']:
        print(f"[render_report] 已记录复现 {completeness['step_count']} 步（本次 {len(steps_all)} 步）；已知缺失或不可用 {completeness['missing_count']} 张；原稿完整性未核实")
    else:
        print(f"[render_report] 复现 {completeness['step_count']} 步（本次 {len(steps_all)} 步）；应内嵌截图 {completeness['step_count']} 张；缺失或不可用 {completeness['missing_count']} 张")
    if missing:
        sys.stderr.write("[render_report] 警告：以下报告字段、截图或原稿完整性仍待补/待核，成稿前必须核实再交：\n")
        for m in missing:
            sys.stderr.write(f"    - {m}\n")
        return 3
    return 0


if __name__ == '__main__':
    sys.exit(main())
