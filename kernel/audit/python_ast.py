import ast, json, sys

# This helper parses supplied strings only. It never imports a target module,
# compiles bytecode, evaluates annotations/decorators, or executes source.
request = json.load(sys.stdin)
if sys.version_info < (3, 8):
    raise ValueError('Python AST frontend requires Python 3.8 or newer')
source = request['source']
tree = ast.parse(source, filename=request['path'], type_comments=True)
if sum(1 for _ in ast.walk(tree)) > 100000:
    raise ValueError('Python AST exceeds node limit')
functions = []
imports = {}
for node in tree.body:
    if isinstance(node, ast.ImportFrom) and node.module:
        for item in node.names:
            if item.name != '*':
                imports[item.asname or item.name] = {'module': '.' * node.level + node.module, 'name': item.name}
    elif isinstance(node, ast.Import):
        for item in node.names:
            imports[(item.asname or item.name).split('.')[0] + '.*'] = {'module': item.name, 'name': '*'}

def expression(node):
    class LowerFormattedStrings(ast.NodeTransformer):
        def visit_JoinedStr(self, node):
            parts = []
            for value in node.values:
                if isinstance(value, ast.FormattedValue):
                    parts.append(ast.Call(func=ast.Name(id='str', ctx=ast.Load()), args=[self.visit(value.value)], keywords=[]))
                else:
                    parts.append(value)
            result = ast.Constant(value='')
            for part in parts:
                result = ast.BinOp(left=result, op=ast.Add(), right=part)
            return result
    if node is None:
        return ''
    lowered = ast.fix_missing_locations(LowerFormattedStrings().visit(node))
    if hasattr(ast, 'unparse'):
        return ast.unparse(lowered)
    # Python 3.8 has no ast.unparse. This renderer projects expressions only;
    # unsupported nodes conservatively retain their child data dependencies.
    def render(value):
        if value is None:
            return ''
        if isinstance(value, ast.Name):
            return value.id
        if isinstance(value, ast.Constant):
            return repr(value.value)
        if isinstance(value, ast.Attribute):
            return render(value.value) + '.' + value.attr
        if isinstance(value, ast.Call):
            args = [render(arg) for arg in value.args]
            args += [(keyword.arg or '**') + '=' + render(keyword.value) for keyword in value.keywords]
            return render(value.func) + '(' + ','.join(args) + ')'
        if isinstance(value, ast.BinOp):
            operators = {ast.Add: '+', ast.Sub: '-', ast.Mult: '*', ast.Div: '/', ast.Mod: '%', ast.BitOr: '|', ast.BitAnd: '&'}
            return '(' + render(value.left) + operators.get(type(value.op), '+') + render(value.right) + ')'
        if isinstance(value, ast.Subscript):
            return render(value.value) + '[' + render(value.slice) + ']'
        if isinstance(value, ast.Index):
            return render(value.value)
        if isinstance(value, (ast.List, ast.Tuple, ast.Set)):
            left, right = ('[', ']') if isinstance(value, ast.List) else ('(', ')')
            return left + ','.join(render(v) for v in value.elts) + (',' if isinstance(value, ast.Tuple) else '') + right
        if isinstance(value, ast.Dict):
            return '{' + ','.join(render(k) + ':' + render(v) for k, v in zip(value.keys, value.values)) + '}'
        return '(' + '+'.join(render(v) for v in ast.iter_child_nodes(value) if isinstance(v, ast.expr)) + ')'
    return render(lowered)

def collect(name, params, nodes):
    record = {'name': name, 'params': params, 'body': []}
    def visit(node):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
            collect(node.name, [arg.arg for arg in args], node.body)
            return
        if isinstance(node, ast.ClassDef):
            for child in node.body:
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    args = child.args.posonlyargs + child.args.args + child.args.kwonlyargs
                    collect(node.name + '.' + child.name, [arg.arg for arg in args], child.body)
            return
        def add(target='', value=None, returns=False):
            record['body'].append({'target': target, 'expr': expression(value), 'line': node.lineno, 'returns': returns})
        if isinstance(node, ast.Assign):
            for target in node.targets:
                add(expression(target), node.value)
            return
        if isinstance(node, ast.AnnAssign):
            add(expression(node.target), node.value)
            return
        if isinstance(node, ast.AugAssign):
            add(expression(node.target), ast.BinOp(left=node.target, op=node.op, right=node.value))
            return
        if isinstance(node, ast.Return):
            add(value=node.value, returns=True)
            return
        if isinstance(node, ast.Expr):
            add(value=node.value)
            return
        if isinstance(node, (ast.If, ast.While, ast.Assert)):
            add(value=node.test)
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.stmt):
                visit(child)
            elif isinstance(child, ast.ExceptHandler):
                for statement in child.body:
                    visit(statement)
    for node in nodes:
        visit(node)
    functions.append(record)

collect('<module>', [], tree.body)
json.dump({'functions': functions, 'imports': imports}, sys.stdout, ensure_ascii=True)
