"""minigql: a tiny GraphQL-like parser and executor over toy data. Lab 11.1.

Supported syntax (a strict subset of GraphQL):

    query Name {                       # 'query' keyword and name are optional
      alias: field(arg: 10, s: "x") {  # aliases, int/string/bool arguments
        child
      }
    }

Not supported: fragments, variables, directives, mutations. Commas are
ignored as in GraphQL. That is enough to reproduce the real resource-
exhaustion problems: nesting through cyclic relations, aliases and batching.

Schema (cyclic on purpose, as real schemas are):

    Query   { users(first): [User]  user(id): User  __schema }
    User    { id name email posts(first): [Post] }
    Post    { id title author: User comments(first): [Comment] }
    Comment { id body author: User }

Data: 20 users, 5 posts per user, 5 comments per post.

Every field resolution increments ctx.resolver_calls. That counter is what
the lab measures: it is the work the server did, independent of timing.
"""

# ---------------------------------------------------------------- data
N_USERS, POSTS_PER_USER, COMMENTS_PER_POST = 20, 5, 5

USERS = [{"id": u, "name": f"user{u}", "email": f"user{u}@example.test"} for u in range(N_USERS)]
POSTS = []
COMMENTS = []
for u in range(N_USERS):
    for p in range(POSTS_PER_USER):
        pid = u * POSTS_PER_USER + p
        POSTS.append({"id": pid, "title": f"post {pid}", "author_id": u})
        for c in range(COMMENTS_PER_POST):
            cid = pid * COMMENTS_PER_POST + c
            COMMENTS.append({"id": cid, "body": f"comment {cid}", "post_id": pid,
                             "author_id": (pid + c) % N_USERS})
POSTS_BY_USER = {u: [p for p in POSTS if p["author_id"] == u] for u in range(N_USERS)}
COMMENTS_BY_POST = {p["id"]: [c for c in COMMENTS if c["post_id"] == p["id"]] for p in POSTS}

# ---------------------------------------------------------------- schema
# kind: "scalar" | "object" | "list". assumed_size is the static upper bound
# a cost analyser uses for a list when the client does not pass `first`
# (the idea behind IBM's @listSize / GitHub's node limits).
SCHEMA = {
    "Query": {
        "users":    {"kind": "list",   "type": "User", "assumed_size": N_USERS},
        "user":     {"kind": "object", "type": "User"},
        "__schema": {"kind": "object", "type": "__Schema"},
    },
    "User": {
        "id":    {"kind": "scalar"},
        "name":  {"kind": "scalar"},
        "email": {"kind": "scalar", "sensitive": True},
        "posts": {"kind": "list", "type": "Post", "assumed_size": POSTS_PER_USER},
    },
    "Post": {
        "id":       {"kind": "scalar"},
        "title":    {"kind": "scalar"},
        "author":   {"kind": "object", "type": "User"},
        "comments": {"kind": "list", "type": "Comment", "assumed_size": COMMENTS_PER_POST},
    },
    "Comment": {
        "id":     {"kind": "scalar"},
        "body":   {"kind": "scalar"},
        "author": {"kind": "object", "type": "User"},
    },
    "__Schema": {"types": {"kind": "scalar"}},
}


class GraphQLError(Exception):
    pass


class BadArgument(GraphQLError):
    """An argument has the wrong type (e.g. `first: "x"`). Servers answer HTTP 400."""



# ---------------------------------------------------------------- parser
class Field:
    __slots__ = ("alias", "name", "args", "selections")

    def __init__(self, alias, name, args, selections):
        self.alias, self.name, self.args, self.selections = alias, name, args, selections

    @property
    def key(self):
        return self.alias or self.name


def tokenize(src):
    toks, i, n = [], 0, len(src)
    while i < n:
        ch = src[i]
        if ch in " \t\r\n,":
            i += 1
        elif ch == "#":
            while i < n and src[i] != "\n":
                i += 1
        elif ch in "{}():":
            toks.append(ch); i += 1
        elif ch == '"':
            j = src.find('"', i + 1)
            if j < 0:
                raise GraphQLError("unterminated string")
            toks.append(("str", src[i + 1:j])); i = j + 1
        elif ch.isdigit() or ch == "-":
            j = i + 1
            while j < n and src[j].isdigit():
                j += 1
            if src[i:j] == "-":
                raise GraphQLError(f"bad number at {i}")
            toks.append(("int", int(src[i:j]))); i = j
        elif ch.isalpha() or ch == "_":
            j = i
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            toks.append(("name", src[i:j])); i = j
        else:
            raise GraphQLError(f"unexpected character {ch!r} at {i}")
    return toks


def parse(src):
    """Parse a query document into a list of top-level Fields."""
    toks = tokenize(src)
    pos = 0

    def peek():
        return toks[pos] if pos < len(toks) else None

    def take(expected=None):
        nonlocal pos
        if pos >= len(toks):
            raise GraphQLError("unexpected end of query")
        t = toks[pos]
        if expected is not None and t != expected:
            raise GraphQLError(f"expected {expected!r}, got {t!r}")
        pos += 1
        return t

    def name():
        t = take()
        if not (isinstance(t, tuple) and t[0] == "name"):
            raise GraphQLError(f"expected a name, got {t!r}")
        return t[1]

    def value():
        t = take()
        if isinstance(t, tuple) and t[0] in ("int", "str"):
            return t[1]
        if t in (("name", "true"), ("name", "false")):
            return t[1] == "true"
        raise GraphQLError(f"bad argument value {t!r}")

    def selection_set():
        take("{")
        sels = []
        while peek() != "}":
            n1 = name()
            alias = None
            if peek() == ":":
                take(":")
                alias, n1 = n1, name()
            args = {}
            if peek() == "(":
                take("(")
                while peek() != ")":
                    k = name(); take(":"); args[k] = value()
                take(")")
            sub = selection_set() if peek() == "{" else None
            sels.append(Field(alias, n1, args, sub))
        take("}")
        return sels

    if peek() == ("name", "query"):
        take()
        if isinstance(peek(), tuple):
            name()
    sels = selection_set()
    if pos != len(toks):
        raise GraphQLError("trailing tokens after operation")
    return sels


# ---------------------------------------------------------------- executor
class Context:
    def __init__(self, viewer_id=None, field_authz=False):
        self.viewer_id = viewer_id
        self.field_authz = field_authz   # patched server turns this on
        self.resolver_calls = 0


def _resolve_field(type_name, obj, f, ctx):
    spec = SCHEMA[type_name].get(f.name)
    if spec is None:
        raise GraphQLError(f"Cannot query field '{f.name}' on type '{type_name}'")
    ctx.resolver_calls += 1
    kind = spec["kind"]
    if kind == "scalar" and f.selections is not None:
        raise GraphQLError(f"Field '{f.name}' is a scalar and takes no selections")
    if kind != "scalar" and f.selections is None:
        raise GraphQLError(f"Field '{f.name}' of type '{spec['type']}' needs a selection set")

    # --- resolvers ------------------------------------------------------
    if type_name == "Query" and f.name == "__schema":
        return {"types": [{"name": t, "fields": sorted(SCHEMA[t])} for t in SCHEMA if not t.startswith("__")]}
    if type_name == "Query" and f.name == "users":
        value = USERS
    elif type_name == "Query" and f.name == "user":
        uid = f.args.get("id")
        value = USERS[uid] if isinstance(uid, int) and 0 <= uid < N_USERS else None
    elif type_name == "User" and f.name == "posts":
        value = POSTS_BY_USER[obj["id"]]
    elif type_name == "Post" and f.name == "comments":
        value = COMMENTS_BY_POST[obj["id"]]
    elif f.name == "author":
        value = USERS[obj["author_id"]]
    else:  # plain scalar
        if spec.get("sensitive") and ctx.field_authz and ctx.viewer_id != obj["id"]:
            return None  # field-level authorization: only the owner sees it
        return obj[f.name]

    if kind == "list":
        first = f.args.get("first")
        if first is not None:
            if not isinstance(first, int) or isinstance(first, bool):
                raise BadArgument(f"argument 'first' on '{f.name}' must be an integer, got {first!r}")
            value = value[:max(0, first)]
        return [_select(spec["type"], item, f.selections, ctx) for item in value]
    return None if value is None else _select(spec["type"], value, f.selections, ctx)


def _select(type_name, obj, selections, ctx):
    out = {}
    for f in selections:
        out[f.key] = _resolve_field(type_name, obj, f, ctx)
    return out


def execute(selections, ctx):
    return _select("Query", None, selections, ctx)
