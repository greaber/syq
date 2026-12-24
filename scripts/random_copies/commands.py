"""Random commands: what to copy or move, where to, how, and with which options."""
from .model import exactly, folded
from .trees import join

class Op:
    """What a command does, as far as the model has to know, and its options in `args`."""

    def __init__(self):
        self.verb, self.route, self.args = "cp", "local", []
        self.sources = []  # ("in", directory) for its contents, ("name", path) for the thing itself
        self.place, self.exact, self.new = b"", False, ""  # --as PLACE rather than --into; "-new"
        self.mapping = None  # or [(source, destination)]
        self.exists, self.compare, self.hash_or_copy = "update", "metadata", False
        self.prune = self.prune_before = False
        self.ignore, self.min_size = [], None
        self.specials = self.hardlinks = self.permissions = self.keep_mtime = False
        self.in_place = None
        self.linked, self.snapshots = False, []  # --link-dest, and what is in those directories
        self.user = False  # runs as an ordinary user rather than as root of the sandbox
        self.canon = exactly  # how the destination compares names
        self.coarse = False  # the destination keeps times less exactly
        self.merged = set()  # directories that end up in another one's copy


def random_tuning(rng):
    if rng.random() < .5:
        return []
    keys = {}
    if rng.random() < .5:
        keys["workers"] = rng.choice([1, 1, 2, 3, 8, 32])
    path = rng.choice([None, None, "ranges", "streaming", "auto-streaming", "auto"])
    if path:
        keys["copy-path"] = path
    if rng.random() < .4:
        keys["request-size"] = rng.choice(["512", "4K", "64K", "100000", "1M", "8M"])
    if rng.random() < .3:
        keys["comparison-block-size"] = rng.choice(["64K", "128K", "1M", "100000"])
    if rng.random() < .4:
        keys["split-min-size"] = rng.choice(["1", "128K", "1M", "5M"])
    if path not in ("ranges", "streaming"):
        if rng.random() < .3:
            keys["batch-files"] = rng.choice([1, 2, 7, 4096])
        if rng.random() < .3:
            keys["batch-bytes"] = rng.choice(["512", "64K", "1M", "64M"])
    if path not in ("streaming", "auto-streaming") and rng.random() < .3:
        keys["pipeline-depth"] = rng.choice([1, 2, 16])
    if not keys:
        return []
    return ["--performance-tuning", ",".join(f"{k}={v}" for k, v in keys.items())]


def random_op(rng, src, routes):
    op = Op()
    op.verb = rng.choice(["cp"] * 5 + ["mv"] * 3 + ["rsync"] * 3)
    op.route = rng.choice(routes)
    if op.route.startswith(("relay", "signed")) and op.verb == "rsync":
        op.verb = "cp"  # syq rsync has one remote side at most
    dirs = [p for p, n in src.items() if n.kind == "dir"]
    files = [p for p, n in src.items() if n.kind == "file"]
    named = [p for p, n in src.items() if n.kind != "fifo"]
    roll = rng.random()
    if roll < .5 or not src:
        op.sources = [("in", b"")]
        if dirs and rng.random() < .25:
            op.sources = [("in", p) for p in rng.sample(dirs, min(len(dirs), rng.randint(1, 3)))]
    elif roll < .65 and (dirs or files):
        op.sources, op.exact = [("name", rng.choice(dirs + files))], True
    else:
        picked = rng.sample(sorted(named), min(len(named), rng.randint(1, 5))) or [b""]
        op.sources = [("name", p) if p else ("in", p) for p in picked]
        if rng.random() < .3 and dirs:
            op.sources.append(("in", rng.choice(dirs)))
    if op.verb == "mv":
        # A source inside another one is a case of its own.
        if rng.random() < .8:
            kept = []
            for form, path in op.sources:
                if not any(nested(path, other) or nested(other, path) for _, other in kept):
                    kept.append((form, path))
            op.sources = kept
    op.place = rng.choice([b"", b"", b"", b"", b"new", b"new/deeper", b"d1", b"sub"])
    if op.exact and not op.place:
        op.place = rng.choice([b"a", b"target", b"new/target", b"d1", b"f1"])
    if op.verb == "rsync":
        op.sources = [(form, path) for form, path in op.sources if utf8(path)] or [("in", b"")]
        op.exact = op.exact and op.sources[0][0] == "name" and src[op.sources[0][1]].kind != "dir"
        rsync_options(rng, op)
    else:
        native_options(rng, op)
    if op.verb == "cp" and not op.ignore and op.min_size is None and rng.random() < .15:
        random_mapping(rng, op, src)
    if op.verb == "cp" and op.route.startswith(("local", "pull")) and not op.in_place and rng.random() < .2:
        op.linked = True
        if rng.random() < .3:
            op.args += ["--dedupe"]
    if rng.random() < .15:
        op.args += ["--resource-limits", "bandwidth=" + rng.choice(["200M", "50M", "20M"])]
    op.args += random_tuning(rng)
    op.user = rng.random() < .5
    return op


def random_mapping(rng, op, src):
    """A list of names, most of them other ones than in the source."""
    op.sources, op.exact, op.new, op.mapping = [("in", b"")], False, "", []
    op.prune = op.prune_before = False
    op.args = [a for a in op.args if a not in ("--prune", "--prune-before")]
    files, folders = set(), [b""]
    for path, node in src.items():
        if rng.random() < .15:
            continue
        if node.kind == "dir":
            new, keep = rng.choice([b"m1", b"m2", b"m3"]), .6
        else:
            new, keep = rng.choice([path.rpartition(b"/")[2], b"n%d" % rng.randrange(40), b"a", b"b"]), .4
        to = path if rng.random() < keep else join(rng.choice(folders), new)
        # Nothing twice, nothing below a file, and no file where a directory has to be.
        if to in folders or any(nested(to, file) for file in files):
            continue
        if node.kind != "dir" and any(nested(other, to) for other in (*files, *folders)):
            continue
        if node.kind == "dir":
            folders.append(to)
        else:
            files.add(to)
        op.mapping.append((path, to))
    if rng.random() < .5:
        rng.shuffle(op.mapping)


def utf8(path):
    try:
        path.decode()
        return True
    except UnicodeDecodeError:
        return False


def respell(rng, tree):
    """The same tree with some names in another case, and without two for one."""
    out, names = {}, {}
    for path, node in tree.items():
        parent, _, name = path.rpartition(b"/")
        if parent and parent not in names or folded(path) in map(folded, names):
            continue
        if rng.random() < .5:
            name = rng.choice([bytes.upper, bytes.lower, bytes.swapcase])(name)
        names[path] = join(names.get(parent, b""), name)
        out[names[path]] = node
    return dict(sorted(out.items()))


def nested(a, b):
    """Whether `a` is `b` or inside it."""
    return a == b or not b or a.startswith(b + b"/")


def native_options(rng, op):
    if rng.random() < .5:
        op.compare = rng.choice(["metadata", "hash", "hash", "sha256", "md5", "xxh3-128", "size"])
    if op.verb == "mv" and op.compare in ("metadata", "size"):
        op.compare = "hash"
        if rng.random() < .3:
            op.args += ["--compare", "hash"]
    elif op.compare != "metadata" or rng.random() < .1:
        op.args += ["--compare", op.compare]
    elif rng.random() < .15:
        op.hash_or_copy = True
        op.args += ["--hash-or-copy"]
    if rng.random() < .2:
        policies = ["error", "error-if-different"] + (["keep", "update-if-older"] if op.verb == "cp" else [])
        op.exists = rng.choice(policies)
        op.args += ["--if-exists", op.exists]
    if rng.random() < .25 and op.exists not in ("keep", "update-if-older"):
        op.in_place = rng.choice(["new", "update", "update"])
        op.args += ["--in-place", op.in_place]
    if op.verb == "cp" and rng.random() < .35:
        op.prune = True
        op.prune_before = rng.random() < .3
        op.args += ["--prune-before" if op.prune_before else "--prune"]
    named_dirs_only = op.verb == "cp" and all(form == "in" for form, _ in op.sources)
    if named_dirs_only and rng.random() < .25:
        op.ignore = rng.choice([[b"*.o"], [b"*.o", b"!keep.o"], [b"d1/"], [b"/a"], [b"sub"],
                                [b"/d1/", b"file1"]])
        for pattern in op.ignore:
            op.args += ["--ignore", pattern]
    if named_dirs_only and rng.random() < .1:
        op.min_size = rng.choice([1, 4096, 100000])
        op.args += ["--where", f"src.size >= {op.min_size}B"]
    metadata = []
    if rng.random() < .3:
        op.permissions = True
        metadata.append("permissions")
    if rng.random() < .3:
        op.hardlinks = True
        metadata.append("hardlinks")
    if rng.random() < .3:
        op.keep_mtime = True
        metadata.append("mtime")
    if rng.random() < .6 or op.verb == "mv":
        op.specials = True
        metadata.append("specials")
    if rng.random() < .1:
        metadata.append("xattrs")
    if metadata:
        op.args += ["--copy-metadata", ",".join(metadata)]
    if rng.random() < .15:
        op.args += ["--sparse"]
    if rng.random() < .25:
        op.args += ["--transfer-strategy", rng.choice(["whole-file", "aligned-block", "aligned-block"])]
    if rng.random() < .1:
        op.args += ["--integrity-checking", "transfer=" + rng.choice(["blake3", "xxh3-128", "sha256"])]
    if rng.random() < .1:
        op.args += ["--widen-dirs", rng.choice(["rsync", "all"])]
    if rng.random() < .1:
        op.new = "-new"


def rsync_options(rng, op):
    op.args += ["-a"]
    op.specials = op.permissions = op.keep_mtime = True
    if rng.random() < .3:
        op.compare = "hash"
        op.args += ["-c"]
    elif rng.random() < .15:
        op.hash_or_copy = True
        op.args += ["-I"]
    roll = rng.random()
    if roll < .15:
        op.exists = "update-if-older"
        op.args += ["-u"]
    elif roll < .25:
        op.exists = "keep"
        op.args += ["--ignore-existing"]
    elif roll < .45:
        op.in_place = "update"
        op.args += ["--inplace"]
    if rng.random() < .4:
        op.prune = True
        op.args += ["--delete"]
    if rng.random() < .25:
        op.hardlinks = True
        op.args += ["-H"]
    if rng.random() < .15:
        op.args += ["-S"]
    if rng.random() < .2:
        op.args += [rng.choice(["-W", "--no-W"])]


