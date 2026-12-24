"""Random trees, what is really on disk, and what a command should leave there."""
import hashlib
import os
import stat

NAMES = [b"a", b"b", b"c", b"file1", b"data.bin", b"notes.txt", b"x.o", b"y.o", b"keep.o",
         b"sp ace", b"new\nline", b"tab\tx", b"\xff\xfe", "é".encode(), "e\u0301".encode(),
         b"Report.txt", b"report.txt", b"-dash", b"*star", b"[x]", b".hidden", b"trail.", b"trail ",
         b"L" * 255, b"m" * 240, b"\\back", b"$HOME", b"~", b"a:b", b"#x", b";y", b"%41", b"{}",
         b"'q'", b'"dq"', b"...", b"syq-tmp", b"ss", "ß".encode(), "\u212a".encode(), b"K", b"k"]
DIRS = [b"d1", b"d2", b"sub", b"deep", b"D1", b"di r", b"build", b"\xfe\xff", "ü".encode(), b"n" * 200]
SIZES = [0, 0, 1, 7, 100, 511, 4095, 4096, 4097, 9000, 65535, 65536, 65537, 131072, 200000, 262144,
         (1 << 20) - 1, 1 << 20, (1 << 20) + 1, 3 << 20, (4 << 20) - 5, 4 << 20, (4 << 20) + 9]
BIG = [(8 << 20) + 3, 16 << 20, (17 << 20) + 11, 33 << 20, (40 << 20) + 1]
T0 = 1_700_000_000_000_000_000


def content(rng, size, kind=None):
    kind = kind or rng.choice(["random", "random", "text", "holes", "holes", "zero", "tail0", "head0"])
    if kind == "zero":
        return bytes(size)
    if kind == "text":
        line = rng.randbytes(20).hex().encode() + b"\n"
        return (line * (size // len(line) + 1))[:size]
    data = rng.randbytes(size)
    if kind == "holes" and size > 8192:
        data = bytearray(data)
        for _ in range(rng.randint(1, 4)):
            start = rng.randrange(size)
            if rng.random() < .7:
                start &= ~4095
            length = rng.choice([4096, 65536, 1 << 20, size])
            end = min(size, start + length)
            data[start:end] = bytes(end - start)
        data = bytes(data)
    if kind == "tail0" and size:
        cut = rng.randrange(size)
        data = data[:cut] + bytes(size - cut)
    if kind == "head0" and size:
        cut = rng.randrange(size)
        data = bytes(cut) + data[cut:]
    return data


class Node:
    """kind: file, dir, link, fifo. `group` marks hard links inside one tree."""
    __slots__ = ("kind", "data", "mode", "mtime", "group", "sparse")

    def __init__(self, kind, data=b"", mode=0o644, mtime=T0, group=None, sparse=False):
        self.kind, self.data, self.mode, self.mtime = kind, data, mode, mtime
        self.group, self.sparse = group, sparse

    def copy(self, **changes):
        node = Node(self.kind, self.data, self.mode, self.mtime, self.group, self.sparse)
        for key, value in changes.items():
            setattr(node, key, value)
        return node


def random_mtime(rng):
    return T0 + rng.randrange(10**7) * 10**9 + rng.choice([0, 0, 123456789, 1, 999999999, 500000000])


def random_tree(rng, budget, count, partials=False, fifos=True, links=True):
    """path -> Node, parents before children."""
    tree, dirs = {}, [b""]
    for _ in range(rng.randint(0, max(1, count // 4))):
        parent = rng.choice(dirs)
        if parent.count(b"/") > 3:
            continue
        path = join(parent, rng.choice(DIRS))
        if path not in tree:
            tree[path] = Node("dir", mode=rng.choice([0o755, 0o755, 0o700, 0o775]), mtime=random_mtime(rng))
            dirs.append(path)
    files = []
    for n in range(count):
        parent = rng.choice(dirs)
        name = rng.choice(NAMES) if rng.random() < .6 else b"f%d" % n
        if partials and rng.random() < .04:
            name = b"." + rng.choice([b"a", b"b", b"f1"]) + b".syq-tmp." + rng.choice(
                [b"abcdefghijklmnop", b"abcdef234567abcd", b"0123456789abcdef", b"ABCDEF"])
        path = join(parent, name)
        if path in tree:
            continue
        roll = rng.random()
        if links and roll < .08:
            target = rng.choice([b"a", b"../a", b"/etc/passwd", b"missing", b"../../outside/canary", b".",
                                 b"d1"])
            tree[path] = Node("link", target, 0o777, random_mtime(rng))
        elif fifos and roll < .09:
            tree[path] = Node("fifo", mode=0o644, mtime=random_mtime(rng))
        elif files and roll < .16:
            first = rng.choice(files)
            node = tree[first]
            if node.group is None:
                node.group = first
            tree[path] = node.copy()
        else:
            size = rng.choice(SIZES)
            if rng.random() < .05:
                size = rng.choice(BIG)
            size = min(size, max(0, budget))
            budget -= size
            tree[path] = Node("file", content(rng, size), rng.choice([0o644, 0o644, 0o600, 0o755, 0o444, 0o400]),
                              random_mtime(rng), sparse=rng.random() < .4)
            files.append(path)
    return tree


def join(parent, name):
    return parent + b"/" + name if parent else name


def parent_of(path):
    return path.rpartition(b"/")[0]


def mutate_into_destination(rng, wanted, budget):
    """A destination that already holds some of `wanted`, in older or odd versions."""
    out = {}

    def ensure(path):
        parent = parent_of(path)
        if parent and parent not in out:
            if not ensure(parent):
                return False
            out[parent] = Node("dir", mode=0o755, mtime=random_mtime(rng))
        return not parent or out[parent].kind == "dir"

    for path, node in wanted.items():
        roll = rng.random()
        if roll < .25 or not ensure(path) or path in out:
            continue
        if node.kind == "dir":
            if rng.random() < .03:
                out[path] = Node("file", b"was a file", mtime=random_mtime(rng))
            elif rng.random() < .02:
                out[path] = Node("link", rng.choice([b"d1", b"../../outside/dir"]), 0o777, random_mtime(rng))
            else:
                out[path] = Node("dir", mode=0o755, mtime=random_mtime(rng))
            continue
        if node.kind != "file":
            if rng.random() < .5:
                out[path] = node.copy(group=None)
            else:
                out[path] = Node("file", b"instead", mtime=random_mtime(rng))
            continue
        what = rng.choice(["same", "same", "same", "older", "older", "patched", "patched", "hidden", "touched",
                           "short", "long", "link", "dir", "subsecond", "newer"])
        base = node.copy(group=None, mode=rng.choice([0o644, 0o600, 0o444, 0o666]))
        if what == "older":
            size = rng.choice([len(node.data), rng.choice(SIZES)])
            size = min(size, budget)
            budget -= size
            base.data, base.mtime = content(rng, size), node.mtime - rng.randrange(1, 10**6) * 10**9
        elif what in ("patched", "hidden", "newer", "subsecond"):
            data = bytearray(node.data)
            for _ in range(rng.randint(1, 5)):
                if data:
                    at = rng.randrange(len(data))
                    data[at] ^= rng.randrange(1, 256)
            base.data = bytes(data)
            if what == "patched":
                base.mtime -= rng.randrange(2, 10**6) * 10**9
            elif what == "newer":
                base.mtime += rng.randrange(2, 10**6) * 10**9
            elif what == "subsecond":
                base.mtime = base.mtime // 10**9 * 10**9 + (base.mtime % 10**9 + 1000) % 10**9
        elif what == "touched":
            base.mtime += rng.choice([-1, 1]) * rng.randrange(2, 1000) * 10**9
        elif what == "short":
            base.data = node.data[:rng.randrange(len(node.data) + 1)]
            base.mtime -= 5 * 10**9
        elif what == "long":
            base.data = node.data + rng.randbytes(rng.choice([1, 4096, 70000]))
            base.mtime -= 5 * 10**9
        elif what == "link":
            base = Node("link", rng.choice([b"a", b"../../outside/canary"]), 0o777, random_mtime(rng))
        elif what == "dir":
            if rng.random() < .15:
                base = Node("dir", mode=0o755, mtime=random_mtime(rng))
            else:
                base.sparse = True
        out[path] = base
    extra = random_tree(rng, budget // 4, rng.randint(0, 10), partials=True)
    for path, node in extra.items():
        if path not in out and path not in wanted and ensure(path):
            out[path] = node
    return dict(sorted(out.items()))


def write_tree(root, tree):
    os.makedirs(root, exist_ok=True)
    groups = {}
    for path in sorted(tree):
        node, full = tree[path], join(root, path)
        if node.kind == "dir":
            os.makedirs(full, exist_ok=True)
        elif node.kind == "link":
            os.symlink(node.data, full)
            os.utime(full, ns=(node.mtime, node.mtime), follow_symlinks=False)
        elif node.kind == "fifo":
            os.mkfifo(full)
            os.utime(full, ns=(node.mtime, node.mtime))
        elif node.group is not None and node.group in groups:
            os.link(groups[node.group], full, follow_symlinks=False)
        else:
            write_file(full, node)
            if node.group is not None:
                groups[node.group] = full
    for path in sorted(tree, reverse=True):
        node = tree[path]
        if node.kind == "dir":
            full = join(root, path)
            os.chmod(full, node.mode)
            os.utime(full, ns=(node.mtime, node.mtime))


def write_file(full, node):
    with open(full, "wb") as out:
        if node.sparse and len(node.data) >= 4096:
            view = memoryview(node.data)
            zero = bytes(4096)
            for at in range(0, len(view), 4096):
                block = view[at:at + 4096]
                if block != zero[:len(block)]:
                    out.seek(at)
                    out.write(block)
            out.truncate(len(view))
        else:
            out.write(node.data)
    os.chmod(full, node.mode)
    os.utime(full, ns=(node.mtime, node.mtime))


class Seen:
    __slots__ = ("kind", "sum", "size", "mode", "mtime", "ino", "nlink")

    def __repr__(self):
        return f"{self.kind} {self.size} {self.sum[:12]!r} {self.mode:o} {self.mtime} ino={self.ino} n={self.nlink}"


def digest(data):
    return hashlib.blake2b(data, digest_size=16).hexdigest()


def look(root, canon=lambda path: path):
    """What is really there: path -> Seen."""
    out = {}
    if not os.path.lexists(root):
        return None
    stack = [b""]
    while stack:
        base = stack.pop()
        with os.scandir(join(root, base) if base else root) as entries:
            for entry in entries:
                path = join(base, entry.name)
                info = entry.stat(follow_symlinks=False)
                seen = Seen()
                seen.mode, seen.mtime = stat.S_IMODE(info.st_mode), info.st_mtime_ns
                seen.ino, seen.nlink, seen.size = (info.st_dev, info.st_ino), info.st_nlink, info.st_size
                full = join(root, path)
                if stat.S_ISDIR(info.st_mode):
                    seen.kind, seen.sum = "dir", ""
                    stack.append(path)
                elif stat.S_ISLNK(info.st_mode):
                    seen.kind, seen.sum = "link", digest(os.readlink(full))
                elif stat.S_ISREG(info.st_mode):
                    seen.kind = "file"
                    with open(full, "rb") as data:
                        body = data.read()
                    seen.sum, seen.size = digest(body), len(body)
                else:
                    seen.kind, seen.sum = "fifo", ""
                out[canon(path)] = seen
    return out
